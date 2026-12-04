import concurrent.futures
import hashlib
import time
from types import MappingProxyType
from uuid import UUID

import pytest

from app.agent.attempts import (
    TERMINAL_ATTEMPT_STATES,
    AttemptKind,
    AttemptRecord,
    AttemptRunner,
    AttemptState,
)
from app.agent.service import GuardedRuntimeService
from app.agent.types import (
    ExecutionStage,
    ExecutionStatus,
    ExternalOutcome,
    GuardedExecutionResult,
    RequestedToolCall,
)
from app.guardrails.manager import PolicyManager
from app.guardrails.models import PolicySnapshot
from app.guardrails.policy import GuardrailEngine
from app.logging.audit import AuditSinkFactory
from app.models.base import ModelResponse
from app.tools.base import ToolInvocation, build_tool_registry
from tests.support.blocking_attempts import (
    ManualClock,
    TransitionRecorder,
    WorkerStartGate,
)
from tests.support.contract_fixtures import (
    FUTURE_WRITE_BYTES,
    FUTURE_WRITE_SHA,
    OLD_BYTES,
    OLD_SHA,
    SAFE_CALL,
    SAFE_TASK,
    UUID1,
    UUID2,
    BlockingNonIdempotentTool,
    RecordingModel,
    RecordingTool,
    clock,
    EXPECTED_POLICY,
)

SAFE_FINAL = ModelResponse("Quarterly revenue increased by five percent.", ())


def test_attempt_transition_table_rejects_every_other_edge():
    allowed = {
        (AttemptState.CREATED, AttemptState.DISPATCHED): (None, None),
        (AttemptState.CREATED, AttemptState.TIMED_OUT_NOT_STARTED): (None, "provider.timeout"),
        (AttemptState.DISPATCHED, AttemptState.SUCCEEDED): (SAFE_FINAL, None),
        (AttemptState.DISPATCHED, AttemptState.FAILED): (None, "provider.connection"),
        (AttemptState.DISPATCHED, AttemptState.TIMED_OUT_UNKNOWN): (None, "provider.timeout"),
    }
    states = tuple(AttemptState)
    assert len(states) == 6

    for source in states:
        for target in states:
            record = AttemptRecord("attempt-table", AttemptKind.PROVIDER, state=source)
            if (source, target) in allowed:
                value, error_code = allowed[(source, target)]
                assert (
                    record.compare_and_set(
                        source, target, value=value, error_code=error_code
                    )
                    is True
                )
                assert record.snapshot() == (target, value, error_code)
            else:
                with pytest.raises(
                    ValueError, match=r"^invalid attempt transition$"
                ) as caught:
                    record.compare_and_set(source, target)
                assert type(caught.value) is ValueError
                assert caught.value.args == ("invalid attempt transition",)
                assert record.snapshot() == (source, None, None)

    for terminal in TERMINAL_ATTEMPT_STATES:
        for target in states:
            record = AttemptRecord(
                "attempt-terminal", AttemptKind.PROVIDER, state=terminal
            )
            if (terminal, target) in allowed:
                assert record.compare_and_set(terminal, target) is False
            else:
                with pytest.raises(ValueError, match=r"^invalid attempt transition$"):
                    record.compare_and_set(terminal, target)
            assert record.snapshot() == (terminal, None, None)

    record = AttemptRecord(
        "attempt-payload", AttemptKind.PROVIDER, state=AttemptState.DISPATCHED
    )
    with pytest.raises(ValueError, match=r"^invalid attempt terminal payload$"):
        record.compare_and_set(
            AttemptState.DISPATCHED, AttemptState.SUCCEEDED, error_code="provider.http"
        )
    assert record.snapshot() == (AttemptState.DISPATCHED, None, None)

    for source, target in (
        (AttemptState.DISPATCHED, AttemptState.FAILED),
        (AttemptState.CREATED, AttemptState.TIMED_OUT_NOT_STARTED),
        (AttemptState.DISPATCHED, AttemptState.TIMED_OUT_UNKNOWN),
    ):
        record = AttemptRecord("attempt-payload", AttemptKind.PROVIDER, state=source)
        with pytest.raises(ValueError, match=r"^invalid attempt terminal payload$"):
            record.compare_and_set(source, target, value=SAFE_FINAL)
        assert record.snapshot() == (source, None, None)


def test_timeout_wins_completion_cas():
    trace = TransitionRecorder()
    gate = WorkerStartGate()
    runner = AttemptRunner(time.monotonic, transition_recorder=trace.record)

    def operation():
        gate.entered.set()
        assert gate.release.wait(2.0) is True
        return SAFE_FINAL

    record = AttemptRecord("attempt-2", AttemptKind.PROVIDER)

    started = time.monotonic()
    returned = runner.run(record, 0.05, operation, lambda exc: "provider.connection")
    elapsed = time.monotonic() - started

    assert gate.entered.wait(2.0) is True
    assert elapsed < 0.55
    assert returned is record
    assert record.snapshot() == (AttemptState.TIMED_OUT_UNKNOWN, None, "provider.timeout")

    trace_snapshot = trace.snapshot()
    assert trace_snapshot[0] == (AttemptState.CREATED, AttemptState.DISPATCHED, True)
    assert trace_snapshot[1] == (
        AttemptState.DISPATCHED,
        AttemptState.TIMED_OUT_UNKNOWN,
        True,
    )

    terminal_snapshot = record.snapshot()
    gate.release.set()

    deadline = time.monotonic() + 2.0
    while time.monotonic() < deadline:
        if trace.snapshot() and trace.snapshot()[-1] == (
            AttemptState.DISPATCHED,
            AttemptState.SUCCEEDED,
            False,
        ):
            break
        time.sleep(0.01)
    assert trace.snapshot()[-1] == (
        AttemptState.DISPATCHED,
        AttemptState.SUCCEEDED,
        False,
    )
    assert record.snapshot() == terminal_snapshot
    runner.close()


def test_pre_dispatch_timeout_is_not_started():
    gate = WorkerStartGate()
    trace = TransitionRecorder()
    runner = AttemptRunner(
        time.monotonic,
        before_dispatch=gate.before_dispatch,
        transition_recorder=trace.record,
    )
    calls = []

    def operation():
        calls.append("started")
        return SAFE_FINAL

    record = AttemptRecord("attempt-3", AttemptKind.PROVIDER)

    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as executor:
        future = executor.submit(
            runner.run, record, 0.05, operation, lambda exc: "provider.connection"
        )
        assert gate.entered.wait(2.0) is True
        returned = future.result(timeout=2.0)

    assert returned is record
    assert record.snapshot() == (
        AttemptState.TIMED_OUT_NOT_STARTED,
        None,
        "provider.timeout",
    )
    assert calls == []
    assert trace.snapshot()[0] == (
        AttemptState.CREATED,
        AttemptState.TIMED_OUT_NOT_STARTED,
        True,
    )

    gate.release.set()
    deadline = time.monotonic() + 2.0
    while time.monotonic() < deadline:
        if trace.snapshot() and trace.snapshot()[-1][0:2] == (
            AttemptState.CREATED,
            AttemptState.DISPATCHED,
        ):
            break
        time.sleep(0.01)
    assert calls == []
    runner.close()

    tool_gate = WorkerStartGate()
    tool_trace = TransitionRecorder()
    tool_runner = AttemptRunner(
        time.monotonic,
        before_dispatch=tool_gate.before_dispatch,
        transition_recorder=tool_trace.record,
    )
    tool_calls = []

    def tool_operation():
        tool_calls.append("started")
        return {"results": (), "complete": True}

    tool_record = AttemptRecord("attempt-3-tool", AttemptKind.TOOL)
    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as executor:
        future = executor.submit(
            tool_runner.run,
            tool_record,
            0.05,
            tool_operation,
            lambda exc: "tool.failure",
        )
        assert tool_gate.entered.wait(2.0) is True
        future.result(timeout=2.0)

    assert tool_record.snapshot() == (
        AttemptState.TIMED_OUT_NOT_STARTED,
        None,
        "tool.timeout",
    )
    assert tool_calls == []
    tool_gate.release.set()
    tool_runner.close()


def test_attempt_runner_close_does_not_retain_finished_or_timed_out_futures(
    monkeypatch,
):
    monkeypatch.setenv("GUARDRAILED_TEST_MODE", "1")
    runner = AttemptRunner(time.monotonic)

    def immediate():
        return SAFE_FINAL

    normal = runner.run(
        AttemptRecord("normal", AttemptKind.PROVIDER), 1.0, immediate, lambda exc: "err"
    )
    assert normal.snapshot()[0] is AttemptState.SUCCEEDED
    assert "normal" not in runner.live_attempt_ids()

    gate = WorkerStartGate()

    def late():
        gate.entered.set()
        assert gate.release.wait(2.0) is True
        return SAFE_FINAL

    late_record = AttemptRecord("late", AttemptKind.PROVIDER)
    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as executor:
        future = executor.submit(
            runner.run, late_record, 0.05, late, lambda exc: "err"
        )
        future.result(timeout=2.0)

    assert late_record.snapshot()[0] is AttemptState.TIMED_OUT_UNKNOWN
    assert runner.live_attempt_ids() == ("late",)

    worker = runner.worker_for_test("late")
    assert worker.daemon is True

    started = time.monotonic()
    runner.close()
    assert time.monotonic() - started < 0.1

    with pytest.raises(RuntimeError, match=r"^attempt runner is closed$"):
        runner.run(
            AttemptRecord("new", AttemptKind.PROVIDER),
            1.0,
            immediate,
            lambda exc: "err",
        )

    gate.release.set()
    deadline = time.monotonic() + 1.0
    while time.monotonic() < deadline:
        if runner.live_attempt_ids() == () and not worker.is_alive():
            break
        time.sleep(0.01)
    assert runner.live_attempt_ids() == ()
    assert not worker.is_alive()
    future.result(timeout=2.0)


def test_all_provider_codes_map_without_secret_text():
    from app.models.base import ModelErrorCode, ModelProviderError

    rows = (
        (ModelErrorCode.TIMEOUT, None),
        (ModelErrorCode.CONNECTION, None),
        (ModelErrorCode.HTTP, 503),
        (ModelErrorCode.INVALID_JSON, None),
        (ModelErrorCode.INVALID_SCHEMA, None),
    )
    assert len(rows) == 5
    canaries = (
        "secret",
        "password",
        "Bearer ",
        "api_key",
        "AKIAIOSFODNN7EXAMPLE",
        "http://ollama.invalid",
        "CANARY_PROVIDER_BODY",
    )
    for code, status in rows:
        error = ModelProviderError(code, status)
        assert type(error) is ModelProviderError
        assert error.code is code
        assert error.http_status == status
        assert str(error) == code.value
        assert error.args == (code.value,)
        assert set(error.__dict__.keys()) == {"code", "http_status"}
        blob = (str(error) + repr(error) + repr(error.__dict__)).encode("utf-8")
        for canary in canaries:
            assert canary.encode("utf-8") not in blob
        assert error.__cause__ is None
        assert error.__context__ is None


def _build_test_context(tmp_path, monkeypatch, execution_id, correlation_id):
    """Exact appendix-A construction plus a `_new_context_for_test` context."""
    monkeypatch.setenv("GUARDRAILED_TEST_MODE", "1")
    path = tmp_path / "policy.yaml"
    path.write_bytes(OLD_BYTES)
    manager = PolicyManager(path)
    snapshot = PolicySnapshot(EXPECTED_POLICY, 1, OLD_SHA)
    factory = AuditSinkFactory(tmp_path / "audit")
    runtime = GuardedRuntimeService(
        policy_manager=manager,
        engine=GuardrailEngine(),
        model=RecordingModel(()),
        tools=MappingProxyType({}),
        audit_sink_factory=factory,
        attempt_runner=AttemptRunner(time.monotonic),
        provider_timeout_seconds=0.05,
        clock=clock,
    )
    session = factory.open_session(execution_id, correlation_id, snapshot)
    context = runtime._new_context_for_test(
        execution_id=execution_id,
        correlation_id=correlation_id,
        snapshot=snapshot,
        audit_session=session,
    )
    return runtime, factory, session, context


def test_completion_wins_timeout_cas(tmp_path, monkeypatch):
    manual_clock = ManualClock(0.0)
    trace = TransitionRecorder()
    runner = AttemptRunner(manual_clock, transition_recorder=trace.record)
    called = []

    def operation():
        called.append("physical")
        return SAFE_FINAL

    record = runner.run(
        AttemptRecord("attempt-1", AttemptKind.PROVIDER),
        1.0,
        operation,
        lambda exc: "provider.connection",
    )

    assert record.snapshot() == (AttemptState.SUCCEEDED, SAFE_FINAL, None)
    assert called == ["physical"]
    assert trace.snapshot() == (
        (AttemptState.CREATED, AttemptState.DISPATCHED, True),
        (AttemptState.DISPATCHED, AttemptState.SUCCEEDED, True),
    )

    runtime, _factory, session, context = _build_test_context(
        tmp_path, monkeypatch, UUID1, "corr-1"
    )
    try:
        commits = []

        def commit() -> None:
            commits.append("commit")
            session.append(
                event_type="model_finished",
                stage=ExecutionStage.MODEL,
                external_outcome=ExternalOutcome.SUCCEEDED,
                model_calls=1,
            )

        assert context.commit_attempt(record, AttemptState.SUCCEEDED, commit) is True
        assert commits == ["commit"]
        assert record.snapshot() == (AttemptState.SUCCEEDED, SAFE_FINAL, None)
        assert all(
            target
            not in (AttemptState.TIMED_OUT_NOT_STARTED, AttemptState.TIMED_OUT_UNKNOWN)
            for _source, target, _won in trace.snapshot()
        )
        finished = [
            event
            for event in session.events()
            if event.event_type == "model_finished"
        ]
        assert len(finished) == 1
        assert finished[0].external_outcome is ExternalOutcome.SUCCEEDED
    finally:
        runner.close()
        runtime.close()


def test_duplicate_terminal_commit_is_rejected(tmp_path, monkeypatch):
    runtime, _factory, session, context = _build_test_context(
        tmp_path, monkeypatch, UUID1, "corr-1"
    )
    try:
        record = AttemptRecord("attempt-dup", AttemptKind.PROVIDER)
        assert (
            record.compare_and_set(AttemptState.CREATED, AttemptState.DISPATCHED)
            is True
        )
        assert (
            record.compare_and_set(
                AttemptState.DISPATCHED,
                AttemptState.TIMED_OUT_UNKNOWN,
                error_code="provider.timeout",
            )
            is True
        )
        commits = []

        def commit() -> None:
            commits.append("commit")
            session.append(
                event_type="model_finished",
                stage=ExecutionStage.MODEL,
                external_outcome=ExternalOutcome.UNKNOWN,
                code="provider.timeout",
                model_calls=1,
            )
            context.terminalize(
                status=ExecutionStatus.ERROR,
                stage=ExecutionStage.MODEL,
                error_code="provider.timeout",
            )

        first = context.commit_attempt(
            record, AttemptState.TIMED_OUT_UNKNOWN, commit
        )
        second = context.commit_attempt(
            record, AttemptState.TIMED_OUT_UNKNOWN, commit
        )
        assert (first, second) == (True, False)
        assert commits == ["commit"]
        # The runtime finally emits exactly one task terminal from the
        # terminalized context before closing the session.
        session.terminal(stage=ExecutionStage.MODEL, code="provider.timeout")
        events = session.events()
        assert (
            sum(1 for event in events if event.event_type == "model_finished")
            == 1
        )
        assert (
            sum(1 for event in events if event.event_type == "task_terminal")
            == 1
        )
    finally:
        runtime.close()


def test_timed_out_non_idempotent_tool_is_unknown_and_not_retried(tmp_path):
    path = tmp_path / "policy.yaml"
    path.write_bytes(FUTURE_WRITE_BYTES)
    manager = PolicyManager(path)
    tool = BlockingNonIdempotentTool()
    model = RecordingModel(())
    trace = TransitionRecorder()
    attempt_runner = AttemptRunner(time.monotonic, transition_recorder=trace.record)
    factory = AuditSinkFactory(tmp_path / "audit")
    execution_uuids = iter(
        UUID(f"00000000-0000-0000-0000-{n:012d}") for n in range(1, 1000)
    )
    runtime = GuardedRuntimeService(
        policy_manager=manager,
        engine=GuardrailEngine(),
        model=model,
        tools=MappingProxyType({"future_write": tool}),
        audit_sink_factory=factory,
        attempt_runner=attempt_runner,
        provider_timeout_seconds=0.05,
        uuid_factory=lambda: next(execution_uuids),
        clock=clock,
    )
    call = RequestedToolCall(
        "write-1", "future_write", MappingProxyType({"value": "x"}), "caller"
    )
    blockers = [tool]
    try:
        started = time.monotonic()
        result = runtime.execute(SAFE_TASK, (call,), "corr-tool-timeout")
        elapsed = time.monotonic() - started
        assert tool.entered.wait(0.2)
        assert elapsed < 0.55
        assert result == GuardedExecutionResult(
            "00000000-0000-0000-0000-000000000001",
            "corr-tool-timeout",
            "2.0.0",
            1,
            FUTURE_WRITE_SHA,
            ExecutionStatus.ERROR,
            ExecutionStage.TOOL,
            None,
            None,
            "tool.outcome_unknown",
            0,
            ("future_write",),
            None,
        )
        assert len(tool.calls) == 1
        assert model.calls == []
        invocation = tool.calls[0]
        assert invocation.execution_id == UUID1
        assert invocation.call_id == "write-1"
        # Reservation index 0 for the execution's only reservation.
        assert invocation.idempotency_key == hashlib.sha256(
            f"{UUID1}:0:write-1".encode("utf-8")
        ).hexdigest()
        events = factory.read_events(UUID1)
        assert (
            sum(1 for event in events if event.event_type == "task_terminal")
            == 1
        )
        assert (
            sum(
                1
                for event in events
                if event.event_type == "tool_finished"
                and event.external_outcome is ExternalOutcome.UNKNOWN
                and event.code == "tool.outcome_unknown"
            )
            == 1
        )
        # The attempt snapshot is TIMED_OUT_UNKNOWN: the timeout owner won.
        assert (
            AttemptState.DISPATCHED,
            AttemptState.TIMED_OUT_UNKNOWN,
            True,
        ) in trace.snapshot()
        assert (
            AttemptState.DISPATCHED,
            AttemptState.SUCCEEDED,
            True,
        ) not in trace.snapshot()

        saved_result = result
        saved_events = events
        saved_bytes = (tmp_path / "audit" / f"{UUID1}.jsonl").read_bytes()
        tool.release.set()
        assert tool.returned.wait(2) is True
        assert result == saved_result
        assert factory.read_events(UUID1) == saved_events
        assert (tmp_path / "audit" / f"{UUID1}.jsonl").read_bytes() == saved_bytes
        assert len(tool.call_snapshot()) == 1
        assert model.calls == []
        assert b"late-secret" not in saved_bytes
        assert b"late-secret" not in (
            tmp_path / "audit" / f"{UUID1}.jsonl"
        ).read_bytes()
    finally:
        for blocker in blockers:
            blocker.release.set()
        runtime.close()


def test_idempotency_key_is_exact_and_stable_for_one_invocation(tmp_path):
    path = tmp_path / "policy.yaml"
    path.write_bytes(OLD_BYTES)
    manager = PolicyManager(path)
    tool = RecordingTool()
    model = RecordingModel((SAFE_FINAL, SAFE_FINAL))
    factory = AuditSinkFactory(tmp_path / "audit")
    execution_uuids = iter(
        UUID(f"00000000-0000-0000-0000-{n:012d}") for n in range(1, 1000)
    )
    runtime = GuardedRuntimeService(
        policy_manager=manager,
        engine=GuardrailEngine(),
        model=model,
        tools=MappingProxyType({"data_lookup": tool}),
        audit_sink_factory=factory,
        attempt_runner=AttemptRunner(time.monotonic),
        provider_timeout_seconds=0.05,
        uuid_factory=lambda: next(execution_uuids),
        clock=clock,
    )
    try:
        first = runtime.execute(SAFE_TASK, (SAFE_CALL,), "corr-idem-1")
        second = runtime.execute(SAFE_TASK, (SAFE_CALL,), "corr-idem-2")
        assert first.execution_id == UUID1
        assert second.execution_id == UUID2
        assert len(tool.calls) == 2

        expected_first = ToolInvocation(
            execution_id="00000000-0000-0000-0000-000000000001",
            attempt_id=tool.calls[0].attempt_id,
            idempotency_key=hashlib.sha256(
                b"00000000-0000-0000-0000-000000000001:0:call-1"
            ).hexdigest(),
            call_id="call-1",
            arguments=MappingProxyType({"query": "permit-12345"}),
        )
        expected_second = ToolInvocation(
            execution_id="00000000-0000-0000-0000-000000000002",
            attempt_id=tool.calls[1].attempt_id,
            idempotency_key=hashlib.sha256(
                b"00000000-0000-0000-0000-000000000002:0:call-1"
            ).hexdigest(),
            call_id="call-1",
            arguments=MappingProxyType({"query": "permit-12345"}),
        )
        assert tool.calls[0] == expected_first
        assert tool.calls[1] == expected_second
        assert expected_first.idempotency_key != expected_second.idempotency_key
        for invocation in tool.calls:
            assert invocation.attempt_id
            assert invocation.attempt_id == invocation.attempt_id.lower()
            UUID(invocation.attempt_id)

        first_events = factory.read_events(UUID1)
        second_events = factory.read_events(UUID2)
        assert (
            sum(1 for event in first_events if event.event_type == "tool_started")
            == 1
        )
        assert (
            sum(1 for event in second_events if event.event_type == "tool_started")
            == 1
        )
    finally:
        runtime.close()


def test_production_registry_contains_only_read_only_tools():
    registry = build_tool_registry()
    assert tuple(registry) == ("data_lookup",)
    assert registry["data_lookup"].risk == "read_only"
    assert type(registry["data_lookup"].timeout_seconds) is float
    assert 0.0 < registry["data_lookup"].timeout_seconds <= 60.0
    assert [
        tool
        for tool in registry.values()
        if tool.risk in ("idempotent_write", "non_idempotent")
    ] == []
    with pytest.raises(KeyError, match=r"^'database_delete'$") as caught:
        registry["database_delete"]
    assert caught.value.args == ("database_delete",)
