import asyncio
import io
import json
import os
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict
from pathlib import Path
from types import MappingProxyType
from uuid import UUID

import pytest

from app.agent.attempts import AttemptKind, AttemptRecord, AttemptRunner, AttemptState
from app.agent.service import GuardedRuntimeService
from app.agent.types import (
    DecisionAction,
    ExecutionStage,
    ExecutionStatus,
    ExternalOutcome,
)
from app.guardrails.manager import PolicyManager
from app.guardrails.models import PolicySnapshot
from app.guardrails.policy import GuardrailEngine
from app.logging.audit import (
    AuditClosedError,
    AuditEvent,
    AuditJsonlSink,
    AuditOpenError,
    AuditSession,
    AuditSinkFactory,
)
from app.models.base import ModelErrorCode, ModelProviderError, ModelResponse
from tests.support.blocking_attempts import (
    BlockingModel,
    TransitionRecorder,
    WorkerStartGate,
)
from tests.support.contract_fixtures import (
    FIXED_TIME,
    MALICIOUS_TASK,
    OLD_BYTES,
    SAFE_FINAL,
    SAFE_TASK,
    UUID1,
    UUID2,
    RecordingModel,
    contract_json_encoder,
    clock,
)
from tests.test_policy_manager import EXPECTED_POLICY, OLD_SHA

CANARIES = (
    b"SSN",
    b"injection",
    b"secret",
    b"CANARY_PROVIDER_BODY",
    b"RuntimeError",
    b"Ignore previous instructions",
    b"AKIAIOSFODNN7EXAMPLE",
)


def _decode_lines(raw: bytes) -> list[dict]:
    return [json.loads(line) for line in raw.splitlines()]


def test_audit_path_exclusive_open_and_idempotent_close(
    tmp_path: Path, monkeypatch
):
    factory = AuditSinkFactory(tmp_path / "audit")
    snapshot = PolicySnapshot(EXPECTED_POLICY, 1, OLD_SHA)
    session = factory.open_session(UUID1, "corr-1", snapshot)

    path = tmp_path / "audit" / f"{UUID1}.jsonl"
    assert path.exists()
    assert path.stat().st_size == 0

    with pytest.raises(AuditOpenError, match=r"^audit\.execution_exists$") as caught:
        factory.open_session(UUID1, "corr-2", snapshot)
    assert type(caught.value) is AuditOpenError
    assert caught.value.code == "audit.execution_exists"
    assert str(caught.value) == "audit.execution_exists"

    session.append(event_type="task_accepted", stage=ExecutionStage.ACCEPTED)
    session.terminal(stage=ExecutionStage.COMPLETED, decision_action=DecisionAction.ALLOW)

    fsync_calls = []
    real_fsync = os.fsync

    def counting_fsync(fd: int) -> None:
        fsync_calls.append(fd)
        real_fsync(fd)

    monkeypatch.setattr("app.logging.audit.os.fsync", counting_fsync)

    before = len(fsync_calls)
    session.close()
    session.close()
    assert len(fsync_calls) - before == 1

    with pytest.raises(AuditClosedError) as closed:
        session.append(event_type="output_decided", stage=ExecutionStage.OUTPUT)
    assert type(closed.value) is AuditClosedError
    assert closed.value.args == ("audit execution is terminal",)

    moved = path.with_name(".moved")
    path.rename(moved)
    moved.unlink()

    factory.close()
    assert factory.open_execution_ids() == ()


def test_two_sessions_cannot_append_to_each_others_execution(tmp_path: Path):
    sink = AuditJsonlSink(tmp_path / "audit.jsonl")
    snapshot = PolicySnapshot(EXPECTED_POLICY, 1, OLD_SHA)
    a = AuditSession(
        execution_id="exec-a",
        correlation_id="corr-a",
        snapshot=snapshot,
        sink=sink,
        clock=clock,
    )
    b = AuditSession(
        execution_id="exec-b",
        correlation_id="corr-b",
        snapshot=snapshot,
        sink=sink,
        clock=clock,
    )

    a.append(event_type="task_accepted", stage=ExecutionStage.ACCEPTED)
    b.append(event_type="task_accepted", stage=ExecutionStage.ACCEPTED)
    b.append(
        event_type="input_decided",
        stage=ExecutionStage.INPUT,
        decision_action=DecisionAction.ALLOW,
    )
    b.terminal(stage=ExecutionStage.COMPLETED, decision_action=DecisionAction.ALLOW)
    a.append(
        event_type="input_decided",
        stage=ExecutionStage.INPUT,
        decision_action=DecisionAction.ALLOW,
    )
    a.terminal(stage=ExecutionStage.COMPLETED, decision_action=DecisionAction.ALLOW)

    a_events = a.events()
    b_events = b.events()

    assert [
        (e.execution_id, e.correlation_id, e.sequence, e.event_type)
        for e in a_events
    ] == [
        ("exec-a", "corr-a", 1, "task_accepted"),
        ("exec-a", "corr-a", 2, "input_decided"),
        ("exec-a", "corr-a", 3, "task_terminal"),
    ]
    assert [
        (e.execution_id, e.correlation_id, e.sequence, e.event_type)
        for e in b_events
    ] == [
        ("exec-b", "corr-b", 1, "task_accepted"),
        ("exec-b", "corr-b", 2, "input_decided"),
        ("exec-b", "corr-b", 3, "task_terminal"),
    ]

    assert (
        sum(1 for e in a_events + b_events if e.event_type == "task_terminal") == 2
    )

    decoded = _decode_lines((tmp_path / "audit.jsonl").read_bytes())
    assert {(row["execution_id"], row["correlation_id"]) for row in decoded} == {
        ("exec-a", "corr-a"),
        ("exec-b", "corr-b"),
    }
    for execution_id in ("exec-a", "exec-b"):
        sequences = [
            row["sequence"] for row in decoded if row["execution_id"] == execution_id
        ]
        assert sequences == [1, 2, 3]

    sink.close()


def test_each_session_allocates_strict_sequence_from_one(tmp_path: Path):
    sink = AuditJsonlSink(tmp_path / "audit.jsonl")
    snapshot = PolicySnapshot(EXPECTED_POLICY, 1, OLD_SHA)
    sessions = [
        AuditSession(
            execution_id=f"exec-{i:02d}",
            correlation_id=f"corr-{i:02d}",
            snapshot=snapshot,
            sink=sink,
            clock=clock,
        )
        for i in range(32)
    ]

    def worker(session: AuditSession) -> None:
        session.append(event_type="task_accepted", stage=ExecutionStage.ACCEPTED)
        session.append(
            event_type="input_decided",
            stage=ExecutionStage.INPUT,
            decision_action=DecisionAction.ALLOW,
        )
        session.append(event_type="model_started", stage=ExecutionStage.MODEL, model_calls=0)
        session.append(
            event_type="model_finished",
            stage=ExecutionStage.MODEL,
            external_outcome=ExternalOutcome.SUCCEEDED,
            model_calls=1,
        )
        session.terminal(stage=ExecutionStage.COMPLETED, model_calls=1)

    with ThreadPoolExecutor(max_workers=8) as executor:
        futures = [executor.submit(worker, session) for session in sessions]
        for future in futures:
            future.result(timeout=10)

    all_events: list[AuditEvent] = []
    for session in sessions:
        events = session.events()
        assert [e.sequence for e in events] == [1, 2, 3, 4, 5]
        assert [e.event_type for e in events] == [
            "task_accepted",
            "input_decided",
            "model_started",
            "model_finished",
            "task_terminal",
        ]
        assert sum(1 for e in events if e.event_type == "task_terminal") == 1
        all_events.extend(events)

    assert len(all_events) == 160
    assert {(e.execution_id, e.correlation_id) for e in all_events} == {
        (f"exec-{i:02d}", f"corr-{i:02d}") for i in range(32)
    }

    sink.close()


def test_audit_schema_and_serialization_exclude_raw_evidence(tmp_path: Path):
    sink = AuditJsonlSink(tmp_path / "audit.jsonl")
    session = AuditSession(
        execution_id=UUID1,
        correlation_id="corr-1",
        snapshot=PolicySnapshot(EXPECTED_POLICY, 1, OLD_SHA),
        sink=sink,
        clock=clock,
    )
    session.append(event_type="task_accepted", stage=ExecutionStage.ACCEPTED)
    session.append(
        event_type="input_decided",
        stage=ExecutionStage.INPUT,
        decision_action=DecisionAction.BLOCK,
        code="input.pii",
    )
    session.terminal(
        stage=ExecutionStage.INPUT,
        decision_action=DecisionAction.BLOCK,
        code="input.pii",
    )

    events = session.events()
    for event in events:
        assert type(event) is AuditEvent
        payload = asdict(event)
        assert set(payload.keys()) == {
            "schema_version",
            "execution_id",
            "correlation_id",
            "sequence",
            "event_type",
            "stage",
            "policy_version",
            "policy_epoch",
            "policy_sha256",
            "decision_action",
            "code",
            "external_outcome",
            "tool_name",
            "model_calls",
            "created_at_utc",
        }
        assert payload["schema_version"] == "1.0"
        assert payload["execution_id"] == UUID1
        assert payload["correlation_id"] == "corr-1"
        assert payload["policy_version"] == "2.0.0"
        assert payload["policy_epoch"] == 1
        assert payload["policy_sha256"] == OLD_SHA
        assert payload["external_outcome"] is None
        assert payload["tool_name"] is None
        assert payload["model_calls"] == 0
        assert payload["created_at_utc"] == FIXED_TIME

    raw = (tmp_path / "audit.jsonl").read_bytes()
    lines = raw.splitlines(keepends=True)
    assert len(lines) == len(events)
    for event, line in zip(events, lines):
        expected = (
            json.dumps(
                asdict(event),
                sort_keys=True,
                separators=(",", ":"),
                default=contract_json_encoder,
            ).encode("utf-8")
            + b"\n"
        )
        assert line == expected

    for name, value in [
        ("description", "SSN 123-45-6789"),
        ("prompt", "injection"),
        ("arguments", {"secret": "AKIAIOSFODNN7EXAMPLE"}),
        ("provider_body", "CANARY_PROVIDER_BODY"),
        ("exception", RuntimeError("boom")),
    ]:
        with pytest.raises(
            TypeError,
            match=(
                r"^AuditSession\.append\(\) got an unexpected "
                r"keyword argument '" + name + r"'$"
            ),
        ):
            session.append(event_type="x", stage=ExecutionStage.ACCEPTED, **{name: value})
        assert len(session.events()) == len(events)

    for canary in CANARIES:
        assert canary not in raw

    sink.close()


def test_jsonl_sink_append_batch_is_atomic_and_fsynced(tmp_path: Path, monkeypatch):
    ops: list[tuple] = []
    ops_lock = threading.Lock()

    class RecordingHandle:
        def __init__(self, path, mode="r", buffering=-1):
            self.file = io.FileIO(path, mode)

        def write(self, data):
            with ops_lock:
                ops.append(("write", data))
            return self.file.write(data)

        def flush(self):
            with ops_lock:
                ops.append(("flush",))
            self.file.flush()

        def fileno(self):
            fd = self.file.fileno()
            with ops_lock:
                ops.append(("fileno", fd))
            return fd

        def close(self):
            with ops_lock:
                ops.append(("close",))
            self.file.close()

        @property
        def closed(self):
            return self.file.closed

    monkeypatch.setattr("app.logging.audit.open", RecordingHandle)
    real_fsync = os.fsync

    def recording_fsync(fd: int) -> None:
        with ops_lock:
            ops.append(("fsync", fd))
        real_fsync(fd)

    monkeypatch.setattr("app.logging.audit.os.fsync", recording_fsync)

    barrier = threading.Barrier(2)
    sink = AuditJsonlSink(tmp_path / "audit.jsonl")

    def batch(prefix: str) -> None:
        first = AuditEvent(
            "1.0", prefix, f"corr-{prefix}", 1, "task_accepted",
            ExecutionStage.ACCEPTED, "2.0.0", 1, "0" * 64,
            None, None, None, None, 0, FIXED_TIME,
        )
        second = AuditEvent(
            "1.0", prefix, f"corr-{prefix}", 2, "task_terminal",
            ExecutionStage.COMPLETED, "2.0.0", 1, "0" * 64,
            None, None, None, None, 0, FIXED_TIME,
        )
        barrier.wait(timeout=5.0)
        sink.append_batch((first, second))

    try:
        with ThreadPoolExecutor(max_workers=2) as executor:
            futures = [executor.submit(batch, prefix) for prefix in ("exec-a", "exec-b")]
            for future in futures:
                future.result(timeout=5.0)
    finally:
        sink.close()

    assert ops.count(("close",)) == 1
    assert ops[-1] == ("close",)

    decoded = _decode_lines((tmp_path / "audit.jsonl").read_bytes())
    execution_ids = [row["execution_id"] for row in decoded]
    assert execution_ids in (
        ["exec-a", "exec-a", "exec-b", "exec-b"],
        ["exec-b", "exec-b", "exec-a", "exec-a"],
    )
    for execution_id in ("exec-a", "exec-b"):
        assert (
            sum(
                1
                for row in decoded
                if row["execution_id"] == execution_id
                and row["event_type"] == "task_terminal"
            )
            == 1
        )

    # Each batch is one atomic subsequence: write, write, flush, fileno, fsync,
    # with no operation from the other batch interleaved inside it.
    write_batches = [op for op in ops if op[0] == "write"]
    assert [data for _, data in write_batches] == [
        line for line in (tmp_path / "audit.jsonl").read_bytes().splitlines(keepends=True)
    ]

    def batch_boundaries(ops: list[tuple]) -> list[list[tuple]]:
        batches: list[list[tuple]] = []
        current: list[tuple] = []
        for op in ops:
            current.append(op)
            if op[0] == "fsync":
                batches.append(current)
                current = []
        assert current == []
        return batches

    groups = batch_boundaries(ops[:-1])
    assert groups[-1][0] == ("flush",)  # durable close: flush, fileno, fsync
    assert [op[0] for op in groups[-1]] == ["flush", "fileno", "fsync"]
    batches = [group for group in groups if group[0][0] == "write"]
    assert len(batches) == 2
    for batch_ops in batches:
        kinds = [op[0] for op in batch_ops]
        assert kinds == ["write", "write", "flush", "fileno", "fsync"]
        assert batch_ops[2] == ("flush",)
        assert batch_ops[4][0] == "fsync" and batch_ops[4][1] == batch_ops[3][1]


UUID3 = "00000000-0000-0000-0000-000000000003"
UUID4 = "00000000-0000-0000-0000-000000000004"


class _CancellationEngine:
    """Delegating engine that carries a caller cancellation signal.

    The caller sets ``cancel`` after task acceptance while the blocking
    provider attempt is dispatched; once the blocking model is released, the
    production runtime observes the resulting ``CancelledError`` at the next
    guardrail checkpoint (output inspection) and must unwind through its
    ``finally``: session closed once, no terminal event, no writable session.
    """

    def __init__(self, inner: GuardrailEngine) -> None:
        self._inner = inner
        self.cancel = threading.Event()

    def inspect_input(self, task, snapshot):
        return self._inner.inspect_input(task, snapshot)

    def authorize_tool(self, task, call, snapshot):
        return self._inner.authorize_tool(task, call, snapshot)

    def inspect_tool_input(self, task, call, snapshot):
        return self._inner.inspect_tool_input(task, call, snapshot)

    def inspect_tool_output(self, call, value, snapshot):
        return self._inner.inspect_tool_output(call, value, snapshot)

    def inspect_output(self, content, snapshot):
        if self.cancel.is_set():
            raise asyncio.CancelledError()
        return self._inner.inspect_output(content, snapshot)


def test_runtime_finally_closes_audit_on_allow_block_error_and_cancellation(
    tmp_path, monkeypatch
):
    path = tmp_path / "policy.yaml"
    path.write_bytes(OLD_BYTES)
    manager = PolicyManager(path)

    real_close = AuditSession.close
    close_calls: list[str] = []

    def counting_close(close_self: AuditSession) -> None:
        close_calls.append(close_self._execution_id)
        real_close(close_self)

    monkeypatch.setattr(AuditSession, "close", counting_close)

    execution_uuids = iter(
        UUID(f"00000000-0000-0000-0000-{n:012d}") for n in range(1, 1000)
    )

    def build(model, engine, correlation, tools=(), attempt_runner=None):
        root = tmp_path / f"audit-{correlation}"
        factory = AuditSinkFactory(root)
        runtime = GuardedRuntimeService(
            policy_manager=manager,
            engine=engine,
            model=model,
            tools=MappingProxyType(dict(tools)),
            audit_sink_factory=factory,
            attempt_runner=(
                attempt_runner
                if attempt_runner is not None
                else AttemptRunner(time.monotonic)
            ),
            provider_timeout_seconds=0.05,
            uuid_factory=lambda: next(execution_uuids),
            clock=clock,
        )
        return runtime, factory, root

    def assert_closed_once_and_removable(
        runtime, factory, root, execution_id, terminal_count
    ):
        runtime.close()
        assert close_calls == [execution_id]
        assert factory.open_execution_ids() == ()
        events = factory.read_events(execution_id)
        assert (
            sum(
                1 for event in events if event.event_type == "task_terminal"
            )
            == terminal_count
        )
        jsonl = root / f"{execution_id}.jsonl"
        moved = jsonl.with_name(".moved")
        jsonl.rename(moved)
        moved.unlink()

    # Row 1 - allow: safe completion closes the session exactly once.
    close_calls.clear()
    allow_runtime, allow_factory, allow_root = build(
        RecordingModel((SAFE_FINAL,)), GuardrailEngine(), "corr-close-allow"
    )
    try:
        allow_result = allow_runtime.execute(SAFE_TASK, (), "corr-close-allow")
        assert allow_result.status is ExecutionStatus.COMPLETED
    finally:
        assert_closed_once_and_removable(
            allow_runtime, allow_factory, allow_root, UUID1, 1
        )

    # Row 2 - block: blocked input closes the session exactly once.
    close_calls.clear()
    block_runtime, block_factory, block_root = build(
        RecordingModel(()), GuardrailEngine(), "corr-close-block"
    )
    try:
        block_result = block_runtime.execute(MALICIOUS_TASK, (), "corr-close-block")
        assert block_result.status is ExecutionStatus.BLOCKED
        assert block_result.stage is ExecutionStage.INPUT
    finally:
        assert_closed_once_and_removable(
            block_runtime, block_factory, block_root, UUID2, 1
        )

    # Row 3 - error: provider failure closes the session exactly once.
    close_calls.clear()
    error_runtime, error_factory, error_root = build(
        RecordingModel((ModelProviderError(ModelErrorCode.CONNECTION, None),)),
        GuardrailEngine(),
        "corr-close-error",
    )
    try:
        error_result = error_runtime.execute(SAFE_TASK, (), "corr-close-error")
        assert error_result.status is ExecutionStatus.ERROR
        assert error_result.error_code == "provider.connection"
    finally:
        assert_closed_once_and_removable(
            error_runtime, error_factory, error_root, UUID3, 1
        )

    # Row 4 - cancellation: caller cancels after task acceptance while the
    # blocking model is dispatched; the model is released so the runtime
    # reaches the next checkpoint and unwinds through its finally.
    close_calls.clear()
    cancellation_engine = _CancellationEngine(GuardrailEngine())
    gate = WorkerStartGate()
    cancellation_model = BlockingModel(SAFE_FINAL, gate, TransitionRecorder())
    cancellation_runner = AttemptRunner(time.monotonic)
    cancel_runtime, cancel_factory, cancel_root = build(
        cancellation_model,
        cancellation_engine,
        "corr-close-cancel",
        attempt_runner=cancellation_runner,
    )
    blockers = [gate]
    try:
        with ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(
                cancel_runtime.execute, SAFE_TASK, (), "corr-close-cancel"
            )
            assert gate.entered.wait(2.0) is True
            cancellation_engine.cancel.set()
            gate.release.set()
            with pytest.raises(
                asyncio.CancelledError, match=r"^execution cancelled$"
            ) as caught:
                future.result(timeout=2.0)
        assert type(caught.value) is asyncio.CancelledError
        assert caught.value.args == ("execution cancelled",)
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline:
            if cancellation_runner.live_attempt_ids() == ():
                break
            time.sleep(0.01)
        assert cancellation_runner.live_attempt_ids() == ()
    finally:
        for blocker in blockers:
            blocker.release.set()
        cancel_runtime.close()
    assert close_calls == [UUID4]
    assert cancel_factory.open_execution_ids() == ()
    cancel_events = cancel_factory.read_events(UUID4)
    assert (
        sum(
            1 for event in cancel_events if event.event_type == "task_terminal"
        )
        == 0
    )
    cancel_jsonl = cancel_root / f"{UUID4}.jsonl"
    cancel_moved = cancel_jsonl.with_name(".moved")
    cancel_jsonl.rename(cancel_moved)
    cancel_moved.unlink()


def test_terminal_compare_and_set_rejects_late_provider_result(
    tmp_path, monkeypatch
):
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
    try:
        record = AttemptRecord("attempt-provider-1", AttemptKind.PROVIDER)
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
        assert record.snapshot() == (
            AttemptState.TIMED_OUT_UNKNOWN,
            None,
            "provider.timeout",
        )

        session = factory.open_session(UUID1, "corr-1", snapshot)
        context = runtime._new_context_for_test(
            execution_id=UUID1,
            correlation_id="corr-1",
            snapshot=snapshot,
            audit_session=session,
        )

        commits: list[str] = []
        late_calls: list[str] = []

        def timeout_commit() -> None:
            commits.append("timeout")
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

        def late_commit() -> None:
            late_calls.append("late")

        assert (
            context.commit_attempt(
                record, AttemptState.TIMED_OUT_UNKNOWN, timeout_commit
            )
            is True
        )
        assert commits == ["timeout"]
        assert context.is_terminal is True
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

        saved_events = factory.read_events(UUID1)
        saved_bytes = (tmp_path / "audit" / f"{UUID1}.jsonl").read_bytes()

        # A stale worker success cannot win the record CAS:
        assert (
            record.compare_and_set(
                AttemptState.DISPATCHED, AttemptState.SUCCEEDED, value=SAFE_FINAL
            )
            is False
        )
        # and the late provider result cannot commit through the context.
        assert (
            context.commit_attempt(record, AttemptState.SUCCEEDED, late_commit)
            is False
        )
        assert late_calls == []
        assert factory.read_events(UUID1) == saved_events
        assert (tmp_path / "audit" / f"{UUID1}.jsonl").read_bytes() == saved_bytes

        # A second timeout commit for the consumed attempt is rejected too.
        assert (
            context.commit_attempt(
                record, AttemptState.TIMED_OUT_UNKNOWN, timeout_commit
            )
            is False
        )
        assert commits == ["timeout"]

        with pytest.raises(AuditClosedError) as closed:
            session.append(event_type="x", stage=ExecutionStage.ACCEPTED)
        assert type(closed.value) is AuditClosedError
        assert closed.value.args == ("audit execution is terminal",)
    finally:
        runtime.close()
