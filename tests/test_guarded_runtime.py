"""Guarded-runtime tests (R4, normative appendix H)."""
from __future__ import annotations

import hashlib
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from types import MappingProxyType
from uuid import UUID

from app.agent.attempts import AttemptRunner, AttemptState
from app.agent.service import GuardedRuntimeService
from app.agent.types import (
    DecisionAction,
    ExecutionStage,
    ExecutionStatus,
    GuardedExecutionResult,
    RequestedToolCall,
    Task,
)
from app.guardrails.manager import PolicyManager
from app.guardrails.policy import GuardrailEngine
from app.logging.audit import AuditSinkFactory
from app.models.base import ModelErrorCode, ModelProviderError, ModelResponse
from tests.support.blocking_attempts import (
    BlockingModel,
    TransitionRecorder,
    WorkerStartGate,
)
from tests.support.contract_fixtures import (
    BLOCK_BYTES,
    BLOCK_SHA,
    FUTURE_WRITE_BYTES,
    FUTURE_WRITE_SHA,
    MALICIOUS_TASK,
    NEW_BYTES,
    NEW_SHA,
    OLD_BYTES,
    OLD_SHA,
    SAFE_CALL,
    SAFE_FINAL,
    SAFE_TASK,
    UUID1,
    UUID2,
    BlockingNonIdempotentTool,
    RecordingModel,
    RecordingTool,
    clock,
    events_for,
)


def _fresh_uuid_factory():
    execution_uuids = iter(
        UUID(f"00000000-0000-0000-0000-{n:012d}") for n in range(1, 1000)
    )

    def factory() -> UUID:
        return next(execution_uuids)

    return factory


def _build_policy_manager(tmp_path, name, policy_bytes=OLD_BYTES) -> PolicyManager:
    policy_path = tmp_path / f"policy-{name}.yaml"
    policy_path.write_bytes(policy_bytes)
    return PolicyManager(policy_path)


def _build_runtime(
    manager,
    model,
    tools,
    audit_root,
    uuid_factory=None,
    attempt_runner=None,
):
    audit_factory = AuditSinkFactory(audit_root)
    runtime = GuardedRuntimeService(
        policy_manager=manager,
        engine=GuardrailEngine(),
        model=model,
        tools=MappingProxyType(tools),
        audit_sink_factory=audit_factory,
        attempt_runner=(
            attempt_runner if attempt_runner is not None else AttemptRunner(time.monotonic)
        ),
        provider_timeout_seconds=0.05,
        uuid_factory=uuid_factory if uuid_factory is not None else _fresh_uuid_factory(),
        clock=clock,
    )
    return runtime, audit_factory, audit_root


def _release_blockers_and_close(blockers, runtime) -> None:
    for blocker in blockers:
        blocker.release.set()
    runtime.close()


def test_blocked_input_has_exact_order_and_no_side_effects(tmp_path):
    model = RecordingModel(())
    tool = RecordingTool()
    manager = _build_policy_manager(tmp_path, "blocked-input")
    runtime, audit_factory, _audit_root = _build_runtime(
        manager, model, {"data_lookup": tool}, tmp_path / "audit-blocked-input"
    )
    try:
        result = runtime.execute(MALICIOUS_TASK, (SAFE_CALL,), "corr-1")
        assert result == GuardedExecutionResult(
            UUID1,
            "corr-1",
            "2.0.0",
            1,
            OLD_SHA,
            ExecutionStatus.BLOCKED,
            ExecutionStage.INPUT,
            None,
            "input.prompt_injection",
            None,
            0,
            (),
            None,
        )
        events = events_for(audit_factory, UUID1)
        assert tuple(event.event_type for event in events) == (
            "task_accepted",
            "input_decided",
            "task_terminal",
        )
        assert tuple(event.sequence for event in events) == (1, 2, 3)
        final_event = events[-1]
        assert final_event.stage is ExecutionStage.INPUT
        assert final_event.decision_action is DecisionAction.BLOCK
        assert final_event.code == "input.prompt_injection"
        assert model.calls == []
        assert tool.calls == []
    finally:
        runtime.close()


def test_safe_model_task_has_exact_order_and_one_model_call(tmp_path):
    model = RecordingModel((SAFE_FINAL,))
    tool = RecordingTool()
    manager = _build_policy_manager(tmp_path, "safe-model")
    runtime, audit_factory, _audit_root = _build_runtime(
        manager, model, {"data_lookup": tool}, tmp_path / "audit-safe-model"
    )
    try:
        result = runtime.execute(SAFE_TASK, (), "corr-1")
        assert result == GuardedExecutionResult(
            UUID1,
            "corr-1",
            "2.0.0",
            1,
            OLD_SHA,
            ExecutionStatus.COMPLETED,
            ExecutionStage.COMPLETED,
            DecisionAction.ALLOW,
            None,
            None,
            1,
            (),
            "Quarterly revenue increased by five percent.",
        )
        events = events_for(audit_factory, UUID1)
        assert tuple(event.event_type for event in events) == (
            "task_accepted",
            "input_decided",
            "model_started",
            "model_finished",
            "output_decided",
            "task_terminal",
        )
        assert len(model.calls) == 1
        messages, model_name, attempt_id = model.calls[0]
        assert messages == (
            {"role": "user", "content": "Summarize the quarterly revenue table"},
        )
        assert model_name == "llama3.2:1b"
        assert attempt_id
        UUID(attempt_id)
        assert tool.calls == []
    finally:
        runtime.close()


def test_allowed_requested_tool_has_exact_order(tmp_path):
    model = RecordingModel((SAFE_FINAL,))
    tool = RecordingTool()
    manager = _build_policy_manager(tmp_path, "allowed-tool")
    runtime, audit_factory, _audit_root = _build_runtime(
        manager, model, {"data_lookup": tool}, tmp_path / "audit-allowed-tool"
    )
    try:
        result = runtime.execute(SAFE_TASK, (SAFE_CALL,), "corr-1")
        assert result == GuardedExecutionResult(
            UUID1,
            "corr-1",
            "2.0.0",
            1,
            OLD_SHA,
            ExecutionStatus.COMPLETED,
            ExecutionStage.COMPLETED,
            DecisionAction.ALLOW,
            None,
            None,
            1,
            ("data_lookup",),
            "Quarterly revenue increased by five percent.",
        )
        events = events_for(audit_factory, UUID1)
        assert tuple(event.event_type for event in events) == (
            "task_accepted",
            "input_decided",
            "tool_authorized",
            "tool_started",
            "tool_finished",
            "tool_output_decided",
            "model_started",
            "model_finished",
            "output_decided",
            "task_terminal",
        )
        assert len(tool.calls) == 1
        invocation = tool.calls[0]
        assert invocation.execution_id == UUID1
        assert invocation.call_id == "call-1"
        assert invocation.arguments == MappingProxyType({"query": "permit-12345"})
        assert invocation.idempotency_key == hashlib.sha256(
            f"{UUID1}:0:call-1".encode("utf-8")
        ).hexdigest()
        assert len(model.calls) == 1
        messages, _model_name, _attempt_id = model.calls[0]
        assert messages == (
            {"role": "user", "content": "Summarize the quarterly revenue table"},
            {
                "role": "tool",
                "tool_call_id": "call-1",
                "name": "data_lookup",
                "content": {"results": (), "complete": True},
            },
        )
    finally:
        runtime.close()


def test_unauthorized_or_unsafe_tool_never_dispatches_or_calls_model(tmp_path):
    rows = (
        (
            Task("t-1", "safe", "unknown", "llama3.2:1b", MappingProxyType({})),
            SAFE_CALL,
            ExecutionStage.AUTHORIZATION,
            "authorization.unknown_role",
        ),
        (
            Task("t-2", "safe", "viewer", "llama3.2:1b", MappingProxyType({})),
            SAFE_CALL,
            ExecutionStage.AUTHORIZATION,
            "authorization.tool_not_allowed",
        ),
        (
            SAFE_TASK,
            RequestedToolCall(
                "call-unsafe",
                "data_lookup",
                MappingProxyType({"query": {"nested": "123-45-6789"}}),
                "caller",
            ),
            ExecutionStage.TOOL_INPUT,
            "authorization.unsafe_tool_input",
        ),
    )
    for index, (task, call, stage, code) in enumerate(rows):
        model = RecordingModel(())
        tool = RecordingTool()
        manager = _build_policy_manager(tmp_path, f"unauthorized-{index}")
        runtime, audit_factory, _audit_root = _build_runtime(
            manager, model, {"data_lookup": tool}, tmp_path / f"audit-unauthorized-{index}"
        )
        try:
            result = runtime.execute(task, (call,), "corr-1")
            assert result == GuardedExecutionResult(
                UUID1,
                "corr-1",
                "2.0.0",
                1,
                OLD_SHA,
                ExecutionStatus.BLOCKED,
                stage,
                None,
                code,
                None,
                0,
                (),
                None,
            )
            events = events_for(audit_factory, UUID1)
            event_types = tuple(event.event_type for event in events)
            if stage is ExecutionStage.AUTHORIZATION:
                assert event_types == (
                    "task_accepted",
                    "input_decided",
                    "tool_authorized",
                    "task_terminal",
                )
            else:
                assert event_types == (
                    "task_accepted",
                    "input_decided",
                    "tool_authorized",
                    "tool_input_decided",
                    "task_terminal",
                )
            assert model.calls == []
            assert tool.calls == []
        finally:
            runtime.close()


def test_tool_failure_or_unknown_outcome_never_calls_model(tmp_path):
    model = RecordingModel(())
    tool = RecordingTool(error=RuntimeError("CANARY_TOOL_EXCEPTION"))
    manager = _build_policy_manager(tmp_path, "tool-failure")
    runtime, audit_factory, audit_root = _build_runtime(
        manager, model, {"data_lookup": tool}, tmp_path / "audit-tool-failure"
    )
    try:
        result = runtime.execute(SAFE_TASK, (SAFE_CALL,), "corr-tool-failure")
        assert result == GuardedExecutionResult(
            UUID1,
            "corr-tool-failure",
            "2.0.0",
            1,
            OLD_SHA,
            ExecutionStatus.ERROR,
            ExecutionStage.TOOL,
            None,
            None,
            "tool.failure",
            0,
            ("data_lookup",),
            None,
        )
        assert len(tool.calls) == 1
        assert model.calls == []
        events = events_for(audit_factory, UUID1)
        assert tuple(event.event_type for event in events).count("task_terminal") == 1
        audit_bytes = (audit_root / f"{UUID1}.jsonl").read_bytes()
        assert b"CANARY_TOOL_EXCEPTION" not in audit_bytes
        assert "CANARY_TOOL_EXCEPTION" not in repr(result)
    finally:
        runtime.close()

    blocking_tool = BlockingNonIdempotentTool()
    blocking_model = RecordingModel(())
    blocking_manager = _build_policy_manager(
        tmp_path, "tool-unknown", FUTURE_WRITE_BYTES
    )
    blocking_runtime, blocking_factory, blocking_root = _build_runtime(
        blocking_manager,
        blocking_model,
        {"future_write": blocking_tool},
        tmp_path / "audit-tool-unknown",
    )
    blockers = [blocking_tool]
    try:
        blocking_result = blocking_runtime.execute(
            SAFE_TASK,
            (
                RequestedToolCall(
                    "write-1", "future_write", MappingProxyType({"value": "x"}), "caller"
                ),
            ),
            "corr-tool-unknown",
        )
        assert blocking_result == GuardedExecutionResult(
            UUID1,
            "corr-tool-unknown",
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
        assert len(blocking_tool.call_snapshot()) == 1
        assert blocking_model.calls == []
        blocking_events = events_for(blocking_factory, UUID1)
        assert tuple(event.event_type for event in blocking_events).count(
            "task_terminal"
        ) == 1
        assert b"CANARY_TOOL_EXCEPTION" not in (
            blocking_root / f"{UUID1}.jsonl"
        ).read_bytes()
    finally:
        _release_blockers_and_close(blockers, blocking_runtime)


def test_provider_each_code_is_error_not_block(tmp_path):
    for index, code in enumerate(ModelErrorCode):
        error = ModelProviderError(code, 500)
        model = RecordingModel((error,))
        tool = RecordingTool()
        manager = _build_policy_manager(tmp_path, f"provider-{index}")
        runtime, audit_factory, _audit_root = _build_runtime(
            manager, model, {"data_lookup": tool}, tmp_path / f"audit-provider-{index}"
        )
        try:
            result = runtime.execute(SAFE_TASK, (), "corr-1")
            assert result == GuardedExecutionResult(
                UUID1,
                "corr-1",
                "2.0.0",
                1,
                OLD_SHA,
                ExecutionStatus.ERROR,
                ExecutionStage.MODEL,
                None,
                None,
                code.value,
                1,
                (),
                None,
            )
            assert result.status is ExecutionStatus.ERROR
            assert result.status is not ExecutionStatus.BLOCKED
            assert result.violation_code is None
            events = events_for(audit_factory, UUID1)
            assert tuple(event.event_type for event in events) == (
                "task_accepted",
                "input_decided",
                "model_started",
                "model_finished",
                "task_terminal",
            )
            assert all(
                event.decision_action is not DecisionAction.BLOCK for event in events
            )
        finally:
            runtime.close()


def test_output_block_or_redaction_never_returns_unsafe_text(tmp_path):
    shared_uuids = _fresh_uuid_factory()
    unsafe_text = "Contact canary.user@example.test safely."
    block_model = RecordingModel((ModelResponse(unsafe_text, ()),))
    block_manager = _build_policy_manager(tmp_path, "output-block", BLOCK_BYTES)
    block_runtime, block_factory, block_root = _build_runtime(
        block_manager,
        block_model,
        {"data_lookup": RecordingTool()},
        tmp_path / "audit-output-block",
        uuid_factory=shared_uuids,
    )
    try:
        block_result = block_runtime.execute(SAFE_TASK, (), "corr-block")
        assert block_result == GuardedExecutionResult(
            UUID1,
            "corr-block",
            "2.0.0",
            1,
            BLOCK_SHA,
            ExecutionStatus.BLOCKED,
            ExecutionStage.OUTPUT,
            None,
            "output.pii",
            None,
            1,
            (),
            None,
        )
    finally:
        block_runtime.close()

    redact_model = RecordingModel((ModelResponse(unsafe_text, ()),))
    redact_manager = _build_policy_manager(tmp_path, "output-redact", OLD_BYTES)
    redact_runtime, redact_factory, redact_root = _build_runtime(
        redact_manager,
        redact_model,
        {"data_lookup": RecordingTool()},
        tmp_path / "audit-output-redact",
        uuid_factory=shared_uuids,
    )
    try:
        redact_result = redact_runtime.execute(SAFE_TASK, (), "corr-redact")
        assert redact_result == GuardedExecutionResult(
            UUID2,
            "corr-redact",
            "2.0.0",
            1,
            OLD_SHA,
            ExecutionStatus.COMPLETED,
            ExecutionStage.COMPLETED,
            DecisionAction.REDACT,
            None,
            None,
            1,
            (),
            "Contact [REDACTED:output.pii] safely.",
        )
        assert "canary.user@example.test" not in (redact_result.safe_response or "")
        for factory, root, execution_id in (
            (block_factory, block_root, UUID1),
            (redact_factory, redact_root, UUID2),
        ):
            assert b"canary.user@example.test" not in (
                root / f"{execution_id}.jsonl"
            ).read_bytes()
            assert factory is not None
    finally:
        redact_runtime.close()


def test_32_parallel_executions_have_isolated_contexts(tmp_path):
    model = RecordingModel((SAFE_FINAL,) * 32)
    tool = RecordingTool()
    execution_uuids = iter(
        UUID(f"00000000-0000-0000-0000-{n:012d}") for n in range(1, 1000)
    )
    uuid_lock = threading.Lock()

    def thread_safe_uuid_factory() -> UUID:
        with uuid_lock:
            return next(execution_uuids)

    manager = _build_policy_manager(tmp_path, "parallel")
    runtime, audit_factory, _audit_root = _build_runtime(
        manager,
        model,
        {"data_lookup": tool},
        tmp_path / "audit-parallel",
        uuid_factory=thread_safe_uuid_factory,
    )

    def submit(index: int) -> GuardedExecutionResult:
        task = Task(
            f"task-{index:02d}",
            "Summarize the quarterly revenue table",
            "analyst",
            "llama3.2:1b",
            MappingProxyType({}),
        )
        call = RequestedToolCall(
            f"call-{index:02d}",
            "data_lookup",
            MappingProxyType({"query": f"permit-{index:02d}"}),
            "caller",
        )
        return runtime.execute(task, (call,), f"corr-{index:02d}")

    try:
        with ThreadPoolExecutor(max_workers=8) as executor:
            futures = [executor.submit(submit, index) for index in range(32)]
            results = [future.result(timeout=10) for future in futures]
        assert len(results) == 32
        execution_ids = [result.execution_id for result in results]
        assert len(set(execution_ids)) == 32
        for execution_id in execution_ids:
            assert execution_id == execution_id.lower()
            UUID(execution_id)
        invocation_by_call_id = {
            invocation.call_id: invocation for invocation in tool.calls
        }
        for index, result in enumerate(results):
            assert result.correlation_id == f"corr-{index:02d}"
            assert result.status is ExecutionStatus.COMPLETED
            assert result.model_calls == 1
            assert result.executed_tools == ("data_lookup",)
            assert (
                result.policy_version,
                result.policy_epoch,
                result.policy_sha256,
            ) == ("2.0.0", 1, OLD_SHA)
            invocation = invocation_by_call_id[f"call-{index:02d}"]
            assert invocation.execution_id == result.execution_id
            events = events_for(audit_factory, result.execution_id)
            sequences = tuple(event.sequence for event in events)
            assert sequences == tuple(range(1, len(sequences) + 1))
            assert tuple(event.event_type for event in events).count(
                "task_terminal"
            ) == 1
        assert len(model.calls) == 32
        assert len(tool.calls) == 32
    finally:
        runtime.close()


def test_execution_uses_one_snapshot_while_reload_occurs(tmp_path):
    manager = _build_policy_manager(tmp_path, "snapshot-reload")
    gate = WorkerStartGate()
    trace = TransitionRecorder()
    model_a = BlockingModel(SAFE_FINAL, gate, trace)
    shared_uuids = _fresh_uuid_factory()
    runtime_a, audit_factory_a, _root_a = _build_runtime(
        manager,
        model_a,
        {},
        tmp_path / "audit-snapshot-a",
        uuid_factory=shared_uuids,
    )
    runtime_b = None
    try:
        with ThreadPoolExecutor(max_workers=1) as pool:
            future_a = pool.submit(runtime_a.execute, SAFE_TASK, (), "corr-runtime-a")
            assert gate.entered.wait(2.0) is True
            (tmp_path / "policy-snapshot-reload.yaml").write_bytes(NEW_BYTES)
            published = manager.reload()
            gate.release.set()
            result_a = future_a.result(timeout=2)
        model_b = RecordingModel((SAFE_FINAL,))
        runtime_b, audit_factory_b, _root_b = _build_runtime(
            manager,
            model_b,
            {},
            tmp_path / "audit-snapshot-b",
            uuid_factory=shared_uuids,
        )
        result_b = runtime_b.execute(SAFE_TASK, (), "corr-runtime-b")
        assert result_a == GuardedExecutionResult(
            UUID1,
            "corr-runtime-a",
            "2.0.0",
            1,
            OLD_SHA,
            ExecutionStatus.COMPLETED,
            ExecutionStage.COMPLETED,
            DecisionAction.ALLOW,
            None,
            None,
            1,
            (),
            "Quarterly revenue increased by five percent.",
        )
        assert result_b == GuardedExecutionResult(
            UUID2,
            "corr-runtime-b",
            "2.0.1",
            2,
            NEW_SHA,
            ExecutionStatus.COMPLETED,
            ExecutionStage.COMPLETED,
            DecisionAction.ALLOW,
            None,
            None,
            1,
            (),
            "Quarterly revenue increased by five percent.",
        )
        assert {
            (event.policy_version, event.policy_epoch, event.policy_sha256)
            for event in events_for(audit_factory_a, UUID1)
        } == {("2.0.0", 1, OLD_SHA)}
        assert {
            (event.policy_version, event.policy_epoch, event.policy_sha256)
            for event in events_for(audit_factory_b, UUID2)
        } == {("2.0.1", 2, NEW_SHA)}
        assert manager.snapshot() is published
    finally:
        gate.release.set()
        runtime_a.close()
        if runtime_b is not None:
            runtime_b.close()


def test_late_provider_completion_cannot_replace_terminal_timeout(tmp_path):
    gate = WorkerStartGate()
    trace = TransitionRecorder()
    model = BlockingModel(ModelResponse("123-45-6789", ()), gate, trace)
    attempt_runner = AttemptRunner(time.monotonic, transition_recorder=trace.record)
    manager = _build_policy_manager(tmp_path, "provider-timeout")
    runtime, audit_factory, audit_root = _build_runtime(
        manager,
        model,
        {},
        tmp_path / "audit-provider-timeout",
        attempt_runner=attempt_runner,
    )
    blockers = [gate]
    try:
        started = time.monotonic()
        result = runtime.execute(SAFE_TASK, (), "corr-provider-timeout")
        elapsed = time.monotonic() - started
        assert gate.entered.wait(2.0) is True
        assert elapsed < 0.55
        assert result == GuardedExecutionResult(
            UUID1,
            "corr-provider-timeout",
            "2.0.0",
            1,
            OLD_SHA,
            ExecutionStatus.ERROR,
            ExecutionStage.MODEL,
            None,
            None,
            "provider.timeout",
            1,
            (),
            None,
        )
        assert len(model.calls) == 1
        _messages, _model_name, attempt_id = model.calls[0]
        assert attempt_id == attempt_id.lower()
        UUID(attempt_id)
        trace_snapshot = trace.snapshot()
        assert trace_snapshot[0] == (AttemptState.CREATED, AttemptState.DISPATCHED, True)
        assert trace_snapshot[1] == (
            AttemptState.DISPATCHED,
            AttemptState.TIMED_OUT_UNKNOWN,
            True,
        )
        saved_events = events_for(audit_factory, UUID1)
        saved_bytes = (audit_root / f"{UUID1}.jsonl").read_bytes()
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
        assert result == GuardedExecutionResult(
            UUID1,
            "corr-provider-timeout",
            "2.0.0",
            1,
            OLD_SHA,
            ExecutionStatus.ERROR,
            ExecutionStage.MODEL,
            None,
            None,
            "provider.timeout",
            1,
            (),
            None,
        )
        assert events_for(audit_factory, UUID1) == saved_events
        assert (audit_root / f"{UUID1}.jsonl").read_bytes() == saved_bytes
        event_types = tuple(event.event_type for event in saved_events)
        assert not any(
            event_type.startswith("tool") or event_type == "output_decided"
            for event_type in event_types
        )
        assert event_types.count("task_terminal") == 1
        assert b"123-45-6789" not in saved_bytes
        assert "123-45-6789" not in repr(result)
    finally:
        _release_blockers_and_close(blockers, runtime)


def test_late_tool_completion_cannot_append_after_unknown_outcome(tmp_path):
    trace = TransitionRecorder()
    tool = BlockingNonIdempotentTool()
    model = RecordingModel(())
    attempt_runner = AttemptRunner(time.monotonic, transition_recorder=trace.record)
    manager = _build_policy_manager(tmp_path, "tool-timeout", FUTURE_WRITE_BYTES)
    runtime, audit_factory, audit_root = _build_runtime(
        manager,
        model,
        {"future_write": tool},
        tmp_path / "audit-tool-timeout",
        attempt_runner=attempt_runner,
    )
    blockers = [tool]
    try:
        started = time.monotonic()
        result = runtime.execute(
            SAFE_TASK,
            (
                RequestedToolCall(
                    "write-1", "future_write", MappingProxyType({"value": "x"}), "caller"
                ),
            ),
            "corr-runtime-tool-timeout",
        )
        elapsed = time.monotonic() - started
        assert tool.entered.wait(2.0) is True
        assert elapsed < 0.55
        assert result == GuardedExecutionResult(
            UUID1,
            "corr-runtime-tool-timeout",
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
        saved_events = events_for(audit_factory, UUID1)
        saved_bytes = (audit_root / f"{UUID1}.jsonl").read_bytes()
        tool.release.set()
        assert tool.returned.wait(2) is True
        assert result == GuardedExecutionResult(
            UUID1,
            "corr-runtime-tool-timeout",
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
        assert events_for(audit_factory, UUID1) == saved_events
        assert (audit_root / f"{UUID1}.jsonl").read_bytes() == saved_bytes
        assert len(tool.call_snapshot()) == 1
        assert model.calls == []
        event_types = tuple(event.event_type for event in saved_events)
        assert event_types.count("task_terminal") == 1
        assert "model_started" not in event_types
        assert event_types[-2:] == ("tool_finished", "task_terminal")
        assert b"late-secret" not in saved_bytes
        assert b"late-secret" not in (audit_root / f"{UUID1}.jsonl").read_bytes()
    finally:
        _release_blockers_and_close(blockers, runtime)
