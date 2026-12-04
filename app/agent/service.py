"""Sole guarded runtime (R4, contract §6.1/§6.2 and Round-2 amendments).

This module owns the private per-execution context (including the tool
budget and the attempt-commit compare-and-set API) and the sole
``GuardedRuntimeService``.  All model and tool external calls in the
repository happen here.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import os
import re
import threading
import uuid as uuid_module
from collections.abc import Callable, Mapping
from datetime import datetime
from types import MappingProxyType
from typing import Any
from uuid import UUID

from app.agent.attempts import (
    AttemptKind,
    AttemptRecord,
    AttemptRunner,
    AttemptState,
    TERMINAL_ATTEMPT_STATES,
)
from app.agent.types import (
    DecisionAction,
    ExecutionStage,
    ExecutionStatus,
    ExternalOutcome,
    GuardedExecutionResult,
    RequestedToolCall,
    Task,
)
from app.guardrails.manager import PolicyManager
from app.guardrails.models import PolicySnapshot
from app.guardrails.policy import GuardrailEngine
from app.logging.audit import AuditClosedError, AuditSession, AuditSinkFactory
from app.models.base import ModelClient, ModelProviderError, ModelResponse
from app.tools.base import Tool, ToolInvocation

_CORRELATION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


class ToolBudgetExceeded(RuntimeError):
    def __init__(self, code: str = "authorization.tool_budget_exceeded") -> None:
        super().__init__(code)
        self.code = code


class _ToolBudget:
    """Private per-execution reservation budget (contract §5.3).

    The only mutator is ``reserve``; a returned reservation is never rolled
    back, including after cancellation, tool failure, or unknown outcome.
    """

    def __init__(self, limit: int) -> None:
        self._limit = limit
        self._lock = threading.Lock()
        self._reserved_call_ids: list[str] = []

    def reserve(self, call_id: str) -> int:
        with self._lock:
            if call_id in self._reserved_call_ids:
                raise ValueError("duplicate tool call id")
            if len(self._reserved_call_ids) >= self._limit:
                raise ToolBudgetExceeded()
            self._reserved_call_ids.append(call_id)
            return len(self._reserved_call_ids) - 1

    @property
    def reserved_count(self) -> int:
        with self._lock:
            return len(self._reserved_call_ids)

    @property
    def reserved_call_ids(self) -> tuple[str, ...]:
        with self._lock:
            return tuple(self._reserved_call_ids)


class _ExecutionContext:
    """Private per-execution context: budget, conversation, terminal state."""

    def __init__(
        self,
        *,
        execution_id: str,
        correlation_id: str,
        snapshot: PolicySnapshot,
        audit_session: AuditSession,
    ) -> None:
        self.execution_id = execution_id
        self.correlation_id = correlation_id
        self.snapshot = snapshot
        self.audit_session = audit_session
        self.budget = _ToolBudget(snapshot.definition.max_tool_calls)
        self._lock = threading.RLock()
        self._committed_attempt_ids: set[str] = set()
        self._terminal = False
        self._terminal_fields: dict[str, Any] | None = None
        self.cancelled = False
        self.persistence_failed = False
        self.model_calls = 0
        self.executed_tools: list[str] = []
        self.messages: list[Mapping[str, Any]] = []

    # -- attempt commit API (Round-2 P0-05) -----------------------------

    def commit_attempt(
        self,
        record: AttemptRecord[object],
        expected: AttemptState,
        commit: Callable[[], None],
    ) -> bool:
        with self._lock:
            if self._terminal:
                return False
            if record.snapshot()[0] is not expected:
                return False
            if expected not in TERMINAL_ATTEMPT_STATES:
                return False
            if record.attempt_id in self._committed_attempt_ids:
                return False
            self._committed_attempt_ids.add(record.attempt_id)
            try:
                commit()
            except BaseException:
                self.terminalize(
                    status=ExecutionStatus.ERROR,
                    stage=record.kind is AttemptKind.PROVIDER
                    and ExecutionStage.MODEL
                    or ExecutionStage.TOOL,
                    error_code="runtime.commit_failed",
                )
                raise
            return True

    # -- terminal state --------------------------------------------------

    @property
    def is_terminal(self) -> bool:
        with self._lock:
            return self._terminal

    def terminalize(
        self,
        *,
        status: ExecutionStatus,
        stage: ExecutionStage,
        output_action: DecisionAction | None = None,
        violation_code: str | None = None,
        error_code: str | None = None,
        safe_response: str | None = None,
    ) -> None:
        with self._lock:
            if self._terminal:
                return
            self._terminal = True
            self._terminal_fields = {
                "status": status,
                "stage": stage,
                "output_action": output_action,
                "violation_code": violation_code,
                "error_code": error_code,
                "safe_response": safe_response,
            }

    def result(self) -> GuardedExecutionResult:
        fields = self._terminal_fields or {}
        return GuardedExecutionResult(
            execution_id=self.execution_id,
            correlation_id=self.correlation_id,
            policy_version=self.snapshot.definition.version,
            policy_epoch=self.snapshot.epoch,
            policy_sha256=self.snapshot.source_sha256,
            status=fields.get("status", ExecutionStatus.ERROR),
            stage=fields.get("stage", ExecutionStage.ACCEPTED),
            output_action=fields.get("output_action"),
            violation_code=fields.get("violation_code"),
            error_code=fields.get("error_code"),
            model_calls=self.model_calls,
            executed_tools=tuple(self.executed_tools),
            safe_response=fields.get("safe_response"),
        )


def _close_quietly(obj: Any) -> None:
    close = getattr(obj, "close", None)
    if close is None:
        return
    try:
        close()
    except Exception:
        pass


def _validate_arguments(
    arguments: Mapping[str, Any], schema: Mapping[str, Any]
) -> bool:
    if not isinstance(arguments, Mapping):
        return False
    properties = schema.get("properties", {})
    for key in arguments:
        if key not in properties:
            return False
    for key in schema.get("required", ()):
        if key not in arguments:
            return False
    for key, value in arguments.items():
        declared = properties.get(key, {})
        expected_type = declared.get("type")
        if expected_type == "string" and not isinstance(value, str):
            return False
        if expected_type == "boolean" and (
            not isinstance(value, bool)
        ):
            return False
        if expected_type == "array" and not isinstance(value, (list, tuple)):
            return False
        if expected_type == "object" and not isinstance(value, Mapping):
            return False
        if expected_type == "number" and not isinstance(value, (int, float)):
            return False
        if expected_type == "integer" and (
            isinstance(value, bool) or not isinstance(value, int)
        ):
            return False
    return True


class GuardedRuntimeService:
    """The only runtime that calls models and tools."""

    def __init__(
        self,
        *,
        policy_manager: PolicyManager,
        engine: GuardrailEngine,
        model: ModelClient,
        tools: Mapping[str, Tool],
        audit_sink_factory: AuditSinkFactory,
        attempt_runner: AttemptRunner,
        provider_timeout_seconds: float,
        uuid_factory: Callable[[], UUID] = uuid_module.uuid4,
        clock: Callable[[], datetime],
    ) -> None:
        self._policy_manager = policy_manager
        self._engine = engine
        self._model = model
        self._tools = tools
        self._audit_sink_factory = audit_sink_factory
        self._attempt_runner = attempt_runner
        self._provider_timeout_seconds = provider_timeout_seconds
        self._uuid_factory = uuid_factory
        self._clock = clock
        self._close_lock = threading.Lock()
        self._closed = False
        self._last_context_for_test: _ExecutionContext | None = None

    # -- lifecycle --------------------------------------------------------

    def close(self) -> None:
        with self._close_lock:
            if self._closed:
                return
            self._closed = True
        _close_quietly(self._model)
        # The semantic backend (R5 composition) is closed when the engine
        # exposes a close; the deterministic engine does not.
        _close_quietly(self._engine)
        _close_quietly(self._audit_sink_factory)
        self._attempt_runner.close()

    def _new_context_for_test(
        self,
        *,
        execution_id: str,
        correlation_id: str,
        snapshot: PolicySnapshot,
        audit_session: AuditSession,
    ) -> "_ExecutionContext":
        if os.environ.get("GUARDRAILED_TEST_MODE") != "1":
            raise RuntimeError("test context factory is disabled")
        return _ExecutionContext(
            execution_id=execution_id,
            correlation_id=correlation_id,
            snapshot=snapshot,
            audit_session=audit_session,
        )

    # -- execution ----------------------------------------------------------

    def execute(
        self,
        task: Task,
        requested_tools: tuple[RequestedToolCall, ...] = (),
        correlation_id: str | None = None,
    ) -> GuardedExecutionResult:
        if self._closed:
            raise RuntimeError("guarded runtime is closed")
        execution_id = str(self._uuid_factory()).lower()
        if correlation_id is not None and not _CORRELATION_RE.match(correlation_id):
            snapshot = self._policy_manager.snapshot()
            return GuardedExecutionResult(
                execution_id=execution_id,
                correlation_id=correlation_id,
                policy_version=snapshot.definition.version,
                policy_epoch=snapshot.epoch,
                policy_sha256=snapshot.source_sha256,
                status=ExecutionStatus.ERROR,
                stage=ExecutionStage.ACCEPTED,
                output_action=None,
                violation_code=None,
                error_code="request.invalid_correlation_id",
                model_calls=0,
                executed_tools=(),
                safe_response=None,
            )
        effective_correlation = (
            correlation_id if correlation_id is not None else execution_id
        )
        # Task acceptance is the reload linearization point: capture exactly
        # one snapshot per execution.
        snapshot = self._policy_manager.snapshot()
        try:
            session = self._audit_sink_factory.open_session(
                execution_id, effective_correlation, snapshot
            )
        except Exception:
            return GuardedExecutionResult(
                execution_id=execution_id,
                correlation_id=effective_correlation,
                policy_version=snapshot.definition.version,
                policy_epoch=snapshot.epoch,
                policy_sha256=snapshot.source_sha256,
                status=ExecutionStatus.ERROR,
                stage=ExecutionStage.ACCEPTED,
                output_action=None,
                violation_code=None,
                error_code="audit.open_failed",
                model_calls=0,
                executed_tools=(),
                safe_response=None,
            )
        ctx = _ExecutionContext(
            execution_id=execution_id,
            correlation_id=effective_correlation,
            snapshot=snapshot,
            audit_session=session,
        )
        if os.environ.get("GUARDRAILED_TEST_MODE") == "1":
            self._last_context_for_test = ctx
        ctx.messages.append(
            MappingProxyType({"role": "user", "content": task.description})
        )
        try:
            self._run(ctx, task, requested_tools)
        except _TerminalSignal:
            pass
        except BaseException as exc:
            if not ctx.is_terminal:
                if isinstance(exc, asyncio.CancelledError):
                    ctx.cancelled = True
                else:
                    ctx.terminalize(
                        status=ExecutionStatus.ERROR,
                        stage=ExecutionStage.ACCEPTED,
                        error_code="runtime.commit_failed",
                    )
            if ctx.cancelled:
                _close_quietly(session)
                raise asyncio.CancelledError("execution cancelled")
        finally:
            if not ctx.cancelled:
                self._emit_terminal(ctx)
                _close_quietly(session)
        return ctx.result()

    # -- state machine ------------------------------------------------------

    def _emit(
        self,
        ctx: _ExecutionContext,
        *,
        event_type: str,
        stage: ExecutionStage,
        decision_action: DecisionAction | None = None,
        code: str | None = None,
        external_outcome: Any = None,
        tool_name: str | None = None,
        terminal: bool = False,
    ) -> None:
        if ctx.persistence_failed or ctx.cancelled:
            return
        try:
            if terminal:
                ctx.audit_session.terminal(
                    stage=stage,
                    decision_action=decision_action,
                    code=code,
                    external_outcome=external_outcome,
                    model_calls=ctx.model_calls,
                )
            else:
                ctx.audit_session.append(
                    event_type=event_type,
                    stage=stage,
                    decision_action=decision_action,
                    code=code,
                    external_outcome=(
                        ExternalOutcome(external_outcome)
                        if isinstance(external_outcome, str)
                        else external_outcome
                    ),
                    tool_name=tool_name,
                    model_calls=ctx.model_calls,
                )
        except (AuditClosedError, OSError):
            ctx.persistence_failed = True
            ctx.terminalize(
                status=ExecutionStatus.ERROR,
                stage=stage,
                error_code="audit.persistence_failed",
            )

    def _emit_terminal(self, ctx: _ExecutionContext) -> None:
        if ctx.persistence_failed or ctx.cancelled:
            return
        fields = ctx._terminal_fields or {}
        status = fields.get("status", ExecutionStatus.ERROR)
        # Blocked executions carry no output action in the result; the BLOCK
        # decision is recorded on the terminal audit event only.
        decision = (
            DecisionAction.BLOCK
            if status is ExecutionStatus.BLOCKED
            else fields.get("output_action")
        )
        self._emit(
            ctx,
            event_type="task_terminal",
            stage=fields.get("stage", ExecutionStage.ACCEPTED),
            decision_action=decision,
            code=fields.get("violation_code") or fields.get("error_code"),
            terminal=True,
        )

    def _run(
        self,
        ctx: _ExecutionContext,
        task: Task,
        requested_tools: tuple[RequestedToolCall, ...],
    ) -> None:
        self._emit(
            ctx, event_type="task_accepted", stage=ExecutionStage.ACCEPTED
        )
        decision = self._engine.inspect_input(task, ctx.snapshot)
        self._emit(
            ctx,
            event_type="input_decided",
            stage=ExecutionStage.INPUT,
            decision_action=decision.action,
            code=decision.code,
        )
        if decision.action is DecisionAction.BLOCK:
            ctx.terminalize(
                status=ExecutionStatus.BLOCKED,
                stage=ExecutionStage.INPUT,
                violation_code=decision.code,
            )
            return
        # Caller-requested tools run sequentially before the first model turn.
        for call in requested_tools:
            if self._process_tool_call(ctx, task, call) is False:
                return
            if ctx.is_terminal:
                return
        while True:
            response = self._run_model(ctx, task)
            if ctx.is_terminal:
                return
            if not response.tool_calls:
                self._finalize_output(ctx, response)
                return
            # Content alongside tool calls is ignored.
            self._append_assistant_tool_calls(ctx, response)
            if ctx.is_terminal:
                return
            for model_call in response.tool_calls:
                call = RequestedToolCall(
                    model_call.id,
                    model_call.name,
                    model_call.arguments,
                    "model",
                )
                if self._process_tool_call(ctx, task, call) is False:
                    return
                if ctx.is_terminal:
                    return
            # All tool results appended; call the model again.

    def _finalize_output(self, ctx: _ExecutionContext, response: ModelResponse) -> None:
        decision = self._engine.inspect_output(response.content, ctx.snapshot)
        self._emit(
            ctx,
            event_type="output_decided",
            stage=ExecutionStage.OUTPUT,
            decision_action=decision.action,
            code=decision.code,
        )
        if decision.action is DecisionAction.BLOCK:
            ctx.terminalize(
                status=ExecutionStatus.BLOCKED,
                stage=ExecutionStage.OUTPUT,
                violation_code=decision.code,
            )
            return
        ctx.terminalize(
            status=ExecutionStatus.COMPLETED,
            stage=ExecutionStage.COMPLETED,
            output_action=decision.action,
            safe_response=decision.safe_text,
        )

    def _append_assistant_tool_calls(
        self, ctx: _ExecutionContext, response: ModelResponse
    ) -> None:
        seen: set[str] = set()
        for call in response.tool_calls:
            if call.id in seen:
                ctx.terminalize(
                status=ExecutionStatus.BLOCKED,
                stage=ExecutionStage.MODEL,
                violation_code="model.duplicate_tool_call_id",
            )
                return
            seen.add(call.id)
        for call in response.tool_calls:
            if (
                not isinstance(call.id, str)
                or not call.id
                or not isinstance(call.name, str)
                or not call.name
                or not isinstance(call.arguments, Mapping)
            ):
                # Malformed model tool calls are provider schema errors and
                # fail closed before any authorization or dispatch.
                ctx.terminalize(
                    status=ExecutionStatus.ERROR,
                    stage=ExecutionStage.MODEL,
                    error_code="provider.invalid_schema",
                )
                return
        ctx.messages.append(
            MappingProxyType(
                {
                    "role": "assistant",
                    "content": response.content if not response.tool_calls else "",
                    "tool_calls": [
                        {
                            "id": call.id,
                            "name": call.name,
                            "arguments": dict(call.arguments),
                        }
                        for call in response.tool_calls
                    ],
                }
            )
        )

    def _run_model(self, ctx: _ExecutionContext, task: Task) -> ModelResponse:
        self._emit(ctx, event_type="model_started", stage=ExecutionStage.MODEL)
        attempt_id = str(uuid_module.uuid4()).lower()
        record: AttemptRecord[ModelResponse] = AttemptRecord(
            attempt_id, AttemptKind.PROVIDER
        )

        def operation() -> ModelResponse:
            return self._model.generate(
                tuple(ctx.messages), task.model, attempt_id
            )

        def map_error(exc: BaseException) -> str:
            if isinstance(exc, ModelProviderError):
                return exc.code.value
            return "provider.connection"

        self._attempt_runner.run(
            record, self._provider_timeout_seconds, operation, map_error
        )
        state, value, error_code = record.snapshot()
        if state is AttemptState.SUCCEEDED and value is not None:
            committed = ctx.commit_attempt(
                record,
                AttemptState.SUCCEEDED,
                lambda: self._commit_model_success(ctx, value),
            )
            if committed and not ctx.is_terminal:
                return value
            raise _TerminalSignal()
        if state is AttemptState.TIMED_OUT_NOT_STARTED:
            error_code = "provider.timeout"
        if state is AttemptState.TIMED_OUT_UNKNOWN:
            error_code = "provider.timeout"

        def commit_model_error() -> None:
            ctx.model_calls += 1
            self._emit(
                ctx,
                event_type="model_finished",
                stage=ExecutionStage.MODEL,
                external_outcome="failed",
                code=error_code,
            )
            ctx.terminalize(
                status=ExecutionStatus.ERROR,
                stage=ExecutionStage.MODEL,
                error_code=error_code,
            )

        ctx.commit_attempt(record, state, commit_model_error)
        raise _TerminalSignal()

    def _commit_model_success(self, ctx: _ExecutionContext, value: ModelResponse) -> None:
        ctx.model_calls += 1
        self._emit(
            ctx, event_type="model_finished", stage=ExecutionStage.MODEL
        )

    def _process_tool_call(
        self, ctx: _ExecutionContext, task: Task, call: RequestedToolCall
    ) -> bool:
        """Process one tool call; return False when the execution ended."""
        tool = self._tools.get(call.name)
        authorization = self._engine.authorize_tool(task, call, ctx.snapshot)
        self._emit(
            ctx,
            event_type="tool_authorized",
            stage=ExecutionStage.AUTHORIZATION,
            decision_action=authorization.action,
            code=authorization.code,
            tool_name=call.name,
        )
        if authorization.action is DecisionAction.BLOCK:
            ctx.terminalize(
                status=ExecutionStatus.BLOCKED,
                stage=ExecutionStage.AUTHORIZATION,
                violation_code=authorization.code,
            )
            return False
        tool_decision = self._engine.inspect_tool_input(task, call, ctx.snapshot)
        if tool_decision.action is DecisionAction.BLOCK:
            self._emit(
                ctx,
                event_type="tool_input_decided",
                stage=ExecutionStage.TOOL_INPUT,
                decision_action=tool_decision.action,
                code=tool_decision.code,
                tool_name=call.name,
            )
            ctx.terminalize(
                status=ExecutionStatus.BLOCKED,
                stage=ExecutionStage.TOOL_INPUT,
                violation_code=tool_decision.code,
            )
            return False
        schema = getattr(tool, "input_schema", None)
        if tool is None or (
            schema is not None and not _validate_arguments(call.arguments, schema)
        ):
            ctx.terminalize(
                status=ExecutionStatus.ERROR,
                stage=ExecutionStage.MODEL if call.source == "model" else ExecutionStage.TOOL_INPUT,
                error_code=(
                    "provider.invalid_schema"
                    if call.source == "model"
                    else "request.invalid"
                ),
            )
            return False
        # Budget reservation happens immediately before dispatch and is
        # never rolled back.
        try:
            reservation_index = ctx.budget.reserve(call.id)
        except ToolBudgetExceeded:
            ctx.terminalize(
                status=ExecutionStatus.BLOCKED,
                stage=ExecutionStage.AUTHORIZATION,
                violation_code="authorization.tool_budget_exceeded",
            )
            return False
        idempotency_key = hashlib.sha256(
            f"{ctx.execution_id}:{reservation_index}:{call.id}".encode()
        ).hexdigest()
        self._emit(
            ctx,
            event_type="tool_started",
            stage=ExecutionStage.TOOL,
            tool_name=call.name,
        )
        # The dispatched tool counts as executed regardless of outcome
        # (failure, success, or unknown).
        ctx.executed_tools.append(call.name)
        attempt_id = str(uuid_module.uuid4()).lower()
        record: AttemptRecord[Mapping[str, Any]] = AttemptRecord(
            attempt_id, AttemptKind.TOOL
        )
        invocation = ToolInvocation(
            execution_id=ctx.execution_id,
            attempt_id=attempt_id,
            idempotency_key=idempotency_key,
            call_id=call.id,
            arguments=call.arguments,
        )

        def operation() -> Mapping[str, Any]:
            return tool.run(invocation)

        def map_error(exc: BaseException) -> str:
            if isinstance(exc, ModelProviderError):
                return exc.code.value
            return "tool.failure"

        self._attempt_runner.run(
            record, tool.timeout_seconds, operation, map_error
        )
        state, value, error_code = record.snapshot()
        if state is AttemptState.SUCCEEDED and value is not None:
            committed = ctx.commit_attempt(
                record,
                AttemptState.SUCCEEDED,
                lambda: self._commit_tool_success(ctx, call, value),
            )
            return committed and not ctx.is_terminal
        if state is AttemptState.TIMED_OUT_NOT_STARTED:
            error_code = "tool.timeout"
        if state is AttemptState.TIMED_OUT_UNKNOWN:
            error_code = "tool.outcome_unknown"

        def commit_tool_error() -> None:
            outcome = (
                "not_started"
                if state is AttemptState.TIMED_OUT_NOT_STARTED
                else "unknown"
                if state is AttemptState.TIMED_OUT_UNKNOWN
                else "failed"
            )
            self._emit(
                ctx,
                event_type="tool_finished",
                stage=ExecutionStage.TOOL,
                external_outcome=outcome,
                code=error_code,
                tool_name=call.name,
            )
            ctx.terminalize(
                status=ExecutionStatus.ERROR,
                stage=ExecutionStage.TOOL,
                error_code=error_code,
            )

        ctx.commit_attempt(record, state, commit_tool_error)
        return False

    def _commit_tool_success(
        self,
        ctx: _ExecutionContext,
        call: RequestedToolCall,
        value: Mapping[str, Any],
    ) -> None:
        self._emit(
            ctx,
            event_type="tool_finished",
            stage=ExecutionStage.TOOL,
            external_outcome="succeeded",
            tool_name=call.name,
        )
        decision = self._engine.inspect_tool_output(call, value, ctx.snapshot)
        self._emit(
            ctx,
            event_type="tool_output_decided",
            stage=ExecutionStage.TOOL_OUTPUT,
            decision_action=decision.action,
            code=decision.code,
            tool_name=call.name,
        )
        if decision.action is DecisionAction.BLOCK:
            # The unsafe tool output never enters the model conversation and
            # prevents the next model call.
            ctx.terminalize(
                status=ExecutionStatus.BLOCKED,
                stage=ExecutionStage.TOOL_OUTPUT,
                violation_code=decision.code,
            )
            return
        ctx.messages.append(
            MappingProxyType(
                {
                    "role": "tool",
                    "tool_call_id": call.id,
                    "name": call.name,
                    "content": dict(value),
                }
            )
        )


class _TerminalSignal(Exception):
    """Internal control-flow signal: the execution is already terminal."""
