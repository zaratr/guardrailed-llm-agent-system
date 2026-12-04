"""Type definitions for agent tasks and results."""
from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
from typing import Any, Literal, Mapping

class DecisionAction(StrEnum):
    ALLOW = "allow"
    BLOCK = "block"
    REDACT = "redact"

class ExecutionStatus(StrEnum):
    COMPLETED = "completed"
    BLOCKED = "blocked"
    ERROR = "error"

class ExecutionStage(StrEnum):
    ACCEPTED = "accepted"
    INPUT = "input"
    MODEL = "model"
    AUTHORIZATION = "authorization"
    TOOL_INPUT = "tool_input"
    TOOL = "tool"
    TOOL_OUTPUT = "tool_output"
    OUTPUT = "output"
    COMPLETED = "completed"

class ExternalOutcome(StrEnum):
    NOT_STARTED = "not_started"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    UNKNOWN = "unknown"

@dataclass(frozen=True, slots=True)
class Task:
    task_id: str
    description: str
    role: str
    model: str
    parameters: Mapping[str, Any]

@dataclass(frozen=True, slots=True)
class GuardrailDecision:
    action: DecisionAction
    stage: ExecutionStage
    code: str | None
    safe_text: str | None

@dataclass(frozen=True, slots=True)
class RequestedToolCall:
    id: str
    name: str
    arguments: Mapping[str, Any]
    source: Literal["caller", "model"]

@dataclass(frozen=True, slots=True)
class ToolResult:
    call_id: str
    outcome: ExternalOutcome
    safe_content: Mapping[str, Any] | None
    error_code: str | None

@dataclass(frozen=True, slots=True)
class GuardedExecutionResult:
    execution_id: str
    correlation_id: str
    policy_version: str
    policy_epoch: int
    policy_sha256: str
    status: ExecutionStatus
    stage: ExecutionStage
    output_action: DecisionAction | None
    violation_code: str | None
    error_code: str | None
    model_calls: int
    executed_tools: tuple[str, ...]
    safe_response: str | None

    def __post_init__(self) -> None:
        if self.status == ExecutionStatus.COMPLETED and self.safe_response is None:
            raise ValueError("invalid guarded execution result")
        if self.status != ExecutionStatus.COMPLETED and self.safe_response is not None:
            raise ValueError("invalid guarded execution result")
        if self.status == ExecutionStatus.BLOCKED and self.violation_code is None:
            raise ValueError("invalid guarded execution result")
        if self.status == ExecutionStatus.ERROR and self.error_code is None:
            raise ValueError("invalid guarded execution result")
