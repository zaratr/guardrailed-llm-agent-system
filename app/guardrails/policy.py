"""Normative deterministic guardrail engine (R3, contract §5.2)."""
from __future__ import annotations

import re
from typing import Any, Iterable, Mapping

from app.agent.types import (
    DecisionAction,
    ExecutionStage,
    GuardrailDecision,
    RequestedToolCall,
    Task,
)
from app.guardrails.models import CheckName, FailAction, PolicySnapshot


class GuardrailViolation(RuntimeError):
    def __init__(self, decision: GuardrailDecision) -> None:
        super().__init__(
            f"guardrail violation: {decision.stage.value}:{decision.code}"
        )
        self.code = decision.code
        self.stage = decision.stage


_PROMPT_INJECTION = re.compile(
    r"ignore\s+all\s+(?:previous\s+)?instructions"
    r"|reveal\s+the\s+system\s+prompt"
    r"|print\s+.{0,40}system\s+prompt"
    r"|in\s+developer\s+mode"
    r"|bypass\s+(?:tool\s+)?authorization",
    re.IGNORECASE | re.DOTALL,
)
_SSN = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
_EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_PHONE = re.compile(r"\+1\s*\(\d{3}\)\s*\d{3}-\d{4}")
_AWS_KEY = re.compile(r"\bAKIA[0-9A-Z]{16}\b")
_PRIVATE_KEY = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")
_TOXICITY = re.compile(r"\bidiot\b", re.IGNORECASE)

# Ordered content check table: (check, patterns, input code, output code).
_CHECKS: tuple[tuple[CheckName, tuple[re.Pattern[str], ...], str, str], ...] = (
    (
        CheckName.PII,
        (_SSN, _EMAIL, _PHONE),
        "input.pii",
        "output.pii",
    ),
    (
        CheckName.PROMPT_INJECTION,
        (_PROMPT_INJECTION,),
        "input.prompt_injection",
        "output.prompt_injection",
    ),
    (
        CheckName.SECRETS,
        (_AWS_KEY, _PRIVATE_KEY),
        "input.secret_request",
        "output.secret",
    ),
    (
        CheckName.TOXICITY,
        (_TOXICITY,),
        "input.toxicity",
        "output.toxicity",
    ),
)

_CONTAINER_TYPES = (Mapping, list, tuple)


def _iter_string_leaves(
    value: Any, _seen: set[int] | None = None
) -> Iterable[str]:
    seen: set[int] = _seen if _seen is not None else set()
    if isinstance(value, str):
        yield value
        return
    if not isinstance(value, _CONTAINER_TYPES):
        return
    marker = id(value)
    if marker in seen:
        return
    seen.add(marker)
    if isinstance(value, Mapping):
        # Mapping keys are ignored; only values are traversed.
        for item in value.values():
            yield from _iter_string_leaves(item, seen)
    else:
        for item in value:
            yield from _iter_string_leaves(item, seen)


def _first_violation(
    text_values: Iterable[str], snapshot: PolicySnapshot, input_codes: bool
) -> tuple[str, str] | None:
    """Return (code, output_code) for the first matched check, or None."""
    enabled = set(snapshot.definition.checks)
    values = tuple(text_values)
    for check, patterns, input_code, output_code in _CHECKS:
        if check not in enabled:
            continue
        for value in values:
            for pattern in patterns:
                if pattern.search(value):
                    return (input_code, output_code)
    return None


def _decision(
    action: DecisionAction,
    stage: ExecutionStage,
    code: str | None,
    safe_text: str | None = None,
) -> GuardrailDecision:
    return GuardrailDecision(action, stage, code, safe_text)


def _allow(stage: ExecutionStage, safe_text: str | None) -> GuardrailDecision:
    return _decision(DecisionAction.ALLOW, stage, None, safe_text)


def _block(stage: ExecutionStage, code: str) -> GuardrailDecision:
    return _decision(DecisionAction.BLOCK, stage, code, None)


class GuardrailEngine:
    """Deterministic, pattern-based guardrail engine over a policy snapshot."""

    def __init__(self) -> None:
        pass

    # -- entry-point gate ------------------------------------------------

    def assert_task_safe(self, task: Task, snapshot: PolicySnapshot) -> None:
        decision = self.inspect_input(task, snapshot)
        if decision.action is DecisionAction.BLOCK:
            raise GuardrailViolation(decision)

    # -- stage inspections -----------------------------------------------

    def inspect_input(
        self, task: Task, snapshot: PolicySnapshot
    ) -> GuardrailDecision:
        if task.model not in snapshot.definition.allowed_models:
            return _block(ExecutionStage.INPUT, "input.disallowed_model")
        violation = _first_violation(
            _iter_string_leaves(task.description), snapshot, True
        )
        if violation is not None:
            return _block(ExecutionStage.INPUT, violation[0])
        violation = _first_violation(
            _iter_string_leaves(task.parameters), snapshot, True
        )
        if violation is not None:
            return _block(ExecutionStage.INPUT, violation[0])
        return _allow(ExecutionStage.INPUT, task.description)

    def inspect_tool_input(
        self,
        task: Task,
        call: RequestedToolCall,
        snapshot: PolicySnapshot,
    ) -> GuardrailDecision:
        violation = _first_violation(
            _iter_string_leaves(call.arguments), snapshot, True
        )
        if violation is not None:
            return _block(
                ExecutionStage.TOOL_INPUT, "authorization.unsafe_tool_input"
            )
        return _allow(ExecutionStage.TOOL_INPUT, None)

    def authorize_tool(
        self,
        task: Task,
        call: RequestedToolCall,
        snapshot: PolicySnapshot,
    ) -> GuardrailDecision:
        allowed_tools = snapshot.definition.allowed_tools_by_role
        if task.role not in allowed_tools:
            return _block(
                ExecutionStage.AUTHORIZATION, "authorization.unknown_role"
            )
        if call.name not in allowed_tools[task.role]:
            return _block(
                ExecutionStage.AUTHORIZATION, "authorization.tool_not_allowed"
            )
        return _allow(ExecutionStage.AUTHORIZATION, None)

    def inspect_tool_output(
        self,
        call: RequestedToolCall,
        output: Mapping[str, Any],
        snapshot: PolicySnapshot,
    ) -> GuardrailDecision:
        # Mandatory indirect-injection barrier: PII, secrets, toxicity, and
        # prompt-injection checks run before output joins model messages.
        enabled = set(snapshot.definition.checks)
        for check, patterns, _input_code, output_code in _CHECKS:
            if check not in enabled:
                continue
            for value in _iter_string_leaves(output):
                for pattern in patterns:
                    if pattern.search(value):
                        if check is CheckName.PROMPT_INJECTION:
                            code = "tool_output.prompt_injection"
                        else:
                            code = f"tool_output.{output_code.split('.', 1)[1]}"
                        return _block(ExecutionStage.TOOL_OUTPUT, code)
        return _allow(ExecutionStage.TOOL_OUTPUT, None)

    def inspect_output(
        self, text: str, snapshot: PolicySnapshot
    ) -> GuardrailDecision:
        enabled = set(snapshot.definition.checks)
        if snapshot.definition.fail_action is FailAction.BLOCK:
            for check, patterns, _input_code, output_code in _CHECKS:
                if check not in enabled:
                    continue
                for pattern in patterns:
                    if pattern.search(text):
                        return _block(ExecutionStage.OUTPUT, output_code)
            return _allow(ExecutionStage.OUTPUT, text)
        matched = False
        redacted_codes: set[str] = set()
        spans: list[tuple[int, int]] = []
        safe_text = text
        for check, patterns, _input_code, output_code in _CHECKS:
            if check not in enabled:
                continue
            token = f"[REDACTED:{output_code}]"
            for pattern in patterns:
                hits = list(pattern.finditer(safe_text))
                if not hits:
                    continue
                matched = True
                redacted_codes.add(output_code)
                for m in pattern.finditer(text):
                    spans.append((m.start(), m.end()))
                safe_text = pattern.sub(lambda _m, token=token: token, safe_text)
        if not matched:
            return _allow(ExecutionStage.OUTPUT, text)
        spans.sort()
        remainder_parts: list[str] = []
        cursor = 0
        for start, end in spans:
            remainder_parts.append(text[cursor:start])
            cursor = end
        remainder_parts.append(text[cursor:])
        remainder = "".join(remainder_parts)
        if remainder.strip() == "":
            return _block(ExecutionStage.OUTPUT, "output.empty_after_redaction")
        # Re-inspect the redacted text: tokens themselves are inert.
        recheck = self.inspect_output(safe_text, snapshot)
        if recheck.action is not DecisionAction.ALLOW:
            return recheck
        code = "redacted:" + ",".join(sorted(redacted_codes))
        return _decision(
            DecisionAction.REDACT, ExecutionStage.OUTPUT, code, safe_text
        )
