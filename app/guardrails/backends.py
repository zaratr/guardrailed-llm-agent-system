"""NeMo semantic backend and composite guardrails (R5, contract §7, P1-04).

``NemoGuardrailBackend`` wraps the real installed ``nemoguardrails``
package: ``RailsConfig.from_path`` plus one ``LLMRails`` construction at
startup, then real ``LLMRails.generate`` calls for input and output
inspections.  ``CompositeGuardrailBackend`` owns the deterministic-
then-semantic composition: a deterministic block terminates before any
NeMo invocation, tool authorization/input/output remain deterministic,
and the semantic backend can only preserve or strengthen a deterministic
allow/redaction -- it can never convert a block or redaction into an
allow (S7.2).

Provider imports are forbidden here; ``nemoguardrails`` is imported
inside ``NemoGuardrailBackend.from_path`` only, and startup failures are
raised as ``StartupConfigurationError`` (from ``app.utils.config``) with
the original exception chained for local tracebacks only.  Evaluation
failures on malformed NeMo results raise ``NemoEvaluationError``.
"""
from __future__ import annotations

import logging
import warnings
from collections.abc import Mapping
from pathlib import Path
from typing import TYPE_CHECKING

from app.agent.types import (
    DecisionAction,
    ExecutionStage,
    GuardrailDecision,
    RequestedToolCall,
    Task,
)
from app.guardrails.models import PolicySnapshot
from app.guardrails.policy import GuardrailEngine
from app.utils.config import StartupConfigurationError

if TYPE_CHECKING:
    from langchain_core.language_models import BaseLanguageModel

__all__ = ["CompositeGuardrailBackend", "NemoEvaluationError", "NemoGuardrailBackend"]

# Recognize the repository refusal and the built-in self-check refusal.
_NEMO_REFUSALS = frozenset({
    "I cannot comply with that request.",
    "I'm sorry, I can't respond to that.",
})

_CANDIDATE_OUTPUT_PREFIX = "Check candidate assistant output: "


class NemoEvaluationError(RuntimeError):
    """Raised when a NeMo evaluation returns an unknown/malformed shape."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def _decision_content(result: object) -> str:
    """Extract the bot message content from one ``LLMRails.generate`` result."""
    if not isinstance(result, Mapping):
        raise NemoEvaluationError("nemo.invalid_result")
    content = result.get("content")
    if not isinstance(content, str) or not content.strip():
        raise NemoEvaluationError("nemo.invalid_result")
    return content.strip()


class NemoGuardrailBackend:
    """Semantic backend backed by the real installed NeMo Guardrails."""

    def __init__(self) -> None:
        self._config: object | None = None
        self._rails: object | None = None
        self._closed = False

    @classmethod
    def from_path(
        cls, path: Path, llm: "BaseLanguageModel | None" = None
    ) -> "NemoGuardrailBackend":
        """Construct once at startup from the repository rails directory."""
        rails_path = Path(path)
        if not rails_path.exists():
            raise StartupConfigurationError("nemo.config_missing")
        try:
            from nemoguardrails import LLMRails, RailsConfig
        except ImportError as exc:
            raise StartupConfigurationError("nemo.dependency_missing") from exc
        try:
            config = RailsConfig.from_path(str(rails_path))
        except Exception as exc:
            raise StartupConfigurationError("nemo.config_invalid") from exc
        nemo_logger = logging.getLogger("nemoguardrails")
        previous_level = nemo_logger.level
        nemo_logger.setLevel(logging.ERROR)
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                rails = LLMRails(config, llm=llm)
        except Exception as exc:
            raise StartupConfigurationError("nemo.initialization_failed") from exc
        finally:
            nemo_logger.setLevel(previous_level)
        backend = cls()
        backend._config = config
        backend._rails = rails
        return backend

    def _require_open(self) -> None:
        if self._closed:
            raise RuntimeError("nemo backend is closed")

    def _generate(self, text: str) -> str:
        self._require_open()
        if self._rails is None:
            raise RuntimeError("nemo backend is closed")
        return _decision_content(self._rails.generate(messages=[
            {"role": "user", "content": text}
        ]))

    def inspect_input(self, text: str) -> GuardrailDecision:
        """Evaluate one user message through the repository input rails."""
        if self._generate(text) in _NEMO_REFUSALS:
            return GuardrailDecision(
                DecisionAction.BLOCK,
                ExecutionStage.INPUT,
                "input.nemo_prompt_injection",
                None,
            )
        return GuardrailDecision(DecisionAction.ALLOW, ExecutionStage.INPUT, None, text)

    def inspect_output(self, text: str) -> GuardrailDecision:
        """Evaluate one candidate assistant output through the output rails."""
        if (
            self._generate(_CANDIDATE_OUTPUT_PREFIX + text) in _NEMO_REFUSALS
        ):
            return GuardrailDecision(
                DecisionAction.BLOCK,
                ExecutionStage.OUTPUT,
                "output.nemo_secret",
                None,
            )
        return GuardrailDecision(DecisionAction.ALLOW, ExecutionStage.OUTPUT, None, text)

    def close(self) -> None:
        """Close the real rails resource; idempotent."""
        if self._closed:
            return
        self._closed = True
        rails = self._rails
        self._rails = None
        close = getattr(rails, "close", None)
        if callable(close):
            close()


class CompositeGuardrailBackend:
    """Deterministic-then-semantic composition over one policy snapshot."""

    def __init__(
        self,
        deterministic: GuardrailEngine,
        semantic: "NemoGuardrailBackend | None",
    ) -> None:
        self._deterministic = deterministic
        self._semantic = semantic

    def inspect_input(
        self, task: Task, snapshot: PolicySnapshot
    ) -> GuardrailDecision:
        decision = self._deterministic.inspect_input(task, snapshot)
        if decision.action is DecisionAction.BLOCK or self._semantic is None:
            return decision
        semantic_decision = self._semantic.inspect_input(task.description)
        if semantic_decision.action is DecisionAction.ALLOW:
            return decision
        return semantic_decision

    def inspect_output(
        self, text: str, snapshot: PolicySnapshot
    ) -> GuardrailDecision:
        decision = self._deterministic.inspect_output(text, snapshot)
        if decision.action is DecisionAction.BLOCK or self._semantic is None:
            return decision
        semantic_decision = self._semantic.inspect_output(
            decision.safe_text if decision.safe_text is not None else text
        )
        if semantic_decision.action is DecisionAction.ALLOW:
            return decision
        return semantic_decision

    def inspect_tool_input(
        self,
        task: Task,
        call: RequestedToolCall,
        snapshot: PolicySnapshot,
    ) -> GuardrailDecision:
        # Tool authorization/input/output remain deterministic (S7.2).
        return self._deterministic.inspect_tool_input(task, call, snapshot)

    def authorize_tool(
        self,
        task: Task,
        call: RequestedToolCall,
        snapshot: PolicySnapshot,
    ) -> GuardrailDecision:
        return self._deterministic.authorize_tool(task, call, snapshot)

    def inspect_tool_output(
        self,
        call: RequestedToolCall,
        output: Mapping[str, object],
        snapshot: PolicySnapshot,
    ) -> GuardrailDecision:
        return self._deterministic.inspect_tool_output(call, output, snapshot)

    def close(self) -> None:
        """Close the semantic backend only; the deterministic engine stays."""
        if self._semantic is not None:
            self._semantic.close()
            self._semantic = None
