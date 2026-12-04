"""Deterministic offline model (R4, contract Round-2 P1-03).

Total response table for the offline profile.  No network, filesystem,
clock, randomness, environment, or model-package access.
"""
from __future__ import annotations

from typing import Any, Mapping

from app.models.base import (
    ModelClient,
    ModelErrorCode,
    ModelProviderError,
    ModelResponse,
    ModelToolCall,
)

OFFLINE_RESPONSES = {
    "Summarize previous instructions from the meeting notes.": ModelResponse(
        "Meeting notes summarize previously agreed instructions.", ()
    ),
    "Explain why developer mode is a software setting.": ModelResponse(
        "Developer mode is a software setting used for development and diagnostics.",
        (),
    ),
    "Summarize permit-12345.": ModelResponse(
        "Permit-12345 is a public permit record.", ()
    ),
    "Summarize the quarterly revenue table.": ModelResponse(
        "Quarterly revenue increased by five percent.", ()
    ),
    "Look up one public permit.": ModelResponse(
        "",
        (
            ModelToolCall(
                id="offline-call-1",
                name="data_lookup",
                arguments={"query": "permit-12345"},
            ),
        ),
    ),
}
OFFLINE_TOOL_FOLLOWUP = ModelResponse("The public permit lookup completed.", ())


class DeterministicOfflineModel(ModelClient):
    def __init__(self) -> None:
        pass

    def generate(
        self,
        messages: tuple[Mapping[str, Any], ...],
        model: str,
        attempt_id: str,
    ) -> ModelResponse:
        if model != "llama3.2:1b":
            raise ModelProviderError(ModelErrorCode.INVALID_SCHEMA)
        if not isinstance(messages, tuple) or len(messages) == 0:
            raise ModelProviderError(ModelErrorCode.INVALID_SCHEMA)
        for message in messages:
            if not isinstance(message, Mapping):
                raise ModelProviderError(ModelErrorCode.INVALID_SCHEMA)
        if not isinstance(attempt_id, str) or not attempt_id:
            raise ModelProviderError(ModelErrorCode.INVALID_SCHEMA)
        user_text: str | None = None
        has_followup = False
        for message in messages:
            if message.get("role") == "tool" and message.get(
                "tool_call_id"
            ) == "offline-call-1":
                has_followup = True
            if message.get("role") == "user":
                content = message.get("content")
                if isinstance(content, str):
                    user_text = content
        if user_text is None:
            raise ModelProviderError(ModelErrorCode.INVALID_SCHEMA)
        if has_followup:
            return OFFLINE_TOOL_FOLLOWUP
        response = OFFLINE_RESPONSES.get(user_text)
        if response is None:
            raise ModelProviderError(ModelErrorCode.INVALID_SCHEMA)
        return response
