from dataclasses import dataclass
from enum import StrEnum
from typing import Any, Mapping, Protocol

class ModelErrorCode(StrEnum):
    TIMEOUT = "provider.timeout"
    CONNECTION = "provider.connection"
    HTTP = "provider.http"
    INVALID_JSON = "provider.invalid_json"
    INVALID_SCHEMA = "provider.invalid_schema"

@dataclass(frozen=True, slots=True)
class ModelToolCall:
    id: str
    name: str
    arguments: Mapping[str, Any]

@dataclass(frozen=True, slots=True)
class ModelResponse:
    content: str
    tool_calls: tuple[ModelToolCall, ...]

class ModelProviderError(RuntimeError):
    def __init__(self, code: ModelErrorCode, http_status: int | None = None):
        super().__init__(code.value)
        self.code = code
        self.http_status = http_status

class ModelClient(Protocol):
    def generate(self, messages: tuple[Mapping[str, Any], ...], model: str, attempt_id: str) -> ModelResponse:
        raise NotImplementedError
