from dataclasses import dataclass
from enum import StrEnum
from types import MappingProxyType
from typing import Mapping

class CheckName(StrEnum):
    PII = "pii"
    PROMPT_INJECTION = "prompt_injection"
    SECRETS = "secrets"
    TOXICITY = "toxicity"

class FailAction(StrEnum):
    BLOCK = "block"
    REDACT = "redact"

class SemanticBackend(StrEnum):
    POLICY = "policy"
    NEMO = "nemo"

@dataclass(frozen=True, slots=True)
class PolicyDefinition:
    name: str
    version: str
    allowed_models: tuple[str, ...]
    checks: tuple[CheckName, ...]
    fail_action: FailAction
    allowed_tools_by_role: Mapping[str, tuple[str, ...]]
    max_tool_calls: int
    semantic_backend: SemanticBackend

@dataclass(frozen=True, slots=True)
class PolicySnapshot:
    definition: PolicyDefinition
    epoch: int
    source_sha256: str
