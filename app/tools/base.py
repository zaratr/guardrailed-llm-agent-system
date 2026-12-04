from dataclasses import dataclass
from types import MappingProxyType
from typing import Any, Literal, Mapping, Protocol

@dataclass(frozen=True, slots=True)
class ToolInvocation:
    execution_id: str
    attempt_id: str
    idempotency_key: str
    call_id: str
    arguments: Mapping[str, Any]

class Tool(Protocol):
    @property
    def name(self) -> str: ...
    
    @property
    def description(self) -> str: ...
    
    @property
    def risk(self) -> Literal["read_only", "idempotent_write", "non_idempotent"]: ...
    
    @property
    def timeout_seconds(self) -> float: ...

    def run(self, invocation: ToolInvocation) -> Mapping[str, Any]:
        raise NotImplementedError


class DataLookupTool:
    """The only registered production tool (R4, contract R3-3)."""

    name = "data_lookup"
    description = "Public permit record lookup."
    risk = "read_only"
    timeout_seconds = 30.0
    input_schema = MappingProxyType({"type": "object", "required": ["query"], "additionalProperties": False, "properties": {"query": {"type": "string"}}})
    output_schema = MappingProxyType({"type": "object", "required": ["results", "complete"], "additionalProperties": False, "properties": {"results": {"type": "array"}, "complete": {"type": "boolean"}}})

    def run(self, invocation: ToolInvocation) -> Mapping[str, Any]:
        query = invocation.arguments["query"]
        return MappingProxyType(
            {
                "results": ({"query": query, "summary": "Permit-12345 is a public permit record."},),
                "complete": True,
            }
        )


def build_tool_registry() -> Mapping[str, Tool]:
    """Returns MappingProxyType({"data_lookup": DataLookupTool()}); no other key exists."""
    return MappingProxyType({"data_lookup": DataLookupTool()})
