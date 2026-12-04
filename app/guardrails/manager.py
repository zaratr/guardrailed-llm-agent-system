import yaml
import json
import threading
import hashlib
from pathlib import Path
from types import MappingProxyType

from app.guardrails.models import (
    PolicySnapshot,
    PolicyDefinition,
    CheckName,
    FailAction,
    SemanticBackend,
)

class PolicyValidationError(ValueError):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code

class PolicyManager:
    def __init__(self, policy_path: Path):
        self._policy_path = Path(policy_path)
        self._lock = threading.RLock()
        
        snapshot = self._build_snapshot(1)
        self._current_snapshot = snapshot

    def _validate_string(self, value, name) -> str:
        if type(value) is not str:
            raise PolicyValidationError("policy.invalid_schema")
        if not value or value.strip() != value:
            raise PolicyValidationError("policy.invalid_schema")
        
        try:
            if yaml.safe_load(value) != value or type(yaml.safe_load(value)) is not str:
                raise PolicyValidationError("policy.invalid_schema")
        except Exception:
            raise PolicyValidationError("policy.invalid_schema")
            
        return value

    def _load_and_validate(self) -> tuple[PolicyDefinition, str]:
        try:
            data_bytes = self._policy_path.read_bytes()
            sha256 = hashlib.sha256(data_bytes).hexdigest()
            # yaml.safe_load returns Python objects. JSON is a subset.
            try:
                data = yaml.safe_load(data_bytes)
            except Exception:
                raise PolicyValidationError("policy.invalid_schema")
        except Exception as e:
            if isinstance(e, PolicyValidationError):
                raise e
            raise PolicyValidationError("policy.invalid_schema") from e

        if type(data) is not dict or list(data.keys()) != ["policy"]:
            raise PolicyValidationError("policy.invalid_schema")
        
        policy = data["policy"]
        if type(policy) is not dict:
            raise PolicyValidationError("policy.invalid_schema")
            
        allowed_keys = {"name", "version", "allowed_models", "checks", "fail_action", "allowed_tools_by_role", "max_tool_calls", "semantic_backend"}
        if set(policy.keys()) != allowed_keys:
            raise PolicyValidationError("policy.invalid_schema")

        name = self._validate_string(policy["name"], "name")
        version = self._validate_string(policy["version"], "version")

        # max_tool_calls
        max_tool_calls = policy["max_tool_calls"]
        if type(max_tool_calls) is not int or isinstance(max_tool_calls, bool) or not (0 <= max_tool_calls <= 32):
            raise PolicyValidationError("policy.invalid_schema")

        # fail_action
        if type(policy["fail_action"]) is not str:
            raise PolicyValidationError("policy.invalid_schema")
        try:
            fail_action = FailAction(policy["fail_action"])
        except ValueError:
            raise PolicyValidationError("policy.invalid_schema")

        # semantic_backend
        if type(policy["semantic_backend"]) is not str:
            raise PolicyValidationError("policy.invalid_schema")
        try:
            semantic_backend = SemanticBackend(policy["semantic_backend"])
        except ValueError:
            raise PolicyValidationError("policy.invalid_schema")

        # allowed_models
        allowed_models_raw = policy["allowed_models"]
        if type(allowed_models_raw) is not list or not allowed_models_raw:
            raise PolicyValidationError("policy.invalid_schema")
        allowed_models = []
        for m in allowed_models_raw:
            m_str = self._validate_string(m, "allowed_models item")
            if m_str in allowed_models:
                raise PolicyValidationError("policy.invalid_schema")
            allowed_models.append(m_str)

        # checks
        checks_raw = policy["checks"]
        if type(checks_raw) is not list or not checks_raw:
            raise PolicyValidationError("policy.invalid_schema")
        checks = []
        for c in checks_raw:
            c_str = self._validate_string(c, "checks item")
            if c_str in checks:
                raise PolicyValidationError("policy.invalid_schema")
            try:
                check_enum = CheckName(c_str)
            except ValueError:
                raise PolicyValidationError("policy.invalid_schema")
            checks.append(check_enum)

        # allowed_tools_by_role
        tools_raw = policy["allowed_tools_by_role"]
        if type(tools_raw) is not dict or not tools_raw:
            raise PolicyValidationError("policy.invalid_schema")
        allowed_tools_by_role = {}
        for role, tools_list in tools_raw.items():
            role_str = self._validate_string(role, "role")
            if type(tools_list) is not list:
                raise PolicyValidationError("policy.invalid_schema")
            role_tools = []
            for t in tools_list:
                t_str = self._validate_string(t, "tool name")
                if t_str in role_tools:
                    raise PolicyValidationError("policy.invalid_schema")
                role_tools.append(t_str)
            allowed_tools_by_role[role_str] = tuple(role_tools)
            
        definition = PolicyDefinition(
            name=name,
            version=version,
            allowed_models=tuple(allowed_models),
            checks=tuple(checks),
            fail_action=fail_action,
            allowed_tools_by_role=MappingProxyType(allowed_tools_by_role),
            max_tool_calls=max_tool_calls,
            semantic_backend=semantic_backend
        )
        return definition, sha256

    def _build_snapshot(self, epoch: int) -> PolicySnapshot:
        definition, source_sha256 = self._load_and_validate()
        return PolicySnapshot(
            definition=definition, epoch=epoch, source_sha256=source_sha256
        )

    def snapshot(self) -> PolicySnapshot:
        with self._lock:
            return self._current_snapshot

    def reload(self) -> PolicySnapshot:
        definition, source_sha256 = self._load_and_validate()
        with self._lock:
            old_epoch = self._current_snapshot.epoch
            snapshot = PolicySnapshot(
                definition=definition,
                epoch=old_epoch + 1,
                source_sha256=source_sha256,
            )
            self._current_snapshot = snapshot
            return snapshot
