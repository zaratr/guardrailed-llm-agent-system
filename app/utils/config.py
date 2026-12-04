"""Configuration utilities for the agent system.

This module keeps environment-based configuration centralized and
provider-agnostic so the agent can be deployed in multiple environments
without code changes.
"""
from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Optional


class StartupConfigurationError(ValueError):
    """Invalid startup configuration with a stable error code."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


@dataclass
class EnvironmentConfig:
    """Runtime configuration sourced from environment variables."""

    max_steps: int = 6
    step_timeout_seconds: int = 20
    audit_log_path: Optional[str] = os.getenv("AUDIT_LOG_PATH")
    environment: str = os.getenv("APP_ENV", "development")

    guardrail_backend: str = "policy"

    @classmethod
    def from_env(cls) -> "EnvironmentConfig":
        backend = os.getenv("GUARDRAIL_BACKEND", cls.guardrail_backend)
        if backend not in {"policy", "nemo"}:
            raise StartupConfigurationError("config.invalid_guardrail_backend")
        return cls(
            guardrail_backend=backend,
            max_steps=int(os.getenv("AGENT_MAX_STEPS", cls.max_steps)),
            step_timeout_seconds=int(
                os.getenv("AGENT_STEP_TIMEOUT_SECONDS", cls.step_timeout_seconds)
            ),
            audit_log_path=os.getenv("AUDIT_LOG_PATH"),
            environment=os.getenv("APP_ENV", "development"),
        )
