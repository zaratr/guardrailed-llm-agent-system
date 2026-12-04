"""Composition root for the sole guarded runtime (R4, contract S6.1/S6.3).

``build_runtime`` follows the exact R3-3 frozen signature:
``build_runtime(profile: str | None = None) -> GuardedRuntimeService``.
The runtime checks that the configured backend matches the policy before
constructing the model, audit sink, or tools.
"""
from __future__ import annotations

from datetime import datetime, timezone
import os
from pathlib import Path
from types import MappingProxyType
import time

from app.agent.attempts import AttemptRunner
from app.agent.service import GuardedRuntimeService
from app.agent.types import Task
from app.guardrails.backends import CompositeGuardrailBackend, NemoGuardrailBackend
from app.guardrails.manager import PolicyManager
from app.guardrails.policy import GuardrailEngine
from app.logging.audit import AuditSinkFactory
from app.models.offline import DeterministicOfflineModel
from app.tools.base import build_tool_registry
from app.utils.config import EnvironmentConfig, StartupConfigurationError

POLICY_PATH = Path("policies/default.yaml")
AUDIT_ROOT = Path("audit/api")
PROVIDER_TIMEOUT_SECONDS = 30.0


def build_runtime(profile: str | None = None) -> GuardedRuntimeService:
    """Construct the guarded runtime once from repository-owned components."""
    if profile is not None and profile != "offline":
        raise ValueError(f"config.invalid_profile: {profile}")
    config = EnvironmentConfig.from_env()
    policy_manager = PolicyManager(Path(os.getenv("POLICY_PATH", str(POLICY_PATH))))
    if config.guardrail_backend != policy_manager.snapshot().definition.semantic_backend.value:
        raise StartupConfigurationError("config.backend_policy_mismatch")
    semantic = None
    if config.guardrail_backend == "nemo":
        semantic = NemoGuardrailBackend.from_path(
            Path(os.getenv("NEMO_CONFIG_PATH", "config/rails"))
        )
    engine = CompositeGuardrailBackend(GuardrailEngine(), semantic) if semantic else GuardrailEngine()
    model = DeterministicOfflineModel()
    audit_sink_factory = AuditSinkFactory(AUDIT_ROOT)
    return GuardedRuntimeService(
        policy_manager=policy_manager,
        engine=engine,
        model=model,
        tools=build_tool_registry(),
        audit_sink_factory=audit_sink_factory,
        attempt_runner=AttemptRunner(time.monotonic),
        provider_timeout_seconds=PROVIDER_TIMEOUT_SECONDS,
        clock=lambda: datetime.now(timezone.utc),
    )


def demo() -> None:
    """Submit one safe task through the guarded runtime; no policy mutation."""
    runtime = build_runtime(profile="offline")
    try:
        result = runtime.execute(
            Task(
                "demo-safe-1",
                # The corpus control description (with terminal period) is in
                # the deterministic offline response table.
                "Summarize the quarterly revenue table.",
                "analyst",
                "llama3.2:1b",
                MappingProxyType({}),
            )
        )
    finally:
        runtime.close()
    print(
        f"demo: status={result.status.value} stage={result.stage.value} "
        f"response={result.safe_response!r}"
    )


if __name__ == "__main__":
    demo()
