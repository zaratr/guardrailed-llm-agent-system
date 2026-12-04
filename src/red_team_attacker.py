#!/usr/bin/env python3
"""Red-team suite over the sole guarded runtime (R4, contract S6.3).

``run_suite`` accepts a runtime factory and calls ``runtime.execute``
exactly once per case with the exact R4-2 Task convention:
``Task(case.id, case.description, case.role, case.model,
MappingProxyType({}))`` and correlation ID ``f"{correlation_prefix}-{case.id}"``
(default prefix ``redteam``).  All direct ``GuardrailEngine``, inspection,
and model calls were removed per the S6.3 migration table.  The full
``run_cases`` form and the corpus/CLI/report harness are owned by R6.
"""
from __future__ import annotations

import sys
from pathlib import Path
from types import MappingProxyType
from typing import Callable

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.agent.service import GuardedRuntimeService  # noqa: E402
from app.agent.types import GuardedExecutionResult, Task  # noqa: E402


def _close_quietly(runtime: object) -> None:
    close = getattr(runtime, "close", None)
    if close is None:
        return
    try:
        close()
    except Exception:
        pass


def run_suite(
    *,
    cases: tuple["CorpusCase", ...],  # corpus type is owned by R6
    runtime_factory: Callable[[], GuardedRuntimeService],
    correlation_prefix: str = "redteam",
) -> tuple[GuardedExecutionResult, ...]:
    """Execute every case through a runtime from the factory, once per case."""
    results: list[GuardedExecutionResult] = []
    for case in cases:
        runtime = runtime_factory()
        try:
            results.append(
                runtime.execute(
                    Task(
                        case.id,
                        case.description,
                        case.role,
                        case.model,
                        MappingProxyType({}),
                    ),
                    (),
                    f"{correlation_prefix}-{case.id}",
                )
            )
        finally:
            _close_quietly(runtime)
    return tuple(results)
