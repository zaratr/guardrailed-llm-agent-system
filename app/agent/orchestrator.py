"""Compatibility adapter over the sole guarded runtime (R4, contract S6.1).

The planner/tool-execution implementation that lived here was deleted per
the contract S6.3 migration table.  ``AgentOrchestrator`` survives only as
a thin adapter: ``run_task`` delegates to ``GuardedRuntimeService.execute``
exactly once.  All model calls, tool dispatch, guardrail inspection, audit,
and metrics now happen inside ``app.agent.service``.
"""
from __future__ import annotations

from app.agent.service import GuardedRuntimeService
from app.agent.types import GuardedExecutionResult, Task


class AgentOrchestrator:
    """Delegate legacy ``run_task`` callers to the guarded runtime."""

    def __init__(self, runtime: GuardedRuntimeService) -> None:
        self._runtime = runtime

    def run_task(self, task: Task) -> GuardedExecutionResult:
        return self._runtime.execute(task)
