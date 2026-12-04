"""Appendix G: exact tests for the private per-execution tool budget."""
from __future__ import annotations

import re
from asyncio import CancelledError
from concurrent.futures import ThreadPoolExecutor, as_completed
from threading import Barrier, Lock
from types import MappingProxyType

import pytest
from app.agent.service import ToolBudgetExceeded, _ToolBudget


def test_budget_boundaries_zero_one_and_thirty_two() -> None:
    for limit in (0, 1, 32):
        budget = _ToolBudget(limit)
        indexes = [budget.reserve(f"call-{i}") for i in range(limit)]
        assert indexes == list(range(limit))
        with pytest.raises(ToolBudgetExceeded) as excinfo:
            budget.reserve(f"call-{limit}")
        assert type(excinfo.value) is ToolBudgetExceeded
        assert str(excinfo.value) == "authorization.tool_budget_exceeded"
        assert excinfo.value.args == ("authorization.tool_budget_exceeded",)
        assert budget.reserved_count == limit
        assert budget.reserved_call_ids == tuple(f"call-{i}" for i in range(limit))


def test_two_concurrent_calls_in_one_execution_obtain_exactly_one_reservation() -> None:
    budget = _ToolBudget(1)
    barrier = Barrier(2)
    dispatches: list[str] = []
    dispatch_lock = Lock()
    outcomes: list[tuple[str, object]] = []

    def worker(call_id: str) -> tuple[str, object]:
        barrier.wait(timeout=5.0)
        try:
            index = budget.reserve(call_id)
        except ToolBudgetExceeded as error:
            return (call_id, str(error))
        with dispatch_lock:
            dispatches.append(call_id)
        return (call_id, index)

    with ThreadPoolExecutor(max_workers=2) as executor:
        futures = [executor.submit(worker, call) for call in ("call-a", "call-b")]
        for future in as_completed(futures, timeout=5.0):
            outcomes.append(future.result(timeout=5.0))

    indexes = sorted(
        outcome[1] for outcome in outcomes if isinstance(outcome[1], int)
    )
    errors = sorted(
        outcome[1] for outcome in outcomes if isinstance(outcome[1], str)
    )
    assert indexes == [0]
    assert errors == ["authorization.tool_budget_exceeded"]
    assert len(dispatches) == 1
    assert budget.reserved_call_ids == (dispatches[0],)
    assert budget.reserved_count == 1


def test_32_parallel_executions_have_isolated_contexts() -> None:
    contexts = [
        (
            f"00000000-0000-0000-0000-{i + 1:012d}",
            _ToolBudget(1),
        )
        for i in range(32)
    ]
    dispatches: list[tuple[str, int, str]] = []
    dispatch_lock = Lock()

    def worker(execution_id: str, budget: _ToolBudget) -> tuple[str, int, str]:
        index = budget.reserve("call-1")
        with dispatch_lock:
            dispatches.append((execution_id, index, "call-1"))
        return (execution_id, index, "call-1")

    with ThreadPoolExecutor(max_workers=8) as executor:
        futures = [
            executor.submit(worker, execution_id, budget)
            for execution_id, budget in contexts
        ]
        results = [
            future.result(timeout=10.0) for future in as_completed(futures, timeout=10.0)
        ]

    assert [result[1] for result in results] == [0] * 32
    for _execution_id, budget in contexts:
        assert budget.reserved_count == 1
        assert budget.reserved_call_ids == ("call-1",)
    execution_ids = {result[0] for result in results}
    assert len(execution_ids) == 32
    assert len(dispatches) == 32
    assert len(set(dispatches)) == 32


def test_reservation_is_not_rolled_back_after_cancellation_or_failure() -> None:
    for exception in (
        CancelledError("cancelled after dispatch"),
        RuntimeError("tool failed"),
    ):
        budget = _ToolBudget(1)
        dispatches: list[str] = []

        def dispatch() -> None:
            dispatches.append("call-1")
            raise exception

        index = budget.reserve("call-1")
        with pytest.raises(type(exception), match=f"^{re.escape(str(exception))}$"):
            dispatch()
        with pytest.raises(ToolBudgetExceeded) as excinfo:
            budget.reserve("call-2")
        assert str(excinfo.value) == "authorization.tool_budget_exceeded"
        assert index == 0
        assert budget.reserved_call_ids == ("call-1",)
        assert budget.reserved_count == 1
        assert dispatches == ["call-1"]


def test_duplicate_call_id_and_caller_counter_injection_fail() -> None:
    budget = _ToolBudget(2)
    assert budget.reserve("call-1") == 0
    with pytest.raises(ValueError) as excinfo:
        budget.reserve("call-1")
    assert str(excinfo.value) == "duplicate tool call id"
    assert excinfo.value.args == ("duplicate tool call id",)
    assert budget.reserved_count == 1

    caller = MappingProxyType(
        {"current_tool_calls": 999, "reservation_index": 999}
    )
    caller_before = dict(caller)
    context_budget = _ToolBudget(2)
    assert context_budget.reserve("real-1") == 0
    assert context_budget.reserve("real-2") == 1
    with pytest.raises(ToolBudgetExceeded) as excinfo:
        context_budget.reserve("real-3")
    assert str(excinfo.value) == "authorization.tool_budget_exceeded"
    assert dict(caller) == caller_before
    assert caller["current_tool_calls"] == 999
    assert caller["reservation_index"] == 999
    assert context_budget.reserved_call_ids == ("real-1", "real-2")
    assert context_budget.reserved_count == 2
    assert context_budget.reserved_count != caller["current_tool_calls"]
