"""Runtime-boundary tests (R4, normative appendix J)."""
from __future__ import annotations

import ast
import subprocess
import sys

from app.agent.orchestrator import AgentOrchestrator
from app.agent.types import (
    DecisionAction,
    ExecutionStage,
    ExecutionStatus,
    GuardedExecutionResult,
)
from tests.support.contract_fixtures import (
    REPO_ROOT,
    SAFE_TASK,
    RuntimeSpy,
    clean_env,
)

INSPECTION_METHODS = (
    "inspect_input",
    "inspect_tool_input",
    "authorize_tool",
    "inspect_tool_output",
    "inspect_output",
)


def _calls(tree: ast.AST) -> list[ast.Call]:
    return [node for node in ast.walk(tree) if isinstance(node, ast.Call)]


def _call_name(node: ast.Call) -> str:
    if isinstance(node.func, ast.Attribute):
        return node.func.attr
    if isinstance(node.func, ast.Name):
        return node.func.id
    return ""


def _receiver_names(node: ast.AST) -> str:
    names: list[str] = []
    for sub in ast.walk(node):
        if isinstance(sub, ast.Name):
            names.append(sub.id)
        elif isinstance(sub, ast.Attribute):
            names.append(sub.attr)
    return ".".join(names)


def test_runtime_boundary_scanner_reports_zero_violations() -> None:
    completed = subprocess.run(
        [sys.executable, "scripts/verify_runtime_boundary.py"],
        cwd=REPO_ROOT,
        env=clean_env(),
        text=True,
        capture_output=True,
        timeout=30,
        check=False,
    )
    assert completed.returncode == 0
    assert completed.stdout == "runtime-boundary: OK (0 violations)\n"
    assert completed.stderr == ""


def test_boundary_scanner_rejects_synthetic_direct_generate_call(tmp_path) -> None:
    app_dir = tmp_path / "app"
    app_dir.mkdir()
    (app_dir / "bypass.py").write_bytes(
        b"def bypass(model):\n    return model.generate((), 'llama3.2:1b', 'attempt-1')\n"
    )
    completed = subprocess.run(
        [sys.executable, "scripts/verify_runtime_boundary.py", "--root", str(tmp_path)],
        cwd=REPO_ROOT,
        env=clean_env(),
        text=True,
        capture_output=True,
        timeout=30,
        check=False,
    )
    assert completed.returncode == 1
    assert completed.stdout == ""
    assert completed.stderr == "app/bypass.py:2: direct-model-generate\n"


def test_compat_adapter_calls_one_runtime() -> None:
    sentinel = GuardedExecutionResult(
        "exec-sentinel",
        "corr-sentinel",
        "2.0.0",
        1,
        "0" * 64,
        ExecutionStatus.COMPLETED,
        ExecutionStage.COMPLETED,
        DecisionAction.ALLOW,
        None,
        None,
        0,
        (),
        "sentinel",
    )
    spy = RuntimeSpy(sentinel)
    result = AgentOrchestrator(spy).run_task(SAFE_TASK)
    assert result is sentinel
    assert spy.calls == [(SAFE_TASK, (), None)]

    orchestrator_tree = ast.parse(
        (REPO_ROOT / "app" / "agent" / "orchestrator.py").read_text(encoding="utf-8")
    )
    red_team_tree = ast.parse(
        (REPO_ROOT / "src" / "red_team_attacker.py").read_text(encoding="utf-8")
    )

    orchestrator_calls = _calls(orchestrator_tree)
    execute_calls = [c for c in orchestrator_calls if _call_name(c) == "execute"]
    assert len(execute_calls) == 1
    run_task_defs = [
        node
        for node in ast.walk(orchestrator_tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        and node.name == "run_task"
    ]
    assert len(run_task_defs) == 1
    assert execute_calls[0] in ast.walk(run_task_defs[0])

    generate_calls = [
        c
        for tree in (orchestrator_tree, red_team_tree)
        for c in _calls(tree)
        if _call_name(c) == "generate"
    ]
    assert generate_calls == []

    tool_run_calls = [
        c
        for tree in (orchestrator_tree, red_team_tree)
        for c in _calls(tree)
        if _call_name(c) == "run" and "tool" in _receiver_names(c.func).lower()
    ]
    assert tool_run_calls == []

    inspection_calls = [
        c
        for tree in (orchestrator_tree, red_team_tree)
        for c in _calls(tree)
        if _call_name(c) in INSPECTION_METHODS
    ]
    assert inspection_calls == []
