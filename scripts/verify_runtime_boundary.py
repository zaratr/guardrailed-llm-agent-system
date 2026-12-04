#!/usr/bin/env python3
"""Runtime boundary scanner (R4, contract S6.3).

AST-parses every Python file under ``app/``, ``src/``, and ``redteam/``
below the root and reports external-call violations outside their
contract-allowed locations:

- imports of concrete model providers outside ``app/main.py``,
  ``app/server.py``, and ``app/agent/service.py``;
- calls named ``generate`` outside ``app/agent/service.py``;
- calls named ``run`` on a tool receiver outside ``app/agent/service.py``;
- calls to the guardrail inspection methods (``inspect_input``,
  ``inspect_tool_input``, ``authorize_tool``, ``inspect_tool_output``,
  ``inspect_output``) outside the guardrail modules and outside the sole
  runtime (``app/agent/service.py``, the contract-mandated engine caller);
- construction of ``GuardrailEngine`` outside the composition roots
  (``app/main.py``, ``app/server.py``).

The scanner imports no application code (standard library only).

Success: stdout is exactly ``runtime-boundary: OK (0 violations)`` and the
exit status is 0.  Each violation is one ``path:line: rule`` line on
stderr and the exit status is 1.
"""
from __future__ import annotations

import argparse
import ast
import sys
from pathlib import Path

SCAN_SUBDIRS = ("app", "src", "redteam")
SKIP_DIRS = {"__pycache__"}

# Rule 1: concrete model providers may only be imported by the composition
# roots and the sole runtime (tests are outside the scan scope).
PROVIDER_IMPORT_ALLOWED = {
    "app/main.py",
    "app/server.py",
    "app/agent/service.py",
}
PROVIDER_MODULES = {
    "app.models.ollama",
    "app.models.offline",
}
PROVIDER_NAMES = {
    "OllamaClient",
    "DeterministicOfflineModel",
}

# Rules 2-3: the sole runtime is the only model/tool caller.
MODEL_TOOL_CALL_ALLOWED = {"app/agent/service.py"}

# Rule 4: the guardrail modules own the inspection method implementations;
# app/agent/service.py is the contract-mandated sole engine caller (S6.2).
INSPECTION_ALLOWED_PREFIXES = ("app/guardrails/",)
INSPECTION_ALLOWED = set(MODEL_TOOL_CALL_ALLOWED)
INSPECTION_NAMES = {
    "inspect_input",
    "inspect_tool_input",
    "authorize_tool",
    "inspect_tool_output",
    "inspect_output",
}

# Rule 5: GuardrailEngine construction is composition-root only.
ENGINE_CONSTRUCTION_ALLOWED = {
    "app/main.py",
    "app/server.py",
}
ENGINE_NAME = "GuardrailEngine"

RULE_PROVIDER_IMPORT = "concrete-provider-import"
RULE_MODEL_GENERATE = "direct-model-generate"
RULE_TOOL_RUN = "direct-tool-run"
RULE_GUARDRAIL_INSPECTION = "direct-guardrail-inspection"
RULE_ENGINE_CONSTRUCTION = "direct-guardrail-engine-construction"
RULE_PARSE_ERROR = "parse-error"


def _module_name(rel_path: Path) -> tuple[str, bool]:
    """Return (dotted module name, is_package) for a repository-relative path."""
    parts = list(rel_path.with_suffix("").parts)
    is_package = parts[-1] == "__init__"
    if is_package:
        parts = parts[:-1]
    return ".".join(parts), is_package


def _resolve_relative_import(
    module: str, is_package: bool, node: ast.ImportFrom
) -> str:
    """Resolve an ``ast.ImportFrom`` (including relative levels) to a module."""
    if node.level == 0:
        return node.module or ""
    parts = module.split(".") if module else []
    if not is_package and parts:
        parts = parts[:-1]
    if node.level > 1:
        parts = parts[: len(parts) - (node.level - 1)]
    resolved = ".".join(parts)
    if node.module:
        resolved = f"{resolved}.{node.module}" if resolved else node.module
    return resolved


def _receiver_names(node: ast.AST) -> str:
    """Collect identifier/attribute names used in a call-receiver expression."""
    names: list[str] = []
    for sub in ast.walk(node):
        if isinstance(sub, ast.Name):
            names.append(sub.id)
        elif isinstance(sub, ast.Attribute):
            names.append(sub.attr)
    return ".".join(names)


class _BoundaryVisitor(ast.NodeVisitor):
    def __init__(self, rel: str, module: str, is_package: bool) -> None:
        self.rel = rel
        self.module = module
        self.is_package = is_package
        self.violations: list[tuple[str, int, str]] = []

    def _flag(self, node: ast.AST, rule: str) -> None:
        self.violations.append((self.rel, getattr(node, "lineno", 1), rule))

    def _check_import(self, node: ast.Import | ast.ImportFrom) -> None:
        if self.rel in PROVIDER_IMPORT_ALLOWED:
            return
        targets: list[tuple[str, list[str]]] = []
        if isinstance(node, ast.Import):
            for alias in node.names:
                targets.append((alias.name, [alias.asname or alias.name]))
        else:
            resolved = _resolve_relative_import(self.module, self.is_package, node)
            targets.append((resolved, [alias.name for alias in node.names]))
        for target, names in targets:
            if target in PROVIDER_MODULES:
                self._flag(node, RULE_PROVIDER_IMPORT)
                return
            if PROVIDER_NAMES.intersection(names):
                self._flag(node, RULE_PROVIDER_IMPORT)
                return

    def visit_Import(self, node: ast.Import) -> None:
        self._check_import(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        self._check_import(node)

    def visit_Call(self, node: ast.Call) -> None:
        func = node.func
        if isinstance(func, ast.Attribute):
            name = func.attr
            receiver = _receiver_names(func.value)
        else:
            name = func.id if isinstance(func, ast.Name) else ""
            receiver = ""
        if name == "generate" and self.rel not in MODEL_TOOL_CALL_ALLOWED:
            self._flag(node, RULE_MODEL_GENERATE)
        elif (
            name == "run"
            and self.rel not in MODEL_TOOL_CALL_ALLOWED
            and "tool" in receiver.lower()
        ):
            self._flag(node, RULE_TOOL_RUN)
        elif (
            name in INSPECTION_NAMES
            and self.rel not in INSPECTION_ALLOWED
            and not self.rel.startswith(INSPECTION_ALLOWED_PREFIXES)
        ):
            self._flag(node, RULE_GUARDRAIL_INSPECTION)
        elif name == ENGINE_NAME and self.rel not in ENGINE_CONSTRUCTION_ALLOWED:
            self._flag(node, RULE_ENGINE_CONSTRUCTION)
        self.generic_visit(node)


def _python_files(root: Path) -> list[Path]:
    files: list[Path] = []
    for subdir in SCAN_SUBDIRS:
        base = root / subdir
        if not base.is_dir():
            continue
        for path in sorted(base.rglob("*.py")):
            if SKIP_DIRS.intersection(path.parts):
                continue
            files.append(path)
    return files


def scan(root: Path) -> list[tuple[str, int, str]]:
    violations: set[tuple[str, int, str]] = set()
    for path in _python_files(root):
        rel = path.relative_to(root).as_posix()
        try:
            tree = ast.parse(path.read_bytes(), filename=str(path))
        except (SyntaxError, ValueError, UnicodeDecodeError):
            violations.add((rel, 1, RULE_PARSE_ERROR))
            continue
        module, is_package = _module_name(Path(rel))
        visitor = _BoundaryVisitor(rel, module, is_package)
        visitor.visit(tree)
        violations.update(visitor.violations)
    return sorted(violations)


def main(argv: list[str] | None = None) -> int:
    # Contract fences require exact LF output bytes on every platform.
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(newline="\n")
        sys.stderr.reconfigure(newline="\n")
    parser = argparse.ArgumentParser(
        description="Verify the guarded-runtime call-site boundary."
    )
    default_root = Path(__file__).resolve().parent.parent
    parser.add_argument(
        "--root",
        default=str(default_root),
        help="repository root to scan (default: the script's repository)",
    )
    args = parser.parse_args(argv)
    violations = scan(Path(args.root))
    if violations:
        for rel, line, rule in violations:
            sys.stderr.write(f"{rel}:{line}: {rule}\n")
        return 1
    sys.stdout.write("runtime-boundary: OK (0 violations)\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
