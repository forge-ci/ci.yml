"""GEN-048. Keep the managed Soldr cache enabled in every CI lane."""

from __future__ import annotations

import ast
import re
from pathlib import Path

from ci_lint.finding import Finding
from ci_lint.rules.command_scan import (
    Scan,
    call_name,
    parse_python,
    resolve_program,
)
from ci_lint.rules.soldr_settings import OFF, SourceKind, consumer_scan

_TYPED_FLAG = "no_cache"
_FLAG = "--no-cache"
_OFF_BRANCH = re.compile(r"""(?:&&|\|\|)\s*['"]?(?:0|false|off|no)['"]?(?=\s|\}|$)""", re.I)
_CACHE_CONTROLS = frozenset({"SOLDR_CACHE_ENABLED", "SOLDR_NATIVE_CACHE", "SOLDR_PATH_REMAP"})


def _bypass(tokens: tuple[str, ...]) -> bool:
    # A flag after the argument separator belongs to the child program.
    if _FLAG not in tokens:
        return False
    argv = tokens[: tokens.index(_FLAG)]
    if "--" in argv:
        return False
    return resolve_program(argv).via_soldr


def _typed_bypass(node: ast.Call) -> bool:
    if not re.fullmatch(r"(?:Async)?Soldr\w*Request", call_name(node.func)):
        return False
    for kw in node.keywords:
        if kw.arg != _TYPED_FLAG:
            continue
        value = kw.value
        if isinstance(value, ast.Constant):
            return value.value is True
        # A negated managed-mode switch opts into a bypass, unlike a
        # transparent wrapper forwarding its caller's no_cache parameter.
        return isinstance(value, ast.UnaryOp) and isinstance(value.op, ast.Not)
    return False


def _python_lines(text: str) -> set[int]:
    """Recognize typed Soldr request bypasses."""
    tree = parse_python(text)
    if tree is None:
        return set()
    return {node.lineno for node in ast.walk(tree) if isinstance(node, ast.Call) and _typed_bypass(node)}


def check_gen_048(repo_root: Path, scan: Scan | None = None) -> list[Finding]:
    scan = consumer_scan(repo_root, scan)
    hits: dict[str, set[int]] = {}
    for cmd in scan.commands:
        if _bypass(cmd.tokens):
            hits.setdefault(cmd.path, set()).add(cmd.line)
    for src in scan.sources:
        if SourceKind(src.kind) is SourceKind.PYTHON and (_FLAG in src.text or _TYPED_FLAG in src.text):
            hits.setdefault(src.path, set()).update(_python_lines(src.text))
    for entry in scan.writes:
        off = entry.value.lower() in OFF or (entry.value.startswith("${{") and _OFF_BRANCH.search(entry.value))
        if entry.name in _CACHE_CONTROLS and off:
            hits.setdefault(entry.path, set()).add(entry.line)
    return [
        Finding(
            rule="GEN-048",
            path=path,
            line=line,
            message="CI disables managed Soldr caching or path remapping.",
            fix="Remove Soldr --no-cache or the cache or path-remapping override.",
        )
        for path in sorted(hits)
        for line in sorted(hits[path])
    ]
