"""PY-003: no capture-then-wait subprocess output (owner directive 2026-10-01).

The hazard is *collecting* a child's output through a pipe and only reading
it after the child exits: a full pipe (~64 KiB) blocks the child, and a
daemon or grandchild that inherits the pipe keeps the caller waiting for an
EOF that never comes. Banned, per call, from the AST:

- `subprocess.run` / `call` / `check_call` with `capture_output=True` or a
  `stdout=` / `stderr=` / `stdin=` of `PIPE`;
- `subprocess.check_output`, `getoutput`, `getstatusoutput`.

**Not banned: iterating a pipe while the child runs.** `Popen(...,
stdout=PIPE)` (or an asyncio subprocess pipe) whose stream is consumed as it
is produced -- `for line in proc.stdout:` -- is streaming, not
capture-then-wait, and is not reported.

**Strongly encouraged: the `running-process` package** (zackees/running-
process, `from running_process import RunningProcess, subprocess_run`): a
Rust-backed process layer with concurrent stdout/stderr capture, bounded
waits, typed exits and process-tree containment -- the boundary soldr itself
uses. Without it, capture through temporary files (`ci_lint.proc.
run_captured`, standard-library only) and forward what you captured when the
call fails. `subprocess.DEVNULL` avoids the pipe but throws the evidence
away; some repositories ban it (soldr#3389), so it is a last resort.

A genuine exception takes a same-line `# ci-lint: allow PY-003 <reason>` on
the call's first line.
"""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass

from ci_lint.run_cache import parse_module, walk

RULE = "PY-003"
# Capture-then-wait entry points. Popen and asyncio subprocesses are left alone:
# their pipes are meant to be iterated while the child runs.
_CALLS = frozenset({"run", "call", "check_call"})
_ALWAYS_PIPED = frozenset({"check_output", "getoutput", "getstatusoutput"})
_STREAM_KWARGS = ("stdout", "stderr", "stdin")
_ALLOW = re.compile(rf"ci-lint:\s*allow\s+{RULE}\s+\S")


@dataclass(frozen=True)
class CaptureViolation:
    path: str
    line: int
    call: str
    reason: str

    def render(self) -> str:
        return f"{self.path}:{self.line}: {self.call}(...) {self.reason}"


def _func_name(node: ast.Call) -> str:
    func = node.func
    if isinstance(func, ast.Attribute):
        return func.attr
    if isinstance(func, ast.Name):
        return func.id
    return ""


def _is_subprocess_call(node: ast.Call) -> bool:
    """`subprocess.X(...)`, `asyncio.X(...)` or a bare imported name. A
    method named `run` on some other object (`pool.run`) is not matched
    unless it uses a subprocess-only keyword."""

    func = node.func
    if isinstance(func, ast.Attribute):
        base = func.value
        root = base.attr if isinstance(base, ast.Attribute) else base.id if isinstance(base, ast.Name) else ""
        return root in ("subprocess", "asyncio", "sp")
    return isinstance(func, ast.Name)


def _is_pipe(value: ast.expr) -> bool:
    if isinstance(value, ast.Attribute):
        return value.attr == "PIPE"
    return isinstance(value, ast.Name) and value.id == "PIPE"


def scan_source(path: str, source: str) -> list[CaptureViolation]:  # noqa: C901
    try:
        tree = parse_module(source)
    except SyntaxError:
        return []
    lines = source.splitlines()
    out: list[CaptureViolation] = []
    for node in walk(tree):
        if not isinstance(node, ast.Call):
            continue
        name = _func_name(node)
        reason = ""
        if name in _ALWAYS_PIPED and _is_subprocess_call(node):
            reason = "always captures through a pipe"
        elif name in _CALLS and _is_subprocess_call(node):
            for kw in node.keywords:
                if kw.arg == "capture_output" and not (isinstance(kw.value, ast.Constant) and kw.value.value is False):
                    reason = "uses capture_output (pipes)"
                elif kw.arg in _STREAM_KWARGS and _is_pipe(kw.value):
                    reason = f"sets {kw.arg}=PIPE"
                if reason:
                    break
        if not reason:
            continue
        first = lines[node.lineno - 1] if 0 < node.lineno <= len(lines) else ""
        if _ALLOW.search(first):
            continue
        out.append(CaptureViolation(path, node.lineno, name, reason))
    return out
