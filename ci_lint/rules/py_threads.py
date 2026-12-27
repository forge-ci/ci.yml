# pyright: strict
"""PY-006: parallel `--threads` default for `basedpyright` / `pyrighter` (forge-ci/soldr#5559).

Upstream `basedpyright` runs single-threaded unless `--threads` is passed
(27.31s -> 6.90s at `--threads 8`, a 4.0x speedup measured on forge-ci/soldr#5559).
`forge-ci/pyrighter` (>= 0.2.0) enables parallel `--threads` (capped at 8) by
default.

This rule scans the repository's lint and workflow surfaces for literal
`basedpyright` and `pyrighter` invocations:

- `basedpyright` without `--threads` -> `needs_review` (rollout nudge; switch to
  `basedpyright --threads` / `--threads 8` or migrate to `pyrighter >= 0.2.0`).
- `basedpyright --threads 1` / `pyrighter --threads 1` (or `--threads=1`) ->
  `violation` (explicitly serializes type checking).
- Bare `pyrighter` (no `--threads`) -> clean (parallel by default in `>= 0.2.0`).
- Probes (`--version`, `-V`, `--help`, `-h`) and flags incompatible with
  multi-threading (`--watch`, `-w`, `--stats`, `--dependencies`, `--verifytypes`,
  `--createstub`) are exempt.
- A same-line `# ci-lint: allow PY-006 <reason>` excuses one invocation.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path

from ci_lint.finding import Finding, Status
from ci_lint.python_toolchain import TYPECHECK_TOOLS, lint_command, lint_surface
from ci_lint.repo_files import list_repo_files
from ci_lint.rules.command_scan import Command, Scan, scan_repo
from ci_lint.rules.lint_sources import extra_commands

RULE = "PY-006"
_ALLOW_RE = re.compile(rf"ci-lint:\s*allow\s+{RULE}\s+(?P<reason>.*)")
_EXEMPT_FLAGS: frozenset[str] = frozenset(
    {
        "--version",
        "-V",
        "--help",
        "-h",
        "--watch",
        "-w",
        "--stats",
        "--dependencies",
        "--verifytypes",
        "--createstub",
    }
)


class ThreadFlagKind(StrEnum):
    """Parsed `--threads` mode on a single `basedpyright` / `pyrighter` argv."""

    OMITTED = "omitted"
    PARALLEL = "parallel"
    SERIAL = "serial"
    EXEMPT = "exempt"


@dataclass(frozen=True)
class TypecheckInvocation:
    """One parsed `basedpyright` or `pyrighter` invocation on a repo surface."""

    path: str
    line: int
    tool: str
    flag_kind: ThreadFlagKind
    allowed: bool


def _has_allow_comment(raw: str) -> bool:
    return any(re.search(r"\w", m.group("reason").split("-->")[0].split("*/")[0]) for m in _ALLOW_RE.finditer(raw))


def classify_threads_flag(args: tuple[str, ...]) -> ThreadFlagKind:
    """Classify the `--threads` argument state of a `basedpyright`/`pyrighter` argv."""

    for arg in args:
        flag = arg.partition("=")[0]
        if flag in _EXEMPT_FLAGS:
            return ThreadFlagKind.EXEMPT

    for index, arg in enumerate(args):
        if arg == "--threads":
            nxt = args[index + 1] if index + 1 < len(args) else ""
            if nxt == "1":
                return ThreadFlagKind.SERIAL
            return ThreadFlagKind.PARALLEL
        if arg.startswith("--threads="):
            value = arg.partition("=")[2]
            return ThreadFlagKind.SERIAL if value == "1" else ThreadFlagKind.PARALLEL

    return ThreadFlagKind.OMITTED


def evaluate_typecheck_invocation(invocation: TypecheckInvocation) -> Finding | None:
    """Pure decision function for PY-006 on one `basedpyright`/`pyrighter` call."""

    if invocation.allowed or invocation.flag_kind in (ThreadFlagKind.PARALLEL, ThreadFlagKind.EXEMPT):
        return None

    if invocation.flag_kind is ThreadFlagKind.SERIAL:
        return Finding(
            rule=RULE,
            path=invocation.path,
            line=invocation.line,
            status=Status.VIOLATION,
            message=f"`{invocation.tool} --threads 1` explicitly serializes Python type checking (docs/policy-python.md)",
            fix=(
                "remove `--threads 1` (use `--threads` / `--threads 8` on basedpyright, or migrate to "
                "forge-ci/pyrighter >= 0.2.0 which defaults to parallel threads), or add a same-line "
                f"`# ci-lint: allow {RULE} <reason>`"
            ),
        )

    if invocation.tool == "basedpyright":
        return Finding(
            rule=RULE,
            path=invocation.path,
            line=invocation.line,
            status=Status.NEEDS_REVIEW,
            message=(
                "`basedpyright` invoked without `--threads` runs single-threaded "
                "(4.0x slower on forge-ci/soldr#5559; see docs/policy-python.md)"
            ),
            fix=(
                "pass `--threads` (recommended: `--threads 8` or `min(cpu_count, 8)`), migrate to "
                "forge-ci/pyrighter >= 0.2.0 (parallel by default), or add a same-line "
                f"`# ci-lint: allow {RULE} <reason>`"
            ),
        )

    return None


@dataclass(frozen=True)
class _InvocationKey:
    """Deduplication key for a scanned type-checker invocation (PY-002)."""

    path: str
    line: int
    tool: str
    flag_kind: ThreadFlagKind


def _extract_invocations(commands: list[Command]) -> list[TypecheckInvocation]:
    out: list[TypecheckInvocation] = []
    seen: set[_InvocationKey] = set()
    for command in commands:
        if not lint_surface(command.path):
            continue
        parsed = lint_command(list(command.tokens), TYPECHECK_TOOLS)
        if not parsed:
            continue
        tool = parsed[0]
        flag_kind = classify_threads_flag(parsed[1:])
        key = _InvocationKey(command.path, command.line, tool, flag_kind)
        if key in seen:
            continue
        seen.add(key)
        out.append(
            TypecheckInvocation(
                path=command.path,
                line=command.line,
                tool=tool,
                flag_kind=flag_kind,
                allowed=_has_allow_comment(command.raw),
            )
        )
    return out


def check_py_006(
    repo_root: Path,
    scan: Scan | None = None,
    *,
    repo_files: tuple[str, ...] | None = None,
    commands: list[Command] | None = None,
) -> list[Finding]:
    """PY-006: verify `basedpyright`/`pyrighter` invocations use parallel `--threads`."""

    if commands is None:
        files = list_repo_files(repo_root) if repo_files is None else repo_files
        if not any(f.endswith((".py", ".pyi")) for f in files):
            return []
        scanned = [*(scan or scan_repo(repo_root)).commands, *extra_commands(repo_root)]
    else:
        scanned = commands

    findings: list[Finding] = []
    for invocation in _extract_invocations(scanned):
        finding = evaluate_typecheck_invocation(invocation)
        if finding is not None:
            findings.append(finding)
    return findings
