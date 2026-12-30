"""GEN-012. Leave the scheduler and compiler frontend under Soldr control."""

from __future__ import annotations

import re
from pathlib import Path

from ci_lint.finding import Finding
from ci_lint.rules.command_scan import Command, Scan, cargo_subcommand, resolve_program, unwrap_command
from ci_lint.rules.soldr_settings import Setting, consumer_scan, explicitly_off
from ci_lint.rules.test_invocations import command_allowed

_EMPTY = frozenset({"$null", "null", "~"})
_ADMISSION = "SOLDR_ADAPTIVE_ADMISSION"
_FRONTEND = "ZCCACHE_FRONTEND_JOBS"
_ADAPTIVE = "adaptive"
_FORWARD = frozenset({"build", "check", "rustc"})
_CARGO_RUSTC = ("cargo", "rustc")
_ZCCACHE = "zccache"
_TOOLS = frozenset({"cargo", "rustc"})
PINNED_VARS = frozenset(
    {
        "CARGO_BUILD_JOBS",
        "SOLDR_JOBS",
        "ZCCACHE_MAX_PARALLEL_COMPILES",
        "SOLDR_HOST_MAX_PARALLEL_COMPILES",
        "SOLDR_LINT_PARALLELISM",
    }
)
_THREADS = re.compile(r"(?:^|\s)-Z\s*threads(?:=|\s+)\S+")
_JOBS = re.compile(r"--jobs(?:-frontend)?(?:=.+)?|-j(?:[=$%0-9<+-].*)?")


def _override(entry: Setting) -> bool:
    value = entry.value.strip().lower()
    if not value or value in _EMPTY:
        return False
    if entry.name == _FRONTEND:
        return value != _ADAPTIVE
    if entry.name in PINNED_VARS:
        return True
    if re.fullmatch(r"(?:CARGO_(?:TARGET_\w+|BUILD|ENCODED)_)?RUSTFLAGS", entry.name):
        # Bash ANSI-C quoting leaves a leading dollar and escaped unit separators in shlex.
        flags = entry.value.removeprefix("$").replace(r"\x1f", " ").replace(r"\037", " ")
        return bool(_THREADS.search(flags))
    return entry.name == _ADMISSION and explicitly_off(value)


def _flag(cmd: Command) -> str | None:
    tokens = unwrap_command(cmd.tokens)
    if "--" in tokens:
        index = tokens.index("--")
        # Soldr build forwards the tail to Cargo. Test/run forward it to a child.
        program = resolve_program(tokens[:index])
        if (program.name, cargo_subcommand(program.args).name) == _CARGO_RUSTC:
            tokens = tokens[:index] + tokens[index + 1 :]
        elif program.via_soldr and program.name in _FORWARD:
            tokens = tokens[:index] + tokens[index + 1 :]
        else:
            tokens = tokens[:index]
    program = resolve_program(tokens)
    if program.name == _ZCCACHE:
        return next((arg for arg in program.args if re.fullmatch(r"--jobs-frontend(?:=.+)?", arg)), None)
    if not program.via_soldr and program.name not in _TOOLS:
        return None
    argv = " ".join(tokens)
    if match := _THREADS.search(argv):
        return match[0].strip()
    if re.search(r"(?:^|\s)--config(?:=|\s+)build\.jobs\s*=", argv):
        return "--config build.jobs"
    for i, token in enumerate(tokens):
        if _JOBS.fullmatch(token):
            return " ".join(tokens[i : i + 2]) if token in {"-j", "--jobs", "--jobs-frontend"} else token
    return None


def check_gen_012(repo_root: Path, scan: Scan | None = None) -> list[Finding]:
    scan = consumer_scan(repo_root, scan)
    sources = {src.path: src.text.splitlines() for src in scan.sources}
    hits = {(s.path, s.line): s.name for s in scan.writes if _override(s)}
    for cmd in scan.commands:
        if flag := _flag(cmd):
            hits.setdefault((cmd.path, cmd.line), flag)
    return [
        Finding(
            rule="GEN-012",
            path=path,
            line=line,
            message=f"{path}:{line} overrides automatic build parallelism with {detail}",
            fix="Remove the override to use Soldr scheduling. Document a required scoped exception "
            "on this line with '# ci-lint: allow GEN-012 <reason>'.",
        )
        for (path, line), detail in sorted(hits.items())
        if not command_allowed(sources[path][line - 1], "GEN-012")
    ]
