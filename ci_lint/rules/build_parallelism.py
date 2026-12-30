"""GEN-012. Leave the scheduler and compiler frontend under Soldr control."""

from __future__ import annotations

import re
from pathlib import Path

from ci_lint.finding import Finding
from ci_lint.rules.command_scan import (
    Command,
    Program,
    Scan,
    cargo_subcommand,
    forwarded_nextest,
    resolve_program,
    unwrap_command,
)
from ci_lint.rules.soldr_settings import Setting, consumer_scan, explicitly_off
from ci_lint.rules.test_invocations import NEXTEST_JOB_FLAGS, command_allowed, job_option

_EMPTY = frozenset({"$null", "null", "~"})
_ADMISSION = "SOLDR_ADAPTIVE_ADMISSION"
_FRONTEND = "ZCCACHE_FRONTEND_JOBS"
_ADAPTIVE = "adaptive"
_FORWARD = frozenset({"build", "check", "rustc"})
_CARGO = "cargo"
_CARGO_RUSTC = (_CARGO, "rustc")
_NEXTEST = frozenset({"nextest", "cargo-nextest"})
_ZCCACHE = "zccache"
_TOOLS = frozenset({"cargo", "rustc", "cargo-nextest"})
PINNED_VARS = frozenset(
    {
        "CARGO_BUILD_JOBS",
        "SOLDR_JOBS",
        "ZCCACHE_MAX_PARALLEL_COMPILES",
        "SOLDR_HOST_MAX_PARALLEL_COMPILES",
        "SOLDR_LINT_PARALLELISM",
    }
)
_THREADS = re.compile(r"(?:^|\s)(?:-Z\s*threads|--jobs-frontend)(?:=|\s+)\S+")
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


def _jobs(program: Program, tokens: tuple[str, ...]) -> str | None:
    sub = cargo_subcommand(program.args) if program.name == _CARGO else program
    nextest = sub.name in _NEXTEST
    for i, token in enumerate(tokens):
        local = nextest and i >= len(tokens) - len(sub.args)
        token = job_option(token, nextest=local)
        if local:
            if token.startswith("-j") or token.partition("=")[0] in NEXTEST_JOB_FLAGS:
                continue
            if token.startswith("--build-jobs="):
                return token
            if token == "--build-jobs":
                return " ".join(tokens[i : i + 2])
        if _JOBS.fullmatch(token):
            return " ".join(tokens[i : i + 2]) if token in {"-j", "--jobs", "--jobs-frontend"} else token
    return None


def _forwarded_build_jobs(tokens: tuple[str, ...]) -> str | None:
    args = forwarded_nextest(resolve_program(tokens))
    if args is not None:
        for arg in args:
            if arg == "--":
                break
            if arg.partition("=")[0] == "--build-jobs":
                return arg
    return None


def _flag(cmd: Command) -> str | None:
    tokens = unwrap_command(cmd.tokens)
    if "--" in tokens:
        if jobs := _forwarded_build_jobs(tokens):
            return jobs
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
    return _jobs(program, tokens)


def check_gen_012(repo_root: Path, scan: Scan | None = None) -> list[Finding]:
    scan = consumer_scan(repo_root, scan)
    sources = {src.path: src.text.splitlines() for src in scan.sources}
    hits = {(s.path, s.line): s.name for s in scan.writes if _override(s) and not command_allowed(s.raw, "GEN-012")}
    for cmd in scan.commands:
        if (flag := _flag(cmd)) and not command_allowed(cmd.raw, "GEN-012"):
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
