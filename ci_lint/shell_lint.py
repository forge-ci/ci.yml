"""GATE-021: repositories with shell sources must run shellcheck in their lint entry point.

Mirrors GATE-020: the check inspects the lint surfaces `python_toolchain` already
reads (lint scripts, workflows, hook config, `Cargo.toml` soldr lint extras). The
minimum severity is `info`, because nixpkgs `writeShellApplication` runs shellcheck
at every severity and a note-level finding (SC2015) broke a NixOS build that
`./lint` had passed.

`soldr lint` (rust/all suites) runs pinned shellcheck itself since soldr 0.9.69
(soldr#4860, #656), so it satisfies the rule unless the repository disables the step,
`--only`/`--skip` leaves it out, or a lint job visibly pins an older soldr. A
setup-soldr SHA pin with an older vendored default cannot be resolved offline and is not checked here (RUST-014 covers it).
"""

import re
from pathlib import Path, PurePosixPath

from ci_lint.finding import Finding
from ci_lint.proc import run_captured
from ci_lint.python_toolchain import commands, lint_surface, surface_pins_soldr_below
from ci_lint.soldr_lint_steps import (
    SHELL_SINCE,
    SHELLCHECK,
    SOLDR_TOOLS,
    active_checks,
    load_lint_config,
    surface_command,
)

RULE = "GATE-021"
SKIPPED_PARTS = frozenset({"tests", "fixtures", "vendor", "_vender", "node_modules", "target"})
WEAK_SEVERITIES = frozenset({"error", "warning"})
SHEBANG = re.compile(rb"^#!\s*(?:/\S*/env\s+(?:-\S+\s+)*)?(?:/\S*/)?(?:ba|da|k)?sh(?:\s|$)")
SEVERITY = re.compile(r"^(?:-S|--severity=?)(.*)$")


def is_shell(repo: Path, path: str) -> bool:
    file = PurePosixPath(path)
    if SKIPPED_PARTS & set(file.parts[:-1]):
        return False
    full = repo / path
    if full.is_symlink() or not full.is_file():
        return False
    if file.suffix in {".sh", ".bash"}:
        return True
    if file.suffix:
        return False
    try:
        with full.open("rb") as handle:
            return bool(SHEBANG.match(handle.readline(128)))
    except OSError:
        return False


def _weak_severity(command: tuple[str, ...]) -> str | None:
    words = list(command[1:])
    for index, word in enumerate(words):
        match = SEVERITY.match(word)
        if not match:
            continue
        value = match.group(1) or (words[index + 1] if index + 1 < len(words) else "")
        if value in WEAK_SEVERITIES:
            return value
    return None


def _weak_soldr_severity(repo: Path) -> str | None:
    shell = load_lint_config(repo).shell
    severity = shell.get("severity") if isinstance(shell, dict) else None
    return severity if isinstance(severity, str) and severity in WEAK_SEVERITIES else None


def _soldr_lint_findings(repo: Path, paths: list[str]) -> list[Finding] | None:
    """None when `soldr lint` does not provide shellcheck for this repository."""
    surface = [path for path in paths if lint_surface(path)]
    invoked = any(
        SHELLCHECK in active_checks(surface_command(command, path), repo)
        for path in surface
        for command in commands(repo / path, SOLDR_TOOLS)
    )
    if not invoked or surface_pins_soldr_below(repo, surface, SHELL_SINCE):
        return None
    weak = _weak_soldr_severity(repo)
    if weak is None:
        return []
    return [
        Finding(
            RULE,
            f"soldr lint's shell step runs shellcheck at severity {weak}; use info or lower",
            fix="drop `severity` from [workspace.metadata.soldr.lint] shell (the default is info)",
            path="Cargo.toml",
        )
    ]


def check_gate_021(repo: Path) -> list[Finding]:
    tracked = run_captured(["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"], cwd=repo)
    if not tracked.ok:
        return []
    paths = sorted({path for path in tracked.stdout.split("\0") if path and (repo / path).is_file()})
    if not any(is_shell(repo, path) for path in paths):
        return []
    found = False
    findings: list[Finding] = []
    for path in sorted(filter(lint_surface, paths)):
        for command in commands(repo / path):
            if command[0] != "shellcheck":
                continue
            found = True
            weak = _weak_severity(command)
            if weak:
                findings.append(
                    Finding(
                        RULE,
                        f"shellcheck runs at severity {weak}; use -S info or lower",
                        fix="drop the severity flag or use `-S info` (nixpkgs writeShellApplication checks all severities)",
                        path=path,
                    )
                )
    if not found:
        by_soldr = _soldr_lint_findings(repo, paths)
        if by_soldr is not None:
            return by_soldr
        findings.append(
            Finding(
                RULE,
                "tracked shell sources but no shellcheck invocation in the lint entry point",
                fix="run `uvx --from shellcheck-py==<pin> shellcheck -S info <files>` from ./lint, or `soldr lint` (soldr >= 0.9.69) with its shell step enabled",
                path="",
            )
        )
    return findings
