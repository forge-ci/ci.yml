"""GATE-021: repositories with shell sources must run shellcheck in their lint entry point.

Mirrors GATE-020: the check inspects the lint surfaces `python_toolchain` already
reads (lint scripts, workflows, hook config, `Cargo.toml` soldr lint extras). The
minimum severity is `info`, because nixpkgs `writeShellApplication` runs shellcheck
at every severity and a note-level finding (SC2015) broke a NixOS build that
`./lint` had passed.

`soldr lint` (rust/all suites) runs pinned shellcheck itself since soldr 0.9.69
(soldr#4860, #656), so it satisfies the rule unless the repository disables the
step or visibly pins an older soldr. A setup-soldr SHA pin with an older vendored
default cannot be resolved offline and is not checked here (RUST-014 covers it).
"""

import re
import tomllib
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from ci_lint.finding import Finding
from ci_lint.proc import run_captured
from ci_lint.python_toolchain import commands, lint_surface
from ci_lint.yaml_io import YamlValue, load_yaml_file

RULE = "GATE-021"
SKIPPED_PARTS = frozenset({"tests", "fixtures", "vendor", "_vender", "node_modules", "target"})
WEAK_SEVERITIES = frozenset({"error", "warning"})
SHEBANG = re.compile(rb"^#!\s*(?:/\S*/env\s+(?:-\S+\s+)*)?(?:/\S*/)?(?:ba|da|k)?sh(?:\s|$)")
TomlValue = str | int | float | bool | list["TomlValue"] | dict[str, "TomlValue"] | None
SEVERITY = re.compile(r"^(?:-S|--severity=?)(.*)$")
SOLDR_TOOLS = frozenset({"soldr"})
SOLDR_SHELL_SINCE = (0, 9, 69)
# `soldr lint` suites without the shell step.
SHELL_FREE_SUITES = frozenset({"python", "deps", "ci", "plan"})
VERSION = re.compile(r"^v?(\d+)\.(\d+)\.(\d+)")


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


def _runs_shell_step(command: tuple[str, ...], path: str) -> bool:
    words = [word for word in command[1:] if not word.startswith("-")]
    if not words:
        # prooft's `run: soldr` lane is `soldr lint`.
        return path == "ci-attestations.yml" and len(command) == 1
    return words[0] == "lint" and (len(words) == 1 or words[1] not in SHELL_FREE_SUITES)


@dataclass(frozen=True)
class SoldrShell:
    enabled: bool = True
    weak_severity: str | None = None


def _soldr_shell_config(repo: Path) -> SoldrShell:
    """Whether `[*.metadata.soldr.lint]` keeps the shell step, and its weak severity."""
    try:
        manifest = tomllib.loads((repo / "Cargo.toml").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return SoldrShell()
    for section in ("workspace", "package"):
        node: TomlValue = manifest
        for key in (section, "metadata", "soldr", "lint"):
            node = node.get(key) if isinstance(node, dict) else None
        if not isinstance(node, dict):
            continue
        shell, steps = node.get("shell", True), node.get("steps")
        if shell is False or (isinstance(steps, list) and "shell" not in steps):
            return SoldrShell(enabled=False)
        severity = shell.get("severity") if isinstance(shell, dict) else None
        return SoldrShell(weak_severity=severity if severity in WEAK_SEVERITIES else None)
    return SoldrShell()


def _step_lists(node: YamlValue) -> Iterator[list[YamlValue]]:
    """Every `steps:` list: one per workflow job or composite action."""
    if isinstance(node, list):
        for value in node:
            yield from _step_lists(value)
    elif isinstance(node, dict):
        for key, value in node.items():
            if key == "steps" and isinstance(value, list):
                yield value
            else:
                yield from _step_lists(value)


def _lint_job_soldr_versions(steps: list[YamlValue]) -> list[str]:
    """setup-soldr `version:` inputs of a job that runs a lint step (`soldr lint`, `./lint`, ...)."""
    found: list[str] = []
    lints = False
    for step in steps:
        if not isinstance(step, dict):
            continue
        uses, inputs, run = step.get("uses"), step.get("with"), step.get("run")
        lints = lints or isinstance(run, str) and "lint" in run
        if isinstance(uses, str) and "/setup-soldr@" in uses and isinstance(inputs, dict):
            found.append(str(inputs.get("version", "")))
    return found if lints else []


def _pins_old_soldr(repo: Path, path: str) -> bool:
    if not path.startswith(".github/"):
        return False
    document = load_yaml_file(repo / path).document
    pins = (VERSION.match(v.strip()) for steps in _step_lists(document) for v in _lint_job_soldr_versions(steps))
    return any(pin and tuple(map(int, pin.groups())) < SOLDR_SHELL_SINCE for pin in pins)


def _soldr_lint_findings(repo: Path, paths: list[str]) -> list[Finding] | None:
    """None when `soldr lint` does not provide shellcheck for this repository."""
    surface = [path for path in paths if lint_surface(path)]
    invoked = any(_runs_shell_step(command, path) for path in surface for command in commands(repo / path, SOLDR_TOOLS))
    shell = _soldr_shell_config(repo)
    if not invoked or not shell.enabled or any(_pins_old_soldr(repo, path) for path in surface):
        return None
    if shell.weak_severity is None:
        return []
    return [
        Finding(
            RULE,
            f"soldr lint's shell step runs shellcheck at severity {shell.weak_severity}; use info or lower",
            fix="drop `severity` from [workspace.metadata.soldr.lint] shell (the default is info)",
            path="Cargo.toml",
        )
    ]


def check_gate_021(repo: Path) -> list[Finding]:
    tracked = run_captured(["git", "ls-files", "-z"], cwd=repo)
    if not tracked.ok:
        return []
    paths = [path for path in tracked.stdout.strip("\0").split("\0") if path]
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
