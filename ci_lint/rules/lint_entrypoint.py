"""GEN-039 (warn-only, forge-ci/soldr#5300): `soldr lint` is the only lint
entry point (docs/policy-rust.md#GEN-039).

A direct linter or formatter invocation in a workflow, composite action, CI
script, gate TOML or Dockerfile is a `needs_review` finding. Allowed:
commands listed in `[workspace.metadata.soldr.lint].extra` (and the scripts
those commands run), a same-line `# ci-lint: allow GEN-039 <reason>`, and the
forge-ci/ci.yml checker's own repository.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from ci_lint.finding import Finding, Status
from ci_lint.rules.command_scan import (
    Command,
    Program,
    Reported,
    Scan,
    cargo_subcommand,
    resolve_program,
    scan_repo,
)
from ci_lint.rules.rust_async_guards import _load_toml, _table
from ci_lint.rules.test_invocations import allowed, module_script, split_commands

RULE = "GEN-039"
_CRATE_NAME_RE = re.compile(r"^(cargo-[\w-]+|dylint-link)$")
_CARGO_BANNED: frozenset[str] = frozenset({"clippy", "fmt", "dylint", "deny", "audit", "machete"})
_SOLDR_CARGO_BANNED: frozenset[str] = frozenset({"clippy", "fmt"})
_TOOLS: frozenset[str] = frozenset(
    {"rustfmt", "clippy-driver", "ruff", "basedpyright", "pyright", "mypy", "pylint", "shellcheck", "actionlint"}
)
_PROBE_FLAGS: frozenset[str] = frozenset({"--version", "-V", "--help"})
_FIX = (
    "run this through `soldr lint` (a tool it does not cover goes in [workspace.metadata.soldr.lint].extra), "
    f"or add a same-line `# ci-lint: allow {RULE} <reason>` (docs/policy-rust.md#GEN-039)"
)


@dataclass(frozen=True)
class Extras:
    """What `[workspace.metadata.soldr.lint].extra` lets through."""

    commands: tuple[Program, ...]
    scripts: frozenset[str]


def _extra_argvs(repo_root: Path) -> list[tuple[str, ...]]:
    doc = _load_toml(repo_root / "Cargo.toml") or {}
    extra = _table(doc, "workspace", "metadata", "soldr", "lint").get("extra")
    out: list[tuple[str, ...]] = []
    for entry in extra if isinstance(extra, list) else []:
        if isinstance(entry, str):
            out.extend(tuple(tokens) for tokens in split_commands(entry))
        elif isinstance(entry, list):
            out.append(tuple(t for t in entry if isinstance(t, str)))
    return out


def _script_paths(tokens: tuple[str, ...]) -> list[str]:
    out: list[str] = []
    for index, token in enumerate(tokens):
        if token.endswith((".py", ".sh", ".bash", ".ps1")) or token.startswith("./"):
            out.append(token.removeprefix("./"))
        elif token in ("-m", "--module") and index + 1 < len(tokens):
            module = module_script(tokens[index + 1])
            out.extend([module] if module else [])
    return out


def _extras(repo_root: Path) -> Extras:
    argvs = _extra_argvs(repo_root)
    return Extras(
        commands=tuple(resolve_program(argv) for argv in argvs),
        scripts=frozenset(path for argv in argvs for path in _script_paths(argv)),
    )


def banned_tool(program: Program) -> str | None:
    """The banned invocation `program` is, as display text, else None."""

    if program.name == "cargo":
        sub = cargo_subcommand(program.args)
        banned = _SOLDR_CARGO_BANNED if program.via_soldr else _CARGO_BANNED
        prefix = "soldr cargo" if program.via_soldr else "cargo"
        return f"{prefix} {sub.name}" if sub.name in banned and not _is_probe(sub.args) else None
    if _is_probe(program.args):
        return None
    if program.name in _TOOLS:
        return program.name
    if program.name == "ty" and program.args[:1] == ("check",):
        return "ty check"
    if program.name.removeprefix("cargo-") in _CARGO_BANNED and program.name.startswith("cargo-"):
        return program.name
    return f"soldr {program.name}" if program.via_soldr and program.name in _SOLDR_CARGO_BANNED else None


def _is_probe(args: tuple[str, ...]) -> bool:
    return bool(_PROBE_FLAGS.intersection(args))


def _is_tool_name_list(command: Command) -> bool:
    """`["ruff", "mypy"]` or `("cargo-dylint", "dylint-link")` in a script is
    a list of tool names, not an argv."""

    return len(command.tokens) > 1 and all(t in _TOOLS or _CRATE_NAME_RE.match(t) for t in command.tokens)


def _excused(command: Command, program: Program, extras: Extras) -> bool:
    if allowed(command.raw, RULE) or command.path in extras.scripts or _is_tool_name_list(command):
        return True
    return program in extras.commands


def check_gen_039(repo_root: Path, scan: Scan | None = None) -> list[Finding]:
    if (repo_root / "ci_lint" / "precheck.py").is_file():
        return []  # the checker's own repository
    extras = _extras(repo_root)
    findings: list[Finding] = []
    seen: set[Reported] = set()
    for command in (scan or scan_repo(repo_root)).commands:
        program = resolve_program(command.tokens)
        tool = banned_tool(program)
        if tool is None or _excused(command, program, extras) or Reported(command.path, command.line, tool) in seen:
            continue
        seen.add(Reported(command.path, command.line, tool))
        findings.append(
            Finding(
                rule=RULE,
                path=command.path,
                line=command.line,
                status=Status.NEEDS_REVIEW,
                message=f"warn-only: `{tool}` bypasses `soldr lint`, the only lint entry point",
                fix=_FIX,
            )
        )
    return findings
