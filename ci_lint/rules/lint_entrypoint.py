"""GEN-039 (forge-ci/soldr#5300, forge-ci/soldr#5337): `soldr lint` is the
only lint entry point (docs/policy-rust.md#GEN-039).

A direct linter or formatter invocation in a workflow, composite action, CI
script, gate TOML, Dockerfile, shipped instruction (`ci_lint.rules.lint_sources`)
or argv-building Rust source is a finding: `violation` when the change adds
it, `needs_review` when the merge base already had it
(`ci_lint.rules.new_since_base`). The one escape is a same-line
`# ci-lint: allow GEN-039 <reason>`; `[[exceptions]]` cannot waive it. A tool
`soldr lint` does not run itself is allowed through
`[workspace.metadata.soldr.lint].extra`. The forge-ci/ci.yml checker's own
repository is exempt.
"""

from __future__ import annotations

import argparse
import re
from collections.abc import Mapping
from dataclasses import dataclass
from enum import Enum
from pathlib import Path

from ci_lint.finding import Finding, Status
from ci_lint.rules.command_scan import (
    SPLAT,
    Command,
    Program,
    Reported,
    Scan,
    cargo_subcommand,
    program_name,
    resolve_program,
    scan_repo,
)
from ci_lint.rules.lint_sources import SUBCOMMANDS, extra_commands, text_commands
from ci_lint.rules.new_since_base import Base, Hit, mark_new
from ci_lint.rules.rust_async_guards import _load_toml, _table
from ci_lint.rules.test_invocations import module_script, split_commands

RULE = "GEN-039"
_CRATE_NAME_RE = re.compile(r"^(cargo-[\w-]+|dylint-link)$")
_CARGO_BANNED: frozenset[str] = frozenset({"clippy", "fmt", "dylint", "deny", "audit", "machete"})
_SOLDR_CARGO_BANNED: frozenset[str] = SUBCOMMANDS
_TOOLS: frozenset[str] = frozenset(
    {
        "rustfmt",
        "clippy-driver",
        "ruff",
        "basedpyright",
        "pyrighter",
        "pyright",
        "mypy",
        "pylint",
        "shellcheck",
        "actionlint",
    }
)
# What `soldr lint` runs itself: `extra` never excuses a second, direct run.
_COVERED_RE = re.compile(r"\b(clippy|fmt|dylint|rustfmt|clippy-driver|ruff|basedpyright|pyrighter|shellcheck)\b")
_HIDDEN_ARGS: frozenset[str] = frozenset({"clippy", "dylint"})
_SCRIPT_RE = re.compile(r"^(?:.*\.(?:py|sh|bash|ps1)|\./.+|(?:ci|scripts)(?:[./][\w-]+)+)$")
_INTERPRETER_RE = re.compile(r"^(python(\d(\.\d+)?)?|py|bash|sh|<dyn>)$")
_ALLOW_RE = re.compile(rf"ci-lint:\s*allow\s+{RULE}\s+(?P<reason>.*)")
# `"$SOLDR"` / `${SOLDR_BIN}`: a shell variable that names the soldr binary.
_SOLDR_VARIABLE_RE = re.compile(r"^\$\{?soldr(_bin|_exe)?\}?$", re.IGNORECASE)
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


class _RetiredCiCommand(Enum):
    CI_LINT = ("ci-lint",)
    LINT_CI = ("lint", "ci")
    LINT_GATE_RUN = ("lint", "gate", "run")

    def __init__(self, *prefix: str) -> None:
        self.prefix = prefix

    @classmethod
    def parse(cls, program: Program) -> _RetiredCiCommand | None:
        if not program.via_soldr:
            return None
        argv = (program.name, *program.args)
        return next((cmd for cmd in cls if argv[: len(cmd.prefix)] == cmd.prefix), None)

    def display(self) -> str:
        return "soldr " + " ".join(self.prefix)


class _CiLintOperation(Enum):
    """Only static lint operations. Signing, verification and maintenance are separate."""

    PRECHECK = ("precheck",)
    LINT = ("lint",)
    PYTHON = ("py", "lint")
    LOCAL = ("local-gate", "lint")
    ENTRYPOINT = ("lint-entrypoint",)
    WORKFLOW = ("workflow-gates",)
    PINS = ("setup-soldr-pins",)
    DOCS = ("agent-docs",)
    ENV = ("env-registry",)
    COMPLEXITY = ("complexity",)

    def __init__(self, *prefix: str) -> None:
        self.prefix = prefix

    @classmethod
    def parse(cls, program: Program) -> _CiLintOperation | None:
        return next((op for op in cls if program.args[: len(op.prefix)] == op.prefix), None)


class _CiLintLauncher(Enum):
    CLI = "ci-lint"
    MODULE = "ci_lint"
    SCRIPT = "ci_lint.py"
    DASH_SCRIPT = "ci-lint.py"
    MAIN = "ci_lint.__main__"


def _standalone_ci_lint(program: Program) -> str | None:
    if program.via_soldr:
        return None
    name, args = program.name, program.args
    if _INTERPRETER_RE.match(name) or name.startswith("$"):
        # The generic scanner strips plain python -m. Handle interpreter
        # options and script paths without treating arbitrary argv as code.
        while args and args[0].startswith("-"):
            if args[0] in ("-c", "-"):
                return None
            args = args[2:] if args[0] in ("-W", "-X") else args[1:]
        if not args:
            return None
        name, args = program_name(args[0]), args[1:]
    try:
        _CiLintLauncher(name)
    except ValueError:
        return None
    if not args or args[0].startswith("-"):
        return name
    operation = _CiLintOperation.parse(Program(name, args))
    return "ci-lint " + " ".join(operation.prefix) if operation else None


def banned_tool(program: Program) -> str | None:
    """The banned invocation `program` is, as display text, else None."""

    if program.name == "cargo":
        sub = cargo_subcommand(program.args)
        banned = _SOLDR_CARGO_BANNED if program.via_soldr else _CARGO_BANNED
        prefix = "soldr cargo" if program.via_soldr else "cargo"
        return f"{prefix} {sub.name}" if sub.name in banned and not _is_probe(sub.args) else None
    if _is_probe(program.args):
        return None
    if retired := _RetiredCiCommand.parse(program):
        return retired.display()
    if standalone := _standalone_ci_lint(program):
        return standalone
    if program.name in _TOOLS:
        return program.name
    if program.name == "ty" and program.args[:1] == ("check",):
        return "ty check"
    if program.name in SUBCOMMANDS and not program.via_soldr:
        return f"cargo {program.name}" if _names_no_program(program) else None
    script = _script_run(program)
    if script and _HIDDEN_ARGS.intersection(script.args[:1]):
        return f"{script.name} {script.args[0]}"
    if program.name.removeprefix("cargo-") in _CARGO_BANNED and program.name.startswith("cargo-"):
        return program.name
    return f"soldr {program.name}" if program.via_soldr and program.name in _SOLDR_CARGO_BANNED else None


def _script_run(program: Program) -> Program | None:
    """The script and its arguments of `ci/x.py ...`, `python ci/x.py ...` or
    `python -m ci.x ...`, None for any other program."""

    argv = program.args if _INTERPRETER_RE.match(program.name) else (program.name, *program.args)
    return Program(argv[0], argv[1:]) if argv and _SCRIPT_RE.match(argv[0]) else None


def _names_no_program(program: Program) -> bool:
    """`("fmt", "--all", "--check")` or `[*xbuild, "clippy", *common]`: an
    argv whose program is added elsewhere. A bare list of step names
    (`["fmt", "clippy", "dylint"]`) has no flag and no splat."""

    return any(arg == SPLAT or arg.startswith("-") for arg in program.args)


def _is_probe(args: tuple[str, ...]) -> bool:
    return bool(_PROBE_FLAGS.intersection(args))


def _is_tool_name_list(command: Command) -> bool:
    """`["ruff", "mypy"]` or `("cargo-dylint", "dylint-link")` in a script is
    a list of tool names, not an argv."""

    return len(command.tokens) > 1 and all(t in _TOOLS or _CRATE_NAME_RE.match(t) for t in command.tokens)


def _is_gate_id(command: Command) -> bool:
    """`python/all/basedpyright` is an attestation gate name, not a path to
    a program."""

    first = command.tokens[0] if command.tokens else ""
    return "/" in first and first[0] not in "./~$" and not re.search(r"(^|/)(bin|Scripts)/", first)


def _allowed(raw: str) -> bool:
    """A same-line allow comment with a reason; the end of an HTML or block
    comment is not one."""

    return any(re.search(r"\w", m.group("reason").split("-->")[0].split("*/")[0]) for m in _ALLOW_RE.finditer(raw))


def _excused(command: Command, tool: str, program: Program, extras: Extras) -> bool:
    if _allowed(command.raw) or _is_tool_name_list(command):
        return True
    if _standalone_ci_lint(program):
        return False
    if _is_gate_id(command):
        return True
    if _COVERED_RE.search(tool) or _RetiredCiCommand.parse(program) is not None:
        return False
    return command.path in extras.scripts or program in extras.commands


def _is_soldr(repo_root: Path) -> bool:
    """soldr's own Rust source implements `soldr lint`, so it builds these
    argvs; its scripts, workflows and docs are checked like any other."""

    return (repo_root / "crates" / "soldr-cli" / "Cargo.toml").is_file()


def _program(tokens: tuple[str, ...]) -> Program:
    program = resolve_program(tokens)
    if _SOLDR_VARIABLE_RE.match(program.name):
        return resolve_program(("soldr", *program.args))
    return program


def _hits(commands: list[Command], extras: Extras) -> list[Hit]:
    out: list[Hit] = []
    seen: set[Reported] = set()
    for command in commands:
        program = _program(command.tokens)
        tool = banned_tool(program)
        if tool is None or _excused(command, tool, program, extras):
            continue
        where = Reported(command.path, command.line, tool)
        if where in seen:
            continue
        seen.add(where)
        message = (
            f"`{tool}` bypasses `soldr lint`, the only lint entry point: run `soldr lint` instead, "
            "because that run is the attestation CI accepts"
        )
        out.append(Hit(tool, Finding(RULE, message, _FIX, path=command.path, line=command.line)))
    return out


def check_gen_039(
    repo_root: Path,
    scan: Scan | None = None,
    *,
    base: Base | None = None,
    env: Mapping[str, str] | None = None,
) -> list[Finding]:
    if (repo_root / "ci_lint" / "precheck.py").is_file():
        return []  # the checker's own repository
    extras = _extras(repo_root)
    commands = [*(scan or scan_repo(repo_root)).commands, *extra_commands(repo_root)]
    if _is_soldr(repo_root):
        commands = [c for c in commands if not c.path.endswith(".rs")]

    def kinds_in(rel: str, text: str) -> list[str]:
        return [hit.kind for hit in _hits(text_commands(rel, text), extras)]

    return mark_new(repo_root, _hits(commands, extras), kinds_in, base, env)


# --- `ci-lint lint-entrypoint` -------------------------------------------------


def _cmd_lint_entrypoint(args: argparse.Namespace) -> int:
    findings = check_gen_039(Path(args.repo).resolve(), base=Base(args.base_ref, args.base_sha))
    for finding in findings:
        print(finding.render())
    new = sum(1 for f in findings if f.status == Status.VIOLATION)
    print(f"ci-lint lint-entrypoint: {new} violation(s), {len(findings) - new} needs_review")
    return 1 if new else 0


def register(sub: argparse._SubParsersAction) -> None:  # type: ignore[type-arg]
    parser = sub.add_parser("lint-entrypoint", help="GEN-039: no direct linter call outside `soldr lint`")
    parser.add_argument("--repo", default=".", help="repository root (default: .)")
    parser.add_argument("--base-ref", default=Base().ref, help="ref whose merge base counts as existing")
    parser.add_argument("--base-sha", default=None, help="explicit base commit, for a shallow checkout")
    parser.set_defaults(func=_cmd_lint_entrypoint)
