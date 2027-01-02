"""Which built-in checks one `soldr lint ...` command really runs (soldr#5337).

`soldr lint` is the only lint entry point (GEN-039), so rules that need Ruff,
basedpyright or shellcheck evidence (GEN-004, GATE-020, GATE-021) must see the
steps soldr runs itself. This mirrors soldr's planner (`lint_cmd.rs`,
`lint_python.rs`, `lint_checks.rs`, `cargo_metadata_soldr.rs`):

- The plain, `rust` and `all` suites run every step in
  `[workspace.metadata.soldr.lint] steps`; `python` runs only the Python step.
  `deps`, `ci`, `plan`, `gate` and `attest-plan` run neither.
- The Python step needs a root `pyproject.toml` and `python` other than `false`.
  `lint.python.ruff` / `.basedpyright` switch single tools off, and an `extra`
  that runs a tool replaces soldr's own run of it.
- `--only` / `--skip` select steps by label.

soldr runs the Python step by default. Here it counts only when the repository
declares it (`steps` names `python`, or a `python` setting) or the command is
`soldr lint python`: a default can change under the rolling `soldr` pin, and a
repository's required checks should be visible in its own files. The shell step
has no such demand (#656).
"""

import re
import tomllib
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from enum import Enum
from pathlib import Path, PurePosixPath

from ci_lint.yaml_io import YamlValue

TomlValue = str | int | float | bool | list["TomlValue"] | dict[str, "TomlValue"] | None
SOLDR_TOOLS = frozenset({"soldr"})
RUFF_CHECK = "python: ruff check"
RUFF_FORMAT = "python: ruff format"
BASEDPYRIGHT = "python: basedpyright"
PYRIGHTER = "python: pyrighter"
SHELLCHECK = "shell: shellcheck"
PYTHON_SINCE = (0, 9, 67)
SHELL_SINCE = (0, 9, 69)


@dataclass(frozen=True, order=True)
class SoldrVersion:
    """A soldr release number."""

    major: int
    minor: int
    patch: int

    def __str__(self) -> str:
        return f"{self.major}.{self.minor}.{self.patch}"


# The first soldr release that runs Clippy and Dylint in one pass by default and
# understands `clippy_in_dylint` (forge-ci/soldr#6015). Older releases reject the key.
CLIPPY_IN_DYLINT_SINCE = SoldrVersion(0, 9, 72)
FULL_SUITES = frozenset({"rust", "all"})
VERSION = re.compile(r"^v?(\d+)\.(\d+)\.(\d+)")
# Print or prove something else, or run on a worker whose steps this cannot see.
_NO_STEPS = frozenset({"--ci-only", "--remote-only", "--help", "-h"})
_VALUED = frozenset({"--only", "--skip", "--manifest-path"})


@dataclass(frozen=True)
class LintRun:
    """One parsed `soldr lint` command."""

    suite: str
    flags: frozenset[str]
    only: frozenset[str]
    skip: frozenset[str]
    manifests: frozenset[str]

    @property
    def runs_steps(self) -> bool:
        at_root = all(PurePosixPath(path) == PurePosixPath("Cargo.toml") for path in self.manifests)
        return at_root and not self.flags & _NO_STEPS and self.suite in FULL_SUITES | {"python"}

    def selects(self, label: str) -> bool:
        return (not self.only or label in self.only) and label not in self.skip


def parse_lint_run(command: Sequence[str]) -> LintRun | None:
    """`command` is the argv from `soldr` on; None when it is not `soldr lint`."""
    words = list(command[1:])
    while words and words[0].startswith("-"):
        words.pop(0)
    if not command or PurePosixPath(command[0]).name != "soldr" or not words or words.pop(0) != "lint":
        return None
    suite = words.pop(0) if words and not words[0].startswith("-") else "rust"
    flags: set[str] = set()
    values: dict[str, set[str]] = {name: set() for name in _VALUED}
    rest = iter(words)
    for word in rest:
        name, equals, value = word.partition("=")
        if name in _VALUED:
            values[name].add(value if equals else next(rest, ""))
        else:
            flags.add(name)
    return LintRun(
        suite,
        frozenset(flags),
        frozenset(values["--only"]),
        frozenset(values["--skip"]),
        frozenset(values["--manifest-path"]),
    )


def _table(node: TomlValue, *keys: str) -> dict[str, TomlValue]:
    for key in keys:
        node = node.get(key) if isinstance(node, dict) else None
    return node if isinstance(node, dict) else {}


@dataclass(frozen=True)
class SoldrLintConfig:
    """`[*.metadata.soldr.lint]` of the root manifest, as far as these rules need it."""

    steps: frozenset[str] | None
    python: TomlValue
    shell: TomlValue
    extra: tuple[tuple[str, ...], ...]
    # None: the key is absent, so soldr decides (one pass where it can).
    clippy_in_dylint: bool | None
    # `[workspace.metadata.dylint] libraries` names at least one library.
    dylint_libraries: bool

    def has_step(self, name: str) -> bool:
        return self.steps is None or name in self.steps

    @property
    def python_declared(self) -> bool:
        return self.steps is not None or self.python is not None

    def extra_runs(self, tool: str) -> bool:
        return any(_invokes(command, tool) for command in self.extra)


def _parse_clippy_in_dylint(lint: dict[str, TomlValue]) -> bool | None:  # pyrighter: edge
    value = lint.get("clippy_in_dylint")
    return value if isinstance(value, bool) else None


def _parse_has_dylint_libraries(manifest: dict[str, TomlValue]) -> bool:  # pyrighter: edge
    return bool(_table(manifest, "workspace", "metadata", "dylint").get("libraries"))


def load_lint_config(repo: Path) -> SoldrLintConfig:
    try:
        manifest = tomllib.loads((repo / "Cargo.toml").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        manifest = {}
    # soldr reads the package table only when the workspace has no soldr table at all.
    workspace = _table(manifest, "workspace", "metadata")
    metadata = workspace if "soldr" in workspace else _table(manifest, "package", "metadata")
    lint = _table(metadata, "soldr", "lint")
    steps, extra = lint.get("steps"), lint.get("extra")
    return SoldrLintConfig(
        frozenset(str(step) for step in steps) if isinstance(steps, list) else None,
        lint.get("python"),
        lint.get("shell"),
        tuple(
            tuple(str(word) for word in entry)
            for entry in (extra if isinstance(extra, list) else [])
            if isinstance(entry, list) and entry
        ),
        _parse_clippy_in_dylint(lint),
        _parse_has_dylint_libraries(manifest),
    )


def _invokes(command: tuple[str, ...], tool: str) -> bool:
    """soldr's own test for "this `extra` already runs the tool" (`lint_python.rs::invokes`)."""
    program, args = PurePosixPath(command[0]).name, command[1:]
    if program in {"uv", "uvx"}:
        return any(PurePosixPath(arg).name == tool or arg.startswith((f"{tool}==", f"{tool}@")) for arg in args)
    if program in {"python", "python3"}:
        return ("-m", tool) in zip(args, args[1:], strict=False)
    return program == tool


class _TypecheckMode(Enum):
    ALL = "all"


def _is_all_mode(table: dict[str, TomlValue]) -> bool:
    raw = table.get("mode")
    if raw is None:
        return True
    if not isinstance(raw, str):
        return False
    try:
        return _TypecheckMode(raw) is _TypecheckMode.ALL
    except ValueError:
        return False


def _python_steps(run: LintRun, config: SoldrLintConfig, repo: Path, sorts_imports: bool) -> Iterator[str]:
    declared = config.python_declared or run.suite == "python"
    if not declared or not config.has_step("python") or config.python is False:
        return
    if not (repo / "pyproject.toml").is_file():
        return
    ruff = _table(config.python, "ruff")
    pyrighter = _table(config.python, "pyrighter")
    basedpyright = _table(config.python, "basedpyright")
    if not config.extra_runs("ruff"):
        sorted_here = ruff.get("isort", True) or "--isort" in run.flags or sorts_imports
        if ruff.get("check", True) and sorted_here:
            yield RUFF_CHECK
        # `--fix` rewrites the files instead of checking them.
        if (ruff.get("black", True) or "--black" in run.flags) and "--fix" not in run.flags:
            yield RUFF_FORMAT
    has_typecheck_extra = config.extra_runs("pyrighter") or config.extra_runs("basedpyright")
    if not has_typecheck_extra:
        if pyrighter and _is_all_mode(pyrighter):
            yield PYRIGHTER
        elif _is_all_mode(basedpyright):
            yield BASEDPYRIGHT


def active_checks(command: Sequence[str], repo: Path, *, sorts_imports: bool = False) -> frozenset[str]:
    """Labels of the Python and shell checks `command` runs. `sorts_imports`: the
    repository's own Ruff configuration selects `I`."""
    run = parse_lint_run(command)
    if run is None or not run.runs_steps:
        return frozenset()
    config = load_lint_config(repo)
    labels = set(_python_steps(run, config, repo, sorts_imports))
    if run.suite != "python" and config.has_step("shell") and config.shell is not False:
        labels.add(SHELLCHECK)
    return frozenset(label for label in labels if run.selects(label))


def runs_extras(command: Sequence[str]) -> bool:
    """Whether the declared `extra` commands run too: `--only` leaves them out."""
    run = parse_lint_run(command)
    return run is not None and run.runs_steps and not run.only


def surface_command(command: tuple[str, ...], path: str) -> tuple[str, ...]:
    """prooft's bare `run: soldr` lane in ci-attestations.yml is `soldr lint rust --check`."""
    return ("soldr", "lint", "rust", "--check") if path == "ci-attestations.yml" and len(command) == 1 else command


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


def pins_soldr_below(document: YamlValue, since: tuple[int, ...]) -> bool:
    """A job in `document` that lints pins setup-soldr `version:` below `since`."""
    pins = (VERSION.match(v.strip()) for steps in _step_lists(document) for v in _lint_job_soldr_versions(steps))
    return any(pin and tuple(map(int, pin.groups())) < since for pin in pins)
