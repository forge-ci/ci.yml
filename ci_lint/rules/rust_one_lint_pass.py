# pyright: strict
"""RUST-047: Clippy and Dylint run in one compiler pass per platform (forge-ci/soldr#6015).

From `CLIPPY_IN_DYLINT_SINCE` on, `soldr lint` runs one `clippy+dylint` step by
default wherever both check the same packages, features and platform. A
repository has to do nothing for that, so the rule asks only about what undoes
it. Warn-only (`needs_review`):

- `clippy_in_dylint = false` in `[workspace.metadata.soldr.lint]`;
- `SOLDR_LINT_SEPARATE_CLIPPY` switched on in a workflow or composite action;
- the key set at all while a pin or floor allows an older soldr, which rejects it.

It is silent where the key does nothing: `soldr lint` runs only one of the two
steps, or there are no Dylint libraries.

`# ci-lint: allow RUST-047 <reason>` opts out: anywhere in the root `Cargo.toml`
for the key, on the line itself for the environment variable.
"""

from __future__ import annotations

import re
import tomllib
from dataclasses import dataclass
from pathlib import Path

from ci_lint.finding import Finding, Status
from ci_lint.repo_files import read_source_text
from ci_lint.repo_identity import is_setup_soldr
from ci_lint.rules.cache_static import _loaded_files  # pyright: ignore[reportPrivateUsage]
from ci_lint.rules.rust_toolchain import section_line
from ci_lint.rules.test_invocations import allowed
from ci_lint.rules.tools import _iter_uses_with  # pyright: ignore[reportPrivateUsage]
from ci_lint.soldr_lint_steps import CLIPPY_IN_DYLINT_SINCE, VERSION, SoldrVersion, load_lint_config
from ci_lint.toml_cursor import TomlValue

RULE = "RUST-047"
POLICY = "docs/policy-rust.md#clippy-and-dylint-run-in-one-compiler-pass-rust-047"
LINT_TABLE = "workspace.metadata.soldr.lint"

_REQUIREMENT_RE = re.compile(r"^soldr\s*(?:>=|==|~=)\s*(?P<version>\S+?)(?:[,;\s].*)?$")


# `NAME: 1`, `NAME: "true"` and `NAME=1`; comments and a literal off value do not count.
_SEPARATE_RE = re.compile(
    r"""^[^#]*\bSOLDR_LINT_SEPARATE_CLIPPY["']?\s*[:=]\s*["']?(?!(?:0|false|no|off)\b)[^\s"'#]""",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class SoldrPin:
    """One place that names a soldr version: a pin, or a floor that allows it."""

    path: str
    version: SoldrVersion


def _parse_version(text: str) -> SoldrVersion | None:
    match = VERSION.match(text.strip())
    return SoldrVersion(int(match[1]), int(match[2]), int(match[3])) if match is not None else None


def _from_pyproject(repo_root: Path) -> list[SoldrPin]:  # pyrighter: edge
    try:
        doc: dict[str, TomlValue] = tomllib.loads((repo_root / "pyproject.toml").read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError):
        return []
    build, project = doc.get("build-system"), doc.get("project")
    lists = [
        build.get("requires") if isinstance(build, dict) else None,
        project.get("dependencies") if isinstance(project, dict) else None,
    ]
    out: list[SoldrPin] = []
    for entries in lists:
        for entry in entries if isinstance(entries, list) else []:
            match = _REQUIREMENT_RE.match(entry.strip()) if isinstance(entry, str) else None
            version = _parse_version(match["version"]) if match is not None else None
            if version is not None:
                out.append(SoldrPin("pyproject.toml", version))
    return out


def soldr_pins(repo_root: Path) -> tuple[SoldrPin, ...]:  # pyrighter: edge
    """Every literal soldr version the workflows, actions and `pyproject.toml` name."""

    out: list[SoldrPin] = []
    for loaded in _loaded_files(repo_root):
        for step in _iter_uses_with(loaded.doc, is_composite=loaded.is_composite):
            # Sub-actions (`/cleanup`, `/cook`) install no soldr.
            if is_setup_soldr(step.uses.partition("@")[0]):
                version = _parse_version(str(step.with_.get("version") or ""))
                if version is not None:
                    out.append(SoldrPin(loaded.path, version))
    return (*out, *_from_pyproject(repo_root))


def _finding(path: str, line: int | None, message: str, fix: str) -> Finding:
    return Finding(
        rule=RULE,
        path=path,
        line=line,
        status=Status.NEEDS_REVIEW,
        message=f"warn-only: {message}",
        fix=f"{fix} ({POLICY})",
    )


def _env_findings(repo_root: Path) -> list[Finding]:
    return [
        _finding(
            loaded.path,
            number,
            "`SOLDR_LINT_SEPARATE_CLIPPY` makes `soldr lint` compile every platform twice",
            f"remove it, or say why on that line with `# ci-lint: allow {RULE} <reason>`",
        )
        for loaded in _loaded_files(repo_root)
        for number, raw in enumerate((read_source_text(repo_root / loaded.path) or "").splitlines(), start=1)
        if _SEPARATE_RE.match(raw) and not allowed(raw, RULE)
    ]


def check_rust_047(repo_root: Path) -> list[Finding]:
    """RUST-047: ask why a repository gives up the one Clippy and Dylint pass."""

    config = load_lint_config(repo_root)
    if not (config.dylint_libraries and config.has_step("clippy") and config.has_step("dylint")):
        return []
    out = _env_findings(repo_root)
    if config.clippy_in_dylint is None:
        return out
    text = read_source_text(repo_root / "Cargo.toml") or ""
    line = section_line(text, LINT_TABLE)
    since = CLIPPY_IN_DYLINT_SINCE
    older = next((pin for pin in soldr_pins(repo_root) if pin.version < since), None)
    if older is not None:
        out.append(
            _finding(
                "Cargo.toml",
                line,
                f"`clippy_in_dylint` is set, but {older.path} allows soldr {older.version}, which rejects the key",
                f"raise every soldr pin and floor to {since} or newer, or remove the key",
            )
        )
    if not config.clippy_in_dylint and not any(allowed(raw, RULE) for raw in text.splitlines()):
        out.append(
            _finding(
                "Cargo.toml",
                line,
                "`clippy_in_dylint = false` makes `soldr lint` compile every platform twice",
                f"remove the key so that soldr {since} or newer runs one pass, or say why with "
                f"`# ci-lint: allow {RULE} <reason>` in Cargo.toml",
            )
        )
    return out
