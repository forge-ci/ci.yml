# pyright: strict
"""RUST-047: Clippy and Dylint run in one compiler pass per platform (forge-ci/soldr#6015).

`soldr lint` compiles every platform twice, once for Clippy and once for
Dylint. With `[workspace.metadata.soldr.lint] clippy_in_dylint = true` it runs
one `clippy+dylint` step wherever both check the same packages, features and
platform; that step proves both the Clippy and the Dylint gate.

Warn-only (`needs_review`). A soldr release before `CLIPPY_IN_DYLINT_SINCE`
rejects the key, so the rule asks only when every soldr the repository names
is provably that release or newer:

- `setup-soldr` with a literal `version:`, or `version: latest`;
- `setup-soldr@v0`, which follows the newest release;
- a `soldr` floor or pin in the root `pyproject.toml`.

A SHA-pinned or `@dev` `setup-soldr` with no `version:`, and a computed
`version:`, install a soldr that this offline check cannot read: it stays
silent. It also stays silent where the key would do nothing (`soldr lint` runs
only one of the two steps, or there are no Dylint libraries) and until the
repository uses the fleet compiler pair (RUST-035).

`# ci-lint: allow RUST-047 <reason>` in the root `Cargo.toml` opts out.
"""

from __future__ import annotations

import re
import tomllib
from dataclasses import dataclass
from enum import Enum
from pathlib import Path

from ci_lint.finding import Finding, Status
from ci_lint.repo_files import read_source_text
from ci_lint.repo_identity import is_setup_soldr
from ci_lint.rules.cache_static import _loaded_files  # pyright: ignore[reportPrivateUsage]
from ci_lint.rules.rust_toolchain import (
    FLEET_DYLINT_VERSION,
    FLEET_RUST_TOOLCHAIN,
    section_line,
    uses_fleet_pair,
)
from ci_lint.rules.setup_soldr_pins import SANCTIONED_FLOAT_REF
from ci_lint.rules.test_invocations import allowed
from ci_lint.rules.tools import _iter_uses_with  # pyright: ignore[reportPrivateUsage]
from ci_lint.soldr_lint_steps import CLIPPY_IN_DYLINT_SINCE, VERSION, SoldrVersion, load_lint_config
from ci_lint.toml_cursor import TomlValue

RULE = "RUST-047"
POLICY = "docs/policy-rust.md#clippy-and-dylint-run-in-one-compiler-pass-rust-047"
LINT_TABLE = "workspace.metadata.soldr.lint"

_REQUIREMENT_RE = re.compile(r"^soldr\s*(?:>=|==|~=)\s*(?P<version>\S+?)(?:[,;\s].*)?$")


class _Named(Enum):
    """What one place in the repository says about its soldr."""

    NEWEST = "newest"
    VERSION = "version"
    UNKNOWN = "unknown"


class _Alias(Enum):
    """`version:` inputs of setup-soldr that are no version number."""

    LATEST = "latest"


@dataclass(frozen=True)
class SoldrSource:
    """One place that decides which soldr the repository runs."""

    path: str
    named: _Named
    version: SoldrVersion | None = None

    def provides(self, since: SoldrVersion) -> bool:
        return self.named is _Named.NEWEST or (self.version is not None and self.version >= since)


def _parse_version(text: str) -> SoldrVersion | None:
    match = VERSION.match(text.strip())
    return SoldrVersion(int(match[1]), int(match[2]), int(match[3])) if match is not None else None


def _parse_alias(text: str) -> _Alias | None:
    try:
        return _Alias(text)
    except ValueError:
        return None


def _from_action(path: str, ref: str, version: str) -> SoldrSource:
    text = version.strip()
    if _parse_alias(text) is _Alias.LATEST or (not text and ref == SANCTIONED_FLOAT_REF):
        return SoldrSource(path, _Named.NEWEST)
    parsed = _parse_version(text)
    return SoldrSource(path, _Named.UNKNOWN if parsed is None else _Named.VERSION, parsed)


def _from_pyproject(repo_root: Path) -> list[SoldrSource]:  # pyrighter: edge
    try:
        doc: dict[str, TomlValue] = tomllib.loads((repo_root / "pyproject.toml").read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError):
        return []
    build, project = doc.get("build-system"), doc.get("project")
    lists = [
        build.get("requires") if isinstance(build, dict) else None,
        project.get("dependencies") if isinstance(project, dict) else None,
    ]
    out: list[SoldrSource] = []
    for entries in lists:
        for entry in entries if isinstance(entries, list) else []:
            match = _REQUIREMENT_RE.match(entry.strip()) if isinstance(entry, str) else None
            version = _parse_version(match["version"]) if match is not None else None
            if version is not None:
                out.append(SoldrSource("pyproject.toml", _Named.VERSION, version))
    return out


def soldr_sources(repo_root: Path) -> tuple[SoldrSource, ...]:  # pyrighter: edge
    """Every soldr version the repository's workflows, actions and `pyproject.toml` name."""

    out: list[SoldrSource] = []
    for loaded in _loaded_files(repo_root):
        for step in _iter_uses_with(loaded.doc, is_composite=loaded.is_composite):
            slug, _, ref = step.uses.partition("@")
            # Sub-actions (`/cleanup`, `/cook`) install no soldr.
            if is_setup_soldr(slug):
                version = step.with_.get("version")
                out.append(_from_action(loaded.path, ref.strip(), "" if version is None else str(version)))
    return (*out, *_from_pyproject(repo_root))


def _finding(line: int | None, message: str, fix: str) -> Finding:
    return Finding(
        rule=RULE,
        path="Cargo.toml",
        line=line,
        status=Status.NEEDS_REVIEW,
        message=f"warn-only: {message}",
        fix=f"{fix} ({POLICY})",
    )


def check_rust_047(repo_root: Path, since: SoldrVersion | None = CLIPPY_IN_DYLINT_SINCE) -> list[Finding]:
    """RUST-047: ask for one Clippy and Dylint pass where the repository's soldr supports it."""

    if since is None:
        return []
    config = load_lint_config(repo_root)
    if not (config.dylint_libraries and config.has_step("clippy") and config.has_step("dylint")):
        return []
    sources = soldr_sources(repo_root)
    text = read_source_text(repo_root / "Cargo.toml") or ""
    line = section_line(text, LINT_TABLE)
    if config.clippy_in_dylint:
        older = next((s for s in sources if s.version is not None and s.version < since), None)
        if older is None or older.version is None:
            return []
        return [
            _finding(
                line,
                f"`clippy_in_dylint` is set, but {older.path} allows soldr {older.version}, which rejects the key",
                f"raise every soldr pin and floor to {since} or newer, or remove the key",
            )
        ]
    if not sources or not all(source.provides(since) for source in sources) or not uses_fleet_pair(repo_root):
        return []
    if any(allowed(raw, RULE) for raw in text.splitlines()):
        return []
    return [
        _finding(
            line,
            "`soldr lint` compiles every platform once for Clippy and once more for Dylint",
            f"set `clippy_in_dylint = true` in `[{LINT_TABLE}]` (needs soldr {since} or newer and Dylint "
            f"{FLEET_DYLINT_VERSION} with `{FLEET_RUST_TOOLCHAIN}`), or keep two passes and say why with "
            f"`# ci-lint: allow {RULE} <reason>` in Cargo.toml",
        )
    ]
