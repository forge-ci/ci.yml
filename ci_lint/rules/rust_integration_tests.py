# pyright: strict
"""RUST-037 (`integration-test-binary-budget`): integration test binary consolidation policy.

Each Cargo integration test target (`tests/*.rs`, `tests/*/main.rs`, or explicit
`[[test]]` entry) links a standalone executable containing the full crate +
dependency graph. Unconsolidated crates multiply disk footprint and serialize on
exclusive linker slots (evidence: `forge-ci/soldr#5473` / `#5498`, which
consolidated `soldr-cli` from 9 -> 2 integration test binaries: -785.6 MiB disk
footprint and -92.8% relink time with zero tests dropped; promoted via
`forge-ci/soldr#5504`).

Policy:
- Inspect every Rust crate (`Cargo.toml` with `[package]`, excluding `_vender/`,
  `vendor/`, `target/`, `tests/fixtures/`, `dylints/`).
- Default budget: `MAX_INTEGRATION_TEST_BINARIES = 2` (1 consolidated
  `tests/integration/main.rs` + 1 optional fast `tests/guards/main.rs`).
- Inline escape hatch in `Cargo.toml`: `# ci-lint: allow RUST-037 <reason>`
  (non-empty reason required; a bare allow without a reason is rejected).
"""

from __future__ import annotations

import re
import tomllib
from dataclasses import dataclass
from enum import Enum
from pathlib import Path, PurePosixPath

from ci_lint.finding import Finding, Status
from ci_lint.repo_files import list_repo_files, read_source_text
from ci_lint.toml_cursor import TomlValue

RULE = "RUST-037"
POLICY_NAME = "integration-test-binary-budget"
POLICY = "docs/policy-rust.md#integration-test-binary-consolidation-rust-037"
MAX_INTEGRATION_TEST_BINARIES = 2

_EXCLUDED_DIR_PARTS: frozenset[str] = frozenset({"_vender", "vendor", "target", "dylints"})
_ALLOW_DIRECTIVE_RE = re.compile(r"#\s*ci-lint:\s*allow\s+RUST-037\b(?P<rest>.*)")
_PACKAGE_HEADER_RE = re.compile(r"^\s*\[\s*package\s*\]\s*(?:#.*)?$")

_FIX_CONSOLIDATE = (
    "Consolidate into `tests/integration/main.rs` via `#[path = ...]` plus an optional fast "
    "`tests/guards/main.rs`, keeping shipped `[lib]` static `rlib`-only (or document an explicit "
    f"exception in `Cargo.toml` with `# ci-lint: allow {RULE} <reason>`; {POLICY})"
)


class IntegrationTestDiscoveryKind(Enum):
    """How Cargo discovers an integration test binary target."""

    AUTO_FILE = "auto-file"
    AUTO_DIR_MAIN = "auto-dir-main"
    EXPLICIT_MANIFEST = "explicit-manifest"


class AllowCommentState(Enum):
    """Parsed state of an inline `# ci-lint: allow RUST-037 <reason>` directive."""

    NONE = "none"
    VALID = "valid"
    MISSING_REASON = "missing-reason"


@dataclass(frozen=True)
class IntegrationTestTarget:
    """One integration test binary target discovered for a crate."""

    name: str
    path: str
    kind: IntegrationTestDiscoveryKind


@dataclass(frozen=True)
class CrateIntegrationTestInventory:
    """Eagerly parsed integration test binary inventory for one Rust crate."""

    crate_name: str
    manifest_path: str
    autotests: bool
    targets: tuple[IntegrationTestTarget, ...]
    allow_state: AllowCommentState = AllowCommentState.NONE
    allow_reason: str | None = None
    allow_line: int | None = None
    package_line: int | None = None


@dataclass(frozen=True)
class _AllowDirective:
    state: AllowCommentState
    reason: str | None
    line: int | None


@dataclass(frozen=True)
class _CrateTestFiles:
    """Auto-discoverable integration test paths grouped under one crate directory (PY-002)."""

    paths: tuple[str, ...]


def _is_excluded_path(rel: str) -> bool:
    parts = PurePosixPath(rel).parts
    if any(part in _EXCLUDED_DIR_PARTS for part in parts):
        return True
    for idx in range(len(parts) - 1):
        if parts[idx] == "tests" and parts[idx + 1] == "fixtures":
            return True
    return False


def _normalize_crate_rel_path(raw: str) -> str:
    cleaned = raw.strip().replace("\\", "/")
    return PurePosixPath(cleaned).as_posix()


def _extract_toml_comment(line: str) -> str:
    in_single = False
    in_double = False
    escaped = False
    for idx, ch in enumerate(line):
        if escaped:
            escaped = False
            continue
        if in_double and ch == "\\":
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            return line[idx:]
    return ""


def _parse_allow_directive(text: str) -> _AllowDirective:
    missing_line: int | None = None
    for lineno, line in enumerate(text.splitlines(), start=1):
        comment = _extract_toml_comment(line)
        if not comment:
            continue
        match = _ALLOW_DIRECTIVE_RE.search(comment)
        if match is None:
            continue
        reason = match.group("rest").strip()
        if reason:
            return _AllowDirective(state=AllowCommentState.VALID, reason=reason, line=lineno)
        if missing_line is None:
            missing_line = lineno
    if missing_line is not None:
        return _AllowDirective(state=AllowCommentState.MISSING_REASON, reason=None, line=missing_line)
    return _AllowDirective(state=AllowCommentState.NONE, reason=None, line=None)


def _find_package_line(text: str) -> int | None:
    for lineno, line in enumerate(text.splitlines(), start=1):
        if _PACKAGE_HEADER_RE.match(line) is not None:
            return lineno
    return None


def _parse_toml(text: str) -> dict[str, TomlValue] | None:
    try:
        parsed: dict[str, TomlValue] = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return None
    return parsed


def _derive_target_name_from_path(norm_path: str) -> str:
    posix = PurePosixPath(norm_path)
    if posix.name == "main.rs" and posix.parent.name:
        return posix.parent.name
    return posix.stem


def _resolve_explicit_entry(
    entry: dict[str, TomlValue],
    crate_test_files: frozenset[str],
) -> IntegrationTestTarget | None:
    raw_name = entry.get("name")
    raw_path = entry.get("path")
    name = raw_name.strip() if isinstance(raw_name, str) and raw_name.strip() else None
    norm_path = _normalize_crate_rel_path(raw_path) if isinstance(raw_path, str) and raw_path.strip() else None
    if name is None and norm_path is None:
        return None
    if norm_path is None:
        assert name is not None
        dir_candidate = f"tests/{name}/main.rs"
        norm_path = dir_candidate if dir_candidate in crate_test_files else f"tests/{name}.rs"
    if name is None:
        name = _derive_target_name_from_path(norm_path)
    return IntegrationTestTarget(
        name=name,
        path=norm_path,
        kind=IntegrationTestDiscoveryKind.EXPLICIT_MANIFEST,
    )


def _collect_explicit_targets(
    doc: dict[str, TomlValue],
    crate_test_files: frozenset[str],
) -> list[IntegrationTestTarget]:
    raw_tests = doc.get("test")
    if not isinstance(raw_tests, list):
        return []
    targets: list[IntegrationTestTarget] = []
    seen_names: set[str] = set()
    seen_paths: set[str] = set()
    for entry in raw_tests:
        if not isinstance(entry, dict):
            continue
        target = _resolve_explicit_entry(entry, crate_test_files)
        if target is None:
            continue
        if target.name in seen_names or target.path in seen_paths:
            continue
        seen_names.add(target.name)
        seen_paths.add(target.path)
        targets.append(target)
    return targets


def _auto_target_from_rel_file(crate_rel: str) -> IntegrationTestTarget | None:
    parts = PurePosixPath(crate_rel).parts
    if len(parts) == 2 and parts[0] == "tests" and parts[1].endswith(".rs"):
        stem = PurePosixPath(parts[1]).stem
        return IntegrationTestTarget(
            name=stem,
            path=crate_rel,
            kind=IntegrationTestDiscoveryKind.AUTO_FILE,
        )
    if len(parts) == 3 and parts[0] == "tests" and parts[1] != "fixtures" and parts[2] == "main.rs":
        return IntegrationTestTarget(
            name=parts[1],
            path=crate_rel,
            kind=IntegrationTestDiscoveryKind.AUTO_DIR_MAIN,
        )
    return None


def _collect_auto_targets(
    crate_test_files: tuple[str, ...],
    existing: list[IntegrationTestTarget],
) -> list[IntegrationTestTarget]:
    seen_names = {t.name for t in existing}
    seen_paths = {t.path for t in existing}
    discovered: list[IntegrationTestTarget] = []
    for crate_rel in crate_test_files:
        target = _auto_target_from_rel_file(crate_rel)
        if target is None:
            continue
        if target.name in seen_names or target.path in seen_paths:
            continue
        seen_names.add(target.name)
        seen_paths.add(target.path)
        discovered.append(target)
    return discovered


def _crate_test_files_by_dir(repo_files: tuple[str, ...]) -> dict[str, _CrateTestFiles]:
    grouped: dict[str, list[str]] = {}
    for rel in repo_files:
        if _is_excluded_path(rel):
            continue
        parts = PurePosixPath(rel).parts
        for idx, part in enumerate(parts):
            if part != "tests":
                continue
            crate_dir = "/".join(parts[:idx])
            crate_rel = "/".join(parts[idx:])
            if _auto_target_from_rel_file(crate_rel) is not None:
                grouped.setdefault(crate_dir, []).append(crate_rel)
    return {crate_dir: _CrateTestFiles(paths=tuple(sorted(set(paths)))) for crate_dir, paths in grouped.items()}


def _scan_manifest(
    repo_root: Path,
    manifest_rel: str,
    test_files_by_dir: dict[str, _CrateTestFiles],
) -> CrateIntegrationTestInventory | None:
    text = read_source_text(repo_root / manifest_rel)
    if text is None:
        return None
    doc = _parse_toml(text)
    if doc is None:
        return None
    pkg = doc.get("package")
    if not isinstance(pkg, dict):
        return None
    raw_name = pkg.get("name")
    if not isinstance(raw_name, str) or not raw_name.strip():
        return None

    autotests_raw = pkg.get("autotests", True)
    autotests = autotests_raw is not False

    parent = PurePosixPath(manifest_rel).parent.as_posix()
    crate_dir = "" if parent == "." else parent
    crate_entry = test_files_by_dir.get(crate_dir)
    crate_test_files = crate_entry.paths if crate_entry is not None else ()

    targets = _collect_explicit_targets(doc, frozenset(crate_test_files))
    if autotests:
        targets.extend(_collect_auto_targets(crate_test_files, targets))
    targets.sort(key=lambda t: (t.path, t.name))

    directive = _parse_allow_directive(text)
    return CrateIntegrationTestInventory(
        crate_name=raw_name.strip(),
        manifest_path=manifest_rel,
        autotests=autotests,
        targets=tuple(targets),
        allow_state=directive.state,
        allow_reason=directive.reason,
        allow_line=directive.line,
        package_line=_find_package_line(text),
    )


def scan_repo_integration_tests(
    repo_root: Path,
    *,
    repo_files: tuple[str, ...] | None = None,
) -> tuple[CrateIntegrationTestInventory, ...]:
    """Eagerly parse every non-excluded Rust crate's integration test binaries."""

    files = tuple(list_repo_files(repo_root)) if repo_files is None else repo_files
    test_files_by_dir = _crate_test_files_by_dir(files)
    manifests = sorted(rel for rel in files if PurePosixPath(rel).name == "Cargo.toml" and not _is_excluded_path(rel))
    inventories: list[CrateIntegrationTestInventory] = []
    for manifest_rel in manifests:
        inv = _scan_manifest(repo_root, manifest_rel, test_files_by_dir)
        if inv is not None:
            inventories.append(inv)
    return tuple(inventories)


def evaluate_crate_integration_tests(
    inv: CrateIntegrationTestInventory,
    *,
    max_binaries: int = MAX_INTEGRATION_TEST_BINARIES,
) -> tuple[Finding, ...]:
    """Pure decision function for RUST-037 (`integration-test-binary-budget`)."""

    count = len(inv.targets)
    if count <= max_binaries:
        return ()
    if inv.allow_state is AllowCommentState.VALID:
        return ()

    target_summary = ", ".join(f"`{t.name}` ({t.path})" for t in inv.targets)
    allow_note = (
        f"; inline `# ci-lint: allow {RULE}` is missing a required non-empty reason"
        if inv.allow_state is AllowCommentState.MISSING_REASON
        else ""
    )
    line = inv.allow_line if inv.allow_state is AllowCommentState.MISSING_REASON else inv.package_line
    return (
        Finding(
            rule=RULE,
            path=inv.manifest_path,
            line=line,
            status=Status.VIOLATION,
            message=(
                f"[{POLICY_NAME}] crate `{inv.crate_name}` links {count} integration test binaries "
                f"(budget <= {max_binaries}; {count} > {max_binaries}): {target_summary}{allow_note}"
            ),
            fix=_FIX_CONSOLIDATE,
        ),
    )


def evaluate_repo_integration_tests(
    inventories: tuple[CrateIntegrationTestInventory, ...],
    *,
    max_binaries: int = MAX_INTEGRATION_TEST_BINARIES,
) -> tuple[Finding, ...]:
    """Evaluate all parsed crate inventories against the integration test binary budget."""

    findings: list[Finding] = []
    for inv in inventories:
        findings.extend(evaluate_crate_integration_tests(inv, max_binaries=max_binaries))
    return tuple(findings)


def check_rust_037_integration_tests(
    repo_root: Path,
    *,
    repo_files: tuple[str, ...] | None = None,
    max_binaries: int = MAX_INTEGRATION_TEST_BINARIES,
) -> list[Finding]:
    """RUST-037 (`integration-test-binary-budget`): cap per-crate integration test binaries at `<= 2`."""

    inventories = scan_repo_integration_tests(repo_root, repo_files=repo_files)
    return list(evaluate_repo_integration_tests(inventories, max_binaries=max_binaries))
