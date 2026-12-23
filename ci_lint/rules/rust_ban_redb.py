"""RUST-040: fleet-wide ban on the `redb` crate (forge-ci/ci.yml#657).

`redb`'s single-opener exclusive file lock (`Database already open. Cannot
acquire lock.`) and single-writer `begin_write()` serialization under
`Durability::Immediate` fsyncs have caused repeated lock contention, restarts
stalling on superseded daemons, and multi-hundred-MiB bloat across fleet Rust
repositories (`forge-ci/soldr`, `forge-ci/zccache`, `talos-hq/clud`).

Static precheck behavior:
- Scans workspace and member `Cargo.toml` manifests (tracked repository files,
  excluding `vendor/`) for any direct `redb` dependency across
  `[workspace.dependencies]`, `[dependencies]`, `[dev-dependencies]`,
  `[build-dependencies]`, and `[target.*.dependencies]` (including renamed
  dependencies with `package = "redb"`). Severity: `Status.VIOLATION`.
- Supports a narrow same-line migration escape hatch
  `# ci-lint: allow RUST-040 <reason/issue>` on the declaring `Cargo.toml`
  line; a bare allow without a reason is rejected.
- Scans `Cargo.lock` (when present) for transitive `name = "redb"` packages
  when `redb` is not already declared in any `Cargo.toml`, emitting
  `Status.NEEDS_REVIEW`.
"""

from __future__ import annotations

import re
import tomllib
from dataclasses import dataclass
from pathlib import Path

from ci_lint.finding import Finding, Status
from ci_lint.repo_files import list_repo_files
from ci_lint.toml_cursor import TomlValue

RUST040_RULE = "RUST-040"
BANNED_CRATE = "redb"
_DEP_SECTIONS: tuple[str, ...] = ("dependencies", "dev-dependencies", "build-dependencies")
_ALLOW_RE = re.compile(r"#\s*ci-lint:\s*allow\s+RUST-040\s+\S")
_LOCK_NAME_RE = re.compile(r'^[ \t]*name\s*=\s*"redb"\s*(?:#.*)?$')
_PACKAGE_REDB_RE = re.compile(r'^[ \t]*package\s*=\s*["\']redb["\']')
_HEADER_RE = re.compile(r"^[ \t]*\[([^\[\]\n]+)\][ \t]*(?:#.*)?$")

_FIX_DIRECT = (
    "remove `redb` and use an approved alternative (docs/policy-rust.md#RUST-040): "
    "in-memory cache, daemon-exclusive `rusqlite` (WAL + RUST-036/RUST-039), "
    "daemon-exclusive `zackees/fjall`, or atomic JSON/JSONL; for active removal "
    "tracking in a legacy repo, add a same-line `# ci-lint: allow RUST-040 <tracking-issue>` comment"
)
_FIX_TRANSITIVE = (
    "audit why a third-party dependency pulls in `redb` (`cargo tree -i redb`) "
    "and replace or disable the feature pulling `redb` (forge-ci/ci.yml#657)"
)


@dataclass(frozen=True)
class RedbDeclaration:
    section_path: tuple[str, ...]
    alias: str

    def section_label(self) -> str:
        return ".".join(self.section_path)


@dataclass(frozen=True)
class ManifestScan:
    findings: tuple[Finding, ...]
    declared: bool


def _is_vendor_or_target(rel: str) -> bool:
    parts = Path(rel).parts
    return "vendor" in parts or "target" in parts


def _load_toml_text(path: Path) -> str | None:
    try:
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return None


def _parse_toml(text: str) -> dict[str, TomlValue] | None:
    try:
        parsed = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return None
    return parsed if isinstance(parsed, dict) else None


def _table(doc: dict[str, TomlValue], *keys: str) -> dict[str, TomlValue]:
    node: TomlValue = doc
    for key in keys:
        if not isinstance(node, dict):
            return {}
        node = node.get(key)
    return node if isinstance(node, dict) else {}


def _redb_in_dep_table(table: dict[str, TomlValue], section_path: tuple[str, ...]) -> list[RedbDeclaration]:
    found: list[RedbDeclaration] = []
    for alias, spec in table.items():
        pkg = spec.get("package") if isinstance(spec, dict) else None
        actual = pkg if isinstance(pkg, str) else alias
        if actual == BANNED_CRATE:
            found.append(RedbDeclaration(section_path=section_path, alias=alias))
    return found


def _collect_redb_declarations(doc: dict[str, TomlValue]) -> list[RedbDeclaration]:
    found: list[RedbDeclaration] = []
    ws_deps = _table(doc, "workspace", "dependencies")
    if ws_deps:
        found.extend(_redb_in_dep_table(ws_deps, ("workspace", "dependencies")))
    for sec in _DEP_SECTIONS:
        table = _table(doc, sec)
        if table:
            found.extend(_redb_in_dep_table(table, (sec,)))
    for cfg, cfg_table in _table(doc, "target").items():
        if not isinstance(cfg_table, dict):
            continue
        for sec in _DEP_SECTIONS:
            deps = cfg_table.get(sec)
            if isinstance(deps, dict):
                found.extend(_redb_in_dep_table(deps, ("target", cfg, sec)))
    return found


def _parse_table_header(raw_line: str) -> tuple[str, ...] | None:
    match = _HEADER_RE.match(raw_line)
    if match is None:
        return None
    header = match.group(1).strip()
    try:
        parsed = tomllib.loads(f"{header} = 0\n")
    except tomllib.TOMLDecodeError:
        return None
    path: list[str] = []
    node: object = parsed
    while isinstance(node, dict) and len(node) == 1:
        key, val = next(iter(node.items()))
        path.append(key)
        node = val
    return tuple(path) if path else None


def _extract_toml_comment(line: str) -> str:
    in_single = False
    in_double = False
    escaped = False
    for index, ch in enumerate(line):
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
            return line[index:]
    return ""


def _has_allow_comment(line: str) -> bool:
    return _ALLOW_RE.search(_extract_toml_comment(line)) is not None


def _key_pattern(alias: str) -> re.Pattern[str]:
    return re.compile(rf"""^[ \t]*(?:['"]?{re.escape(alias)}['"]?)(?:\s*\.\s*[\w.-]+)?\s*=""")


def _find_declaration_line(lines: list[str], decl: RedbDeclaration) -> int:
    current: tuple[str, ...] = ()
    subtable_path = decl.section_path + (decl.alias,)
    subtable_header_line: int | None = None
    key_re = _key_pattern(decl.alias)
    for lineno, raw in enumerate(lines, start=1):
        header = _parse_table_header(raw)
        if header is not None:
            current = header
            if current == subtable_path:
                if decl.alias == BANNED_CRATE:
                    return lineno
                subtable_header_line = lineno
            continue
        if current == decl.section_path and key_re.match(raw):
            return lineno
        if current == subtable_path and _PACKAGE_REDB_RE.match(raw):
            return lineno
    return subtable_header_line or 1


def _scan_cargo_toml(repo_root: Path, rel: str) -> ManifestScan:
    text = _load_toml_text(repo_root / rel)
    if text is None:
        return ManifestScan(findings=(), declared=False)
    doc = _parse_toml(text)
    if doc is None:
        return ManifestScan(findings=(), declared=False)
    declarations = _collect_redb_declarations(doc)
    if not declarations:
        return ManifestScan(findings=(), declared=False)
    lines = text.splitlines()
    findings: list[Finding] = []
    for decl in declarations:
        lineno = _find_declaration_line(lines, decl)
        raw_line = lines[lineno - 1] if 0 < lineno <= len(lines) else ""
        if _has_allow_comment(raw_line):
            continue
        alias_note = "" if decl.alias == BANNED_CRATE else f" (renamed as `{decl.alias}`)"
        findings.append(
            Finding(
                rule=RUST040_RULE,
                path=rel,
                line=lineno,
                status=Status.VIOLATION,
                message=(
                    f"`redb` dependency{alias_note} in `[{decl.section_label()}]` is banned across "
                    "the fleet due to single-opener exclusive lock contention, single-writer fsync "
                    "serialization, and database bloat (forge-ci/ci.yml#657)"
                ),
                fix=_FIX_DIRECT,
            )
        )
    return ManifestScan(findings=tuple(findings), declared=True)


def _scan_cargo_lock(repo_root: Path, rel: str) -> list[Finding]:
    text = _load_toml_text(repo_root / rel)
    if text is None:
        return []
    doc = _parse_toml(text)
    if doc is None:
        return []
    packages = doc.get("package")
    if not isinstance(packages, list):
        return []
    redb_versions = [
        str(pkg.get("version", "")) for pkg in packages if isinstance(pkg, dict) and pkg.get("name") == BANNED_CRATE
    ]
    if not redb_versions:
        return []
    name_lines = [idx for idx, line in enumerate(text.splitlines(), start=1) if _LOCK_NAME_RE.match(line)]
    findings: list[Finding] = []
    for idx, version in enumerate(redb_versions):
        lineno = name_lines[idx] if idx < len(name_lines) else 1
        ver_note = f" v{version}" if version else ""
        findings.append(
            Finding(
                rule=RUST040_RULE,
                path=rel,
                line=lineno,
                status=Status.NEEDS_REVIEW,
                message=(
                    f"transitive `redb`{ver_note} package resolved in `{rel}`: `redb` is banned "
                    "fleet-wide; verify whether a third-party dependency pulls it in unnecessarily "
                    "(forge-ci/ci.yml#657)"
                ),
                fix=_FIX_TRANSITIVE,
            )
        )
    return findings


def check_rust_040(repo_root: Path) -> list[Finding]:
    """RUST-040: fleet-wide ban on direct (violation) and transitive (needs_review) `redb`."""

    repo_files = [rel for rel in list_repo_files(repo_root) if not _is_vendor_or_target(rel)]
    toml_files = [rel for rel in repo_files if Path(rel).name == "Cargo.toml"]
    lock_files = [rel for rel in repo_files if Path(rel).name == "Cargo.lock"]

    findings: list[Finding] = []
    any_declared = False
    for rel in toml_files:
        scan = _scan_cargo_toml(repo_root, rel)
        any_declared = any_declared or scan.declared
        findings.extend(scan.findings)
    if not any_declared:
        for rel in lock_files:
            findings.extend(_scan_cargo_lock(repo_root, rel))
    return findings
