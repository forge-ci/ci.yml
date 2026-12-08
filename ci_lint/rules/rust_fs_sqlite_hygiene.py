"""RUST-036: concurrent-safe directory creation and SQLite open boundaries
(report-only static precheck, docs/policy-rust.md).

Two concurrency bugs recur across multi-process Rust CLIs and daemons
(evidence: forge-ci/soldr#4684, #4686, #4688; PR #4689):

1. Bare `std::fs::create_dir` fails with `AlreadyExists` (EEXIST) when
   concurrent invocations initialize a shared cache/root directory. Built-in
   `clippy::create_dir` (in the `restriction` group, allow-by-default) flags
   every bare `create_dir` call so callers default to `create_dir_all` and
   annotate genuinely atomic creation sites (lock dirs, unique slot allocation,
   anti-symlink checks) with `#[expect(clippy::create_dir, reason = "...")]`.

2. Concurrent cold opens of a fresh SQLite database running
   `PRAGMA journal_mode=WAL` or `CREATE TABLE IF NOT EXISTS` deadlock on a
   SHARED -> RESERVED/EXCLUSIVE lock upgrade, and SQLite returns `SQLITE_BUSY`
   (extended code 5) *immediately* without invoking `busy_timeout`. Workspaces
   that depend on `rusqlite` must route production opens through a centralized
   opener boundary that sets `busy_timeout` and retries `SQLITE_BUSY` /
   `SQLITE_LOCKED` across WAL transition and schema DDL, enforced via either
   `clippy.toml` `disallowed-methods` (`rusqlite::Connection::open` and
   `rusqlite::Connection::open_with_flags`) with `disallowed_methods = "deny"`
   or a workspace Dylint crate under `dylints/` (e.g. `ban_raw_sqlite_open`).

Report-only for now: all findings use `Status.NEEDS_REVIEW`, matching `RUN-007`,
so existing repositories can adopt incrementally without breaking overnight.
"""

from __future__ import annotations

from pathlib import Path

from ci_lint.finding import Finding, Status
from ci_lint.rules.rust_async_guards import _level, _load_toml, _member_dirs, _table
from ci_lint.toml_cursor import TomlValue

RUST036_RULE = "RUST-036"
_ON_LEVELS = frozenset({"deny", "forbid"})
REQUIRED_SQLITE_DISALLOWED: tuple[str, ...] = (
    "rusqlite::Connection::open",
    "rusqlite::Connection::open_with_flags",
)

_FIX_CREATE_DIR = (
    'set `create_dir = "deny"` under [workspace.lints.clippy] (or [lints.clippy] for a lone package) '
    "and ensure every workspace member inherits `[lints] workspace = true`; migrate staging/test calls "
    'to `create_dir_all` and mark intentional atomic-create sites with `#[expect(clippy::create_dir, reason = "...")]`'
)

_FIX_SQLITE = (
    'set `disallowed_methods = "deny"` in [workspace.lints.clippy] and add '
    "`rusqlite::Connection::open` and `rusqlite::Connection::open_with_flags` (with reasons) "
    "to `disallowed-methods` in clippy.toml -- routing opens through one centralized helper that sets "
    "`busy_timeout` and retries SQLITE_BUSY/SQLITE_LOCKED across WAL transition and schema DDL -- "
    "or ship a workspace Dylint under `dylints/*sqlite*` enforcing the same boundary"
)


def _has_rusqlite_dep(doc: dict[str, TomlValue]) -> bool:
    for section in (
        _table(doc, "workspace", "dependencies"),
        _table(doc, "dependencies"),
        _table(doc, "build-dependencies"),
    ):
        if "rusqlite" in section:
            return True
    target_table = _table(doc, "target")
    for cfg_value in target_table.values():
        if not isinstance(cfg_value, dict):
            continue
        for key in ("dependencies", "build-dependencies"):
            deps = cfg_value.get(key)
            if isinstance(deps, dict) and "rusqlite" in deps:
                return True
    return False


def _workspace_uses_rusqlite(repo_root: Path, root_doc: dict[str, TomlValue], members: list[Path]) -> bool:
    if _has_rusqlite_dep(root_doc):
        return True
    for member in members:
        if member.resolve() == repo_root.resolve():
            continue
        doc = _load_toml(member / "Cargo.toml")
        if doc is not None and _has_rusqlite_dep(doc):
            return True
    return False


def _has_sqlite_dylint(repo_root: Path) -> bool:
    dylints_dir = repo_root / "dylints"
    if not dylints_dir.is_dir():
        return False
    for child in sorted(dylints_dir.iterdir()):
        if child.is_dir() and "sqlite" in child.name.lower() and (child / "Cargo.toml").is_file():
            return True
    return False


def _disallowed_method_paths(repo_root: Path) -> set[str]:
    found: set[str] = set()
    for name in ("clippy.toml", ".clippy.toml"):
        path = repo_root / name
        if not path.is_file():
            continue
        doc = _load_toml(path)
        if doc is None:
            continue
        entries = doc.get("disallowed-methods")
        if not isinstance(entries, list):
            continue
        for entry in entries:
            if isinstance(entry, str) and entry.strip():
                found.add(entry.strip())
            elif isinstance(entry, dict):
                method_path = entry.get("path")
                if isinstance(method_path, str) and method_path.strip():
                    found.add(method_path.strip())
    return found


def _check_member_create_dir(repo_root: Path, manifest: Path) -> Finding | None:
    doc = _load_toml(manifest)
    if doc is None:
        return None
    rel = manifest.relative_to(repo_root).as_posix()
    own = _table(doc, "lints", "clippy")
    if "create_dir" in own and _level(own.get("create_dir")) not in _ON_LEVELS:
        return Finding(
            rule=RUST036_RULE,
            path=rel,
            status=Status.NEEDS_REVIEW,
            message="this crate re-declares clippy::create_dir below deny, weakening the workspace guard",
            fix=_FIX_CREATE_DIR,
        )
    lints = doc.get("lints")
    if isinstance(lints, dict) and lints.get("workspace") is True:
        return None
    return Finding(
        rule=RUST036_RULE,
        path=rel,
        status=Status.NEEDS_REVIEW,
        message="this crate does not inherit workspace lints (`[lints] workspace = true`), so clippy::create_dir does not reach it",
        fix=_FIX_CREATE_DIR,
    )


def _check_create_dir(
    repo_root: Path,
    root_doc: dict[str, TomlValue],
    workspace: dict[str, TomlValue],
    members: list[Path],
) -> list[Finding]:
    findings: list[Finding] = []
    if not workspace:
        lints = _table(root_doc, "lints", "clippy")
        where = "[lints.clippy]"
    else:
        lints = _table(workspace, "lints", "clippy")
        where = "[workspace.lints.clippy]"
    level = _level(lints.get("create_dir"))
    if level not in _ON_LEVELS:
        shown = "unset" if level is None else f"`{level}`"
        findings.append(
            Finding(
                rule=RUST036_RULE,
                path="Cargo.toml",
                status=Status.NEEDS_REVIEW,
                message=(
                    f"clippy::create_dir is {shown} in `{where}`: bare `std::fs::create_dir` "
                    "fails with AlreadyExists under concurrent callers; opt it in at deny"
                ),
                fix=_FIX_CREATE_DIR,
            )
        )
    if not workspace:
        return findings
    check_manifests: list[Path] = []
    if "package" in root_doc:
        check_manifests.append(repo_root / "Cargo.toml")
    for member in members:
        if member.resolve() != repo_root.resolve():
            check_manifests.append(member / "Cargo.toml")
    for manifest in check_manifests:
        finding = _check_member_create_dir(repo_root, manifest)
        if finding is not None:
            findings.append(finding)
    return findings


def _check_sqlite_boundary(
    repo_root: Path,
    root_doc: dict[str, TomlValue],
    workspace: dict[str, TomlValue],
    members: list[Path],
) -> list[Finding]:
    if not _workspace_uses_rusqlite(repo_root, root_doc, members):
        return []
    if _has_sqlite_dylint(repo_root):
        return []
    lints = _table(workspace, "lints", "clippy") if workspace else _table(root_doc, "lints", "clippy")
    disallowed_level = _level(lints.get("disallowed_methods"))
    configured = _disallowed_method_paths(repo_root)
    missing = [path for path in REQUIRED_SQLITE_DISALLOWED if path not in configured]
    if disallowed_level in _ON_LEVELS and not missing:
        return []
    reasons: list[str] = []
    if disallowed_level not in _ON_LEVELS:
        shown = "unset" if disallowed_level is None else f"`{disallowed_level}`"
        reasons.append(f"clippy::disallowed_methods is {shown}")
    if missing:
        reasons.append("clippy.toml disallowed-methods omits " + ", ".join(missing))
    return [
        Finding(
            rule=RUST036_RULE,
            path="Cargo.toml",
            status=Status.NEEDS_REVIEW,
            message=(
                "workspace depends on `rusqlite` without a centralized cold-open boundary guard "
                f"({'; '.join(reasons)}, and no `dylints/*sqlite*` crate exists): unretried "
                "`PRAGMA journal_mode=WAL` / schema DDL fails with immediate SQLITE_BUSY under concurrent opens"
            ),
            fix=_FIX_SQLITE,
        )
    ]


def check_rust_036(repo_root: Path) -> list[Finding]:
    """RUST-036: clippy::create_dir deny + centralized rusqlite open boundary (report-only)."""

    if not (repo_root / "Cargo.toml").is_file():
        return []
    root_doc = _load_toml(repo_root / "Cargo.toml")
    if root_doc is None:
        return []
    workspace = _table(root_doc, "workspace")
    members = _member_dirs(repo_root, workspace) if workspace else []
    findings = _check_create_dir(repo_root, root_doc, workspace, members)
    findings.extend(_check_sqlite_boundary(repo_root, root_doc, workspace, members))
    return findings
