"""RUST-037 & RUST-038: anti-deadlock concurrency guards and file-lock convoy ban
(report-only static prechecks, docs/policy-rust.md).

RUST-037 (forge-ci/ci.yml#641, forge-ci/soldr#4766):
  Algorithmic deadlocks such as bounded-pool oversubscription + cyclic
  rendezvous `Barrier` + `let _ = barrier.wait_for(...)` bypass timeout-based
  wait wrappers and wedge CI runners for hours. Rust workspaces must configure:
  1. `clippy::let_underscore_must_use = "deny"` (or `"forbid"`) across every
     member so ignored `#[must_use]` wait/join/send results fail compilation.
  2. Production `Barrier` bans (`std::sync::Barrier`, `tokio::sync::Barrier`,
     and any workspace `wait::Barrier`) via `clippy.toml` `disallowed-types`
     with `disallowed_types = "deny"`, a workspace concurrency Dylint, or the
     shared `forge-ci/kernal-api` `dylints/*` library.
  3. For workspaces depending on `rayon`, a ban on `rayon::ThreadPool::spawn`
     and `rayon::spawn` (preventing blocking tasks / pool oversubscription on
     Rayon worker threads) via `clippy.toml` `disallowed-methods` with
     `disallowed_methods = "deny"`, a workspace Dylint, or `kernal-api`'s
     `dylints/*` library.

RUST-038 (forge-ci/ci.yml#563, forge-ci/soldr#4209):
  Blocking exclusive file locks (`fs2::FileExt::lock_exclusive`,
  `fs4::fs_std::FileExt::lock_exclusive`, `std::fs::File::lock`,
  `flock(LOCK_EX)` without `LOCK_NB`) starve indefinitely under Linux reader
  traffic and turn outer locks into multi-hour convoys. Workspaces depending on
  `fs2` or `fs4` must guard blocking exclusive lock APIs via `clippy.toml`
  `disallowed-methods` (`disallowed_methods = "deny"`), a workspace file-lock
  Dylint, or `kernal-api`'s `dylints/*` library.

Report-only (`Status.NEEDS_REVIEW`, matching `RUN-007` and `RUST-036`) so
existing fleet repositories can adopt incrementally without breaking overnight.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from ci_lint.finding import Finding, Status
from ci_lint.rules.rust_async_guards import _level, _load_toml, _member_dirs, _table
from ci_lint.rules.rust_fs_sqlite_hygiene import _disallowed_method_paths
from ci_lint.toml_cursor import TomlValue

RUST037_RULE = "RUST-037"
RUST038_RULE = "RUST-038"
_ON_LEVELS = frozenset({"deny", "forbid"})

REQUIRED_BARRIER_DISALLOWED_TYPES: tuple[str, ...] = (
    "std::sync::Barrier",
    "tokio::sync::Barrier",
)
REQUIRED_RAYON_DISALLOWED_METHODS: tuple[str, ...] = (
    "rayon::ThreadPool::spawn",
    "rayon::spawn",
)
REQUIRED_FS2_DISALLOWED_METHODS: tuple[str, ...] = (
    "std::fs::File::lock",
    "fs2::FileExt::lock_exclusive",
)
REQUIRED_FS4_DISALLOWED_METHODS: tuple[str, ...] = (
    "std::fs::File::lock",
    "fs4::fs_std::FileExt::lock_exclusive",
)

_FIX_LET_UNDERSCORE = (
    'set `let_underscore_must_use = "deny"` under [workspace.lints.clippy] '
    "(or [lints.clippy] for a lone package) and ensure every workspace member "
    "inherits `[lints] workspace = true` so `let _ = wait_result;` fails compilation"
)
_FIX_BARRIER = (
    'ban production rendezvous barriers: set `disallowed_types = "deny"` and add '
    "`std::sync::Barrier` and `tokio::sync::Barrier` to clippy.toml `disallowed-types`, "
    "or enable a workspace/kernal-api Dylint enforcing `ban_production_barrier` "
    "(prefer monotonic join/latch primitives over cyclic Barrier)"
)
_FIX_RAYON = (
    'ban unstructured Rayon spawning: set `disallowed_methods = "deny"` and add '
    "`rayon::ThreadPool::spawn` and `rayon::spawn` to clippy.toml `disallowed-methods`, "
    "or enable a workspace/kernal-api Dylint enforcing `ban_blocking_in_rayon` "
    "(use dedicated OS threads or pure `pool.install(|| par_iter())`)"
)
_FIX_FILE_LOCK = (
    'ban blocking exclusive file locks on reader-shared lock files: set `disallowed_methods = "deny"` '
    "and add `std::fs::File::lock` plus `fs2::FileExt::lock_exclusive` / `fs4::fs_std::FileExt::lock_exclusive` "
    "to clippy.toml `disallowed-methods` (or ship a workspace/kernal-api file-lock Dylint); use "
    "non-blocking `try_lock_exclusive`, a FIFO/writer-preferring lock, or an explicit `#[expect(..., reason = ...)]` "
    "naming an exclusive-only mutex file"
)


def _doc_has_dep(doc: dict[str, TomlValue], crate_names: frozenset[str]) -> bool:
    for section in (
        _table(doc, "workspace", "dependencies"),
        _table(doc, "dependencies"),
        _table(doc, "build-dependencies"),
    ):
        if any(name in section for name in crate_names):
            return True
    target_table = _table(doc, "target")
    for cfg_value in target_table.values():
        if not isinstance(cfg_value, dict):
            continue
        for key in ("dependencies", "build-dependencies"):
            deps = cfg_value.get(key)
            if isinstance(deps, dict) and any(name in deps for name in crate_names):
                return True
    return False


def _workspace_has_dep(
    repo_root: Path,
    root_doc: dict[str, TomlValue],
    members: list[Path],
    crate_names: frozenset[str],
) -> bool:
    if _doc_has_dep(root_doc, crate_names):
        return True
    root_resolved = repo_root.resolve()
    for member in members:
        if member.resolve() == root_resolved:
            continue
        doc = _load_toml(member / "Cargo.toml")
        if doc is not None and _doc_has_dep(doc, crate_names):
            return True
    return False


def _disallowed_type_paths(repo_root: Path) -> set[str]:
    found: set[str] = set()
    for name in ("clippy.toml", ".clippy.toml"):
        path = repo_root / name
        if not path.is_file():
            continue
        doc = _load_toml(path)
        if doc is None:
            continue
        entries = doc.get("disallowed-types")
        if not isinstance(entries, list):
            continue
        for entry in entries:
            if isinstance(entry, str) and entry.strip():
                found.add(entry.strip())
            elif isinstance(entry, dict):
                type_path = entry.get("path")
                if isinstance(type_path, str) and type_path.strip():
                    found.add(type_path.strip())
    return found


def _has_kernal_api_dylint_library(root_doc: dict[str, TomlValue]) -> bool:
    dylint_meta = _table(root_doc, "workspace", "metadata", "dylint")
    if not dylint_meta:
        dylint_meta = _table(root_doc, "package", "metadata", "dylint")
    libraries = dylint_meta.get("libraries")
    if not isinstance(libraries, list):
        return False
    for entry in libraries:
        if not isinstance(entry, dict):
            continue
        for key in ("git", "path"):
            val = entry.get(key)
            if isinstance(val, str) and ("kernal-api" in val or "kernal_api" in val):
                return True
    return False


def _dylints_source_mentions(repo_root: Path, tokens: tuple[str, ...]) -> bool:
    dylints_dir = repo_root / "dylints"
    if not dylints_dir.is_dir():
        return False
    for rs_file in sorted(dylints_dir.rglob("*.rs")):
        if not rs_file.is_file():
            continue
        try:
            text = rs_file.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        if any(token in text for token in tokens):
            return True
    return False


def _check_member_let_underscore(repo_root: Path, manifest: Path) -> Finding | None:
    doc = _load_toml(manifest)
    if doc is None:
        return None
    rel = manifest.relative_to(repo_root).as_posix()
    own = _table(doc, "lints", "clippy")
    if "let_underscore_must_use" in own and _level(own.get("let_underscore_must_use")) not in _ON_LEVELS:
        return Finding(
            rule=RUST037_RULE,
            path=rel,
            status=Status.NEEDS_REVIEW,
            message="this crate re-declares clippy::let_underscore_must_use below deny, weakening the wait-result guard",
            fix=_FIX_LET_UNDERSCORE,
        )
    lints = doc.get("lints")
    if isinstance(lints, dict) and lints.get("workspace") is True:
        return None
    return Finding(
        rule=RUST037_RULE,
        path=rel,
        status=Status.NEEDS_REVIEW,
        message=(
            "this crate does not inherit workspace lints (`[lints] workspace = true`), "
            "so clippy::let_underscore_must_use does not reach it"
        ),
        fix=_FIX_LET_UNDERSCORE,
    )


def _member_manifests(repo_root: Path, root_doc: dict[str, TomlValue], members: list[Path]) -> list[Path]:
    manifests: list[Path] = []
    if "package" in root_doc:
        manifests.append(repo_root / "Cargo.toml")
    root_resolved = repo_root.resolve()
    for member in members:
        if member.resolve() != root_resolved:
            manifests.append(member / "Cargo.toml")
    return manifests


def _check_let_underscore(
    repo_root: Path,
    root_doc: dict[str, TomlValue],
    workspace: dict[str, TomlValue],
    members: list[Path],
) -> list[Finding]:
    if _has_kernal_api_dylint_library(root_doc) or _dylints_source_mentions(
        repo_root,
        ("ban_discarded_wait_result", "BAN_DISCARDED_WAIT_RESULT"),
    ):
        return []
    findings: list[Finding] = []
    lints = _table(workspace, "lints", "clippy") if workspace else _table(root_doc, "lints", "clippy")
    where = "[workspace.lints.clippy]" if workspace else "[lints.clippy]"
    level = _level(lints.get("let_underscore_must_use"))
    if level not in _ON_LEVELS:
        shown = "unset" if level is None else f"`{level}`"
        findings.append(
            Finding(
                rule=RUST037_RULE,
                path="Cargo.toml",
                status=Status.NEEDS_REVIEW,
                message=(
                    f"clippy::let_underscore_must_use is {shown} in `{where}`: "
                    "`let _ = barrier.wait_for(...)` silently discards wait timeouts and deadlocks"
                ),
                fix=_FIX_LET_UNDERSCORE,
            )
        )
    if not workspace:
        return findings
    for manifest in _member_manifests(repo_root, root_doc, members):
        finding = _check_member_let_underscore(repo_root, manifest)
        if finding is not None:
            findings.append(finding)
    return findings


def _check_barrier_guard(
    repo_root: Path,
    root_doc: dict[str, TomlValue],
    workspace: dict[str, TomlValue],
) -> list[Finding]:
    if _has_kernal_api_dylint_library(root_doc):
        return []
    if _dylints_source_mentions(
        repo_root,
        ("ban_production_barrier", "BAN_PRODUCTION_BARRIER", "tokio::sync::Barrier", "wait::Barrier"),
    ):
        return []
    lints = _table(workspace, "lints", "clippy") if workspace else _table(root_doc, "lints", "clippy")
    level = _level(lints.get("disallowed_types"))
    configured = _disallowed_type_paths(repo_root)
    missing = [p for p in REQUIRED_BARRIER_DISALLOWED_TYPES if p not in configured]
    if level in _ON_LEVELS and not missing:
        return []
    reasons: list[str] = []
    if level not in _ON_LEVELS:
        shown = "unset" if level is None else f"`{level}`"
        reasons.append(f"clippy::disallowed_types is {shown}")
    if missing:
        reasons.append("clippy.toml disallowed-types omits " + ", ".join(missing))
    return [
        Finding(
            rule=RUST037_RULE,
            path="Cargo.toml",
            status=Status.NEEDS_REVIEW,
            message=(
                "workspace has no production Barrier ban "
                f"({'; '.join(reasons)}, and no kernal-api/workspace barrier Dylint is configured)"
            ),
            fix=_FIX_BARRIER,
        )
    ]


def _check_rayon_guard(
    repo_root: Path,
    root_doc: dict[str, TomlValue],
    workspace: dict[str, TomlValue],
    members: list[Path],
) -> list[Finding]:
    if not _workspace_has_dep(repo_root, root_doc, members, frozenset({"rayon"})):
        return []
    if _has_kernal_api_dylint_library(root_doc):
        return []
    if _dylints_source_mentions(
        repo_root,
        ("ban_blocking_in_rayon", "BAN_BLOCKING_IN_RAYON", "rayon::ThreadPool::spawn"),
    ):
        return []
    lints = _table(workspace, "lints", "clippy") if workspace else _table(root_doc, "lints", "clippy")
    level = _level(lints.get("disallowed_methods"))
    configured = _disallowed_method_paths(repo_root)
    missing = [p for p in REQUIRED_RAYON_DISALLOWED_METHODS if p not in configured]
    if level in _ON_LEVELS and not missing:
        return []
    reasons: list[str] = []
    if level not in _ON_LEVELS:
        shown = "unset" if level is None else f"`{level}`"
        reasons.append(f"clippy::disallowed_methods is {shown}")
    if missing:
        reasons.append("clippy.toml disallowed-methods omits " + ", ".join(missing))
    return [
        Finding(
            rule=RUST037_RULE,
            path="Cargo.toml",
            status=Status.NEEDS_REVIEW,
            message=(
                "workspace depends on `rayon` without a spawn/blocking guard "
                f"({'; '.join(reasons)}, and no kernal-api/workspace Rayon Dylint is configured)"
            ),
            fix=_FIX_RAYON,
        )
    ]


def check_rust_037(repo_root: Path) -> list[Finding]:
    """RUST-037: anti-deadlock concurrency guards (report-only)."""

    manifest = repo_root / "Cargo.toml"
    if not manifest.is_file():
        return []
    root_doc = _load_toml(manifest)
    if root_doc is None:
        return []
    workspace = _table(root_doc, "workspace")
    members = _member_dirs(repo_root, workspace) if workspace else []
    findings = _check_let_underscore(repo_root, root_doc, workspace, members)
    findings.extend(_check_barrier_guard(repo_root, root_doc, workspace))
    findings.extend(_check_rayon_guard(repo_root, root_doc, workspace, members))
    return findings


@dataclass(frozen=True)
class FileLockRequirements:
    methods: list[str]
    crates: str


def _file_lock_required_methods(uses_fs2: bool, uses_fs4: bool) -> FileLockRequirements:
    required: list[str] = ["std::fs::File::lock"]
    crates: list[str] = []
    if uses_fs2:
        required.append("fs2::FileExt::lock_exclusive")
        crates.append("fs2")
    if uses_fs4:
        required.append("fs4::fs_std::FileExt::lock_exclusive")
        crates.append("fs4")
    return FileLockRequirements(required, ", ".join(crates))


def _file_lock_gap_reasons(
    repo_root: Path,
    lints: dict[str, TomlValue],
    required: list[str],
) -> list[str]:
    level = _level(lints.get("disallowed_methods"))
    configured = _disallowed_method_paths(repo_root)
    missing = [p for p in required if p not in configured]
    if level in _ON_LEVELS and not missing:
        return []
    reasons: list[str] = []
    if level not in _ON_LEVELS:
        shown = "unset" if level is None else f"`{level}`"
        reasons.append(f"clippy::disallowed_methods is {shown}")
    if missing:
        reasons.append("clippy.toml disallowed-methods omits " + ", ".join(missing))
    return reasons


def check_rust_038(repo_root: Path) -> list[Finding]:
    """RUST-038: ban blocking exclusive file locks on reader-shared lock files (report-only)."""

    manifest = repo_root / "Cargo.toml"
    if not manifest.is_file():
        return []
    root_doc = _load_toml(manifest)
    if root_doc is None:
        return []
    workspace = _table(root_doc, "workspace")
    members = _member_dirs(repo_root, workspace) if workspace else []
    uses_fs2 = _workspace_has_dep(repo_root, root_doc, members, frozenset({"fs2"}))
    uses_fs4 = _workspace_has_dep(repo_root, root_doc, members, frozenset({"fs4"}))
    if not uses_fs2 and not uses_fs4:
        return []
    if _has_kernal_api_dylint_library(root_doc) or _dylints_source_mentions(
        repo_root,
        ("ban_blocking_exclusive_file_lock", "BAN_BLOCKING_EXCLUSIVE_FILE_LOCK", "lock_exclusive"),
    ):
        return []
    requirements = _file_lock_required_methods(uses_fs2, uses_fs4)
    lints = _table(workspace, "lints", "clippy") if workspace else _table(root_doc, "lints", "clippy")
    reasons = _file_lock_gap_reasons(repo_root, lints, requirements.methods)
    if not reasons:
        return []
    return [
        Finding(
            rule=RUST038_RULE,
            path="Cargo.toml",
            status=Status.NEEDS_REVIEW,
            message=(
                f"workspace depends on `{requirements.crates}` without a blocking exclusive file-lock guard "
                f"({'; '.join(reasons)}, and no file-lock Dylint is configured): blocking exclusive "
                "flock/fcntl locks starve under concurrent shared readers and form multi-hour convoys"
            ),
            fix=_FIX_FILE_LOCK,
        )
    ]
