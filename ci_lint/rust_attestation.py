# pyright: strict
"""GATE-022 Rust attestation parity (`rust/all/unchanged` + `include_str!` lane-hash parity).

Checks that Rust lint lane `exclude` / `keep` rules in `local-gate.toml` (or
`ci.toml` `[local.gate.lanes.*]`) never silently exclude non-Rust files
(Python scripts, JSON contracts, fixtures, Markdown, configs) embedded into
Rust crates via `include_str!("...")` or `include_bytes!("...")` under
`crates/`. Also provides the typed `rust/all/unchanged` gate descriptor and
`rust_input()` / `rust_changed()` parity helpers mirroring
`ci_lint.python_attestation`.
"""

from __future__ import annotations

import os
import re
import tomllib
from dataclasses import dataclass
from enum import Enum
from pathlib import Path, PurePosixPath

from ci_lint.attestations import VERSION, Definition, GateDef, verify_commit
from ci_lint.finding import Finding, Status
from ci_lint.globs import glob_to_regex
from ci_lint.proc import run_captured
from ci_lint.repo_files import list_repo_files
from ci_lint.toml_cursor import TomlValue

RULE = "GATE-022"
POLICY = "docs/policy-rust.md#rust-lane-input-and-include_str-parity-gate-022"

RUST_LINT = GateDef("rust/all/lint", "rust")
RUST_UNCHANGED = GateDef("rust/all/unchanged", "rust")

_RUST_CONFIG_NAMES: frozenset[str] = frozenset(
    {
        "Cargo.toml",
        "Cargo.lock",
        "rust-toolchain.toml",
        "rust-toolchain",
        "clippy.toml",
        ".clippy.toml",
        "rustfmt.toml",
        ".rustfmt.toml",
        "dylint.toml",
        "deny.toml",
        "soldr.toml",
    }
)
_INCLUDE_MACRO_RE = re.compile(r'\b(?P<kind>include_str!|include_bytes!)\s*\(\s*"(?P<target>[^"\\]+)"\s*\)')
_LINE_COMMENT_RE = re.compile(r"//[^\n]*")
_BLOCK_COMMENT_RE = re.compile(r"/\*.*?\*/", re.DOTALL)


class IncludeKind(Enum):
    """Compile-time Rust file-embedding macro."""

    INCLUDE_STR = "include_str!"
    INCLUDE_BYTES = "include_bytes!"


@dataclass(frozen=True)
class EmbeddedInclude:
    """One resolved `include_str!` / `include_bytes!` site inside `crates/`."""

    source_file: str
    line: int
    kind: IncludeKind
    raw_target: str
    resolved_path: str


@dataclass(frozen=True)
class RustLaneConfig:
    """Eagerly parsed Rust lane `exclude` / `keep` config from `local-gate.toml` or `ci.toml`."""

    config_path: str
    lane_id: str
    exclude: tuple[str, ...]
    keep: tuple[str, ...]


def _strip_rust_comments_preserving_lines(source: str) -> str:
    """Replace Rust comments with spaces/newlines so line numbers and string literals stay intact."""

    def _mask_block(match: re.Match[str]) -> str:
        return "\n" * match.group(0).count("\n")

    no_blocks = _BLOCK_COMMENT_RE.sub(_mask_block, source)
    return _LINE_COMMENT_RE.sub("", no_blocks)


def _normalize_posix(path: str) -> str | None:
    norm = os.path.normpath(path).replace("\\", "/")
    if norm.startswith("..") or norm.startswith("/") or norm == ".":
        return None
    return norm


def extract_embedded_includes(source_file: str, source_text: str) -> tuple[EmbeddedInclude, ...]:
    """Extract literal `include_str!`/`include_bytes!` targets resolved relative to `source_file`."""

    cleaned = _strip_rust_comments_preserving_lines(source_text)
    parent = PurePosixPath(source_file).parent
    out: list[EmbeddedInclude] = []
    for match in _INCLUDE_MACRO_RE.finditer(cleaned):
        raw_target = match.group("target").strip()
        if not raw_target:
            continue
        joined = f"{parent.as_posix()}/{raw_target}" if parent.as_posix() != "." else raw_target
        resolved = _normalize_posix(joined)
        if resolved is None:
            continue
        lineno = cleaned.count("\n", 0, match.start()) + 1
        out.append(
            EmbeddedInclude(
                source_file=source_file,
                line=lineno,
                kind=IncludeKind(match.group("kind")),
                raw_target=raw_target,
                resolved_path=resolved,
            )
        )
    return tuple(out)


def scan_rust_embedded_includes(repo_root: Path, tracked_files: tuple[str, ...]) -> tuple[EmbeddedInclude, ...]:
    """Scan all tracked `crates/**/*.rs` files for compile-time embedded inputs."""

    out: list[EmbeddedInclude] = []
    for rel in tracked_files:
        if not (rel.startswith("crates/") and rel.endswith(".rs")):
            continue
        try:
            text = (repo_root / rel).read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        if "include_str!" not in text and "include_bytes!" not in text:
            continue
        out.extend(extract_embedded_includes(rel, text))
    return tuple(out)


def _string_tuple(value: TomlValue) -> tuple[str, ...]:
    if not isinstance(value, list):
        return ()
    return tuple(item.strip() for item in value if isinstance(item, str) and item.strip())


def _is_rust_lane(lane_id: str, lane: dict[str, TomlValue]) -> bool:
    low = lane_id.lower()
    if low == "rust" or low.startswith("rust-") or low.endswith("-rust"):
        return True
    tools = _string_tuple(lane.get("tools"))
    if any(t in ("cargo", "rustc", "rustfmt", "clippy") for t in tools):
        return True
    run = _string_tuple(lane.get("run"))
    return any("--lane" in run and "rust" in run for _ in (0,))


def _lanes_from_toml(doc: dict[str, TomlValue], config_path: str) -> tuple[RustLaneConfig, ...]:
    if config_path == "local-gate.toml":
        gate = doc.get("gate")
    else:
        local = doc.get("local")
        gate = local.get("gate") if isinstance(local, dict) else None
    if not isinstance(gate, dict):
        return ()
    lanes = gate.get("lanes")
    if not isinstance(lanes, dict):
        return ()
    configs: list[RustLaneConfig] = []
    for lane_id, raw_lane in lanes.items():
        if not isinstance(raw_lane, dict) or not _is_rust_lane(lane_id, raw_lane):
            continue
        exclude = _string_tuple(raw_lane.get("exclude"))
        if not exclude:
            continue
        configs.append(
            RustLaneConfig(
                config_path=config_path,
                lane_id=lane_id,
                exclude=exclude,
                keep=_string_tuple(raw_lane.get("keep")),
            )
        )
    return tuple(configs)


def load_rust_lane_configs(repo_root: Path) -> tuple[RustLaneConfig, ...]:
    """Eagerly parse Rust lane exclude/keep declarations from `local-gate.toml` and `ci.toml`."""

    out: list[RustLaneConfig] = []
    for rel in ("local-gate.toml", "ci.toml"):
        path = repo_root / rel
        if not path.is_file():
            continue
        try:
            doc = tomllib.loads(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError):
            continue
        out.extend(_lanes_from_toml(doc, rel))
    return tuple(out)


def evaluate_rust_include_str_parity(
    lanes: tuple[RustLaneConfig, ...],
    includes: tuple[EmbeddedInclude, ...],
    existing_files: frozenset[str],
) -> tuple[Finding, ...]:
    """Pure decision logic: flag any Rust lane `exclude` that drops a tracked
    file embedded via `include_str!` / `include_bytes!` without a matching `keep`."""

    findings: list[Finding] = []
    for lane in lanes:
        excl_res = tuple(glob_to_regex(pat) for pat in lane.exclude)
        keep_res = tuple(glob_to_regex(pat) for pat in lane.keep)
        excluded_hits: dict[str, EmbeddedInclude] = {}
        for inc in includes:
            if inc.resolved_path not in existing_files:
                continue
            if any(rx.match(inc.resolved_path) for rx in excl_res) and not any(
                rx.match(inc.resolved_path) for rx in keep_res
            ):
                excluded_hits.setdefault(inc.resolved_path, inc)
        if not excluded_hits:
            continue
        sample = sorted(excluded_hits.values(), key=lambda item: (item.resolved_path, item.source_file, item.line))
        shown = ", ".join(
            f"`{item.resolved_path}` (embedded by `{item.source_file}:{item.line}`)" for item in sample[:5]
        )
        if len(sample) > 5:
            shown += f", ... (+{len(sample) - 5} more)"
        findings.append(
            Finding(
                rule=RULE,
                path=lane.config_path,
                status=Status.NEEDS_REVIEW,
                message=(
                    f"Rust lane '{lane.lane_id}' excludes {len(sample)} file(s) embedded at compile time "
                    f"via `include_str!`/`include_bytes!`: {shown}; editing those files would falsely "
                    "reuse `rust/all/unchanged` or a stale Rust lane hash"
                ),
                fix=(
                    f"add the embedded path(s) to `[gate.lanes.{lane.lane_id}].keep` in `{lane.config_path}` "
                    f"(or narrow `exclude`) so Rust lane hashing and `rust/all/unchanged` track them ({POLICY})"
                ),
            )
        )
    return tuple(findings)


def check_rust_include_str_parity(repo_root: Path) -> list[Finding]:
    """GATE-022: audit `local-gate.toml` / `ci.toml` Rust lane excludes against `crates/` `include_str!`."""

    lanes = load_rust_lane_configs(repo_root)
    if not lanes:
        return []
    tracked = tuple(sorted(list_repo_files(repo_root)))
    includes = scan_rust_embedded_includes(repo_root, tracked)
    if not includes:
        return []
    return list(evaluate_rust_include_str_parity(lanes, includes, frozenset(tracked)))


def rust_input(path: str, embedded_paths: frozenset[str] = frozenset()) -> bool:
    """Return True when `path` is a Rust build/lint input or embedded `include_str!` dependency."""

    posix = PurePosixPath(path)
    if posix.suffix == ".rs" or posix.name in _RUST_CONFIG_NAMES:
        return True
    if posix.parts[:1] == (".cargo",):
        return True
    return posix.as_posix() in embedded_paths


def rust_changed(repo: Path, base: str, head: str) -> bool:
    """Return True when any Rust source, Cargo config, or `include_str!` input changed."""

    diff = run_captured(["git", "diff", "--name-only", "-z", "--no-renames", f"{base}...{head}", "--"], cwd=repo)
    if not diff.ok:
        raise ValueError(f"[{RULE}] cannot compare the PR head with its merge base: {diff.stderr.strip()}")
    tracked = tuple(sorted(list_repo_files(repo)))
    embedded = frozenset(inc.resolved_path for inc in scan_rust_embedded_includes(repo, tracked))
    return any(rust_input(path, embedded) for path in diff.stdout.split("\0") if path)


def require_rust_attestation(repo: Path, base: str, head: str) -> str | None:
    """Return an unattested notice if Rust (or `include_str!`) inputs changed without valid `rust/all/lint` proof;
    accepts `rust/all/unchanged` only when no Rust or embedded input changed."""

    if not rust_changed(repo, base, head):
        return None
    definition = Definition(VERSION, (RUST_LINT,), (), RULE)
    result = verify_commit(repo, head, definition, max_age_hours={})
    if RUST_LINT.path in set(result.valid) and not result.malformed:
        return None
    return (
        f"[{RULE}] Rust inputs (or `include_str!`-embedded files) changed without a valid "
        "`rust/all/lint` client attestation (`rust/all/unchanged` is invalid for Rust-input diffs)"
    )
