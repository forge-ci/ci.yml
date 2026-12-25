"""Warn-only fleet Rust build-configuration rules (forge-ci/soldr#5300,
docs/policy-rust.md#RUST-035).

- RUST-041: the root `Cargo.toml` carries the canonical `[profile.dev*]` block.
- RUST-042: `RUSTFLAGS` only in allowlisted contexts.
- RUST-043: no doctests in CI.

Every finding is `needs_review`: reported, never failing a run. A same-line
`# ci-lint: allow <RULE> <reason>` excuses one line.
"""

from __future__ import annotations

import ast
import re
import tomllib
from dataclasses import dataclass
from pathlib import Path

from ci_lint.finding import Finding, Status
from ci_lint.repo_files import read_source_text
from ci_lint.rules.command_scan import (
    SPLAT,
    Command,
    Reported,
    Scan,
    SourceFile,
    SourceLine,
    cargo_subcommand,
    node_source,
    parse_python,
    resolve_program,
    scan_repo,
    shell_lines,
)
from ci_lint.rules.rust_async_guards import _load_toml, _member_dirs, _table
from ci_lint.rules.test_invocations import allowed
from ci_lint.toml_cursor import TomlValue

PROFILE_RULE = "RUST-041"
RUSTFLAGS_RULE = "RUST-042"
DOCTEST_RULE = "RUST-043"
POLICY = "docs/policy-rust.md#RUST-035"

CANONICAL_DEV_TOML = """
[profile.dev]
opt-level = 0
debug = "line-tables-only"
debug-assertions = true
overflow-checks = true

[profile.dev.build-override]
opt-level = 3
debug = false

[profile.dev.package."*"]
opt-level = 0
debug = false
codegen-units = 256

[profile.dev.package.blake3]
opt-level = 3
[profile.dev.package.constant_time_eq]
opt-level = 3
[profile.dev.package.arrayvec]
opt-level = 3
[profile.dev.package.sha2]
opt-level = 3
[profile.dev.package.cpufeatures]
opt-level = 3
"""


@dataclass(frozen=True)
class Setting:
    """One leaf of a profile: its dotted key below the profile and its value."""

    key: str
    value: str  # `repr`, so `0`, `false` and `"0"` stay distinct


def _settings(table: dict[str, TomlValue], prefix: str = "") -> tuple[Setting, ...]:
    out: list[Setting] = []
    for name, value in table.items():
        key = f'{prefix}"{name}"' if name == "*" else f"{prefix}{name}"
        if isinstance(value, dict):
            out.extend(_settings(value, f"{key}."))
        else:
            out.append(Setting(key, repr(value)))
    return tuple(out)


CANONICAL_DEV: tuple[Setting, ...] = _settings(_table(tomllib.loads(CANONICAL_DEV_TOML), "profile", "dev"))


def _warn(rule: str, path: str, message: str, fix: str, line: int | None = None) -> Finding:
    return Finding(
        rule=rule, path=path, line=line, status=Status.NEEDS_REVIEW, message=f"warn-only: {message}", fix=fix
    )


def _root_manifest(repo_root: Path) -> dict[str, TomlValue] | None:
    doc = _load_toml(repo_root / "Cargo.toml")
    if doc is None or not ("workspace" in doc or "package" in doc):
        return None
    return doc


def _lookup(settings: tuple[Setting, ...], key: str) -> str | None:
    return next((s.value for s in settings if s.key == key), None)


def check_rust_041(repo_root: Path) -> list[Finding]:
    doc = _root_manifest(repo_root)
    if doc is None:
        return []
    fix = f"copy the canonical [profile.dev*] block from {POLICY} and drop any other dev/test profile setting"
    dev = _settings(_table(doc, "profile", "dev"))
    messages: list[str] = []
    for want in CANONICAL_DEV:
        have = _lookup(dev, want.key)
        if have != want.value:
            shown = "unset" if have is None else have
            messages.append(f"[profile.dev] {want.key} must be {want.value}, found {shown}")
    extra = [s.key for s in dev if _lookup(CANONICAL_DEV, s.key) is None]
    messages.extend(f"[profile.dev] {key} is not part of the canonical block" for key in extra)
    for name, table in _table(doc, "profile").items():
        if not name.startswith("test") or not isinstance(table, dict):
            continue
        for setting in _settings(table):
            if setting.key != "inherits" and _lookup(CANONICAL_DEV, setting.key) != setting.value:
                messages.append(f"[profile.{name}] {setting.key} = {setting.value} differs from the dev profile")
    return [_warn(PROFILE_RULE, "Cargo.toml", message, fix) for message in messages]


# --- RUST-042 ----------------------------------------------------------------

_FLAG_VARS = ("RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS")
_FLAG_NAMES = r"(?:CARGO_ENCODED_RUSTFLAGS|RUSTFLAGS)"
_TEXT_ASSIGN_RE = re.compile(
    rf"(?:(?<![A-Za-z0-9_]){_FLAG_NAMES}\+?=(?!=))"
    rf"|(?:(?:^\s*(?:-\s+)?|[{{,]\s*){_FLAG_NAMES}\s*:(?:\s|$))"
    rf"|(?:\$env:{_FLAG_NAMES}\s*\+?=(?!=))"
)
_ALLOWED_VALUE_RE = re.compile(r"-Z\s*sanitizer|sanitizer=|instrument-coverage|crt-static|build-id")
_ALLOWED_CONTEXT_RE = re.compile(
    r"(?<![a-z])(release|publish|dist|wheels?|coverage|llvm-cov|sanitizers?|asan|tsan|msan|lsan|miri|fuzz)(?![a-z])",
    re.IGNORECASE,
)
_JOB_RE = re.compile(r"^  ([A-Za-z0-9_-]+):\s*(?:#.*)?$")
_RUSTFLAGS_FIX = (
    "drop the RUSTFLAGS override (it forks the compile cache and replaces .cargo/config.toml rustflags); "
    "allowed contexts are sanitizers, coverage, shipped release builds, musl crt-static and build-id; "
    f"otherwise add a same-line `# ci-lint: allow {RUSTFLAGS_RULE} <reason>`"
)


@dataclass(frozen=True)
class FlagSite:
    path: str
    line: int
    raw: str  # the assignment with its continuation lines
    context: str  # file stem plus workflow job id


def _with_value_lines(lines: list[str], index: int) -> str:
    """Line `index` plus the more-indented lines of a multi-line value."""

    indent = len(lines[index]) - len(lines[index].lstrip())
    block = [lines[index]]
    if lines[index].rstrip().endswith((":", "|", ">", "|-", ">-", "|+", ">+")):
        for line in lines[index + 1 :]:
            if line.strip() and len(line) - len(line.lstrip()) <= indent:
                break
            block.append(line)
    return "\n".join(block)


def _yaml_flag_sites(source: SourceFile) -> list[FlagSite]:
    lines = source.text.splitlines()
    stem = Path(source.path).stem
    job = ""
    in_jobs = False
    out: list[FlagSite] = []
    for index, line in enumerate(lines):
        if line and not line[0].isspace() and not line.startswith("#"):
            in_jobs = line.startswith("jobs:")
            job = ""
        match = _JOB_RE.match(line) if in_jobs else None
        if match is not None:
            job = match.group(1)
        if _assigns(line):
            out.append(FlagSite(source.path, index + 1, _with_value_lines(lines, index), f"{stem} {job}"))
    return out


def _assigns(line: str) -> bool:
    if line.lstrip().startswith("#"):
        return False
    code = re.split(r"\s#", line, maxsplit=1)[0]
    return _TEXT_ASSIGN_RE.search(code) is not None


def _is_flag_constant(node: ast.expr | None) -> bool:
    return isinstance(node, ast.Constant) and node.value in _FLAG_VARS


def _python_sets_flags(node: ast.AST) -> bool:
    if isinstance(node, ast.Subscript):
        return isinstance(node.ctx, ast.Store) and _is_flag_constant(node.slice)
    if isinstance(node, ast.Dict):
        return any(_is_flag_constant(key) for key in node.keys)
    if isinstance(node, ast.keyword):
        return node.arg in _FLAG_VARS
    if isinstance(node, ast.Call):
        func = node.func
        return isinstance(func, ast.Attribute) and func.attr == "setdefault" and _is_flag_constant(*node.args[:1])
    if isinstance(node, (ast.List, ast.Tuple)):
        prefixes = tuple(f"{name}=" for name in _FLAG_VARS)
        return any(
            isinstance(e, ast.Constant) and isinstance(e.value, str) and e.value.startswith(prefixes) for e in node.elts
        )
    return False


def _python_flag_sites(source: SourceFile) -> list[FlagSite]:
    tree = parse_python(source.text)
    if tree is None:
        return []
    lines = source.text.splitlines()
    found: list[SourceLine] = [node_source(lines, n) for n in ast.walk(tree) if _python_sets_flags(n)]
    stem = Path(source.path).stem
    return [FlagSite(source.path, item.line, item.text, stem) for item in found]


def _flag_sites(source: SourceFile) -> list[FlagSite]:
    if source.kind == "yaml":
        return _yaml_flag_sites(source)
    if source.kind == "python":
        return _python_flag_sites(source)
    if source.kind != "shell":
        return []
    stem = Path(source.path).stem
    return [FlagSite(source.path, x.line, x.text, stem) for x in shell_lines(source.text) if _assigns(x.text)]


def check_rust_042(repo_root: Path, scan: Scan | None = None) -> list[Finding]:
    findings: list[Finding] = []
    for source in (scan or scan_repo(repo_root)).sources:
        for site in _flag_sites(source):
            if allowed(site.raw, RUSTFLAGS_RULE):
                continue
            if _ALLOWED_VALUE_RE.search(site.raw) or _ALLOWED_CONTEXT_RE.search(site.context):
                continue
            message = "RUSTFLAGS is set outside an allowlisted context"
            findings.append(_warn(RUSTFLAGS_RULE, site.path, message, _RUSTFLAGS_FIX, site.line))
    return findings


# --- RUST-043 ----------------------------------------------------------------

# Any explicit target selector stops `cargo test` from running doctests.
_SELECTORS: frozenset[str] = frozenset(
    {
        "--lib",
        "--bins",
        "--bin",
        "--tests",
        "--test",
        "--examples",
        "--example",
        "--benches",
        "--bench",
        "--all-targets",
    }
)
_DOC_FIX = (
    "drop `--doc` / select targets (`--lib --bins --tests`) or use nextest; port `compile_fail` doctests to "
    f"ordinary tests first ({POLICY}); a deliberate exception takes `# ci-lint: allow {DOCTEST_RULE} <reason>`"
)


def _doctest_message(command: Command) -> str | None:
    program = resolve_program(command.tokens)
    if program.via_soldr and program.name == "test":
        return "`soldr test --doc` runs doctests" if "--doc" in _before_dashes(program.args) else None
    if program.name != "cargo":
        return None
    sub = cargo_subcommand(program.args)
    if sub.name != "test":
        return None
    args = _before_dashes(sub.args)
    if "--doc" in args:
        return "`cargo test --doc` runs doctests"
    selected = any(a.split("=", 1)[0] in _SELECTORS for a in args)
    if selected or SPLAT in args or "--no-run" in args or "--help" in args:
        return None
    return "`cargo test` without a target selector also runs doctests"


def _before_dashes(args: tuple[str, ...]) -> tuple[str, ...]:
    return args[: args.index("--")] if "--" in args else args


def _lib_manifests(repo_root: Path) -> list[Path]:
    doc = _root_manifest(repo_root)
    if doc is None:
        return []
    members = [d / "Cargo.toml" for d in _member_dirs(repo_root, _table(doc, "workspace"))]
    root = repo_root / "Cargo.toml"
    vendored = {"vendor", "_vender", "third_party", "fixtures"}
    return [root] + [m for m in members if m != root and not vendored.intersection(m.relative_to(repo_root).parts)]


def _lib_findings(repo_root: Path) -> list[Finding]:
    findings: list[Finding] = []
    for manifest in _lib_manifests(repo_root):
        doc = _load_toml(manifest)
        lib = None if doc is None else doc.get("lib")
        if not isinstance(lib, dict) or lib.get("doctest") is False:
            continue
        text = read_source_text(manifest) or ""
        header = next((line for line in text.splitlines() if line.lstrip().startswith("[lib]")), "")
        if allowed(header, DOCTEST_RULE):
            continue
        rel = manifest.relative_to(repo_root).as_posix()
        findings.append(_warn(DOCTEST_RULE, rel, "[lib] does not set `doctest = false`", _DOC_FIX))
    return findings


def check_rust_043(repo_root: Path, scan: Scan | None = None) -> list[Finding]:
    findings = _lib_findings(repo_root)
    seen: set[Reported] = set()
    for command in (scan or scan_repo(repo_root)).commands:
        message = _doctest_message(command)
        if message is None or allowed(command.raw, DOCTEST_RULE) or Reported(command.path, command.line) in seen:
            continue
        seen.add(Reported(command.path, command.line))
        findings.append(_warn(DOCTEST_RULE, command.path, message, _DOC_FIX, command.line))
    return findings


def check_fleet_build_config(repo_root: Path, scan: Scan) -> list[Finding]:
    return [
        *check_rust_041(repo_root),
        *check_rust_042(repo_root, scan),
        *check_rust_043(repo_root, scan),
    ]
