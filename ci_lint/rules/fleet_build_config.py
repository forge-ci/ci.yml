"""Warn-only fleet Rust build-configuration rules (forge-ci/soldr#5300,
docs/policy-rust.md#RUST-035).

- RUST-041: the root `Cargo.toml` carries the canonical `[profile.dev*]` block.
- RUST-042: `RUSTFLAGS` only in allowlisted contexts, and every rustflags source
  starts with `--cfg tokio_unstable` (forge-ci/soldr#5346).
- RUST-043: no doctests in CI.

Every finding is `needs_review`: reported, never failing a run. A same-line
`# ci-lint: allow <RULE> <reason>` excuses one line; a RUST-042 opt-out is
listed in the report.
"""

from __future__ import annotations

import ast
import re
import shlex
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
from ci_lint.run_cache import per_run, walk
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

_FLAG_NAMES = r"(?:CARGO_TARGET_[A-Za-z0-9_]+_RUSTFLAGS|CARGO_ENCODED_RUSTFLAGS|CARGO_BUILD_RUSTFLAGS|RUSTFLAGS)"
_FLAG_NAME_RE = re.compile(_FLAG_NAMES)
_FLAG_PREFIX_RE = re.compile(rf"{_FLAG_NAMES}=")
_TEXT_ASSIGN_RE = re.compile(
    rf"(?:(?<![A-Za-z0-9_]){_FLAG_NAMES}\+?=(?!=))"
    rf"|(?:(?:^\s*(?:-\s+)?|[{{,]\s*){_FLAG_NAMES}\s*:(?:\s|$))"
    rf"|(?:\$env:{_FLAG_NAMES}\s*\+?=(?!=))",
    re.MULTILINE,
)
_PYTHON_ASSIGN_RE = re.compile(rf"{_FLAG_NAMES}[\"'\]\s]*(?:\+?=|:|,)")
_ALLOWED_VALUE_RE = re.compile(r"-Z\s*sanitizer|sanitizer=|instrument-coverage|crt-static|build-id")
_ALLOWED_CONTEXT_RE = re.compile(
    r"(?<![a-z])(release|publish|dist|wheels?|coverage|llvm-cov|sanitizers?|asan|tsan|msan|lsan|miri|fuzz)(?![a-z])",
    re.IGNORECASE,
)
_JOB_RE = re.compile(r"^  ([A-Za-z0-9_-]+):\s*(?:#.*)?$")
_ALLOW_REASON_RE = re.compile(rf"ci-lint:\s*allow\s+{RUSTFLAGS_RULE}\s+(\S.*)")

# Every rustflags source replaces the others (cargo takes the first of
# CARGO_ENCODED_RUSTFLAGS, RUSTFLAGS, `[target.*]`, `[build]`), so each one a
# repository sets has to carry the fleet flag itself (forge-ci/soldr#5346).
REQUIRED_FLAGS: tuple[str, ...] = ("--cfg", "tokio_unstable")
CARGO_CONFIG = ".cargo/config.toml"
_REQUIRED_TEXT = shlex.join(REQUIRED_FLAGS)
_REQUIRED_TOML = ", ".join(f'"{flag}"' for flag in REQUIRED_FLAGS)
# The separator is a space in RUSTFLAGS and 0x1f, however it is spelled, in
# CARGO_ENCODED_RUSTFLAGS. `--cfg=tokio_unstable` is a different cache key.
_LEADS_RE = re.compile(r"--cfg(?:\s+|\x1f|\\x1[fF]|\\u001[fF]|\\037)tokio_unstable(?![A-Za-z0-9_])")
_BLOCK_SCALAR_RE = re.compile(r"\s*[|>][+-]?\d*[ \t]*(?:#[^\n]*)?\n")
_TOML_HEADER_RE = re.compile(r"^\s*\[\s*([^\[\]]+?)\s*\]")
_TOML_RUSTFLAGS_RE = re.compile(r"^\s*rustflags\s*=")
_OPT_OUT = f"a deliberate exception takes a same-line `# ci-lint: allow {RUSTFLAGS_RULE} <reason>`"
_RUSTFLAGS_FIX = (
    "drop the RUSTFLAGS override (it forks the compile cache and replaces .cargo/config.toml rustflags); "
    "allowed contexts are sanitizers, coverage, shipped release builds, musl crt-static and build-id, and "
    f"a value kept there starts with `{_REQUIRED_TEXT}`; {_OPT_OUT}"
)
_CONFIG_FIX = (
    f"make {_REQUIRED_TOML} the first two elements of this rustflags list in {CARGO_CONFIG} ({POLICY}); {_OPT_OUT}"
)


@dataclass(frozen=True)
class FlagSite:
    path: str
    line: int
    raw: str  # the assignment with its continuation lines
    context: str  # file stem plus workflow job id
    kind: str  # the SourceFile kind: "yaml", "python" or "shell"


@dataclass(frozen=True)
class OptOut:
    """One `# ci-lint: allow RUST-042 <reason>`: no finding, listed in the report."""

    rule: str
    path: str
    line: int | None
    reason: str

    def location(self) -> str:
        return self.path if self.line is None else f"{self.path}:{self.line}"

    def render(self) -> str:
        return f"[{self.rule}] OPT-OUT {self.location()}\n    why:   {self.reason}"


@dataclass(frozen=True)
class FlagReport:
    findings: tuple[Finding, ...]
    opt_outs: tuple[OptOut, ...]


@dataclass(frozen=True)
class ConfigList:
    """One `rustflags` key of `.cargo/config.toml`, or the `[build]` one it lacks."""

    table: str  # "build" or "target.<name>"
    flags: tuple[str, ...] | None  # None: the key is not set
    line: int | None
    raw: str  # the table header line plus the lines of the key


def _opt_out(raw: str, path: str, line: int | None) -> OptOut | None:
    match = _ALLOW_REASON_RE.search(raw)
    if match is None:
        return None
    return OptOut(RUSTFLAGS_RULE, path, line, match.group(1).strip())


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
            raw = _with_value_lines(lines, index)
            out.append(FlagSite(source.path, index + 1, raw, f"{stem} {job}", source.kind))
    return out


def _assigns(line: str) -> bool:
    if line.lstrip().startswith("#"):
        return False
    code = re.split(r"\s#", line, maxsplit=1)[0]
    return _TEXT_ASSIGN_RE.search(code) is not None


def _is_flag_name(name: str | None) -> bool:
    return name is not None and _FLAG_NAME_RE.fullmatch(name) is not None


def _is_flag_constant(node: ast.expr | None = None) -> bool:
    return isinstance(node, ast.Constant) and isinstance(node.value, str) and _is_flag_name(node.value)


def _python_sets_flags(node: ast.AST) -> bool:
    if isinstance(node, ast.Subscript):
        return isinstance(node.ctx, ast.Store) and _is_flag_constant(node.slice)
    if isinstance(node, ast.Dict):
        return any(_is_flag_constant(key) for key in node.keys)
    if isinstance(node, ast.keyword):
        return _is_flag_name(node.arg)
    if isinstance(node, ast.Call):
        func = node.func
        return isinstance(func, ast.Attribute) and func.attr == "setdefault" and _is_flag_constant(*node.args[:1])
    if isinstance(node, (ast.List, ast.Tuple)):
        return any(
            isinstance(e, ast.Constant) and isinstance(e.value, str) and _FLAG_PREFIX_RE.match(e.value) is not None
            for e in node.elts
        )
    return False


def _python_flag_sites(source: SourceFile) -> list[FlagSite]:
    tree = parse_python(source.text)
    if tree is None:
        return []
    lines = source.text.splitlines()
    found: list[SourceLine] = [node_source(lines, n) for n in walk(tree) if _python_sets_flags(n)]
    stem = Path(source.path).stem
    return [FlagSite(source.path, item.line, item.text, stem, source.kind) for item in found]


def _flag_sites(source: SourceFile) -> list[FlagSite]:
    if source.kind == "yaml":
        return _yaml_flag_sites(source)
    if source.kind == "python":
        return _python_flag_sites(source)
    if source.kind != "shell":
        return []
    stem = Path(source.path).stem
    return [
        FlagSite(source.path, x.line, x.text, stem, source.kind) for x in shell_lines(source.text) if _assigns(x.text)
    ]


def _drops_required(site: FlagSite) -> bool:
    """True when the site's value is a readable literal that does not start
    with the required flags. An append (`+=`) and a value that starts with a
    variable or an expression keep whatever they extend, so they are not judged."""

    pattern = _PYTHON_ASSIGN_RE if site.kind == "python" else _TEXT_ASSIGN_RE
    match = pattern.search(site.raw)
    if match is None or "+=" in match.group(0):
        return False
    rest = _BLOCK_SCALAR_RE.sub("", site.raw[match.end() :], count=1).lstrip()
    if site.kind == "python":
        quoted = re.match(r"[rRbBfFuU]{0,2}[\"']+", rest)
        if quoted is None and not rest.startswith("-"):
            return False
        if quoted is not None:
            rest = rest[quoted.end() :]
            closing = rest.find(quoted.group(0)[-1])
            if closing != -1 and rest[closing + 1 :].lstrip().startswith("."):
                return False  # a method call on the literal, e.g. `"\x1f".join(flags)`
    else:
        rest = re.sub(r"^\$(?=')", "", rest).lstrip("\\\"'")
    if rest.startswith(("$", "%", "{")):
        return False
    return _LEADS_RE.match(rest) is None


def _site_report(site: FlagSite) -> FlagReport:
    opt_out = _opt_out(site.raw, site.path, site.line)
    if opt_out is not None:
        return FlagReport((), (opt_out,))
    name_match = _FLAG_NAME_RE.search(site.raw)
    name = name_match.group(0) if name_match is not None else "RUSTFLAGS"
    problems: list[str] = []
    if not (_ALLOWED_VALUE_RE.search(site.raw) or _ALLOWED_CONTEXT_RE.search(site.context)):
        problems.append(f"{name} is set outside an allowlisted context")
    if _drops_required(site):
        problems.append(
            f"this {name} value replaces the configured rustflags and does not start with `{_REQUIRED_TEXT}`"
        )
    if not problems:
        return FlagReport((), ())
    return FlagReport((_warn(RUSTFLAGS_RULE, site.path, "; ".join(problems), _RUSTFLAGS_FIX, site.line),), ())


def _toml_flags(value: TomlValue | None) -> tuple[str, ...] | None:
    if isinstance(value, str):
        return tuple(value.split())
    if isinstance(value, list):
        return tuple(str(item) for item in value)
    return None


def _toml_table_name(header: str) -> str:
    """`[ target . 'cfg(unix)' ]` -> `target.cfg(unix)`, as tomllib keys it."""

    return re.sub(r"\s*\.\s*", ".", re.sub(r"[\"']", "", header.strip()))


def _key_lines(lines: list[str], index: int) -> str:
    """The `rustflags = ...` line plus the rest of a multi-line array."""

    block = [lines[index]]
    depth = lines[index].count("[") - lines[index].count("]")
    for line in lines[index + 1 :]:
        if depth <= 0:
            break
        block.append(line)
        depth += line.count("[") - line.count("]")
    return "\n".join(block)


def _config_lists(repo_root: Path) -> tuple[ConfigList, ...]:
    """`[build] rustflags` (set or not) and every `[target.*] rustflags` set."""

    path = repo_root / CARGO_CONFIG
    doc = _load_toml(path) or {}
    lines = (read_source_text(path) or "").splitlines()
    headers: dict[str, int] = {}
    keys: dict[str, int] = {}
    table = ""
    for index, line in enumerate(lines):
        header = _TOML_HEADER_RE.match(line)
        if header is not None:
            table = _toml_table_name(header.group(1))
            headers.setdefault(table, index)
        elif _TOML_RUSTFLAGS_RE.match(line):
            keys.setdefault(table, index)
    wanted: list[ConfigList] = [ConfigList("build", _toml_flags(_table(doc, "build").get("rustflags")), None, "")]
    for name, target in _table(doc, "target").items():
        flags = _toml_flags(target.get("rustflags")) if isinstance(target, dict) else None
        if flags is not None:
            wanted.append(ConfigList(_toml_table_name(f"target.{name}"), flags, None, ""))
    out: list[ConfigList] = []
    for item in wanted:
        raw = [lines[headers[item.table]]] if item.table in headers else []
        if item.table in keys:
            raw.append(_key_lines(lines, keys[item.table]))
        index = keys.get(item.table, headers.get(item.table))
        out.append(ConfigList(item.table, item.flags, None if index is None else index + 1, "\n".join(raw)))
    return tuple(out)


def _config_report(repo_root: Path) -> FlagReport:
    if _root_manifest(repo_root) is None:
        return FlagReport((), ())
    findings: list[Finding] = []
    opt_outs: list[OptOut] = []
    for item in _config_lists(repo_root):
        opt_out = _opt_out(item.raw, CARGO_CONFIG, item.line)
        if opt_out is not None:
            opt_outs.append(opt_out)
        elif item.flags is None or item.flags[: len(REQUIRED_FLAGS)] != REQUIRED_FLAGS:
            shown = "it is not set" if item.flags is None else f"found [{', '.join(repr(f) for f in item.flags[:2])}]"
            message = f"[{item.table}] rustflags must start with {_REQUIRED_TOML}; {shown}"
            findings.append(_warn(RUSTFLAGS_RULE, CARGO_CONFIG, message, _CONFIG_FIX, item.line))
    return FlagReport(tuple(findings), tuple(opt_outs))


@per_run
def evaluate_rust_042(repo_root: Path, scan: Scan | None = None) -> FlagReport:
    reports = [_config_report(repo_root)]
    for source in (scan or scan_repo(repo_root)).sources:
        reports.extend(_site_report(site) for site in _flag_sites(source))
    return FlagReport(
        tuple(f for report in reports for f in report.findings),
        tuple(o for report in reports for o in report.opt_outs),
    )


def check_rust_042(repo_root: Path, scan: Scan | None = None) -> list[Finding]:
    return list(evaluate_rust_042(repo_root, scan).findings)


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
