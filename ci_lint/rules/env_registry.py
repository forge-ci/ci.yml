"""GEN-035 (static, forge-ci/ci.yml#558): environment-variable keys must come
from a declared registry (cross-language; ratchet against merge base, then
enforce).

Policy (owner directive 2026-11-21, companion to forge-ci/soldr#4200):
a repository's own environment-variable keys are declared once, in a typed
registry (`[env] registry = "docs/env.json"`, `prefixes = ["SOLDR_", ...]`).
Code reads, writes, and compares them only through that registry's symbols.

Verdicts:
- An owned-prefix key in key position that is not in the registry -> `violation`.
- A Rust string literal in key position, outside the declared `rust-registry`
  module and tests, in a repo declaring `rust-registry` -> `violation`
  (cross-check for the Rust Dylint).
- A registry key with no code reference in the repo (dead or documented-only)
  -> `needs_review`.
- A `public` registry key missing from the repo's env docs -> `needs_review`.
- Escape for a single line: `# ci-lint: allow GEN-035 <reason>` (or `// ...`).

Rollout (`[env].mode`):
- `"ratchet"`: compare per-file violation counts against the git merge base
  (like soldr's `loc_ratchet.py`: no file may gain violations; new files start
  at 0; renames inherit their pre-rename baseline).
- `"enforce"` (default when `[env]` is present): every violation fails.
- `"off"`: rule disabled.
"""

from __future__ import annotations

import argparse
import ast
import json
import re
import sys
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

from ci_lint.cargo_messages import JsonValue
from ci_lint.finding import Finding, Status
from ci_lint.proc import run_captured
from ci_lint.py_lexer import strip_comments as strip_py_comments
from ci_lint.repo_files import list_repo_files, read_source_text
from ci_lint.rules.test_invocations import allowed
from ci_lint.run_cache import parse_module, walk
from ci_lint.rust_lexer import CharRange, cfg_test_ranges
from ci_lint.rust_lexer import strip_comments as strip_rust_comments
from ci_lint.schema import CiToml, EnvConfig, load_ci_toml

RULE = "GEN-035"
POLICY = "docs/policy-general.md#environment-variable-keys-come-from-a-declared-registry-gen-035"

_KEY_PAT = r"[A-Z][A-Z0-9_]{2,}"
_KEY_RE = re.compile(rf"^{_KEY_PAT}$")
_REGISTRY_NAME_RE = re.compile(r"^[A-Z][A-Z0-9_]+$")

_VALID_OWNERS: frozenset[str] = frozenset({"owned", "foreign"})
_VALID_VISIBILITIES: frozenset[str] = frozenset({"public", "internal"})

_RUST_EXTS: frozenset[str] = frozenset({".rs"})
_PY_EXTS: frozenset[str] = frozenset({".py", ".pyi"})
_JS_EXTS: frozenset[str] = frozenset({".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs"})
_SHELL_EXTS: frozenset[str] = frozenset({".sh", ".bash", ".zsh", ".ksh"})
_DOC_EXTS: frozenset[str] = frozenset({".md", ".rst", ".txt"})
_DEFAULT_ROOT_DOCS: frozenset[str] = frozenset({"README.md", "AGENTS.md", "CLAUDE.md"})
_RUST_TEST_DIRS: frozenset[str] = frozenset({"tests", "benches", "examples"})
_RUST_TEST_NAMES: frozenset[str] = frozenset({"test.rs", "tests.rs"})
_RUST_TEST_SUFFIXES: tuple[str, ...] = ("_test.rs", "_tests.rs")
_ENV_VAR_NAMES: frozenset[str] = frozenset({"env", "environ"})

_SHELL_SHEBANG_RE = re.compile(r"^#!\s*/\S*(?:sh|bash|zsh|ksh|dash)\b")


# ── Data records (PY-002: frozen dataclasses, no raw dicts/tuples) ───────────


@dataclass(frozen=True)
class EnvRegistryEntry:
    name: str
    kind: str = ""
    default: str | int | float | bool | None = None
    owner: str = "owned"
    visibility: str = "internal"
    help: str = ""
    symbol: str = ""


@dataclass(frozen=True)
class EnvRegistry:
    entries: tuple[EnvRegistryEntry, ...]
    by_name: dict[str, EnvRegistryEntry]


@dataclass(frozen=True)
class RegistryLoadResult:
    registry: EnvRegistry | None
    findings: tuple[Finding, ...]


@dataclass(frozen=True)
class KeyRef:
    key: str
    line: int
    start_line: int
    language: str
    kind: str  # "read", "write", "yaml", "shell", "os_str"
    in_test: bool = False


@dataclass(frozen=True)
class FileViolation:
    path: str
    line: int
    key: str
    reason_kind: str  # "unregistered" | "rust_raw_literal"
    finding: Finding


@dataclass(frozen=True)
class EnvScanResult:
    findings: tuple[Finding, ...]
    mode: str
    base_commit: str | None = None
    suppressed_by_ratchet: int = 0


# ── Registry loading ─────────────────────────────────────────────────────────


def _registry_error(path: str, message: str, fix: str) -> Finding:
    return Finding(rule=RULE, path=path, status=Status.VIOLATION, message=message, fix=fix)


def _extract_raw_entries(data: JsonValue, rel_path: str) -> list[JsonValue] | Finding:
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        for field in ("keys", "variables", "env"):
            val = data.get(field)
            if isinstance(val, list):
                return val
    return _registry_error(
        rel_path,
        f"env registry `{rel_path}` must be a JSON array of key objects (or an object with a `keys`/`variables` array)",
        f"regenerate `{rel_path}` with the repository's env-list command (e.g. `soldr env list --json`)",
    )


def _parse_entry(item: JsonValue, index: int, rel_path: str) -> EnvRegistryEntry | Finding:
    if not isinstance(item, dict):
        return _registry_error(
            rel_path,
            f"env registry entry [{index}] is not a JSON object",
            f"declare each entry in `{rel_path}` as {{name, type, default, owner, visibility}}",
        )
    name = item.get("name")
    if not isinstance(name, str) or not _REGISTRY_NAME_RE.match(name):
        return _registry_error(
            rel_path,
            f"env registry entry [{index}] has invalid or missing `name`: {name!r}",
            "set `name` to an uppercase environment-variable identifier such as `SOLDR_CACHE_DIR`",
        )
    owner = item.get("owner", "owned")
    if not isinstance(owner, str) or owner not in _VALID_OWNERS:
        return _registry_error(
            rel_path,
            f"env registry entry `{name}` has invalid `owner`: {owner!r} (expected `owned` or `foreign`)",
            'set `owner` to "owned" or "foreign"',
        )
    visibility = item.get("visibility", "internal")
    if not isinstance(visibility, str) or visibility not in _VALID_VISIBILITIES:
        return _registry_error(
            rel_path,
            f"env registry entry `{name}` has invalid `visibility`: {visibility!r} (expected `public` or `internal`)",
            'set `visibility` to "public" or "internal"',
        )
    kind_val = item.get("type", item.get("kind", ""))
    kind = kind_val if isinstance(kind_val, str) else ""
    help_val = item.get("help", item.get("description", ""))
    help_text = help_val if isinstance(help_val, str) else ""
    sym_val = item.get("symbol", "")
    symbol = sym_val if isinstance(sym_val, str) else ""
    raw_default = item.get("default")
    default = raw_default if isinstance(raw_default, (str, int, float, bool)) else None
    return EnvRegistryEntry(
        name=name,
        kind=kind,
        default=default,
        owner=owner,
        visibility=visibility,
        help=help_text,
        symbol=symbol,
    )


def parse_registry_text(text: str, rel_path: str) -> RegistryLoadResult:
    try:
        data: JsonValue = json.loads(text)
    except json.JSONDecodeError as exc:
        return RegistryLoadResult(
            None,
            (
                _registry_error(
                    rel_path,
                    f"env registry `{rel_path}` is not valid JSON: {exc}",
                    f"fix the JSON syntax in `{rel_path}`",
                ),
            ),
        )
    raw_entries = _extract_raw_entries(data, rel_path)
    if isinstance(raw_entries, Finding):
        return RegistryLoadResult(None, (raw_entries,))

    entries: list[EnvRegistryEntry] = []
    by_name: dict[str, EnvRegistryEntry] = {}
    findings: list[Finding] = []
    for idx, item in enumerate(raw_entries):
        parsed = _parse_entry(item, idx, rel_path)
        if isinstance(parsed, Finding):
            findings.append(parsed)
            continue
        if parsed.name in by_name:
            findings.append(
                _registry_error(
                    rel_path,
                    f"duplicate env key `{parsed.name}` in `{rel_path}`",
                    f"declare `{parsed.name}` once in `{rel_path}`",
                )
            )
            continue
        entries.append(parsed)
        by_name[parsed.name] = parsed
    return RegistryLoadResult(EnvRegistry(tuple(entries), by_name), tuple(findings))


def load_registry(repo_root: Path, rel_path: str) -> RegistryLoadResult:
    path = repo_root / rel_path
    if not path.is_file():
        return RegistryLoadResult(
            None,
            (
                _registry_error(
                    rel_path,
                    f"declared env registry `{rel_path}` does not exist",
                    f"generate `{rel_path}` (e.g. `soldr env list --json`) or update `[env].registry` in ci.toml",
                ),
            ),
        )
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        return RegistryLoadResult(
            None,
            (
                _registry_error(
                    rel_path, f"cannot read env registry `{rel_path}`: {exc}", f"ensure `{rel_path}` is valid UTF-8"
                ),
            ),
        )
    return parse_registry_text(text, rel_path)


# ── Path & allow helpers ─────────────────────────────────────────────────────


def _line_allowed(lines: list[str], line: int, start_line: int) -> bool:
    for ln in (line, start_line):
        if 1 <= ln <= len(lines) and allowed(lines[ln - 1], RULE):
            return True
    return False


def _is_rust_test_path(rel_path: str) -> bool:
    parts = rel_path.split("/")
    if any(part in _RUST_TEST_DIRS for part in parts[:-1]):
        return True
    name = parts[-1]
    return name in _RUST_TEST_NAMES or name.endswith(_RUST_TEST_SUFFIXES)


def _matches_path_prefix(rel_path: str, prefix: str) -> bool:
    norm = prefix.strip().rstrip("/")
    if not norm:
        return False
    if rel_path == norm or rel_path.startswith(f"{norm}/"):
        return True
    if not norm.endswith(".rs") and rel_path == f"{norm}.rs":
        return True
    return False


def _is_in_rust_registry(rel_path: str, rust_registry: tuple[str, ...]) -> bool:
    return any(_matches_path_prefix(rel_path, prefix) for prefix in rust_registry)


def _is_workflow_yaml(rel_path: str) -> bool:
    if rel_path.startswith(".github/workflows/") and rel_path.endswith((".yml", ".yaml")):
        return True
    if rel_path.startswith(".github/actions/") and rel_path.endswith(("/action.yml", "/action.yaml")):
        return True
    return False


def _classify_language(rel_path: str, text: str) -> str | None:
    if _is_workflow_yaml(rel_path):
        return "yaml"
    suffix = Path(rel_path).suffix.lower()
    if suffix in _RUST_EXTS:
        return "rust"
    if suffix in _PY_EXTS:
        return "python"
    if suffix in _JS_EXTS:
        return "js"
    if suffix in _SHELL_EXTS:
        return "shell"
    if not suffix:
        first_line = text.splitlines()[0] if text else ""
        if _SHELL_SHEBANG_RE.match(first_line):
            return "shell"
    return None


# ── Rust scanner ─────────────────────────────────────────────────────────────


_RUST_STR_LIT = rf'(?:"(?P<dq>{_KEY_PAT})"|r(?P<hashes>#*)"(?P<rq>{_KEY_PAT})"(?P=hashes))'
_RUST_ENV_CALL_RE = re.compile(
    rf"(?:(?:\bstd\s*::\s*)?\benv\s*::\s*(?:var|var_os|set_var|remove_var)|\b(?:var_os|set_var|remove_var))\s*\(\s*{_RUST_STR_LIT}"
)
_RUST_METHOD_ENV_RE = re.compile(rf"\.\s*(?:env|env_remove)\s*\(\s*{_RUST_STR_LIT}")
_RUST_OS_STR_RE = re.compile(rf"(?:\bffi\s*::\s*)?\bOsStr\s*::\s*new\s*\(\s*{_RUST_STR_LIT}")
_RUST_ENVS_START_RE = re.compile(r"\.\s*envs\s*\(")
_RUST_TUPLE_LIT_RE = re.compile(rf"\(\s*{_RUST_STR_LIT}\s*,")


def _line_of(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def _in_ranges(offset: int, ranges: tuple[CharRange, ...]) -> bool:
    return any(r.start <= offset < r.end for r in ranges)


def _match_key(match: re.Match[str]) -> str:
    return match.group("dq") or match.group("rq")


def _key_offset(match: re.Match[str]) -> int:
    return match.start("dq") if match.group("dq") is not None else match.start("rq")


def _balanced_paren_end(code: str, open_idx: int) -> int | None:
    depth = 0
    for idx in range(open_idx, len(code)):
        ch = code[idx]
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return idx
    return None


def _scan_rust_envs_calls(
    cleaned: str,
    raw_lines: list[str],
    test_file: bool,
    test_ranges: tuple[CharRange, ...],
    seen: set[int],
) -> list[KeyRef]:
    refs: list[KeyRef] = []
    for call in _RUST_ENVS_START_RE.finditer(cleaned):
        end = _balanced_paren_end(cleaned, call.end() - 1)
        if end is None:
            continue
        body_start = call.end()
        start_line = _line_of(cleaned, call.start())
        for item in _RUST_TUPLE_LIT_RE.finditer(cleaned, body_start, end):
            pos = _key_offset(item)
            if pos in seen:
                continue
            line = _line_of(cleaned, pos)
            if _line_allowed(raw_lines, line, start_line):
                continue
            seen.add(pos)
            in_test = test_file or _in_ranges(pos, test_ranges)
            refs.append(KeyRef(_match_key(item), line, start_line, "rust", "write", in_test))
    return refs


@dataclass(frozen=True)
class _RustPattern:
    pattern: re.Pattern[str]
    kind: str


_RUST_PATTERNS: tuple[_RustPattern, ...] = (
    _RustPattern(_RUST_ENV_CALL_RE, "read"),
    _RustPattern(_RUST_METHOD_ENV_RE, "write"),
    _RustPattern(_RUST_OS_STR_RE, "os_str"),
)


def scan_rust(text: str, rel_path: str) -> list[KeyRef]:
    cleaned = strip_rust_comments(text)
    raw_lines = text.splitlines()
    test_file = _is_rust_test_path(rel_path)
    test_ranges = () if test_file else cfg_test_ranges(text)
    seen: set[int] = set()
    refs: list[KeyRef] = []

    for spec in _RUST_PATTERNS:
        for match in spec.pattern.finditer(cleaned):
            pos = _key_offset(match)
            if pos in seen:
                continue
            line = _line_of(cleaned, pos)
            start_line = _line_of(cleaned, match.start())
            if _line_allowed(raw_lines, line, start_line):
                continue
            seen.add(pos)
            in_test = test_file or _in_ranges(pos, test_ranges)
            refs.append(KeyRef(_match_key(match), line, start_line, "rust", spec.kind, in_test))

    refs.extend(_scan_rust_envs_calls(cleaned, raw_lines, test_file, test_ranges, seen))
    refs.sort(key=lambda r: (r.line, r.key))
    return refs


# ── Python scanner ───────────────────────────────────────────────────────────


@dataclass(frozen=True)
class _PyEnvAliases:
    os_names: frozenset[str]
    environ_names: frozenset[str]
    env_funcs: frozenset[str]


_OS_ENV_FUNCS: frozenset[str] = frozenset({"getenv", "putenv", "unsetenv"})
_MAP_ENV_METHODS: frozenset[str] = frozenset({"get", "pop", "setdefault"})


def _collect_py_aliases(tree: ast.Module) -> _PyEnvAliases:
    os_names: set[str] = {"os"}
    environ_names: set[str] = set()
    env_funcs: set[str] = set()
    for node in walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == "os":
                    os_names.add(alias.asname or "os")
        elif isinstance(node, ast.ImportFrom) and node.module == "os":
            for alias in node.names:
                bound = alias.asname or alias.name
                if alias.name == "environ":
                    environ_names.add(bound)
                elif alias.name in _OS_ENV_FUNCS:
                    env_funcs.add(bound)
    return _PyEnvAliases(frozenset(os_names), frozenset(environ_names), frozenset(env_funcs))


def _is_env_mapping_expr(node: ast.expr, aliases: _PyEnvAliases) -> bool:
    if isinstance(node, ast.Attribute) and node.attr == "environ":
        return isinstance(node.value, ast.Name) and node.value.id in aliases.os_names
    if isinstance(node, ast.Name):
        if node.id in aliases.environ_names or node.id in _ENV_VAR_NAMES:
            return True
        return node.id.endswith("_env")
    return False


def _str_key(node: ast.expr) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str) and _KEY_RE.match(node.value):
        return node.value
    return None


def _first_arg_or_key_kw(call: ast.Call) -> ast.expr | None:
    if call.args:
        return call.args[0]
    for kw in call.keywords:
        if kw.arg == "key":
            return kw.value
    return None


def _extract_dict_keys(node: ast.expr, start_line: int, raw_lines: list[str], out: list[KeyRef]) -> None:
    if isinstance(node, ast.Dict):
        for k in node.keys:
            if k is None:
                continue
            key = _str_key(k)
            if key is not None and not _line_allowed(raw_lines, k.lineno, start_line):
                out.append(KeyRef(key, k.lineno, start_line, "python", "write"))
    elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "dict":
        for kw in node.keywords:
            if kw.arg and _KEY_RE.match(kw.arg) and not _line_allowed(raw_lines, kw.value.lineno, start_line):
                out.append(KeyRef(kw.arg, kw.value.lineno, start_line, "python", "write"))


def _scan_py_call(call: ast.Call, aliases: _PyEnvAliases, raw_lines: list[str], out: list[KeyRef]) -> None:
    func = call.func
    is_os_fn = (
        isinstance(func, ast.Attribute)
        and isinstance(func.value, ast.Name)
        and func.value.id in aliases.os_names
        and func.attr in _OS_ENV_FUNCS
    ) or (isinstance(func, ast.Name) and func.id in aliases.env_funcs)
    is_map_method = (
        isinstance(func, ast.Attribute) and func.attr in _MAP_ENV_METHODS and _is_env_mapping_expr(func.value, aliases)
    )
    if is_os_fn or is_map_method:
        arg = _first_arg_or_key_kw(call)
        key = _str_key(arg) if arg is not None else None
        if key is not None and arg is not None and not _line_allowed(raw_lines, arg.lineno, call.lineno):
            out.append(KeyRef(key, arg.lineno, call.lineno, "python", "read"))

    if isinstance(func, ast.Attribute) and func.attr == "update" and _is_env_mapping_expr(func.value, aliases):
        if call.args:
            _extract_dict_keys(call.args[0], call.lineno, raw_lines, out)
        for kw in call.keywords:
            if kw.arg and _KEY_RE.match(kw.arg) and not _line_allowed(raw_lines, kw.value.lineno, call.lineno):
                out.append(KeyRef(kw.arg, kw.value.lineno, call.lineno, "python", "write"))

    for kw in call.keywords:
        if kw.arg == "env":
            _extract_dict_keys(kw.value, call.lineno, raw_lines, out)


_PY_FALLBACK_RE = re.compile(
    rf"""(?:\bos\.environ\s*\[\s*|\bos\.environ\.(?:get|pop|setdefault)\s*\(\s*|\bos\.(?:getenv|putenv|unsetenv)\s*\(\s*)["'](?P<key>{_KEY_PAT})["']"""
)


def _scan_python_fallback(text: str, raw_lines: list[str]) -> list[KeyRef]:
    cleaned = strip_py_comments(text)
    refs: list[KeyRef] = []
    for match in _PY_FALLBACK_RE.finditer(cleaned):
        line = _line_of(cleaned, match.start("key"))
        start_line = _line_of(cleaned, match.start())
        if not _line_allowed(raw_lines, line, start_line):
            refs.append(KeyRef(match.group("key"), line, start_line, "python", "read"))
    return refs


def scan_python(text: str) -> list[KeyRef]:
    raw_lines = text.splitlines()
    try:
        tree = parse_module(text)
    except SyntaxError:
        return _scan_python_fallback(text, raw_lines)

    aliases = _collect_py_aliases(tree)
    refs: list[KeyRef] = []
    for node in walk(tree):
        if isinstance(node, ast.Subscript) and _is_env_mapping_expr(node.value, aliases):
            key = _str_key(node.slice)
            if key is not None and not _line_allowed(raw_lines, node.slice.lineno, node.lineno):
                refs.append(KeyRef(key, node.slice.lineno, node.lineno, "python", "read"))
        elif isinstance(node, ast.Call):
            _scan_py_call(node, aliases, raw_lines, refs)
        elif isinstance(node, ast.Compare) and len(node.ops) == 1 and isinstance(node.ops[0], (ast.In, ast.NotIn)):
            if _is_env_mapping_expr(node.comparators[0], aliases):
                key = _str_key(node.left)
                if key is not None and not _line_allowed(raw_lines, node.left.lineno, node.lineno):
                    refs.append(KeyRef(key, node.left.lineno, node.lineno, "python", "read"))
    refs.sort(key=lambda r: (r.line, r.key))
    return refs


# ── TS / JS scanner ──────────────────────────────────────────────────────────


def _copy_js_string(source: str, i: int, quote: str, out: list[str]) -> int:
    n = len(source)
    start = i
    i += 1
    while i < n and source[i] != quote:
        i += 2 if source[i] == "\\" and i + 1 < n else 1
    if i < n:
        i += 1
    out.append(source[start:i])
    return i


def _strip_js_comments(source: str) -> str:
    """Blank JS/TS `//` and `/* ... */` comments while preserving string/template
    literals and newlines."""

    out: list[str] = []
    i = 0
    n = len(source)
    while i < n:
        ch = source[i]
        pair = source[i : i + 2]
        if pair == "//":
            while i < n and source[i] != "\n":
                out.append(" ")
                i += 1
            continue
        if pair == "/*":
            out.append("  ")
            i += 2
            while i < n and source[i : i + 2] != "*/":
                out.append("\n" if source[i] == "\n" else " ")
                i += 1
            if i < n:
                out.append("  ")
                i += 2
            continue
        if ch in "\"'`":
            i = _copy_js_string(source, i, ch, out)
            continue
        out.append(ch)
        i += 1
    return "".join(out)


_JS_DOT_RE = re.compile(rf"\bprocess\.env\.(?P<key>{_KEY_PAT})\b")
_JS_BRACKET_RE = re.compile(
    rf"""\bprocess\.env\s*\[\s*(?:"(?P<dq>{_KEY_PAT})"|'(?P<sq>{_KEY_PAT})'|`(?P<tq>{_KEY_PAT})`\s*)\]"""
)
_JS_DESTRUCTURE_RE = re.compile(r"\{(?P<body>[^{}]*)\}\s*=\s*process\.env\b")
_JS_DESTRUCTURE_PROP_RE = re.compile(rf"(?:^|,)\s*(?P<key>{_KEY_PAT})(?=\s*(?:[:,=]|$))")


def _js_bracket_key(match: re.Match[str]) -> str:
    return match.group("dq") or match.group("sq") or match.group("tq")


def scan_js(text: str) -> list[KeyRef]:
    cleaned = _strip_js_comments(text)
    raw_lines = text.splitlines()
    refs: list[KeyRef] = []

    for match in _JS_DOT_RE.finditer(cleaned):
        line = _line_of(cleaned, match.start("key"))
        if not _line_allowed(raw_lines, line, line):
            refs.append(KeyRef(match.group("key"), line, line, "js", "read"))

    for match in _JS_BRACKET_RE.finditer(cleaned):
        line = _line_of(cleaned, match.start())
        if not _line_allowed(raw_lines, line, line):
            refs.append(KeyRef(_js_bracket_key(match), line, line, "js", "read"))

    for match in _JS_DESTRUCTURE_RE.finditer(cleaned):
        body = match.group("body")
        body_offset = match.start("body")
        for prop in _JS_DESTRUCTURE_PROP_RE.finditer(body):
            line = _line_of(cleaned, body_offset + prop.start("key"))
            if not _line_allowed(raw_lines, line, line):
                refs.append(KeyRef(prop.group("key"), line, line, "js", "read"))

    refs.sort(key=lambda r: (r.line, r.key))
    return refs


# ── Shell scanner ────────────────────────────────────────────────────────────


def _strip_shell_comments_and_sq(line: str) -> str:
    """For one shell line, blank `#` comments (outside quotes) and the body of
    single-quoted strings (where `$VAR` does not expand)."""

    out: list[str] = []
    in_dq = False
    i = 0
    n = len(line)
    while i < n:
        ch = line[i]
        if ch == "\\" and i + 1 < n:
            out.append(line[i : i + 2])
            i += 2
            continue
        if ch == '"' and not in_dq:
            in_dq = True
            out.append(ch)
            i += 1
            continue
        if ch == '"' and in_dq:
            in_dq = False
            out.append(ch)
            i += 1
            continue
        if ch == "'" and not in_dq:
            out.append("'")
            i += 1
            while i < n and line[i] != "'":
                out.append(" ")
                i += 1
            if i < n:
                out.append("'")
                i += 1
            continue
        if ch == "#" and not in_dq and (i == 0 or line[i - 1].isspace()):
            break
        out.append(ch)
        i += 1
    return "".join(out)


_SH_BRACE_VAR_RE = re.compile(rf"\$\{{\s*[#!]*?(?P<key>{_KEY_PAT})(?:[^}}]*)\}}")
_SH_BARE_VAR_RE = re.compile(rf"(?<!\\)\$(?P<key>{_KEY_PAT})\b")
_SH_EXPORT_RE = re.compile(r"(?:^|[;&|(]\s*)export\s+(?P<rest>[^;&|\n]+)")
_SH_UNSET_RE = re.compile(r"(?:^|[;&|(]\s*)unset\s+(?P<rest>[^;&|\n]+)")
_SH_ASSIGN_RE = re.compile(rf"(?:^|[;&|(]|\s)(?P<key>{_KEY_PAT})=(?!=)")
_SH_TOKEN_KEY_RE = re.compile(rf"^(?P<key>{_KEY_PAT})(?:=|$)")
_PWSH_ENV_RE = re.compile(rf"\$env:(?P<key>{_KEY_PAT})\b", re.IGNORECASE)


def _shell_export_and_unset_keys(cleaned: str) -> list[str]:
    out: list[str] = []
    for match in _SH_EXPORT_RE.finditer(cleaned):
        for tok in match.group("rest").split():
            m = _SH_TOKEN_KEY_RE.match(tok)
            if m:
                out.append(m.group("key"))
    for match in _SH_UNSET_RE.finditer(cleaned):
        for tok in match.group("rest").split():
            if not tok.startswith("-") and _KEY_RE.match(tok):
                out.append(tok)
    return out


def _extract_shell_keys(cleaned: str) -> list[str]:
    raw_keys: list[str] = [
        match.group("key")
        for pattern in (_SH_BRACE_VAR_RE, _SH_BARE_VAR_RE, _SH_ASSIGN_RE)
        for match in pattern.finditer(cleaned)
    ]
    raw_keys.extend(_shell_export_and_unset_keys(cleaned))
    return list(dict.fromkeys(raw_keys))


def _scan_shell_line(raw: str, line_no: int, *, pwsh: bool = False) -> list[KeyRef]:
    if allowed(raw, RULE):
        return []
    if pwsh:
        cleaned_pwsh = re.sub(r"(^|\s)#.*$", "", raw)
        return [
            KeyRef(m.group("key"), line_no, line_no, "shell", "shell")
            for m in _PWSH_ENV_RE.finditer(cleaned_pwsh)
            if _KEY_RE.match(m.group("key"))
        ]
    cleaned = _strip_shell_comments_and_sq(raw)
    return [KeyRef(k, line_no, line_no, "shell", "shell") for k in _extract_shell_keys(cleaned)]


def scan_shell(text: str, *, line_offset: int = 0, pwsh: bool = False) -> list[KeyRef]:
    refs: list[KeyRef] = []
    for idx, raw in enumerate(text.splitlines(), start=1 + line_offset):
        refs.extend(_scan_shell_line(raw, idx, pwsh=pwsh))
    return refs


# ── Workflow YAML scanner ────────────────────────────────────────────────────


_YAML_ENV_BLOCK_RE = re.compile(r"^(?P<lead>\s*(?:-\s+)?)env\s*:\s*(?:#.*)?$")
_YAML_ENV_INLINE_RE = re.compile(r"^\s*(?:-\s+)?env\s*:\s*\{(?P<body>[^}]*)\}")
_YAML_INLINE_KEY_RE = re.compile(rf"(?:^|,)\s*['\"]?(?P<key>{_KEY_PAT})['\"]?\s*:")
_YAML_MAP_KEY_RE = re.compile(rf"^(?P<indent>\s*)['\"]?(?P<key>{_KEY_PAT})['\"]?\s*:")
_YAML_EXPR_RE = re.compile(r"\$\{\{(?P<body>.*?)\}\}")
_YAML_EXPR_ENV_RE = re.compile(rf"\benv\.(?P<key>{_KEY_PAT})\b")
_YAML_RUN_BLOCK_RE = re.compile(r"^(?P<lead>\s*(?:-\s+)?)run\s*:\s*(?P<rest>.*)$")
_YAML_SHELL_RE = re.compile(r"^(?P<lead>\s*(?:-\s+)?)shell\s*:\s*(?P<val>[^#\n]+)")


def _indent(line: str) -> int:
    return len(line) - len(line.lstrip(" "))


def _strip_yaml_comment(line: str) -> str:
    return re.sub(r"(^|\s)#.*$", "", line)


def _scan_yaml_env_block(lines: list[str], start_idx: int, base_indent: int) -> list[KeyRef]:
    refs: list[KeyRef] = []
    key_indent: int | None = None
    for idx in range(start_idx + 1, len(lines)):
        raw = lines[idx]
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        ind = _indent(raw)
        if ind <= base_indent:
            break
        if key_indent is None:
            key_indent = ind
        if ind != key_indent:
            continue
        if allowed(raw, RULE):
            continue
        match = _YAML_MAP_KEY_RE.match(raw)
        if match is not None:
            refs.append(KeyRef(match.group("key"), idx + 1, idx + 1, "yaml", "yaml"))
    return refs


def _shell_value(raw: str) -> str | None:
    match = _YAML_SHELL_RE.match(raw)
    return match.group("val").strip().strip("\"'").lower() if match else None


def _step_shell_name(lines: list[str], run_idx: int, key_indent: int) -> str:
    for idx in range(run_idx - 1, -1, -1):
        raw = lines[idx]
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        ind = _indent(raw)
        if ind < key_indent:
            if stripped.startswith("- ") and ind == key_indent - 2:
                return _shell_value(raw) or ""
            break
        if ind == key_indent and (val := _shell_value(raw)):
            return val
    for idx in range(run_idx + 1, len(lines)):
        raw = lines[idx]
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        ind = _indent(raw)
        if ind < key_indent:
            break
        if ind == key_indent and (val := _shell_value(raw)):
            return val
    return ""


def _scan_yaml_run_step(lines: list[str], idx: int, match: re.Match[str]) -> list[KeyRef]:
    key_indent = len(match.group("lead"))
    shell_name = _step_shell_name(lines, idx, key_indent)
    if shell_name.startswith("python"):
        return []
    pwsh = shell_name in {"pwsh", "powershell"}
    rest = match.group("rest").strip()
    if not rest or rest[0] in "|>":
        refs: list[KeyRef] = []
        for sub_idx in range(idx + 1, len(lines)):
            raw = lines[sub_idx]
            if not raw.strip():
                continue
            if _indent(raw) <= key_indent:
                break
            refs.extend(_scan_shell_line(raw, sub_idx + 1, pwsh=pwsh))
        return refs
    if allowed(lines[idx], RULE):
        return []
    return _scan_shell_line(rest, idx + 1, pwsh=pwsh)


def scan_yaml(text: str) -> list[KeyRef]:
    lines = text.splitlines()
    refs: list[KeyRef] = []
    for idx, raw in enumerate(lines):
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        line_no = idx + 1

        if not allowed(raw, RULE):
            code_part = _strip_yaml_comment(raw)
            for expr in _YAML_EXPR_RE.finditer(code_part):
                for env_m in _YAML_EXPR_ENV_RE.finditer(expr.group("body")):
                    refs.append(KeyRef(env_m.group("key"), line_no, line_no, "yaml", "yaml"))

            inline_m = _YAML_ENV_INLINE_RE.match(code_part)
            if inline_m is not None:
                for key_m in _YAML_INLINE_KEY_RE.finditer(inline_m.group("body")):
                    refs.append(KeyRef(key_m.group("key"), line_no, line_no, "yaml", "yaml"))

        block_m = _YAML_ENV_BLOCK_RE.match(raw)
        if block_m is not None:
            refs.extend(_scan_yaml_env_block(lines, idx, len(block_m.group("lead"))))
            continue

        run_m = _YAML_RUN_BLOCK_RE.match(raw)
        if run_m is not None:
            refs.extend(_scan_yaml_run_step(lines, idx, run_m))

    refs.sort(key=lambda r: (r.line, r.key))
    return refs


# ── Single-file evaluation ───────────────────────────────────────────────────


def scan_file_keys(text: str, rel_path: str) -> list[KeyRef]:
    lang = _classify_language(rel_path, text)
    if lang == "rust":
        return scan_rust(text, rel_path)
    if lang == "python":
        return scan_python(text)
    if lang == "js":
        return scan_js(text)
    if lang == "yaml":
        return scan_yaml(text)
    if lang == "shell":
        return scan_shell(text)
    return []


def _has_owned_prefix(key: str, prefixes: tuple[str, ...]) -> bool:
    return any(key.startswith(prefix) for prefix in prefixes)


def evaluate_file_violations(
    text: str,
    rel_path: str,
    env_cfg: EnvConfig,
    registry: EnvRegistry,
) -> list[FileViolation]:
    refs = scan_file_keys(text, rel_path)
    if not refs:
        return []
    in_rust_reg = _is_in_rust_registry(rel_path, env_cfg.rust_registry)
    has_rust_reg = bool(env_cfg.rust_registry)
    out: list[FileViolation] = []

    for ref in refs:
        owned = _has_owned_prefix(ref.key, env_cfg.prefixes)
        registered = ref.key in registry.by_name
        if ref.kind == "os_str" and not owned and not registered:
            continue

        if owned and not registered:
            finding = Finding(
                rule=RULE,
                path=rel_path,
                line=ref.line,
                status=Status.VIOLATION,
                message=f"env key `{ref.key}` has an owned prefix but is not declared in `{env_cfg.registry}`",
                fix=f"declare `{ref.key}` in `{env_cfg.registry}` (or use an existing registered key; "
                f"{POLICY}; a single-line escape takes `# ci-lint: allow {RULE} <reason>`)",
            )
            out.append(FileViolation(rel_path, ref.line, ref.key, "unregistered", finding))
            continue

        if ref.language == "rust" and has_rust_reg and not in_rust_reg and not ref.in_test:
            finding = Finding(
                rule=RULE,
                path=rel_path,
                line=ref.line,
                status=Status.VIOLATION,
                message=f"raw Rust env-key string literal `{ref.key}` outside the declared Rust registry "
                f"({', '.join(env_cfg.rust_registry)})",
                fix=f"replace `{ref.key}` with its typed registry symbol ({POLICY}; "
                f"a single-line escape takes `// ci-lint: allow {RULE} <reason>`)",
            )
            out.append(FileViolation(rel_path, ref.line, ref.key, "rust_raw_literal", finding))
    return out


# ── Dead-key & docs cross-checks (needs_review) ──────────────────────────────


def _strip_code_comments(lang: str, text: str) -> str:
    if lang == "rust":
        return strip_rust_comments(text)
    if lang == "python":
        return strip_py_comments(text)
    if lang == "js":
        return _strip_js_comments(text)
    if lang == "shell":
        return "\n".join(_strip_shell_comments_and_sq(line) for line in text.splitlines())
    if lang == "yaml":
        return "\n".join(_strip_yaml_comment(line) for line in text.splitlines())
    return text


def _pascal_case(name: str) -> str:
    return "".join(part.capitalize() for part in name.lower().split("_") if part)


def _references(candidates: set[str], corpus: str, *, qualified: bool = False) -> set[str]:
    """Index only registry words. Match Python's Unicode word boundaries exactly.

    Symbols such as config.key span multiple tokens and retain their literal
    search. Rust variants require a preceding :: even when also bare words.
    """
    if not candidates or not corpus:
        return set()
    pattern = r"::(\w+)" if qualified else r"(\w+)"
    found = candidates.intersection(match[1] for match in re.finditer(pattern, corpus))
    prefix = "::" if qualified else r"\b"
    for symbol in candidates - found:
        if not re.fullmatch(r"\w+", symbol) and re.search(rf"{prefix}{re.escape(symbol)}\b", corpus):
            found.add(symbol)
    return found


def _rust_variants(name: str, prefixes: tuple[str, ...]) -> set[str]:
    variants = {_pascal_case(name)}
    for prefix in prefixes:
        if name.startswith(prefix) and len(name) > len(prefix):
            variants.add(_pascal_case(name[len(prefix) :]))
    return variants - {""}


def _referenced_keys(registry: EnvRegistry, env_cfg: EnvConfig, code: str, rust: str) -> set[str]:
    names = {entry.name for entry in registry.entries}
    symbols = {entry.symbol for entry in registry.entries if entry.symbol}
    words = _references(names | symbols, code)
    found = {entry.name for entry in registry.entries if entry.name in words or entry.symbol in words}
    if env_cfg.rust_registry and rust:
        variants = {name: _rust_variants(name, env_cfg.prefixes) for name in names - found}
        qualified = _references({item for group in variants.values() for item in group}, rust, qualified=True)
        snake = _references({name.lower() for name in variants}, rust)
        found.update(name for name, forms in variants.items() if name.lower() in snake or forms & qualified)
    return found


def _select_doc_files(repo_files: list[str], env_cfg: EnvConfig) -> list[str]:
    reg_norm = env_cfg.registry.strip().lstrip("./")
    if env_cfg.docs:
        selected: list[str] = []
        for rel in repo_files:
            if rel == reg_norm:
                continue
            for spec in env_cfg.docs:
                norm = spec.strip().rstrip("/").lstrip("./")
                if rel == norm or (rel.startswith(f"{norm}/") and Path(rel).suffix.lower() in _DOC_EXTS):
                    selected.append(rel)
                    break
        return selected
    return [
        rel
        for rel in repo_files
        if rel != reg_norm
        and (rel in _DEFAULT_ROOT_DOCS or (rel.startswith("docs/") and Path(rel).suffix.lower() in _DOC_EXTS))
    ]


def _check_dead_and_docs(
    repo_root: Path,
    repo_files: list[str],
    env_cfg: EnvConfig,
    registry: EnvRegistry,
    code_chunks: list[str],
    rust_chunks: list[str],
) -> list[Finding]:
    findings: list[Finding] = []
    referenced = _referenced_keys(registry, env_cfg, "\n".join(code_chunks), "\n".join(rust_chunks))

    doc_files = _select_doc_files(repo_files, env_cfg)
    doc_parts: list[str] = []
    for rel in doc_files:
        text = read_source_text(repo_root / rel)
        if text is not None:
            doc_parts.append(text)
    documented = _references({entry.name for entry in registry.entries}, "\n".join(doc_parts))
    docs_label = ", ".join(env_cfg.docs) if env_cfg.docs else "docs/ or README.md/AGENTS.md/CLAUDE.md"

    for entry in registry.entries:
        if entry.name not in referenced:
            findings.append(
                Finding(
                    rule=RULE,
                    path=env_cfg.registry,
                    status=Status.NEEDS_REVIEW,
                    message=f"env key `{entry.name}` is declared in `{env_cfg.registry}` but has no code "
                    "reference in the repository (dead or documented-only)",
                    fix=f"wire `{entry.name}` into code or remove it from `{env_cfg.registry}` and docs ({POLICY})",
                )
            )
        if entry.visibility == "public" and entry.name not in documented:
            findings.append(
                Finding(
                    rule=RULE,
                    path=env_cfg.registry,
                    status=Status.NEEDS_REVIEW,
                    message=f"public env key `{entry.name}` is missing from the repository's env docs ({docs_label})",
                    fix=f"document `{entry.name}` in {docs_label} or mark its visibility `internal` in "
                    f"`{env_cfg.registry}` ({POLICY})",
                )
            )
    return findings


# ── Git ratchet helpers (PY-003: run_captured only) ──────────────────────────


def _resolve_base_commit(repo_root: Path, base_ref: str, base_sha: str | None) -> str | None:
    if base_sha:
        proc = run_captured(["git", "rev-parse", "--verify", f"{base_sha}^{{commit}}"], cwd=repo_root, timeout=15)
        return proc.stdout.strip() if proc.ok else None
    proc = run_captured(["git", "merge-base", base_ref, "HEAD"], cwd=repo_root, timeout=15)
    return proc.stdout.strip() if proc.ok and proc.stdout.strip() else None


@dataclass(frozen=True)
class _RenameEntry:
    new_path: str
    old_path: str


def _git_renames(repo_root: Path, base_commit: str) -> tuple[_RenameEntry, ...]:
    """Return rename entries for files renamed since `base_commit`."""

    proc = run_captured(
        ["git", "diff", "--name-status", "-M", "--diff-filter=R", base_commit], cwd=repo_root, timeout=30
    )
    if not proc.ok:
        return ()
    renames: list[_RenameEntry] = []
    for line in proc.stdout.splitlines():
        fields = line.rstrip("\n").split("\t")
        if len(fields) >= 3 and fields[0].startswith("R"):
            renames.append(_RenameEntry(new_path=fields[2], old_path=fields[1]))
    return tuple(renames)


def _git_show_text(repo_root: Path, ref: str, rel_path: str) -> str | None:
    proc = run_captured(["git", "show", f"{ref}:{rel_path}"], cwd=repo_root, timeout=15)
    return proc.stdout if proc.ok else None


def _select_ratchet_excess(
    current: list[FileViolation],
    baseline: list[FileViolation],
) -> list[Finding]:
    base_counts: Counter[str] = Counter(f"{v.reason_kind}:{v.key}" for v in baseline)
    picked: list[FileViolation] = []
    leftover: list[FileViolation] = []
    for v in current:
        token = f"{v.reason_kind}:{v.key}"
        if base_counts[token] > 0:
            base_counts[token] -= 1
            leftover.append(v)
        else:
            picked.append(v)

    needed = len(current) - len(baseline)
    if len(picked) < needed:
        picked.extend(leftover[: needed - len(picked)])

    suffix = f" (ratchet: file grew {len(baseline)} -> {len(current)} violation(s))"
    return [
        Finding(
            rule=v.finding.rule,
            path=v.finding.path,
            line=v.finding.line,
            status=Status.VIOLATION,
            message=v.finding.message + suffix,
            fix=v.finding.fix,
        )
        for v in picked
    ]


@dataclass(frozen=True)
class _RatchetOutcome:
    findings: tuple[Finding, ...]
    base_commit: str | None
    suppressed: int


def _apply_ratchet(
    repo_root: Path,
    env_cfg: EnvConfig,
    current_registry: EnvRegistry,
    violations: tuple[FileViolation, ...],
    *,
    base_ref: str,
    base_sha: str | None,
) -> _RatchetOutcome:
    base_commit = _resolve_base_commit(repo_root, base_ref, base_sha)
    if base_commit is None:
        target = base_sha or base_ref
        return _RatchetOutcome(
            findings=(
                Finding(
                    rule=RULE,
                    path=env_cfg.registry,
                    status=Status.NEEDS_REVIEW,
                    message=f"GEN-035 ratchet could not resolve base commit `{target}` (shallow clone or not a git work tree)",
                    fix=f'fetch `{base_ref}` or pass `--base-sha <sha>`, or switch `[env].mode = "enforce"` ({POLICY})',
                ),
            ),
            base_commit=None,
            suppressed=0,
        )

    base_reg_text = _git_show_text(repo_root, base_commit, env_cfg.registry)
    base_registry = current_registry
    if base_reg_text is not None:
        loaded = parse_registry_text(base_reg_text, env_cfg.registry)
        if loaded.registry is not None:
            base_registry = loaded.registry

    by_path: dict[str, list[FileViolation]] = {}
    for item in violations:
        by_path.setdefault(item.path, []).append(item)

    renames: dict[str, str] = {r.new_path: r.old_path for r in _git_renames(repo_root, base_commit)}
    findings: list[Finding] = []
    suppressed = 0
    for rel_path in sorted(by_path):
        cur_list = by_path[rel_path]
        baseline_path = renames.get(rel_path, rel_path)
        old_text = _git_show_text(repo_root, base_commit, baseline_path)
        base_list = (
            evaluate_file_violations(old_text, baseline_path, env_cfg, base_registry) if old_text is not None else []
        )
        if len(cur_list) <= len(base_list):
            suppressed += len(cur_list)
            continue
        findings.extend(_select_ratchet_excess(cur_list, base_list))
    return _RatchetOutcome(tuple(findings), base_commit, suppressed)


# ── Public entry point ───────────────────────────────────────────────────────


@dataclass(frozen=True)
class _RepoScan:
    violations: tuple[FileViolation, ...]
    code_chunks: tuple[str, ...]
    rust_chunks: tuple[str, ...]


def _scan_repo_code(
    repo_root: Path,
    repo_files: list[str],
    env_cfg: EnvConfig,
    registry: EnvRegistry,
) -> _RepoScan:
    reg_norm = env_cfg.registry.strip().lstrip("./")
    violations: list[FileViolation] = []
    code_chunks: list[str] = []
    rust_chunks: list[str] = []

    for rel_path in repo_files:
        if rel_path == reg_norm:
            continue
        text = read_source_text(repo_root / rel_path)
        if text is None:
            continue
        lang = _classify_language(rel_path, text)
        if lang is None:
            continue
        violations.extend(evaluate_file_violations(text, rel_path, env_cfg, registry))
        in_rust_reg = lang == "rust" and _is_in_rust_registry(rel_path, env_cfg.rust_registry)
        if not in_rust_reg:
            stripped = _strip_code_comments(lang, text)
            code_chunks.append(stripped)
            if lang == "rust":
                rust_chunks.append(stripped)
    return _RepoScan(violations=tuple(violations), code_chunks=tuple(code_chunks), rust_chunks=tuple(rust_chunks))


def scan_env_registry(
    env_cfg: EnvConfig,
    repo_root: Path,
    *,
    base_ref: str | None = None,
    base_sha: str | None = None,
    mode_override: str | None = None,
) -> EnvScanResult:
    """Run GEN-035 against `repo_root` using `env_cfg`."""

    mode = mode_override or env_cfg.mode
    if mode == "off":
        return EnvScanResult(findings=(), mode=mode)

    loaded = load_registry(repo_root, env_cfg.registry)
    reg_findings = list(loaded.findings)
    registry = loaded.registry
    if registry is None:
        return EnvScanResult(findings=tuple(reg_findings), mode=mode)

    repo_files = list_repo_files(repo_root)
    scanned = _scan_repo_code(repo_root, repo_files, env_cfg, registry)
    review_findings = _check_dead_and_docs(
        repo_root, repo_files, env_cfg, registry, list(scanned.code_chunks), list(scanned.rust_chunks)
    )

    if mode == "ratchet":
        outcome = _apply_ratchet(
            repo_root,
            env_cfg,
            registry,
            scanned.violations,
            base_ref=base_ref or env_cfg.base_ref,
            base_sha=base_sha,
        )
        return EnvScanResult(
            findings=tuple([*reg_findings, *outcome.findings, *review_findings]),
            mode=mode,
            base_commit=outcome.base_commit,
            suppressed_by_ratchet=outcome.suppressed,
        )

    enforce_findings = [v.finding for v in sorted(scanned.violations, key=lambda v: (v.path, v.line, v.key))]
    return EnvScanResult(findings=tuple([*reg_findings, *enforce_findings, *review_findings]), mode=mode)


def check_gen_035(
    ci: CiToml,
    repo_root: Path,
    *,
    base_ref: str | None = None,
    base_sha: str | None = None,
) -> list[Finding]:
    """Static precheck entry point for GEN-035."""

    if ci.env is None:
        return []
    return list(scan_env_registry(ci.env, repo_root, base_ref=base_ref, base_sha=base_sha).findings)


# ── CLI subcommand (`ci-lint env-registry`) ──────────────────────────────────


def _render_json(result: EnvScanResult) -> str:
    payload: dict[str, JsonValue] = {
        "rule": RULE,
        "mode": result.mode,
        "base_commit": result.base_commit,
        "suppressed_by_ratchet": result.suppressed_by_ratchet,
        "findings": [
            {
                "rule": f.rule,
                "status": f.status.value,
                "path": f.path,
                "line": f.line,
                "message": f.message,
                "fix": f.fix,
            }
            for f in result.findings
        ],
    }
    return json.dumps(payload, indent=2)


def _cmd_env_registry(args: argparse.Namespace) -> int:
    repo = Path(args.repo).resolve()
    loaded = load_ci_toml(repo)
    if loaded.ci is None or loaded.ci.env is None:
        print("ci-lint env-registry: no [env] table declared in ci.toml", file=sys.stderr)
        return 0
    result = scan_env_registry(
        loaded.ci.env,
        repo,
        base_ref=args.base_ref,
        base_sha=args.base_sha,
        mode_override=args.mode,
    )
    if args.json:
        print(_render_json(result))
    else:
        for f in result.findings:
            print(f.render())
        n_viol = sum(1 for f in result.findings if f.status == Status.VIOLATION)
        n_rev = sum(1 for f in result.findings if f.status == Status.NEEDS_REVIEW)
        print(
            f"ci-lint env-registry ({result.mode}): {n_viol} violation(s), {n_rev} needs_review"
            + (f", {result.suppressed_by_ratchet} legacy site(s) ratcheted" if result.suppressed_by_ratchet else "")
        )
    return 1 if any(f.status == Status.VIOLATION for f in result.findings) else 0


def register(sub: argparse._SubParsersAction) -> None:  # type: ignore[type-arg]
    parser = sub.add_parser(
        "env-registry",
        help="GEN-035: check env keys against the declared [env] registry (ratchet or enforce)",
    )
    parser.add_argument("--repo", default=".", help="repository root (default: .)")
    parser.add_argument("--base-ref", default=None, help="git ref for ratchet merge-base (overrides [env].base-ref)")
    parser.add_argument("--base-sha", default=None, help="explicit base commit SHA for shallow CI checkouts")
    parser.add_argument("--mode", choices=("ratchet", "enforce", "off"), default=None, help="override [env].mode")
    parser.add_argument("--json", action="store_true", help="emit JSON output")
    parser.set_defaults(func=_cmd_env_registry)
