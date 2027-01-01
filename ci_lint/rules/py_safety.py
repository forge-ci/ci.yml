# pyright: strict
"""PY-004 (subprocess timeout) and PY-005 (regex slice-in-loop O(N^2)) AST rules.

Fast, stdlib-only AST checks (`<0.2s` across a fleet repository) promoted from
`forge-ci/soldr` (forge-ci/soldr#5468):

- **PY-004 (`subprocess-timeout`, shadow `needs_review` default):** flags
  `subprocess.run(...)` calls in production and CI scripts that omit
  `timeout=` (and do not forward `**kwargs`), preventing indefinite runner or
  agent hangs on wedged child processes. Shadow `needs_review` default in
  `precheck` (and ratchet-capable via `ci-lint py lint --rules PY-004`) so
  existing repositories adopt cleanly without day-1 breakage.
- **PY-005 (`regex-slice-in-loop`, merge-base ratchet):** flags
  `re.match(..., s[i:])`, `re.search(..., s[i:])`, `re.fullmatch(..., s[i:])`,
  or `<pattern>.match(s[i:])` / `<pattern>.search(s[i:])` /
  `<pattern>.fullmatch(s[i:])` inside `for` / `async for` / `while` loops (or
  comprehensions), which allocates an `O(N)` string slice per iteration and
  causes `O(N^2)` CPU burn (exact bug in `soldr`'s `mask_comments_and_strings`
  that burned 63.5 s CPU). Fix: use `compiled_pattern.match(s, i)` (passing
  the `pos` offset argument in `O(1)`).

Same-line `# ci-lint: allow PY-004 <reason>` or `# ci-lint: allow PY-005
<reason>` on the call line excuses a deliberate exception.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Mapping
from dataclasses import dataclass
from enum import Enum
from pathlib import Path, PurePosixPath

from ci_lint.finding import Finding, Status
from ci_lint.repo_files import list_repo_files
from ci_lint.rules.new_since_base import Base, Hit, mark_new
from ci_lint.rules.test_invocations import allowed
from ci_lint.run_cache import parse_module, walk

RULE_TIMEOUT = "PY-004"
RULE_REGEX_SLICE = "PY-005"
POLICY_TIMEOUT = "docs/policy-general.md#subprocess-timeout-guard-py-004"
POLICY_REGEX_SLICE = "docs/policy-general.md#regex-slice-in-loop-ban-py-005"

_SUBPROCESS_MODULES: frozenset[str] = frozenset({"subprocess", "sp"})
_RE_FUNCS: frozenset[str] = frozenset({"match", "search", "fullmatch"})
_SKIP_DIR_PARTS: frozenset[str] = frozenset({"vendor", "_vender", "node_modules", "fixtures", "third_party"})
_TEST_DIR_PARTS: frozenset[str] = frozenset({"tests", "test", "__tests__"})
_LOOP_NODES = (ast.For, ast.AsyncFor, ast.While, ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)
_PY004_PREFILTER_RE = re.compile(r"\b(?:subprocess|sp)\.run\s*\(|\bfrom\s+subprocess\s+import\b[^\n]*\brun\b")
_PY005_PREFILTER_RE = re.compile(r"\b(?:match|search|fullmatch)\s*\([^)]{0,200}\[[^\]\n]*:")


class PySafetyKind(Enum):
    """Classification of Python AST safety findings."""

    SUBPROCESS_MISSING_TIMEOUT = "subprocess-missing-timeout"
    REGEX_SLICE_IN_LOOP = "regex-slice-in-loop"


class LoopKind(Enum):
    """Enclosing iteration construct for a PY-005 regex-slice site."""

    FOR = "for"
    ASYNC_FOR = "async-for"
    WHILE = "while"
    COMPREHENSION = "comprehension"


@dataclass(frozen=True)
class SubprocessTimeoutSite:
    """One `subprocess.run(...)` call missing `timeout=`."""

    path: str
    line: int
    call: str
    is_test_file: bool
    allowed_exception: bool


@dataclass(frozen=True)
class RegexSliceSite:
    """One `re.match`/`re.search` call slicing a string inside a loop."""

    path: str
    line: int
    call: str
    slice_expr: str
    loop_kind: LoopKind
    allowed_exception: bool


def _is_skipped_path(rel: str) -> bool:
    parts = set(PurePosixPath(rel).parts[:-1])
    return bool(parts & _SKIP_DIR_PARTS)


def _is_test_path(rel: str) -> bool:
    posix = PurePosixPath(rel)
    if set(posix.parts[:-1]) & _TEST_DIR_PARTS:
        return True
    name = posix.name
    return name.startswith("test_") or name.endswith("_test.py") or name == "conftest.py"


def _imported_subprocess_run_names(tree: ast.AST) -> frozenset[str]:
    names: set[str] = set()
    for node in walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module == "subprocess":
            for alias in node.names:
                if alias.name == "run":
                    names.add(alias.asname or alias.name)
    return frozenset(names)


def _is_subprocess_run_call(node: ast.Call, bare_run_names: frozenset[str]) -> str | None:
    func = node.func
    if isinstance(func, ast.Attribute) and func.attr == "run":
        owner = func.value
        if isinstance(owner, ast.Name) and owner.id in _SUBPROCESS_MODULES:
            return f"{owner.id}.run"
    if isinstance(func, ast.Name) and func.id in bare_run_names:
        return func.id
    return None


def _has_timeout_or_star_kwargs(node: ast.Call) -> bool:
    for kw in node.keywords:
        if kw.arg is None or kw.arg == "timeout":
            return True
    return False


def scan_subprocess_timeout_sites(path: str, source: str) -> tuple[SubprocessTimeoutSite, ...]:
    """Eagerly parse `subprocess.run(...)` calls missing `timeout=` from one Python file."""

    if _PY004_PREFILTER_RE.search(source) is None:
        return ()
    try:
        tree = parse_module(source)
    except SyntaxError:
        return ()
    bare_names = _imported_subprocess_run_names(tree)
    lines = source.splitlines()
    is_test = _is_test_path(path)
    sites: list[SubprocessTimeoutSite] = []
    for node in walk(tree):
        if not isinstance(node, ast.Call):
            continue
        call_name = _is_subprocess_run_call(node, bare_names)
        if call_name is None or _has_timeout_or_star_kwargs(node):
            continue
        raw_line = lines[node.lineno - 1] if 0 < node.lineno <= len(lines) else ""
        sites.append(
            SubprocessTimeoutSite(
                path=path,
                line=node.lineno,
                call=call_name,
                is_test_file=is_test,
                allowed_exception=allowed(raw_line, RULE_TIMEOUT),
            )
        )
    sites.sort(key=lambda s: s.line)
    return tuple(sites)


def _loop_kind_for(node: ast.AST) -> LoopKind:
    if isinstance(node, ast.For):
        return LoopKind.FOR
    if isinstance(node, ast.AsyncFor):
        return LoopKind.ASYNC_FOR
    if isinstance(node, ast.While):
        return LoopKind.WHILE
    return LoopKind.COMPREHENSION


@dataclass(frozen=True)
class _RegexCallTarget:
    call_label: str
    target: ast.expr | None


def _string_arg_for_regex_call(
    node: ast.Call,
    re_module_aliases: frozenset[str],
    direct_re_funcs: frozenset[str],
) -> _RegexCallTarget:
    """Return the matched call label and target string expression for a regex match/search/fullmatch call."""

    func = node.func
    if isinstance(func, ast.Attribute) and func.attr in _RE_FUNCS:
        owner = func.value
        if isinstance(owner, ast.Name) and owner.id in re_module_aliases:
            # re.match(pattern, string, flags=0)
            target = _call_arg(node, 1, "string")
            return _RegexCallTarget(f"{owner.id}.{func.attr}", target)
        # compiled_pattern.match(string, pos=...)
        target = _call_arg(node, 0, "string")
        owner_name = owner.id if isinstance(owner, ast.Name) else "pattern"
        return _RegexCallTarget(f"{owner_name}.{func.attr}", target)
    if isinstance(func, ast.Name) and func.id in direct_re_funcs:
        target = _call_arg(node, 1, "string")
        return _RegexCallTarget(func.id, target)
    return _RegexCallTarget("", None)


def _call_arg(node: ast.Call, pos: int, kw_name: str) -> ast.expr | None:
    if len(node.args) > pos:
        return node.args[pos]
    for kw in node.keywords:
        if kw.arg == kw_name:
            return kw.value
    return None


def _is_offset_slice(expr: ast.expr | None) -> bool:
    """True when `expr` is `s[i:]` or `s[i:j]` (non-None lower bound allocates O(N) suffix copy)."""

    if not isinstance(expr, ast.Subscript):
        return False
    sl = expr.slice
    if not isinstance(sl, ast.Slice):
        return False
    return sl.lower is not None


@dataclass(frozen=True)
class _ReImports:
    module_aliases: frozenset[str]
    direct_funcs: frozenset[str]


def _collect_re_imports(tree: ast.AST) -> _ReImports:
    aliases: set[str] = {"re"}
    direct: set[str] = set()
    for node in walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == "re":
                    aliases.add(alias.asname or alias.name)
        elif isinstance(node, ast.ImportFrom) and node.module == "re":
            for alias in node.names:
                if alias.name in _RE_FUNCS:
                    direct.add(alias.asname or alias.name)
    return _ReImports(module_aliases=frozenset(aliases), direct_funcs=frozenset(direct))


def _walk_loops_for_regex_slices(
    node: ast.AST,
    active_loop: LoopKind | None,
    re_imports: _ReImports,
    path: str,
    lines: list[str],
    out: list[RegexSliceSite],
) -> None:
    if isinstance(node, _LOOP_NODES):
        active_loop = _loop_kind_for(node)
    elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
        # A nested def/class resets lexical loop context until called.
        active_loop = None

    if active_loop is not None and isinstance(node, ast.Call):
        matched = _string_arg_for_regex_call(node, re_imports.module_aliases, re_imports.direct_funcs)
        if matched.call_label and _is_offset_slice(matched.target) and matched.target is not None:
            raw_line = lines[node.lineno - 1] if 0 < node.lineno <= len(lines) else ""
            out.append(
                RegexSliceSite(
                    path=path,
                    line=node.lineno,
                    call=matched.call_label,
                    slice_expr=ast.unparse(matched.target),
                    loop_kind=active_loop,
                    allowed_exception=allowed(raw_line, RULE_REGEX_SLICE),
                )
            )

    for child in ast.iter_child_nodes(node):
        _walk_loops_for_regex_slices(child, active_loop, re_imports, path, lines, out)


def scan_regex_slice_sites(path: str, source: str) -> tuple[RegexSliceSite, ...]:
    """Eagerly parse `re.match`/`re.search` string-slice-in-loop sites from one Python file."""

    if _PY005_PREFILTER_RE.search(source) is None:
        return ()
    try:
        tree = parse_module(source)
    except SyntaxError:
        return ()
    re_imports = _collect_re_imports(tree)
    lines = source.splitlines()
    out: list[RegexSliceSite] = []
    _walk_loops_for_regex_slices(tree, None, re_imports, path, lines, out)
    out.sort(key=lambda s: s.line)
    return tuple(out)


def evaluate_subprocess_timeout_sites(
    sites: tuple[SubprocessTimeoutSite, ...],
    *,
    include_tests: bool = False,
) -> tuple[Finding, ...]:
    """Pure decision function for PY-004 (`subprocess.run` missing `timeout=`, shadow `needs_review`)."""

    findings: list[Finding] = []
    for site in sites:
        if site.allowed_exception:
            continue
        if site.is_test_file and not include_tests:
            continue
        findings.append(
            Finding(
                rule=RULE_TIMEOUT,
                path=site.path,
                line=site.line,
                status=Status.NEEDS_REVIEW,
                message=(
                    f"{PySafetyKind.SUBPROCESS_MISSING_TIMEOUT.value}: `{site.call}(...)` omits `timeout=`; "
                    "an unresponsive child process hangs CI jobs or agent shells indefinitely"
                ),
                fix=(
                    "pass an explicit `timeout=<seconds>` (or use `running_process` / bounded `run_captured`), "
                    f"or excuse an intentionally unbounded interactive call with "
                    f"`# ci-lint: allow {RULE_TIMEOUT} <reason>` ({POLICY_TIMEOUT})"
                ),
            )
        )
    return tuple(findings)


def evaluate_regex_slice_sites(sites: tuple[RegexSliceSite, ...]) -> tuple[Finding, ...]:
    """Pure decision function for PY-005 (`re.match`/`re.search` string slice in loop, O(N^2))."""

    findings: list[Finding] = []
    for site in sites:
        if site.allowed_exception:
            continue
        findings.append(
            Finding(
                rule=RULE_REGEX_SLICE,
                path=site.path,
                line=site.line,
                status=Status.VIOLATION,
                message=(
                    f"{PySafetyKind.REGEX_SLICE_IN_LOOP.value}: `{site.call}(..., {site.slice_expr})` inside "
                    f"`{site.loop_kind.value}` loop slices the string every iteration (O(N^2) copy overhead)"
                ),
                fix=(
                    "compile the regex once and pass the offset position instead of slicing: "
                    "`pattern.match(text, idx)` / `pattern.search(text, idx)` "
                    f"(or add `# ci-lint: allow {RULE_REGEX_SLICE} <reason>`) ({POLICY_REGEX_SLICE})"
                ),
            )
        )
    return tuple(findings)


def check_py_004_timeout(repo_root: Path, *, repo_files: tuple[str, ...] | None = None) -> list[Finding]:
    """PY-004 (subprocess-timeout): report-only (`needs_review`) scan of production/CI Python files."""

    files = repo_files if repo_files is not None else tuple(list_repo_files(repo_root))
    sites: list[SubprocessTimeoutSite] = []
    for rel in files:
        if not rel.endswith(".py") or _is_skipped_path(rel) or _is_test_path(rel):
            continue
        try:
            source = (repo_root / rel).read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        sites.extend(scan_subprocess_timeout_sites(rel, source))
    return list(evaluate_subprocess_timeout_sites(tuple(sites)))


def _py_005_hits_for_source(rel: str, source: str) -> list[Hit]:
    findings = evaluate_regex_slice_sites(scan_regex_slice_sites(rel, source))
    return [Hit(kind=f"{RULE_REGEX_SLICE}:{rel}:{f.message}", finding=f) for f in findings]


def _py_005_kinds_in_text(rel: str, text: str) -> list[str]:
    return [hit.kind for hit in _py_005_hits_for_source(rel, text)]


def check_py_005_regex_slice(
    repo_root: Path,
    *,
    base: Base | None = None,
    env: Mapping[str, str] | None = None,
    repo_files: tuple[str, ...] | None = None,
) -> list[Finding]:
    """PY-005 (regex-slice-in-loop): AST O(N^2) detector with merge-base ratchet."""

    files = repo_files if repo_files is not None else tuple(list_repo_files(repo_root))
    hits: list[Hit] = []
    for rel in files:
        if not rel.endswith(".py") or _is_skipped_path(rel):
            continue
        try:
            source = (repo_root / rel).read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        hits.extend(_py_005_hits_for_source(rel, source))
    return mark_new(repo_root, hits, _py_005_kinds_in_text, base, env)
