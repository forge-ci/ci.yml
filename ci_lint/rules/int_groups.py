# pyright: strict
"""GEN-049: loose integer constants that belong to one named type.

Two shapes, in Python and JavaScript/TypeScript:

- CODES: siblings with one name prefix numbered 0,1,2.. or 1,2,4.. are a
  closed set. They should be enum members.
- SETTINGS: a run of adjacent integer constants (limits, sizes, timeouts) is
  one settings record. An enum is wrong when two of them can be equal: Python
  makes the second member an alias of the first.

Only literal arithmetic at module level counts (plus codes in a plain Python
class). The scanner reads text; it never imports or runs the source.

A constant the change adds to such a group is a `violation`. Groups the merge
base already had are listed by `ci-lint int-groups --all` and fail nothing.
"""

from __future__ import annotations

import argparse
import ast
import re
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, replace
from enum import Enum
from itertools import groupby
from pathlib import Path, PurePosixPath

from ci_lint.finding import Finding, Status
from ci_lint.repo_files import list_repo_files, read_source_text
from ci_lint.rules.new_since_base import Base, Hit, mark_new
from ci_lint.run_cache import parse_module

RULE = "GEN-049"
MIN_CODES = 3
MIN_SETTINGS = 3
_JS = frozenset({".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx"})
_SKIP = frozenset(
    {"vendor", "vendored", "third_party", "node_modules", "target", "build", "dist", "generated", "fixtures"}
)
_TEST_DIRS = frozenset({"test", "tests", "__tests__", "e2e"})
_TEST_FILE = re.compile(r"^(?:test_|conftest\.)|_test\.py$|\.(?:test|spec)\.")
_MAX_SHIFT = 64

_NAME = re.compile(r"_*[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)*\Z")
# A quantity is not a code, whatever its value: RETRY_MIN = 1, RETRY_MAX = 2.
_QUANTITY = frozenset(
    "MAX MIN LIMIT CAP COUNT SIZE LENGTH LEN WIDTH HEIGHT DEPTH BYTES KB MB GB KIB MIB GIB ROWS LINES CHARS ITEMS "
    "NS US MS S SEC SECS SECOND SECONDS MINUTE MINUTES HOUR HOURS DAY DAYS TIMEOUT TTL DELAY INTERVAL PERIOD "
    "RETRIES ATTEMPTS THRESHOLD BUDGET VERSION PORT PERCENT WORKERS SLOTS CONCURRENCY".split()
)
_ALLOW = re.compile(r"(?:#|//)\s*ci-lint:\s*allow\s+GEN-049\s+\S")


class Shape(Enum):
    CODES = "codes"
    SETTINGS = "settings"


@dataclass(frozen=True)
class Constant:
    name: str
    value: int
    line: int


@dataclass(frozen=True)
class Run:
    """Integer constants with nothing but comments between them."""

    members: tuple[Constant, ...]
    codes_only: bool = False


@dataclass(frozen=True)
class Group:
    shape: Shape
    members: tuple[Constant, ...]


# ── integer literals ────────────────────────────────────────────────────────


def _binary(op: ast.operator, left: int, right: int) -> int | None:
    if isinstance(op, ast.Mult):
        return left * right
    if isinstance(op, ast.Add):
        return left + right
    if isinstance(op, ast.Sub):
        return left - right
    if isinstance(op, (ast.LShift, ast.Pow)) and 0 <= right <= _MAX_SHIFT and abs(left) <= 1 << _MAX_SHIFT:
        return left << right if isinstance(op, ast.LShift) else int(left**right)
    return None


def _integer(node: ast.expr) -> int | None:
    if isinstance(node, ast.Constant):
        return node.value if isinstance(node.value, int) and not isinstance(node.value, bool) else None
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub):
        value = _integer(node.operand)
        return None if value is None else -value
    if isinstance(node, ast.BinOp):
        left, right = _integer(node.left), _integer(node.right)
        return None if left is None or right is None else _binary(node.op, left, right)
    return None


# ── Python ──────────────────────────────────────────────────────────────────


_RANGE = re.compile(r"range\((\d{1,3})\)\Z")


def _unpacked(target: ast.Tuple, value: ast.expr, line: int) -> list[Constant]:
    """`A, B, C = 0, 1, 2` and `A, B, C = range(3)`."""

    names = [t.id for t in target.elts if isinstance(t, ast.Name) and _NAME.match(t.id)]
    numbers: list[int | None] = []
    if isinstance(value, ast.Tuple):
        numbers = [_integer(e) for e in value.elts]
    elif isinstance(value, ast.Call) and (span := _RANGE.match(ast.unparse(value))):
        if int(span[1]) == len(names):
            numbers = list(range(len(names)))
    if len(names) != len(target.elts) or len(numbers) != len(names):
        return []
    return [Constant(n, v, line) for n, v in zip(names, numbers, strict=True) if v is not None]


def _assigned(node: ast.stmt) -> list[Constant]:
    if isinstance(node, ast.Assign) and len(node.targets) == 1:
        target, value = node.targets[0], node.value
        if isinstance(target, ast.Tuple):
            return _unpacked(target, value, node.lineno)
    elif isinstance(node, ast.AnnAssign) and node.value is not None:
        target, value = node.target, node.value
    else:
        return []
    number = _integer(value)
    if number is None or not isinstance(target, ast.Name) or not _NAME.match(target.id):
        return []
    return [Constant(target.id, number, node.lineno)]


def _python_runs(body: list[ast.stmt]) -> Iterator[list[Constant]]:
    run: list[Constant] = []
    for node in body:
        found = _assigned(node)
        if found:
            run.extend(found)
        elif not (isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant)):
            yield run  # a bare string documents the constant above it
            run = []
    yield run


def _python(text: str) -> Iterator[Run]:
    try:
        tree = parse_module(text)
    except (SyntaxError, ValueError, RecursionError):
        return
    yield from (Run(tuple(run)) for run in _python_runs(tree.body))
    for node in tree.body:
        # A class with a base may already be an enum, a ctypes struct, a model.
        # Settings in a plain class are grouped already; codes are not typed.
        if isinstance(node, ast.ClassDef) and not node.bases and not node.decorator_list:
            yield from (Run(tuple(run), codes_only=True) for run in _python_runs(node.body))


# ── JavaScript and TypeScript ───────────────────────────────────────────────

_JS_CONST = re.compile(
    r"(?:export\s+)?const\s+(?P<name>[A-Z_][A-Z0-9_]*)\s*(?::\s*number\s*)?=\s*"
    r"(?P<value>[0-9(\-][0-9a-fA-FxXoObB_\s*+\-()<]*?)\s*;?\s*(?://.*|/\*.*\*/\s*)?\Z"
)


def _js_constant(line: str, number: int) -> Constant | None:
    match = _JS_CONST.match(line)
    if match is None or not _NAME.match(match["name"]):
        return None
    try:
        value = _integer(ast.parse(match["value"].strip(), mode="eval").body)
    except (SyntaxError, ValueError, RecursionError):
        return None
    return None if value is None else Constant(match["name"], value, number)


def _javascript(text: str) -> Iterator[Run]:
    run: list[Constant] = []
    in_comment = False
    for number, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        if in_comment:
            in_comment = "*/" not in stripped
            continue
        if not stripped or stripped.startswith("//"):
            continue
        if stripped.startswith("/*"):
            in_comment = "*/" not in stripped
            continue
        constant = _js_constant(line, number)
        if constant is not None:
            run.append(constant)
        else:
            yield Run(tuple(run))
            run = []
    yield Run(tuple(run))


# ── grouping ────────────────────────────────────────────────────────────────


def _words(name: str) -> list[str]:
    return name.strip("_").split("_")


def _numbered(values: list[int]) -> bool:
    """0,1,2.. / 1,2,3.. in order, or distinct single-bit flags."""

    if values[0] in (0, 1) and values == list(range(values[0], values[0] + len(values))):
        return True
    bits = [v for v in values if v]
    return len(set(values)) == len(values) and len(bits) >= MIN_CODES and all(v > 0 and v & (v - 1) == 0 for v in bits)


def _is_codes(members: list[Constant]) -> bool:
    if len(members) < MIN_CODES or any(_QUANTITY.intersection(_words(m.name)) for m in members):
        return False
    return _numbered([m.value for m in members])


def _groups(run: Run, *, settings: bool) -> Iterator[Group]:
    rest: list[Constant] = []
    for _, family in groupby(run.members, key=lambda m: _words(m.name)[0]):
        members = list(family)
        if _is_codes(members):
            yield Group(Shape.CODES, tuple(members))
        else:
            rest.extend(members)
    if settings and not run.codes_only and len(rest) >= MIN_SETTINGS:
        yield Group(Shape.SETTINGS, tuple(rest))


def _runs(rel: str, text: str) -> list[Run]:
    suffix = PurePosixPath(rel).suffix
    if suffix == ".py":
        return list(_python(text))
    return list(_javascript(text)) if suffix in _JS else []


def _is_test(rel: str) -> bool:
    path = PurePosixPath(rel)
    return bool(_TEST_DIRS.intersection(path.parts[:-1]) or _TEST_FILE.search(path.name))


def scan_source(rel: str, text: str) -> list[Group]:
    """Every group in one file. Sample numbers in a test are not settings."""

    settings = not _is_test(rel)
    lines = text.splitlines()
    return [
        group
        for run in _runs(rel, text)
        for group in _groups(run, settings=settings)
        if not any(_ALLOW.search(lines[m.line - 1]) for m in group.members)
    ]


# ── findings ────────────────────────────────────────────────────────────────

_FIX = {
    Shape.CODES: "Make them members of one enum: `class ExitCode(Enum)` in Python (`IntEnum` or `IntFlag` only where "
    "the number crosses a process, wire or C boundary), an `enum` in TypeScript, `Object.freeze({...})` in JavaScript. "
    "Take the enum type in signatures.",
    Shape.SETTINGS: "Group the related ones in one named, immutable record: a frozen dataclass in Python, "
    "`const QUARANTINE = Object.freeze({ maxRows: 50, maxBytes: 25 * MIB })` in JavaScript. Use an enum only if they "
    "are alternatives of one kind: equal values in a Python Enum become aliases.",
}
_FIX_END = (
    " Numbers fixed by a file format or ABI: `ci-lint: allow GEN-049 <reason>` in a comment on one of the lines "
    "(docs/policy-general.md#named-integer-groups-gen-049)."
)
_SHOWN = 6


@dataclass(frozen=True)
class Site:
    path: str
    group: Group


def _names(members: tuple[Constant, ...]) -> str:
    more = f" and {len(members) - _SHOWN} more" if len(members) > _SHOWN else ""
    return ", ".join(m.name for m in members[:_SHOWN]) + more


def _finding(site: Site, added: tuple[Constant, ...] = ()) -> Finding:
    members = site.group.members
    what = "numbered codes" if site.group.shape == Shape.CODES else "adjacent integer settings"
    detail = f"; this change adds {_names(added)}" if added else ""
    return Finding(
        rule=RULE,
        status=Status.VIOLATION if added else Status.NEEDS_REVIEW,
        path=site.path,
        line=(added or members)[0].line,
        message=f"{len(members)} {what} are separate constants: {_names(members)}{detail}",
        fix=_FIX[site.group.shape] + _FIX_END,
    )


def inventory(repo_root: Path, files: tuple[str, ...] | None = None) -> list[Site]:
    sites: list[Site] = []
    for rel in files if files is not None else tuple(list_repo_files(repo_root)):
        path = PurePosixPath(rel)
        if (path.suffix != ".py" and path.suffix not in _JS) or _SKIP.intersection(path.parts[:-1]):
            continue
        if (repo_root / rel).is_symlink():
            continue
        text = read_source_text(repo_root / rel)
        if text:
            sites.extend(Site(rel, group) for group in scan_source(rel, text))
    return sites


def _constant_names(rel: str, text: str) -> list[str]:
    """Grouped or not: moving old constants together adds none."""

    return [m.name for run in _runs(rel, text) for m in run.members]


def check_gen_049(
    repo_root: Path,
    *,
    repo_files: tuple[str, ...] | None = None,
    base: Base | None = None,
    env: Mapping[str, str] | None = None,
) -> list[Finding]:
    """The groups this change adds to. Older groups are not reported."""

    sites = inventory(repo_root, repo_files)
    hits = [Hit(m.name, replace(_finding(s), line=m.line)) for s in sites for m in s.group.members]
    marked = mark_new(repo_root, hits, _constant_names, base or Base(ref="origin/HEAD"), env)
    # Without a readable base nothing is known to be new. Say so; do not fail.
    blind = [replace(f, status=Status.NEEDS_REVIEW) for f in marked if f.path is None]
    if blind:
        return blind
    new = {f.location() for f in marked if f.status == Status.VIOLATION}
    findings: list[Finding] = []
    for site in sites:
        added = tuple(m for m in site.group.members if f"{site.path}:{m.line}" in new)
        if added:
            findings.append(_finding(site, added))
    return findings


# ── CLI ─────────────────────────────────────────────────────────────────────


def _cmd_int_groups(args: argparse.Namespace) -> int:
    repo_root = Path(args.repo).resolve()
    if args.all:
        findings = [_finding(site) for site in inventory(repo_root)]
    else:
        findings = check_gen_049(repo_root, base=Base(ref=args.base))
    for finding in findings:
        print(finding.render())
    violations = sum(f.status == Status.VIOLATION for f in findings)
    print(f"ci-lint int-groups: {violations} violation(s), {len(findings) - violations} to review")
    return 1 if violations else 0


def register(sub: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:  # pyright: ignore[reportPrivateUsage]
    p = sub.add_parser("int-groups", help="loose integer constants that should be an enum or a record (GEN-049)")
    p.add_argument("--repo", default=".")
    p.add_argument("--base", default="origin/HEAD", help="report constants added since the merge base with this ref")
    p.add_argument("--all", action="store_true", help="list every group in the tree; never fails")
    p.set_defaults(func=_cmd_int_groups)
