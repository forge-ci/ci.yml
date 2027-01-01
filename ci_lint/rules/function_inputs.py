"""GEN-045: point reviewers to functions that may need a named input record.

Count declared inputs, not call arguments. Python has an AST; for Rust and
C/C++ recognize common definitions conservatively, without a build or SDK.
The count is advisory: only the designer knows which options will grow.
"""

from __future__ import annotations

import ast
import os
import re
from bisect import bisect_left
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

from ci_lint.finding import Finding, Status
from ci_lint.proc import run_captured
from ci_lint.repo_files import read_source_text
from ci_lint.rules.new_since_base import Base, BaseUnreadable, _base_commit
from ci_lint.run_cache import parse_module, walk
from ci_lint.rust_lexer import strip_comments_and_strings

RULE = "GEN-045"
REVIEW_AT = 6
_NATIVE = {".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx", ".ino", ".rs"}
_SKIP = {"vendor", "third_party", "node_modules", "target", "build", "dist"}
_FIX = (
    "Group related options in a named input struct (a typed dataclass in Python). "
    "Start with one even below six inputs when the option set is expected to grow. "
    "Use a result struct if several outputs belong together; keep fixed external signatures intact."
)


def _finding(path: str, line: int, name: str, count: int) -> Finding:
    return Finding(
        rule=RULE,
        status=Status.NEEDS_REVIEW,
        path=path,
        line=line,
        message=f"{name} declares {count} inputs. Which options change together?",
        fix=_FIX,
    )


def _python(text: str, path: str) -> Iterator[Finding]:
    try:
        tree = parse_module(text)
    except (SyntaxError, ValueError, RecursionError):
        return
    for parent in walk(tree):
        for node in ast.iter_child_nodes(parent):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            args = node.args
            count = len(args.posonlyargs) + len(args.args) + len(args.kwonlyargs)
            if isinstance(parent, ast.ClassDef) and (args.posonlyargs or args.args):
                if not any(_is_static(d) for d in node.decorator_list):
                    count -= 1
            if count >= REVIEW_AT:
                yield _finding(path, node.lineno, node.name, count)


def _is_static(decorator: ast.expr) -> bool:
    return (isinstance(decorator, ast.Name) and decorator.id == "staticmethod") or (
        isinstance(decorator, ast.Attribute) and decorator.attr == "staticmethod"
    )


# Mask literals, comments and preprocessor lines before looking for definitions.
# Preserve newlines so the location points to the original source.
_CPP_SKIP = re.compile(
    r'R"(?P<delimiter>[^\\\s()]{0,16})\(.*?\)(?P=delimiter)"'
    r'|//[^\n]*|/\*.*?(?:\*/|\Z)|"(?:\\.|[^"\\])*"|(?<!\w)\'(?:\\.|[^\'\\\n])*\''
    r"|^[ \t]*\#(?:\\\n|[^\n])*",
    re.DOTALL | re.MULTILINE,
)
_RUST = re.compile(r"\bfn\s+(\w+)\s*[(<]")
_CPP = re.compile(r"\b([A-Za-z_]\w*)\s*\(")
_CPP_BODY = re.compile(r"\s*(?:(?:const|override|final|noexcept|FL_NO_EXCEPT)\b\s*)*(?:\{|:(?!:))")
_INITIALIZER = re.compile(r"(?:,|(?<!:):)\s*$")
_OPEN = re.compile(r"\s*\(")
_CONTROL = {"if", "while", "for", "switch", "catch", "return", "sizeof", "decltype", "noexcept"}
_PAIRS = {"(": ")", "[": "]", "{": "}", "<": ">"}
_DELIMITER = re.compile(r"->|<<|<=|[()\[\]{}<>,;]")
_RECEIVER = re.compile(r"(?:&\s*(?:'\w+\s*)?)?(?:mut\s+)?self(?:\s*:.*)?\Z", re.DOTALL)


@dataclass(frozen=True)
class Parameters:
    fields: tuple[str, ...]
    end: int


def _parameters(code: str, start: int) -> Parameters | None:
    """Count only top-level commas. Bound scanning of incomplete signatures."""
    stack = [_PAIRS[code[start - 1]]]
    fields: list[str] = []
    field = start
    for token in _DELIMITER.finditer(code, start, start + 8192):
        ch = token.group()
        if ch == ";" and len(stack) == 1:
            break
        if ch == "<" and code[token.start() - 1].isspace() and "=" in code[field : token.start()]:
            continue  # comparison in a default expression
        if ch in _PAIRS:
            stack.append(_PAIRS[ch])
        elif ch == stack[-1]:
            stack.pop()
        if not stack or (ch == "," and len(stack) == 1):
            value = code[field : token.start()].strip()
            if value and value != "...":
                fields.append(value)
            if not stack:
                return Parameters(tuple(fields), token.end())
            field = token.end()
    return None


def _signature(code: str, match: re.Match[str], rust: bool) -> Parameters | None:
    start = match.end()
    if rust and code[start - 1] == "<":
        generics = _parameters(code, start)
        if not generics or not (opening := _OPEN.match(code, generics.end)):
            return None
        start = opening.end()
    params = _parameters(code, start)
    if params and not rust:
        if not _CPP_BODY.match(code, params.end):
            return None
        # A constructor's last initializer is a call followed by a body too.
        if _INITIALIZER.search(code, max(0, match.start() - 128), match.start()):
            return None
    return params


def _native(text: str, path: str) -> Iterator[Finding]:
    rust = path.endswith(".rs")
    code = strip_comments_and_strings(text) if rust else _CPP_SKIP.sub(lambda m: " " + "\n" * m[0].count("\n"), text)
    lines = [m.start() for m in re.finditer("\n", code)]
    for match in (_RUST if rust else _CPP).finditer(code):
        name = match[1]
        if name in _CONTROL:
            continue
        params = _signature(code, match, rust)
        if not params or len(params.fields) < REVIEW_AT:
            continue
        count = len(params.fields)
        if rust and _RECEIVER.fullmatch(params.fields[0]):
            count -= 1
        if count >= REVIEW_AT:
            yield _finding(path, bisect_left(lines, match.start()) + 1, name, count)


def _changed_files(repo_root: Path, base: Base) -> set[str]:
    """Include working-tree edits and new, nonignored files in local prechecks."""
    commit = _base_commit(repo_root, base, os.environ)
    paths: set[str] = set()
    for args in (
        ["diff", "--name-only", "--diff-filter=ACMR", "-z", commit, "--"],
        ["ls-files", "--others", "--exclude-standard", "-z"],
    ):
        result = run_captured(["git", *args], cwd=repo_root, timeout=30)
        if not result.ok:
            raise BaseUnreadable("cannot list changed paths")
        paths.update(result.stdout.split("\0"))
    return paths


def check_gen_045(repo_root: Path, *, files: tuple[str, ...], base: Base | None = None) -> list[Finding]:
    findings: list[Finding] = []
    paths = files
    if base is not None and (repo_root / ".git").exists():
        try:
            changed = _changed_files(repo_root, base)
        except (BaseUnreadable, OSError):
            return [
                Finding(
                    rule=RULE,
                    status=Status.NEEDS_REVIEW,
                    message="Cannot identify changed files for structured input advice.",
                    fix="Run `ci-lint complexity --repo .` for the full inventory.",
                )
            ]
        paths = tuple(rel for rel in files if rel in changed)
    for rel in paths:
        path = repo_root / rel
        if path.suffix not in _NATIVE and path.suffix != ".py":
            continue
        if path.is_symlink() or _SKIP.intersection(Path(rel).parts[:-1]):
            continue
        text = read_source_text(path)
        if text and text.count(",") >= REVIEW_AT - 1:
            scan = _python if path.suffix == ".py" else _native
            findings.extend(scan(text, rel))
    return findings
