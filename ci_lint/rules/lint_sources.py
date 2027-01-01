"""Command text only GEN-039 reads (forge-ci/soldr#5337), on top of
`ci_lint.rules.command_scan`:

- shipped instructions: fenced shell blocks of `CLAUDE.md`, `AGENTS.md`,
  `README.md` and `SKILL.md`, and the inline `` `code` `` of all but the
  READMEs; the quoted text of bundled workflow scripts (`workflows/*.js`);
- non-test Rust source that builds an argv;
- Python helper calls that name the subcommand but not the program
  (`cargo_argv(["clippy", ...])`).

Prose is not a command: inline text counts only when it carries an argument
(`` `soldr cargo fmt --all` ``, not `` `cargo fmt` ``) and its sentence does
not forbid it ("never run ..."). Kept apart from `Scan` so RUST-042 and
RUST-043 do not start reading Markdown and Rust.
"""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass
from pathlib import Path

from ci_lint.repo_files import list_repo_files, read_source_text
from ci_lint.rules.command_scan import (
    DYNAMIC,
    Command,
    SourceLine,
    call_name,
    commands_in,
    element_token,
    excluded_dir,
    join_continuations,
    parse_python,
    python_source,
)
from ci_lint.rules.test_invocations import split_commands
from ci_lint.run_cache import per_run, walk
from ci_lint.rust_lexer import CharRange, cfg_test_ranges, strip_comments

SUBCOMMANDS: frozenset[str] = frozenset({"clippy", "dylint", "fmt"})
_AGENT_DOCS: frozenset[str] = frozenset({"CLAUDE.md", "AGENTS.md", "SKILL.md"})
_SHELL_FENCES: frozenset[str] = frozenset({"", "bash", "sh", "shell", "console", "shell-session", "zsh", "powershell"})
_FENCE_RE = re.compile(r"^\s*(?:>\s*)?(?P<mark>`{3,}|~{3,})\s*(?P<lang>[\w-]*)")
_INLINE_RE = re.compile(r"(?<!`)`([^`]+)`(?!`)")
_JS_INLINE_RE = re.compile(r"\\`([^`\\]+)\\`")
_JS_STRING_RE = re.compile(r"""(?<!\\)(["'])((?:(?!\1)[^\\])+)\1""")
_FORBIDS_RE = re.compile(
    r"(?i)\b(never|not|don't|cannot|instead of|avoid|bans?|banned|forbid\w*|no longer|rather than|replaces?|without)\b"
)
_SENTENCE_RE = re.compile(r"[.;:!?]\s")
_RUST_TEST_DIRS: frozenset[str] = frozenset({"tests", "test", "benches", "examples"})
_RUST_HINT_RE = re.compile(
    r'"(?:clippy|dylint|fmt|ruff|pyrighter|basedpyright|shellcheck|rustfmt|clippy-driver|cargo-\w+)"'
)
_RUST_STRING_RE = re.compile(r'b?"((?:[^"\\]|\\.)*)"')
_RUST_COMPARED_RE = re.compile(r"(?:[=!]=|\b(?:starts_with|ends_with|contains|strip_prefix)\(|\blet|\|)\s*&?\s*$")
_RUST_PATTERN_RE = re.compile(r"\s*(?:=>|\||if\b|=[^=])")
_RUST_COMMAND_RE = re.compile(r'Command::new\(\s*"(?P<program>[^"\\]+)"\s*,?\s*\)')
_RUST_ARG_RE = re.compile(r'\.args?\(\s*(?:&|vec!)*\s*(?:"(?P<one>[^"\\]*)"|(?P<many>\[))')


# --- instructions ------------------------------------------------------------


def _is_command_text(text: str) -> bool:
    """At least one argument that says how to run it, past the tool's name."""

    tokens = text.split()
    while tokens and tokens[0] in ("soldr", "cargo", "uv", "run", "uvx"):
        tokens = tokens[1:]
    return any(re.search(r"\w", token) for token in tokens[1:])  # `soldr rustfmt ...` names a tool


def _forbidden(before: str) -> bool:
    return _FORBIDS_RE.search(_SENTENCE_RE.split(before)[-1]) is not None


def _command(path: str, text: str, line: int, raw: str) -> list[Command]:
    return [Command(tuple(tokens), path, line, raw) for tokens in split_commands(text)]


def _inline_commands(path: str, line: SourceLine, pattern: re.Pattern[str], previous: str = "") -> list[Command]:
    out: list[Command] = []
    for match in pattern.finditer(line.text):
        text = match.group(match.lastindex or 0).strip()
        if _is_command_text(text) and not _forbidden(f"{previous} {line.text[: match.start()]}"):
            out.extend(_command(path, text, line.line, line.text))
    return out


def markdown_commands(path: str, text: str) -> list[Command]:
    inline = path.rsplit("/", 1)[-1] in _AGENT_DOCS
    out: list[Command] = []
    block: list[SourceLine] = []
    fence = language = previous = ""
    for number, line in enumerate(text.splitlines(), 1):
        match = _FENCE_RE.match(line)
        if match and not fence:
            fence, language = match.group("mark"), match.group("lang").lower()
        elif match and fence and match.group("mark").startswith(fence):
            if language in _SHELL_FENCES:
                for item in join_continuations(block):
                    out.extend(_command(path, item.text, item.line, item.text))
            fence, block = "", []
        elif fence:
            block.append(SourceLine(re.sub(r"^\s*(?:\$|PS>)\s+", "", line), number))
        elif inline:
            out.extend(_inline_commands(path, SourceLine(line, number), _INLINE_RE, previous))
        previous = line
    return out


def workflow_js_commands(path: str, text: str) -> list[Command]:
    out: list[Command] = []
    for number, line in enumerate(text.splitlines(), 1):
        if line.lstrip().startswith(("//", "*", "/*")):
            continue
        item = SourceLine(line, number)
        out.extend(_inline_commands(path, item, _JS_INLINE_RE))
        out.extend(_inline_commands(path, item, _JS_STRING_RE))
    return out


# --- Rust --------------------------------------------------------------------


@dataclass(frozen=True)
class _Array:
    """One `[...]` literal: its elements as argv tokens, and where it ends."""

    tokens: tuple[str, ...]
    end: int  # offset just past `]`
    pattern: bool  # holds a `..`, so it matches an argv instead of building one


def _rust_element(text: str) -> str:
    strings = _RUST_STRING_RE.findall(text)
    if len(strings) == 1:
        return strings[0]
    lowered = text.lower()
    return next((name for name in ("cargo", "soldr") if re.fullmatch(rf"&?\w*{name}\w*", lowered)), DYNAMIC)


def _element_end(code: str, index: int) -> int:
    """The offset of the `,` or `]` that ends the array element at `index`."""

    depth = 0
    while index < len(code):
        string = _RUST_STRING_RE.match(code, index)
        if string:
            index = string.end()
            continue
        char = code[index]
        if depth == 0 and char in ",]":
            return index
        depth += (char in "([{") - (char in ")]}")
        index += 1
    return index


def _parse_array(code: str, start: int) -> _Array:
    """The array literal whose `[` is at `start`."""

    tokens: list[str] = []
    pattern = False
    index = start + 1
    while index < len(code):
        end = _element_end(code, index)
        element = code[index:end].strip()
        if element:
            tokens.append(_rust_element(element))
            pattern = pattern or element.endswith("..") or element == "_"
        index = end + 1
        if code[end : end + 1] == "]":
            break
    return _Array(tuple(tokens), index, pattern)


def _in_ranges(offset: int, ranges: tuple[CharRange, ...]) -> bool:
    return any(r.start <= offset < r.end for r in ranges)


def _array_commands(code: str, match: re.Match[str]) -> _Array | None:
    before = code[max(0, match.start() - 40) : match.start()]
    if before.rstrip().endswith(("#", "#!")) or _RUST_COMPARED_RE.search(before):
        return None
    array = _parse_array(code, match.start())
    after = _RUST_PATTERN_RE.match(code, array.end)
    return None if array.pattern or after or not array.tokens else array


def _builder_command(code: str, match: re.Match[str]) -> _Array:
    """`Command::new("cargo").arg("clippy").args([...])`, one statement."""

    stop = code.find(";", match.end())
    end = stop if stop >= 0 else len(code)
    tokens = [match.group("program")]
    for arg in _RUST_ARG_RE.finditer(code, match.end(), end):
        many = arg.group("many")
        tokens.extend(_parse_array(code, arg.start("many")).tokens if many else (arg.group("one"),))
    return _Array(tuple(tokens), end, False)


def rust_commands(path: str, text: str) -> list[Command]:
    if not _RUST_HINT_RE.search(text):
        return []
    code = strip_comments(text)
    lines = text.splitlines()
    tests = cfg_test_ranges(text)
    out: list[Command] = []
    for match in re.finditer(r"\[|" + _RUST_COMMAND_RE.pattern, code):
        if _in_ranges(match.start(), tests):
            continue
        found = _array_commands(code, match) if match.group() == "[" else _builder_command(code, match)
        if found is None:
            continue
        first = code.count("\n", 0, match.start())
        last = code.count("\n", 0, found.end)
        out.append(Command(found.tokens, path, first + 1, "\n".join(lines[first : last + 1])))
    return out


def _is_rust_source(rel: str) -> bool:
    name = rel.rsplit("/", 1)[-1]
    if not rel.endswith(".rs") or name == "tests.rs" or name.endswith(("_test.rs", "_tests.rs")):
        return False
    return not _RUST_TEST_DIRS.intersection(rel.split("/")[:-1])


# --- Python helpers ----------------------------------------------------------


def helper_commands(path: str, text: str) -> list[Command]:
    """`cargo_argv(["clippy", ...])` as `cargo clippy ...`: the program is the
    helper's name, the argv holds only the subcommand."""

    tree = parse_python(text)
    lines = text.splitlines()
    out: list[Command] = []
    for node in walk(tree) if tree is not None else ():
        if not isinstance(node, ast.Call) or not node.args or not isinstance(node.args[0], (ast.List, ast.Tuple)):
            continue
        argv = node.args[0]
        name = call_name(node.func).lower()
        program = next((p for p in ("cargo", "soldr") if p in name), None)
        tokens = tuple(element_token(e) for e in argv.elts)
        if program and tokens and tokens[0] in SUBCOMMANDS:
            raw = "\n".join(lines[argv.lineno - 1 : argv.end_lineno])
            out.append(Command((program, *tokens), path, argv.lineno, raw))
    return out


# --- entry points ------------------------------------------------------------


def _own_commands(rel: str, text: str) -> list[Command]:
    name = rel.rsplit("/", 1)[-1]
    if name in _AGENT_DOCS or name == "README.md":
        return markdown_commands(rel, text)
    if rel.endswith(".js") and "workflows" in rel.split("/")[:-1]:
        return workflow_js_commands(rel, text)
    if _is_rust_source(rel):
        return rust_commands(rel, text)
    return helper_commands(rel, text) if python_source(rel, text) else []


def _is_own_source(rel: str) -> bool:
    return not excluded_dir(rel) and (rel.endswith((".md", ".js", ".rs", ".py")) or "." not in rel)


def extra_commands(repo_root: Path) -> list[Command]:
    """Every command only GEN-039 reads, over the whole repository."""

    return list(_extra_commands(repo_root))


@per_run
def _extra_commands(repo_root: Path) -> tuple[Command, ...]:
    out: list[Command] = []
    for rel in list_repo_files(repo_root):
        path = repo_root / rel
        if not _is_own_source(rel) or path.is_symlink():  # CLAUDE.md -> AGENTS.md reports once
            continue
        text = read_source_text(path)
        if text is not None:
            out.extend(_own_commands(rel, text))
    return tuple(out)


def text_commands(rel: str, text: str) -> list[Command]:
    """Every command GEN-039 reads in one file's text (a base revision)."""

    return commands_in(rel, text) + (_own_commands(rel, text) if _is_own_source(rel) else [])
