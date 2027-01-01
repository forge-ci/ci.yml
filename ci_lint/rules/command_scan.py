"""Line-numbered command extraction for the fleet build-config rules
(forge-ci/soldr#5300): RUST-042, RUST-043 and GEN-039.

Sources: workflows and composite actions (`run:` / `command:` blocks, read
as text so no YAML parser is needed), CI scripts under `ci/`, `scripts/` and
`.github/scripts/` (shell, or Python through `ast`), the root entry scripts,
`ci.toml` / `local-gate.toml` / `bosn.toml`, and Dockerfiles. Vendored trees,
fixtures, test directories and docs are never read.
"""

from __future__ import annotations

import ast
import json
import posixpath
import re
import shlex
import textwrap
import tomllib
from bisect import bisect_right
from collections.abc import Iterator
from dataclasses import dataclass, replace
from functools import lru_cache
from pathlib import Path

from ci_lint.gha_ast import execution_fields, extract_inline_comment
from ci_lint.repo_files import list_repo_files, read_source_text
from ci_lint.rules.shell_substitutions import shell_bodies
from ci_lint.rules.test_invocations import (
    ENV_DESTINATION,
    OTHER_OUTPUT,
    Heredoc,
    TestCommand,
    command_boundaries,
    find_test_invocation,
    heredoc_redirects,
    is_cargo_token,
    split_commands,
    split_with_assignments,
)
from ci_lint.rules.tools import SUBPROCESS_METHODS
from ci_lint.run_cache import parse_module, per_run, walk
from ci_lint.toml_cursor import Cursor, TomlValue

DYNAMIC = "<dyn>"  # one non-literal argv element of a Python list
SPLAT = "<*>"  # a `*args` element: any number of unknown arguments

_EXCLUDED_DIRS: frozenset[str] = frozenset(
    {"_vender", "_vendor", "vendor", "third_party", "fixtures", "testdata", "tests", "test", "docs", "target"}
)
_SCRIPT_ROOTS: tuple[str, ...] = ("ci/", "scripts/", ".github/scripts/")
_SCRIPT_SUFFIXES: frozenset[str] = frozenset({".py", ".sh", ".bash", ".ps1", ""})
_ROOT_SCRIPTS: frozenset[str] = frozenset({"lint", "test", "push", "ci.py"})
_TOML_SOURCES: frozenset[str] = frozenset({"ci.toml", "local-gate.toml", "bosn.toml"})
_TOML_COMMAND_KEYS: frozenset[str] = frozenset({"run", "command", "cmd", "exec", "script", "argv", "entrypoint"})
_YAML_COMMAND_RE = re.compile(r"^(?P<lead>\s*(?:-\s+)?)(?:run|command):(?:\s+(?P<value>.*))?$")
_BLOCK_SCALAR_RE = re.compile(r"^(?P<style>[|>])[+-]?\d*[+-]?\s*(?:#.*)?$")
_PY_RUNNER_RE = re.compile(r"(?i)(run|popen|system|call|check_output|sh$|shell|exec)")
_DOCKER_RE = re.compile(r"^\s*(?:RUN|CMD|ENTRYPOINT)\s+(?:--\S+\s+)*(?P<body>.*)$", re.IGNORECASE)


@dataclass(frozen=True)
class SourceFile:
    path: str  # repo-relative
    kind: str  # "yaml", "python", "shell", "toml" or "docker"
    text: str


@dataclass(frozen=True)
class SourceLine:
    """One logical line of command text (continuations already joined)."""

    text: str
    line: int


@dataclass(frozen=True)
class Reported:
    """One already-reported place, so nested commands report once."""

    path: str
    line: int
    what: str = ""


@dataclass(frozen=True)
class Command:
    tokens: tuple[str, ...]
    path: str
    line: int
    raw: str  # the source line(s), comments included, for allow markers
    directory: str = "."
    python_input: bool = False


def excluded_dir(rel: str) -> bool:
    return any(part in _EXCLUDED_DIRS for part in rel.split("/")[:-1])


def _excluded(rel: str) -> bool:
    name = rel.rsplit("/", 1)[-1]
    if excluded_dir(rel) or name.endswith(".md"):
        return True
    return name.endswith(".py") and (name.startswith("test_") or name.endswith("_test.py") or name == "conftest.py")


def _is_dockerfile(name: str) -> bool:
    return name == "Dockerfile" or name.startswith("Dockerfile.") or name.lower().endswith(".dockerfile")


def _is_yaml_source(rel: str) -> bool:
    if not rel.endswith((".yml", ".yaml")):
        return False
    if rel.startswith(".github/workflows/") or rel in ("action.yml", "action.yaml"):
        return True
    return rel.startswith((".github/actions/", "actions/")) and Path(rel).stem == "action"


def _script_kind(rel: str, text: str) -> str:
    first = text.split("\n", 1)[0]
    python_shebang = first.startswith("#!") and ("python" in first or "uv run" in first)
    return "python" if rel.endswith(".py") or python_shebang else "shell"


def _classify(rel: str, text: str) -> str | None:
    name = rel.rsplit("/", 1)[-1]
    if _is_yaml_source(rel):
        return "yaml"
    if _is_dockerfile(name):
        return "docker"
    if rel in _TOML_SOURCES:
        return "toml"
    in_script_root = rel.startswith(_SCRIPT_ROOTS) and Path(name).suffix in _SCRIPT_SUFFIXES
    if in_script_root or rel in _ROOT_SCRIPTS:
        return _script_kind(rel, text)
    return None


def python_source(rel: str, text: str) -> bool:
    return not _excluded(rel) and _classify(rel, text) == "python"


def source_files(repo_root: Path) -> list[SourceFile]:
    out: list[SourceFile] = []
    for rel in list_repo_files(repo_root):
        if _excluded(rel):
            continue
        name = rel.rsplit("/", 1)[-1]
        candidate = _is_yaml_source(rel) or _is_dockerfile(name) or rel in _TOML_SOURCES or rel in _ROOT_SCRIPTS
        if not candidate and not rel.startswith(_SCRIPT_ROOTS):
            continue
        text = read_source_text(repo_root / rel)
        if text is None:
            continue
        kind = _classify(rel, text)
        if kind is not None:
            out.append(SourceFile(rel, kind, text))
    return out


_CAT = "cat"
_BUILD = "build"


_PYTHON_INPUT = "\x00PYTHON"


def _interpreter_input(program: Program) -> str | None:
    if _shell_source(program) is None:
        return None
    if not re.fullmatch(r"python(?:3(?:\.\d+)?)?", program.name):
        return OTHER_OUTPUT
    args = iter(arg for arg in program.args if arg not in (ENV_DESTINATION, OTHER_OUTPUT))
    for arg in args:
        if arg == "-":
            return _PYTHON_INPUT
        if arg == "--":
            return _PYTHON_INPUT if next(args, "-") == "-" else OTHER_OUTPUT
        if arg in ("-W", "-X"):
            next(args, None)
        elif not re.fullmatch(r"-[bBdEiIOPqRsStuUv]+", arg):
            return OTHER_OUTPUT
    return _PYTHON_INPUT


def _document_destination(producer: str, consumer: str) -> str | None:
    """None means executable stdin. Otherwise preserve cat's output destination."""
    records = split_with_assignments(producer)
    if not records:
        return OTHER_OUTPUT
    program = resolve_program(records[0])
    if program.name != _CAT:
        return _interpreter_input(program)
    # cat reads stdin only without file operands or with an explicit dash.
    operands = [arg for arg in program.args if arg not in (OTHER_OUTPUT, ENV_DESTINATION)]
    if "-" not in operands and any(not arg.startswith("-") for arg in operands):
        return OTHER_OUTPUT
    destination = records[0][-1]
    if not consumer or destination in (OTHER_OUTPUT, ENV_DESTINATION):
        return destination
    target = split_with_assignments(consumer)
    if target:
        destination = _interpreter_input(resolve_program(target[0]))
        if destination != OTHER_OUTPUT:
            return destination
    # Preserve existing tee and Out-File destination handling.
    return split_with_assignments(producer + "|" + consumer)[0][-1]


_HERE_STRING = "<<<"
_STRIP_TABS = "<<-"


def _document_body(doc: Heredoc, line: SourceLine, source: Iterator[SourceLine]) -> Iterator[SourceLine]:
    if doc.operator == _HERE_STRING:
        try:
            if doc.word.startswith("$'") and doc.word.endswith("'"):
                value = ast.literal_eval(doc.word[1:])
                if isinstance(value, str):
                    yield from (SourceLine(part, line.line) for part in value.splitlines())
                return
            words = shlex.split(doc.word)
        except (SyntaxError, ValueError):
            return
        if len(words) == 1:
            yield SourceLine(words[0], line.line)
        return
    delimiter = doc.word.strip("\"'")
    for item in source:
        text = item.text.lstrip("\t") if doc.operator == _STRIP_TABS else item.text
        if text == delimiter:
            break
        yield SourceLine(text, item.line)


def _capture_python(body: Iterator[SourceLine], scripts: list[str] | None) -> None:
    script = list(body)
    if scripts is not None and script:
        # Keep the enclosing file's physical lines, including gaps in folded YAML.
        first = script[0].line
        lines = [""] * (script[-1].line - first + 1)
        for item in script:
            lines[item.line - first] = item.text
        scripts.append("\n" * (first - 1) + textwrap.dedent("\n".join(lines)))


def _shell_documents(lines: list[SourceLine], python: list[str] | None = None) -> list[SourceLine]:
    """Retain source sites for shell input and literal environment records."""
    if not any("<<" in line.text for line in lines):
        return lines
    result: list[SourceLine] = []
    source = iter(lines)
    ends = {item.text.strip(): item.line for item in lines}
    for line in source:
        result.append(line)
        for doc in heredoc_redirects(line.text):
            delimiter = doc.word.strip("\"'")
            if doc.operator != _HERE_STRING and ends.get(delimiter, 0) <= line.line:
                continue
            destination = _document_destination(doc.producer, doc.consumer)
            body = _document_body(doc, line, source)
            if destination == _PYTHON_INPUT:
                _capture_python(body, python)
                continue
            for item in body:
                if destination is None:
                    result.append(item)
                    continue
                if doc.operator != _HERE_STRING and doc.word == delimiter:
                    result.extend(SourceLine(body, item.line) for body in shell_bodies(item.text)[1:])
                if destination != OTHER_OUTPUT:
                    redirect = ' >> "$GITHUB_ENV"' if destination == ENV_DESTINATION else ""
                    result.append(SourceLine("echo " + shlex.quote(item.text) + redirect, item.line))
    return result


def _continued_commands(parts: list[SourceLine]) -> Iterator[SourceLine]:
    """Remove escaped newlines, retaining the physical start of each command."""
    ends: list[int] = []
    size = 0
    for part in parts:
        size += len(part.text)
        ends.append(size)
    text = "".join(part.text for part in parts)
    start = 0
    for end in (*command_boundaries(text), len(text)):
        fragment = text[start:end]
        if fragment.strip():
            index = bisect_right(ends, end - len(fragment.lstrip()))
            yield SourceLine(fragment, parts[index].line)
        start = end


def join_continuations(lines: list[SourceLine], *, docker: bool = False) -> list[SourceLine]:
    out: list[SourceLine] = []
    pending: list[SourceLine] = []
    for item in _shell_documents(lines):
        text = item.text
        if (len(text) - len(text.rstrip("\\"))) % 2 and not extract_inline_comment(text):
            pending.append(SourceLine(text[:-1], item.line))
        elif pending:
            pending.append(item)
            if docker:
                # A continued RUN still has just one Docker instruction prefix.
                out.append(SourceLine("".join(part.text for part in pending), pending[0].line))
            else:
                out.extend(_continued_commands(pending))
            pending.clear()
        else:
            out.append(item)
    if pending:
        out.extend(_continued_commands(pending))
    return out


def _indent(line: str) -> int:
    return len(line) - len(line.lstrip())


def _block_body(lines: list[str], start: int, column: int) -> list[SourceLine]:
    body: list[SourceLine] = []
    for index in range(start, len(lines)):
        line = lines[index]
        if line.strip() and _indent(line) <= column:
            break
        body.append(SourceLine(line.strip(), index + 1))
    return body


def _folded(body: list[SourceLine]) -> list[SourceLine]:
    kept = [item for item in body if item.text]
    return [SourceLine(" ".join(item.text for item in kept), kept[0].line)] if kept else []


def _unquote(value: str) -> str:
    """A YAML scalar written as one quoted string, without its quotes (a
    trailing comment stays on the line)."""

    match = re.match(r"""^(["'])(.*)\1(\s+#.*)?$""", value)
    return f"{match.group(2)}{match.group(3) or ''}" if match else value


def _fallback_command_lines(text: str) -> list[SourceLine]:
    lines = text.splitlines()
    out: list[SourceLine] = []
    index = 0
    while index < len(lines):
        match = _YAML_COMMAND_RE.match(lines[index])
        index += 1
        if match is None:
            continue
        value = (match.group("value") or "").strip()
        block = _BLOCK_SCALAR_RE.match(value)
        if block is None:
            if value:
                out.append(SourceLine(_unquote(value), index))
            continue
        body = _block_body(lines, index, len(match.group("lead")))
        index += len(body)
        out.extend(_folded(body) if block.group("style") == ">" else join_continuations(body))
    return out


def _decoded_block(command: str, lines: list[str], start: int) -> list[SourceLine]:
    """Use YAML's decoded newlines. Folding changes whitespace only, so each
    decoded line consumes the same non-whitespace characters in source order.
    """
    body: list[SourceLine] = []
    cursor = start  # one-based header number is the zero-based first content index
    for line in command.splitlines():
        if not line.strip():
            body.append(SourceLine(line, min(cursor + 1, len(lines))))
            cursor += 1
            continue
        while cursor < len(lines) and not lines[cursor].strip():
            cursor += 1
        site = cursor + 1
        remaining = len("".join(line.split()))
        while remaining > 0 and cursor < len(lines):
            remaining -= len("".join(lines[cursor].split()))
            cursor += 1
        body.append(SourceLine(line, site))
    return body


_YAML = "yaml"


def python_documents(src: SourceFile) -> list[SourceFile]:
    """Keep Python inputs separate so bindings cannot cross interpreter launches."""
    if "<<" not in src.text:
        return []
    scripts: list[str] = []
    lines = src.text.splitlines()
    if src.kind == _YAML:
        fields = execution_fields(src.text)
        for run in fields.runs if fields else ():
            if "<<" in run.command:
                start = run.span.line
                if lines[start - 1][run.span.col - 1 :].startswith(("|", ">")):
                    body = _decoded_block(run.command, lines, start)
                else:
                    body = [SourceLine(line, start) for line in run.command.splitlines()]
                _shell_documents(body, scripts)
    else:
        _shell_documents([SourceLine(line, n) for n, line in enumerate(lines, 1)], scripts)
    return [SourceFile(src.path, "python", script) for script in scripts]


def yaml_command_lines(text: str) -> list[SourceLine]:
    """Decode run scalars, retaining physical sites for block scripts and non-step commands."""
    fields = execution_fields(text)
    fallback = _fallback_command_lines(text)
    if not fields or not fields.runs:
        return fallback
    lines = text.splitlines()
    decoded: list[SourceLine] = []
    replaced: set[int] = set()
    for run in fields.runs:
        start = run.span.line
        raw = lines[start - 1]
        replaced.update(range(start, run.span.end_line + 1))
        if raw[run.span.col - 1 :].startswith(("|", ">")):
            decoded.extend(join_continuations(_decoded_block(run.command, lines, start)))
            continue
        comment = extract_inline_comment(raw)
        command = f"{run.command} {comment}".rstrip()
        decoded.extend(join_continuations([SourceLine(line, start) for line in command.splitlines()]))
    decoded.extend(item for item in fallback if item.line not in replaced)
    return sorted(decoded, key=lambda item: item.line)


def shell_lines(text: str) -> list[SourceLine]:
    return join_continuations([SourceLine(line, number) for number, line in enumerate(text.splitlines(), 1)])


def _shell_commands(path: str, lines: list[SourceLine]) -> list[Command]:
    out: list[Command] = []
    for item in lines:
        for body in shell_bodies(item.text):
            for tokens in split_commands(body):
                out.append(Command(tuple(tokens), path, item.line, item.text))
    return out


def _docker_commands(source: SourceFile) -> list[Command]:
    out: list[Command] = []
    lines = [SourceLine(line, n) for n, line in enumerate(source.text.splitlines(), 1)]
    for item in join_continuations(lines, docker=True):
        match = _DOCKER_RE.match(item.text)
        if match is None:
            continue
        body = match.group("body")
        if body.startswith("["):
            try:
                argv = json.loads(body)
            except ValueError:
                argv = None
            if isinstance(argv, list) and all(isinstance(a, str) for a in argv):
                out.append(Command(tuple(argv), source.path, item.line, item.text))
                continue
        out.extend(_shell_commands(source.path, [SourceLine(body, item.line)]))
    return out


def element_token(node: ast.expr) -> str:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.JoinedStr):
        return "".join(str(part.value) if isinstance(part, ast.Constant) else DYNAMIC for part in node.values)
    if isinstance(node, ast.Starred):
        return SPLAT
    if isinstance(node, ast.Name):
        for program in ("cargo", "soldr"):
            if program in node.id.lower():
                return program
    return DYNAMIC


def call_name(func: ast.expr) -> str:
    if isinstance(func, ast.Name):
        return func.id
    return func.attr if isinstance(func, ast.Attribute) else ""


def _node_tokens(node: ast.AST, context: SubprocessContext) -> list[tuple[str, ...]]:
    if isinstance(node, (ast.List, ast.Tuple)):
        if not any(isinstance(e, ast.Constant) and isinstance(e.value, str) for e in node.elts):
            return []
        tokens = tuple(element_token(e) for e in node.elts)
        # An argv starts with an executable. NAME=value is only an assignment
        # in shell source or after an explicit launcher such as env.
        return [] if _ENV_ASSIGN_RE.match(tokens[0]) else [tokens]
    if node in context.shell_strings:
        return _shell_tokens(context.shell_strings[node], keep_assignments=True)
    if isinstance(node, ast.Call) and node.args and _PY_RUNNER_RE.search(call_name(node.func)):
        first = node.args[0]
        if isinstance(first, ast.Constant) and isinstance(first.value, str):
            return [tuple(tokens) for tokens in split_commands(first.value)]
    return []


def parse_python(text: str) -> ast.Module | None:
    try:
        return parse_module(text)
    except (SyntaxError, ValueError):
        return None


def node_source(lines: list[str], node: ast.AST) -> SourceLine:
    """The source line(s) a node spans, as one SourceLine."""

    start = getattr(node, "lineno", 1)
    end = getattr(node, "end_lineno", None) or start
    return SourceLine("\n".join(lines[start - 1 : end]), start)


def _launches_item(loop: ast.For | ast.AsyncFor, launchers: set[ast.Call]) -> bool:
    """Keep nested argv literals when the loop passes them to a launcher."""
    names = {item.id for item in walk(loop.target) if isinstance(item, ast.Name)}
    for call in walk(loop):
        if isinstance(call, ast.Call) and (call in launchers or _PY_RUNNER_RE.search(call_name(call.func))):
            if any(isinstance(item, ast.Name) and item.id in names for item in walk(call)):
                return True
    return False


def compared_literals(tree: ast.Module, launchers: set[ast.Call]) -> set[int]:
    """Ids of the list/tuple literals an argv is compared WITH (`argv[:2] ==
    ["cargo", "fmt"]`, `x in (("cargo", "clippy"), ...)`): code that parses
    or blocks a command does not run it."""

    out: set[int] = set()
    for node in walk(tree):
        if isinstance(node, (ast.For, ast.AsyncFor, ast.comprehension)):
            if isinstance(node.iter, (ast.List, ast.Tuple)):
                out.add(id(node.iter))
                if isinstance(node, (ast.For, ast.AsyncFor)) and not _launches_item(node, launchers):
                    out.update(id(item) for item in node.iter.elts if isinstance(item, (ast.List, ast.Tuple)))
        if isinstance(node, ast.Compare):
            for side in (node.left, *node.comparators):
                if isinstance(side, (ast.List, ast.Tuple, ast.Set, ast.Dict)):
                    out.update(id(child) for child in walk(side))
    return out


_SUBPROCESS = "subprocess"
_CWD = "cwd"
_ARGS = "args"


def subprocess_calls(tree: ast.Module) -> list[ast.Call]:
    """Recognize standard subprocess launchers, including explicitly imported aliases."""
    return list(_subprocess_calls(tree))


@per_run
def _subprocess_calls(tree: ast.Module) -> tuple[ast.Call, ...]:
    modules = {_SUBPROCESS}
    names: set[str] = set()
    for node in walk(tree):
        if isinstance(node, ast.Import):
            modules.update(a.asname for a in node.names if a.name == _SUBPROCESS and a.asname)
        elif isinstance(node, ast.ImportFrom) and node.module == _SUBPROCESS and not node.level:
            names.update(a.asname or a.name for a in node.names if a.name in SUBPROCESS_METHODS)
    return tuple(
        node for node in walk(tree) if isinstance(node, ast.Call) and _subprocess_func(node.func, modules, names)
    )


def _subprocess_func(func: ast.expr, modules: set[str], names: set[str]) -> bool:
    if isinstance(func, ast.Name):
        return func.id in names
    return (
        isinstance(func, ast.Attribute)
        and isinstance(func.value, ast.Name)
        and func.value.id in modules
        and func.attr in SUBPROCESS_METHODS
    )


class SubprocessContext:
    """Look up literal working directories for string commands and argv nodes."""

    def __init__(self, tree: ast.Module) -> None:
        self._directories: dict[ast.AST, str] = {}
        self.shell_strings: dict[ast.AST, str] = {}
        self.launchers = set(subprocess_calls(tree))
        for call in self.launchers:
            keywords = {kw.arg: kw.value for kw in call.keywords}
            first = call.args[0] if call.args else keywords.get(_ARGS)
            shell = keywords.get("shell")
            if (
                isinstance(shell, ast.Constant)
                and shell.value is True
                and isinstance(first, ast.Constant)
                and isinstance(first.value, str)
            ):
                self.shell_strings[call] = first.value
            cwd = keywords.get(_CWD)
            if isinstance(cwd, ast.Constant) and isinstance(cwd.value, str):
                self._directories[call] = cwd.value
                if isinstance(first, (ast.List, ast.Tuple)):
                    self._directories[first] = cwd.value

    def directory(self, node: ast.AST) -> str:
        return self._directories.get(node, ".")


def _python_commands(source: SourceFile) -> list[Command]:
    tree = parse_python(source.text)
    if tree is None:
        return []
    lines = source.text.splitlines()
    out: list[Command] = []
    context = SubprocessContext(tree)
    compared = compared_literals(tree, context.launchers)
    for node in walk(tree):
        if id(node) in compared:
            continue
        for tokens in _node_tokens(node, context):
            where = node_source(lines, node)
            out.append(Command(tokens, source.path, where.line, where.text, context.directory(node)))
    return out


def _toml_values(value: TomlValue, key: str) -> list[list[str] | str]:
    """Every command-shaped value: an argv array or a shell string under a
    command key, at any depth."""

    if isinstance(value, dict):
        return [found for name, child in value.items() for found in _toml_values(child, name)]
    if isinstance(value, list):
        strings = [v for v in value if isinstance(v, str)]
        if key in _TOML_COMMAND_KEYS and value and len(strings) == len(value):
            return [strings]
        return [found for child in value for found in _toml_values(child, key)]
    if isinstance(value, str) and key in _TOML_COMMAND_KEYS:
        return [value]
    return []


@dataclass(frozen=True)
class TomlStatement:
    line: int
    text: str
    cursor: Cursor


def parse_toml_statements(text: str) -> list[TomlStatement]:
    """Decode each assignment with its table and first physical line.

    Validate the full document first so incomplete values are distinguishable
    from invalid files. Repeated array tables get independent source locations.
    """
    try:
        tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return []
    statements: list[TomlStatement] = []
    header = ""
    pending = ""
    start = 0
    for n, line in enumerate(text.splitlines(), 1):
        if not pending:
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            if line.lstrip().startswith("["):
                header = line + "\n"
                continue
            start = n
        pending += line + "\n"
        try:
            value = tomllib.loads(header + pending)
        except tomllib.TOMLDecodeError:
            continue
        statements.append(TomlStatement(start, pending, Cursor(value, "", [])))
        pending = ""
    return statements


def _toml_commands(source: SourceFile) -> list[Command]:
    out: list[Command] = []
    for stmt in parse_toml_statements(source.text):
        lines = stmt.text.splitlines()
        for value in _toml_values(stmt.cursor.table, ""):
            if isinstance(value, list):
                out.append(Command(tuple(value), source.path, stmt.line, lines[0]))
                continue
            offset = 0
            for text in value.splitlines():
                index = next((i for i in range(offset, len(lines)) if text.strip() in lines[i]), 0)
                offset = index + 1
                for tokens in split_commands(text):
                    out.append(Command(tuple(tokens), source.path, stmt.line + index, lines[index]))
    return out


def _file_commands(source: SourceFile) -> list[Command]:
    if source.kind == "yaml":
        return _shell_commands(source.path, yaml_command_lines(source.text))
    if source.kind == "python":
        return _python_commands(source)
    if source.kind == "toml":
        return _toml_commands(source)
    if source.kind == "docker":
        return _docker_commands(source)
    return _shell_commands(source.path, shell_lines(source.text))


# --- wrapper stripping -------------------------------------------------------

_PREFIX_WORDS: frozenset[str] = frozenset(
    {"sudo", "time", "then", "do", "if", "elif", "else", "while", "!", "{", "(", "nohup", "xargs", SPLAT}
)
_UV_VALUE_FLAGS: frozenset[str] = frozenset(
    {"--with", "--python", "-p", "--project", "--directory", "--group", "--extra", "--only-group", "--env-file",
     "--with-editable", "--with-requirements", "--from", "--index-url"}
)  # fmt: skip
_ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_PYTHON_RE = re.compile(r"^(python(\d(\.\d+)?)?|py|<dyn>)$")


@dataclass(frozen=True)
class Program:
    """The program a command really runs, wrappers stripped."""

    name: str  # "cargo", "ruff", ... ("" for none)
    args: tuple[str, ...]
    via_soldr: bool = False


def program_name(token: str) -> str:
    base = token.rsplit("/", 1)[-1]
    return re.split(r"@|==", base, maxsplit=1)[0].removesuffix(".exe")


def _skip_flags(tokens: tuple[str, ...], start: int, value_flags: frozenset[str]) -> int:
    index = start
    while index < len(tokens) and tokens[index].startswith("-") and tokens[index] not in ("-m", "--module", "--"):
        index += 2 if tokens[index] in value_flags else 1
    return index


def _module_or_self(tokens: tuple[str, ...], index: int) -> int:
    """Skip a `-m` / `--module` / `--` so the module or program comes next."""

    return index + 1 if index < len(tokens) and tokens[index] in ("-m", "--module", "--") else index


def _uv_tool_prefix(program: Program) -> int:
    tokens = (program.name, *program.args)
    for prefix in (("uvx",), ("uv", "tool", "run")):
        if tokens[: len(prefix)] == prefix:
            return len(prefix)
    return 0


@dataclass(frozen=True)
class Launch:
    tokens: tuple[str, ...]
    assignments: tuple[str, ...] = ()
    directory: str = "."


@dataclass(frozen=True)
class _Options:
    switches: str
    operands: str = ""
    long_operands: tuple[str, ...] = ()
    long_switches: tuple[str, ...] = ()


_COMMAND = "command"
_EXEC = "exec"
_ENV = "env"
_STDBUF = "stdbuf"
_OPTIONS = {
    _COMMAND: _Options("p"),  # -v and -V query names, never execute
    _EXEC: _Options("cl", "a"),
    _STDBUF: _Options("", "ioe", ("--input", "--output", "--error")),
    _ENV: _Options(
        "iv",
        "auCS",
        ("--argv0", "--unset", "--chdir", "--split-string"),
        (
            "--ignore-environment",
            "--debug",
            "--block-signal",
            "--default-signal",
            "--ignore-signal",
            "--list-signal-handling",
        ),
    ),
}
_BUILTIN = "builtin"
_CLEAR = frozenset({"i", "c"})
_CHDIR = frozenset({"-C", "--chdir"})
_SPLIT = frozenset({"-S", "--split-string"})


@dataclass(frozen=True)
class _Option:
    key: str = ""
    value: str | None = None
    clear: bool = False


def _option(word: str, spec: _Options) -> _Option | None:
    """Empty key for a switch, None for a query or unknown option."""
    if word.startswith("--"):
        key, sep, value = word.partition("=")
        if key in spec.long_operands:
            return _Option(key, value if sep else None)
        return _Option(clear=key == "--ignore-environment") if key in spec.long_switches else None
    clear = False
    for i, flag in enumerate(word[1:], 1):
        if flag in spec.operands:
            return _Option("-" + flag, word[i + 1 :] or None, clear)
        if flag not in spec.switches:
            return None
        clear |= flag in _CLEAR
    return _Option(clear=clear)


def _apply_operand(key: str, value: str, rest: tuple[str, ...], directory: str, assignments: dict[str, str]) -> Launch:
    if key in {"-u", "--unset"}:
        assignments.pop(value, None)
    elif key in _CHDIR:
        directory = posixpath.normpath(posixpath.join(directory, value))
    elif key in _SPLIT:
        try:
            rest = (*shlex.split(value), *rest)
        except ValueError:
            rest = ()
    return Launch(rest, directory=directory)


def _options(tokens: tuple[str, ...], spec: _Options, directory: str, assignments: dict[str, str]) -> Launch:
    rest = tokens[1:]
    while rest and rest[0].startswith("-"):
        word, rest = rest[0], rest[1:]
        if word in ("-", "--"):
            if word == "-" and spec is _OPTIONS[_ENV]:
                assignments.clear()
            break
        parsed = _option(word, spec)
        if parsed is None:
            return Launch(tokens)
        if parsed.clear:
            assignments.clear()
        key, value = parsed.key, parsed.value
        if not key:
            continue
        if value is None:
            if not rest:
                return Launch(tokens)
            value, rest = rest[0], rest[1:]
        result = _apply_operand(key, value, rest, directory, assignments)
        rest, directory = result.tokens, result.directory
    return Launch(rest, directory=directory)


def _strip_one(tokens: tuple[str, ...]) -> int:
    """How many leading tokens are wrapper, 0 when `tokens[0]` is the program."""

    if not tokens:
        return 0
    head = program_name(tokens[0])
    second = "".join(tokens[1:2])
    if head in _PREFIX_WORDS:
        return _module_or_self(tokens, _skip_flags(tokens, 1, frozenset({"-u", "--unset"})))
    if head == "nice":
        return _module_or_self(tokens, _skip_flags(tokens, 1, frozenset({"-n"})))
    if head == "timeout":
        return _module_or_self(tokens, _skip_flags(tokens, 1, frozenset({"-s", "-k", "--signal", "--kill-after"}))) + 1
    if head in ("uv", "poetry", "pipx") and second == "run":
        return _module_or_self(tokens, _skip_flags(tokens, 2, _UV_VALUE_FLAGS))
    if start := _uv_tool_prefix(Program(head, tokens[1:3])):
        return _module_or_self(tokens, _skip_flags(tokens, start, _UV_VALUE_FLAGS))
    if head == "rustup" and second == "run":
        return 3
    if second == "-m" and (_PYTHON_RE.match(head) or tokens[0].startswith("$")):
        return 2  # `"$VENV_PY" -m ruff`
    return 1 if tokens[0] == DYNAMIC and program_name(second) == "cargo" else 0


@lru_cache(maxsize=4096)
def launch(tokens: tuple[str, ...]) -> Launch:
    """Share wrapper boundaries, assignment tokens and invocation-local cwd."""
    directory = "."
    assignments: dict[str, str] = {}
    while tokens:
        head = tokens[0]
        if _ENV_ASSIGN_RE.match(head):
            assignments[head.partition("=")[0]] = head
            tokens = tokens[1:]
        elif tokens[0] == _BUILTIN and len(tokens) > 1 and tokens[1] in {_COMMAND, _EXEC}:
            tokens = tokens[1:]
        elif spec := _OPTIONS.get(program_name(head)):
            result = _options(tokens, spec, directory, assignments)
            if result.tokens == tokens:
                break
            tokens, directory = result.tokens, result.directory
        elif skip := _strip_one(tokens):
            tokens = tokens[skip:]
        else:
            break
    return Launch(tokens, tuple(assignments.values()), directory)


def unwrap_command(tokens: tuple[str, ...]) -> tuple[str, ...]:
    return launch(tokens).tokens


def build_arguments(tokens: tuple[str, ...]) -> tuple[str, ...]:
    """Only soldr build forwards its first separator's tail as Cargo options."""
    tokens = unwrap_command(tokens)
    if "--" in tokens:
        index = tokens.index("--")
        program = resolve_program(tokens[:index])
        if program.via_soldr and program.name == _BUILD:
            return tokens[:index] + tokens[index + 1 :]
    return tokens


# `"$SOLDR"` / `${SOLDR_BIN}`: a shell variable that names the soldr binary.
_SOLDR_VARIABLE_RE = re.compile(r"^\$\{?soldr(_bin|_exe)?\}?$", re.IGNORECASE)


def resolve_program(tokens: tuple[str, ...], *, soldr_variables: bool = False) -> Program:
    """The program `tokens` run, past wrappers and `soldr`. With
    `soldr_variables`, a variable that names the soldr binary counts as soldr."""

    tokens = unwrap_command(tokens)
    via_soldr = False
    while tokens and (
        program_name(tokens[0]) == "soldr" or (soldr_variables and _SOLDR_VARIABLE_RE.match(tokens[0]) is not None)
    ):
        via_soldr = True
        skip = _skip_flags(tokens, 1, frozenset({"--jobs", "--jobs-frontend"}))
        tokens = unwrap_command(tokens[skip:])
    if not tokens:
        return Program("", (), via_soldr)
    name = "cargo" if is_cargo_token(tokens[0]) else program_name(tokens[0])
    return Program(name, tokens[1:], via_soldr)


_CARGO_NAME = "cargo"
_SOLDR_TEST = frozenset({"test", "ci-test"})
_NEXTEST = "nextest"


def forwarded_nextest(program: Program) -> tuple[str, ...] | None:
    """Soldr test passes the arguments after its separator to nextest run."""
    if program.via_soldr and program.name in _SOLDR_TEST and "--" in program.args:
        return program.args[program.args.index("--") + 1 :]
    return None


_TEST_PROGRAMS = frozenset({"cargo", "cargo-nextest"})


def test_command(tokens: tuple[str, ...]) -> TestCommand | None:
    """Resolve wrappers once, then classify only the executable, never child argv."""
    program = resolve_program(tokens)
    forwarded = forwarded_nextest(program)
    if forwarded is not None:
        return TestCommand(_NEXTEST, forwarded)
    if program.via_soldr and program.name in _SOLDR_TEST:
        return TestCommand("cargo-test", program.args)
    if program.via_soldr and program.name == _NEXTEST:
        return find_test_invocation(("cargo", program.name, *program.args), executable_only=True)
    if program.name == _CARGO_NAME:
        sub = cargo_subcommand(program.args)
        return find_test_invocation((program.name, sub.name, *sub.args), executable_only=True)
    if program.name in _TEST_PROGRAMS:
        return find_test_invocation((program.name, *program.args), executable_only=True)
    return None


def cargo_subcommand(args: tuple[str, ...]) -> Program:
    """`cargo`'s subcommand and its arguments, past `+toolchain` and globals."""

    index = 0
    value_flags = frozenset({"--color", "--config", "-Z", "-C", "--manifest-path"})
    while index < len(args) and args[index].startswith(("+", "-")):
        index += 2 if args[index] in value_flags else 1
    return Program(args[index], args[index + 1 :]) if index < len(args) else Program("", ())


_SHELLS = frozenset({"bash", "sh", "dash", "zsh", "ksh", "ash"})
_SHELL_FILES = frozenset({"--rcfile", "--init-file"})


def _shell_source(program: Program) -> str | None:
    """Return a -c string, None for executable stdin, or empty for other input."""
    if program.name not in _SHELLS:
        return ""
    execute = stdin = False
    options = iter(arg for arg in program.args if arg not in (ENV_DESTINATION, OTHER_OUTPUT))
    for option in options:
        if option in ("--", "-"):
            option = next(options, "")
            break
        if option in _SHELL_FILES:
            next(options, None)
        elif option.startswith("--"):
            continue
        elif option.startswith(("-", "+")):
            if "n" in option and option.startswith("-"):
                return ""
            execute |= option.startswith("-") and "c" in option
            stdin |= option.startswith("-") and "s" in option
            if "o" in option or "O" in option:
                next(options, None)
        else:
            break
    else:
        option = ""
    if execute:
        return option
    return None if stdin or not option else ""


def assignment_commands(path: str, lines: list[SourceLine]) -> list[Command]:
    """Defer inherited stdout until the closing redirect of each shell group."""
    out: list[Command] = []
    pending: list[list[int]] = []
    for pos, item in enumerate(lines):
        following = lines[pos + 1].text if pos + 1 < len(lines) else ""
        for index, body in enumerate(shell_bodies(item.text)):
            # Substitution stdout is captured, independent of the enclosing group.
            groups = pending if index == 0 else []
            for words in split_with_assignments(body, following):
                tokens = words
                while tokens and tokens[0] in {"{", "("}:
                    groups.append([])
                    tokens = tokens[1:]
                if not tokens:
                    continue
                if tokens[0] in {"}", ")"} and groups:
                    _close_group(out, groups, tokens[-1])
                    continue
                if tokens[-1] == OTHER_OUTPUT:
                    tokens = tokens[:-1]
                elif groups and tokens[-1] != ENV_DESTINATION:
                    groups[-1].append(len(out))
                if tokens:
                    out.append(Command(tokens, path, item.line, item.text))
    return out


def _close_group(commands: list[Command], pending: list[list[int]], destination: str) -> None:
    members = pending.pop()
    if destination == ENV_DESTINATION:
        for index in members:
            cmd = commands[index]
            commands[index] = replace(cmd, tokens=(*cmd.tokens, ENV_DESTINATION))
    elif destination != OTHER_OUTPUT and pending:
        pending[-1].extend(members)


def _shell_tokens(text: str, keep_assignments: bool) -> list[tuple[str, ...]]:
    if keep_assignments:
        return [cmd.tokens for cmd in assignment_commands("", shell_lines(text))]
    out: list[tuple[str, ...]] = []
    for line in text.splitlines():
        for body in shell_bodies(line):
            out.extend(tuple(tokens) for tokens in split_commands(body))
    return out


def inline_shell(program: Program, *, keep_assignments: bool = False) -> list[tuple[str, ...]]:
    """Follow nested shell command strings, never script arguments."""
    pending = [program]
    out: list[tuple[str, ...]] = []
    while pending:
        for tokens in _shell_tokens(_shell_source(pending.pop()) or "", keep_assignments):
            out.append(tokens)
            pending.append(resolve_program(tokens))
    return out


def _expanded(source: SourceFile) -> list[Command]:
    """Bracket each inline shell like a subshell so cd stays local to its body."""
    out: list[Command] = []
    pending = list(reversed(_file_commands(source)))
    while pending:
        cmd = pending.pop()
        out.append(cmd)
        text = _shell_source(resolve_program(cmd.tokens))
        if text:
            out.append(
                Command(
                    ("(",), cmd.path, cmd.line, cmd.raw, posixpath.join(cmd.directory, launch(cmd.tokens).directory)
                )
            )
            pending.append(Command((")",), cmd.path, cmd.line, cmd.raw))
            for tokens in reversed(_shell_tokens(text, False)):
                pending.append(Command(tokens, cmd.path, cmd.line, cmd.raw))
    return out


def commands_in(rel: str, text: str) -> list[Command]:
    """One file's commands, from its text alone (a base revision, say)."""

    kind = None if _excluded(rel) else _classify(rel, text)
    return [] if kind is None else _expanded(SourceFile(rel, kind, text))


@dataclass(frozen=True)
class Scan:
    """The repository's sources and commands, read once for all three rules."""

    sources: tuple[SourceFile, ...]
    commands: tuple[Command, ...]


def scan_repo(repo_root: Path) -> Scan:
    sources = tuple(source_files(repo_root))
    return Scan(sources, tuple(command for source in sources for command in _expanded(source)))
