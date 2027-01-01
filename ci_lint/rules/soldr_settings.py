"""Static environment writes in CI command and configuration sources."""

from __future__ import annotations

import ast
import posixpath
import re
from collections.abc import Iterator
from dataclasses import dataclass, replace
from enum import Enum
from pathlib import Path

from ci_lint.gha_ast import execution_fields
from ci_lint.repo_files import list_repo_files, read_source_text
from ci_lint.rules.command_scan import (
    Command,
    Scan,
    SourceFile,
    SubprocessContext,
    assignment_commands,
    build_arguments,
    call_name,
    commands_in,
    compared_literals,
    element_token,
    excluded_dir,
    inline_shell,
    launch,
    parse_python,
    parse_toml_statements,
    python_documents,
    resolve_program,
    scan_repo,
    shell_lines,
    subprocess_calls,
    unwrap_command,
    yaml_command_lines,
)
from ci_lint.rules.test_invocations import ENV_DESTINATION, split_with_assignments
from ci_lint.run_cache import walk
from ci_lint.toml_cursor import Cursor


class SourceKind(Enum):
    PYTHON = "python"
    YAML = "yaml"
    TOML = "toml"
    SHELL = "shell"
    DOCKER = "docker"


_ENV_OUTPUT = frozenset({"echo", "printf", "Write-Output"})
_DICT = "dict"
_ENV_KEY = "env"
_ENV_METHODS = frozenset({"update", "setdefault"})
_INTERPRETERS = frozenset({"sh", "bash", "pwsh", "powershell", "python", "python3", "source", "."})


_PATH_CALLS = frozenset({"which", "str", "Path", "fspath"})
_EXE = re.compile(r"(?i)(?:.*[/\\])?soldr(?:\.exe)?|\$\{?(?:env:)?soldr(?:_?(?:bin|exe|under_?test|path|driver))?\}?")
_LAUNCH = frozenset({"output", "run", "check_call", "check_output", "Popen", "call", "run_captured", "subprocess_run"})


def _soldr_path(node: ast.expr, aliases: set[str]) -> bool:
    if isinstance(node, ast.Constant):
        return bool(_EXE.fullmatch(str(node.value)))
    if isinstance(node, ast.JoinedStr) and node.values:
        return _soldr_path(node.values[0], aliases)
    if isinstance(node, ast.Name):
        return node.id in aliases or bool(_EXE.fullmatch("$" + node.id))
    if isinstance(node, ast.Call):
        return call_name(node.func) in _PATH_CALLS and bool(node.args) and _soldr_path(node.args[0], aliases)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
        return _soldr_path(node.right, aliases)
    return False


def _aliases(tree: ast.Module) -> set[str]:
    """Include path factories returning a Soldr executable, e.g. a matrix driver."""
    factories = {
        fn.name
        for fn in walk(tree)
        if isinstance(fn, ast.FunctionDef)
        if any(isinstance(stmt, ast.Return) and stmt.value and _soldr_path(stmt.value, set()) for stmt in fn.body)
    }
    aliases: set[str] = set()
    for node in walk(tree):
        if not isinstance(node, ast.Assign):
            continue
        factory = any(isinstance(c, ast.Call) and call_name(c.func) in factories for c in walk(node.value))
        if factory or _soldr_path(node.value, aliases):
            aliases.update(t.id for t in node.targets if isinstance(t, ast.Name))
    return aliases


def _names_soldr(tree: ast.Module) -> bool:
    """`_soldr_path` can only match a literal or a name that spells soldr."""

    return any(
        "soldr" in str(node.value if isinstance(node, ast.Constant) else node.id).lower()
        for node in walk(tree)
        if isinstance(node, (ast.Constant, ast.Name))
    )


def _soldr_argv(src: SourceFile) -> Iterator[Command]:
    """Include variadic launchers, executable aliases and conditional splats."""
    tree = parse_python(src.text)
    if tree is None or not _names_soldr(tree):
        return
    aliases = _aliases(tree)
    context = SubprocessContext(tree)
    compared = compared_literals(tree, context.launchers)
    for node in walk(tree):
        if id(node) in compared:
            continue
        if isinstance(node, (ast.List, ast.Tuple)):
            argv = node.elts
        elif isinstance(node, ast.Call) and call_name(node.func) in _LAUNCH:
            argv = node.args
        else:
            continue
        if not argv or not _soldr_path(argv[0], aliases):
            continue
        tokens = ["soldr"]
        for arg in argv[1:]:
            if isinstance(arg, ast.Starred):
                tokens.extend(element_token(v) for v in walk(arg) if isinstance(v, ast.Constant))
            else:
                tokens.append(element_token(arg))
        yield Command(tuple(tokens), src.path, node.lineno, "", context.directory(node))


_CONFIGS = (".cargo/config", ".cargo/config.toml", ".soldr/config.toml", ".config/nextest.toml")
_CONFIG_NAMES = {
    "build.jobs": "CARGO_BUILD_JOBS",
    "build.rustflags": "RUSTFLAGS",
    "jobs.max_parallel_compiles": "SOLDR_JOBS",
    "jobs.adaptive": "SOLDR_ADAPTIVE_ADMISSION",
}


def _config_entries(path: str, line: int, cursor: Cursor) -> Iterator[Setting]:
    for field, value in cursor.table.items():
        key = cursor.key_path(field)
        if isinstance(value, dict):
            yield from _config_entries(path, line, Cursor(value, key, []))
            continue
        name = _CONFIG_NAMES.get(key, key.removeprefix("env.").removesuffix(".value"))
        if path.endswith("/nextest.toml") and re.fullmatch(r"profile\.[^.]+\.test-threads", key):
            name = "NEXTEST_TEST_THREADS"
        if key.startswith("target.") and key.endswith(".rustflags"):
            name = "RUSTFLAGS"
        text = " ".join(map(str, value)) if isinstance(value, list) else str(value)
        yield Setting(path, line, name, text)


def _config_settings(src: SourceFile) -> Iterator[Setting]:
    for stmt in parse_toml_statements(src.text):
        yield from _config_entries(src.path, stmt.line, stmt.cursor)


OFF = frozenset({"0", "false", "off", "no"})
_OFF_BRANCH = re.compile(r"""(?:&&|\|\|)\s*['"]?(?:0|false|off|no)['"]?(?=\s|\}|$)""", re.I)


def explicitly_off(value: str) -> bool:
    return value.lower() in OFF or (value.startswith("${{") and bool(_OFF_BRANCH.search(value)))


_MAPPING = re.compile(
    r"""(?:^\s*(?:-\s*)?|[{,]\s*)['"]?([A-Z][A-Z0-9_]*)['"]?\s*:\s*(['"]?\$\{\{.*?\}\}['"]?|[^,}#]+)"""
)
_ASSIGN = re.compile(r"(?i)(?:\$env:)?([A-Z][A-Z0-9_]*)\+?=(.*)")
_DECLARATIONS = frozenset({"export", "local", "declare", "readonly", "typeset"})
_NAME = re.compile(r"[a-zA-Z_][a-zA-Z0-9_]*")
_BUILTIN = "builtin"
_EXPORT = "export"
_SET = "set"


@dataclass(frozen=True)
class Setting:
    path: str
    line: int
    name: str
    value: str
    yaml_mapping: bool = False
    raw: str = ""


@dataclass(frozen=True)
class ConsumerScan(Scan):
    writes: tuple[Setting, ...]
    arrays: tuple[Command, ...]


_SHELL_SOURCES = frozenset({SourceKind.YAML, SourceKind.SHELL})
_ARRAY = re.compile(r"^\s*(?:declare\s+-a\s+)?\w+=\((.*)$")


@dataclass(frozen=True)
class _ArrayCommand:
    command: Command
    end: int


_SHELL_PART = re.compile(r"""\\.|'[^']*'|"(?:\\.|[^"\\])*"|(?:^|\s)#.*|[()]""")


def _array_tokens(path: str, start: int, end: int, raw: str) -> Iterator[_ArrayCommand]:
    for tokens in split_with_assignments(raw):
        yield _ArrayCommand(Command(tokens, path, start, raw), end)


def _array_commands(src: SourceFile) -> Iterator[_ArrayCommand]:
    """A Bash argv array stores the executable inside the assignment prefix."""
    kind = SourceKind(src.kind)
    if kind not in _SHELL_SOURCES or "=(" not in src.text:
        return
    lines = yaml_command_lines(src.text) if kind is SourceKind.YAML else shell_lines(src.text)
    depth = 1
    start = 0
    words: list[str] = []
    for line in lines:
        body = line.text
        if not start:
            match = _ARRAY.fullmatch(body)
            if not match:
                continue
            start = line.line
            body = match[1]
        for part in _SHELL_PART.finditer(body):
            token = part[0]
            if token.lstrip().startswith("#"):
                body = body[: part.start()]
                break
            depth += int(token == "(") - int(token == ")")
            if not depth:
                # A semicolon or logical operator can start a new command on this line.
                yield from _array_tokens(src.path, line.line, line.line, body[part.end() :])
                body = body[: part.start()]
                break
        words.append(body)
        if not depth:
            depth = 1
            yield from _array_tokens(src.path, start, line.line, " ".join(words))
            words.clear()
            start = 0


_CD = "cd"
_CARGO_PROGRAMS = frozenset({"cargo", "build"})
_CARGO_FILES = ("config", "config.toml")
_SCRIPT_SUFFIXES = frozenset({"", ".py", ".sh", ".ps1", ".bash"})


@dataclass(frozen=True)
class _Execution:
    path: str
    directory: str = "."
    configs: tuple[str, ...] = ()


def _locations(src: SourceFile, commands: list[Command], initial: str) -> Iterator[_Execution]:
    """Track literal cd within a step and pass its directory to delegated scripts."""
    fields = execution_fields(src.text) if SourceKind(src.kind) is SourceKind.YAML else None
    directories = (
        {line: run for run in fields.runs for line in range(run.span.line, run.span.end_line + 1)} if fields else {}
    )
    cwd_stack = [initial]
    previous = None
    for cmd in sorted(commands, key=lambda c: c.line):
        step = directories.get(cmd.line)
        if step != previous:
            cwd_stack = [step.directory if step else initial]
            previous = step
        cwd = posixpath.normpath(posixpath.join(cwd_stack[-1], cmd.directory, launch(cmd.tokens).directory))
        program = resolve_program(cmd.tokens)
        if cmd.tokens == ("(",):
            cwd_stack.append(cwd)
        elif cmd.tokens == (")",):
            if len(cwd_stack) > 1:
                cwd_stack.pop()
        elif program.name == _CD and program.args:
            cwd_stack[-1] = posixpath.normpath(posixpath.join(cwd, program.args[-1]))
        elif program.via_soldr or program.name == _CARGO:
            files = (
                tuple(
                    posixpath.normpath(posixpath.join(cwd, value))
                    for value in _config_arguments(cmd)
                    if "=" not in value and "$" not in value
                )
                if program.name in _CARGO_PROGRAMS
                else ()
            )
            yield _Execution("", cwd, files)
        elif name := _script_name(cmd):
            yield _Execution(posixpath.normpath(posixpath.join(cwd, name.replace("\\", "/"))), cwd)


def _script_name(cmd: Command) -> str:
    program = resolve_program(cmd.tokens)
    if program.name in _INTERPRETERS:
        return next((arg for arg in program.args if not arg.startswith("-")), "")
    argv = unwrap_command(cmd.tokens)
    return argv[0] if argv else ""


def _cargo_configs(directory: str, paths: set[str]) -> Iterator[str]:
    path = Path(posixpath.normpath(directory))
    for base in (path, *path.parents):
        for name in _CARGO_FILES:
            candidate = (base / ".cargo" / name).as_posix()
            if candidate in paths:
                yield candidate
                break  # Cargo prefers the extensionless file if both exist.


def _load_script(root: Path, path: str) -> SourceFile | None:
    if excluded_dir(path) or Path(path).suffix not in _SCRIPT_SUFFIXES or (root / path).is_symlink():
        return None
    text = read_source_text(root / path)
    if not text:
        return None
    return SourceFile(path, "python" if path.endswith(".py") else "shell", text)


def _commands(
    src: SourceFile, original: list[Command], arrays: list[Command], embedded: list[SourceFile]
) -> list[Command]:
    items = list(_array_commands(src))
    covered = {n for a in items for n in range(a.command.line, a.end + 1)}
    commands = [cmd for cmd in original if cmd.line not in covered]
    commands.extend(a.command for a in items)
    arrays.extend(_normalize(a.command) for a in items)
    if SourceKind(src.kind) is SourceKind.PYTHON and "-" in src.text:
        commands.extend(_soldr_argv(src))
    if SourceKind(src.kind) in _SHELL_SOURCES:
        for script in python_documents(src):
            embedded.append(script)
            calls = [replace(c, path=src.path) for c in commands_in("ci/input.py", script.text)]
            calls.extend(_soldr_argv(script))
            commands.extend(replace(c, python_input=True) for c in calls)
            if SourceKind(src.kind) is SourceKind.YAML:
                arrays.extend(calls)
    return [_normalize(cmd) for cmd in commands]


def _config_sources(root: Path, paths: set[str]) -> Iterator[SourceFile]:
    for path in sorted(paths):
        if not (root / path).is_symlink() and (root / path).resolve().is_relative_to(root.resolve()):
            yield SourceFile(path, "toml", read_source_text(root / path) or "")


def consumer_scan(root: Path, scan: Scan | None = None) -> ConsumerScan:
    if isinstance(scan, ConsumerScan):
        return scan
    base = scan or scan_repo(root)
    paths = set(list_repo_files(root))
    sources = {src.path: src for src in base.sources}
    indexed: dict[str, list[Command]] = {}
    for cmd in base.commands:
        indexed.setdefault(cmd.path, []).append(cmd)
    arrays: list[Command] = []
    embedded: list[SourceFile] = []
    commands = {path: _commands(src, indexed.get(path, []), arrays, embedded) for path, src in sources.items()}
    pending = [_Execution(path) for path in sources]
    seen: set[_Execution] = set()
    configs = set(_cargo_configs(".", paths)) | set(_CONFIGS[2:])
    while pending:
        site = pending.pop()
        if site in seen or site.path not in paths:
            continue
        seen.add(site)
        if site.path not in sources:
            src = _load_script(root, site.path)
            if not src:
                continue
            sources[site.path] = src
            name = "ci/step.py" if SourceKind(src.kind) is SourceKind.PYTHON else "ci/step.sh"
            original = [replace(c, path=src.path) for c in commands_in(name, src.text)]
            commands[site.path] = _commands(src, original, arrays, embedded)
        for target in _locations(sources[site.path], commands[site.path], site.directory):
            if target.path:
                pending.append(target)
            else:
                configs.update(_cargo_configs(target.directory, paths))
                configs.update(target.configs)
    expanded = Scan(
        (*sources.values(), *_config_sources(root, configs & paths)),
        tuple(c for group in commands.values() for c in group),
    )
    writes = list(settings(expanded, configs))
    for script in embedded:
        writes.extend(_python_settings(script))
    return ConsumerScan(expanded.sources, expanded.commands, tuple(writes), tuple(arrays))


def _normalize(cmd: Command) -> Command:
    tokens = tuple("soldr" if _EXE.fullmatch(t) else t for t in cmd.tokens)
    return replace(cmd, tokens=tokens)


_PRINTF = "printf"
_ECHO = "echo"
_ESCAPES = {"n": "\n", "r": "\r", "\\": "\\"}
_ENABLE_ESCAPES = "e"


def _record_escapes(value: str) -> str:
    return re.sub(r"\\([nr\\])", lambda m: _ESCAPES[m[1]], value)


def _echo_text(words: tuple[str, ...]) -> str:
    escapes = False
    while words and re.fullmatch("-[neE]+", words[0]):
        for flag in words[0]:
            if flag in "eE":
                escapes = flag == _ENABLE_ESCAPES
        words = words[1:]
    value = " ".join(words)
    return _record_escapes(value) if escapes else value


def _printf_value(code: str, chunk: Iterator[str]) -> str:
    if code == "%%":
        return "%"
    value = next(chunk, "")
    if code == "%b":
        return _record_escapes(value)
    if code == "%s":
        return value
    if not value:
        return "0"
    if re.fullmatch(r"[+-]?[0-9]{1,20}", value):
        return str(int(value))
    return value


def _output_assignments(cmd: Command) -> tuple[str, ...]:
    if ENV_DESTINATION not in cmd.tokens:
        return ()
    words = cmd.tokens[1:-1]
    if cmd.tokens[0] == _ECHO:
        return tuple(_echo_text(words).splitlines())
    if cmd.tokens[0] != _PRINTF or not words:
        return tuple(" ".join(words).splitlines())
    offset = 1 if words[0] == "--" and len(words) > 1 else 0
    fmt = _record_escapes(words[offset])
    values = words[offset + 1 :]
    conversions = re.compile(r"%[%sbdiu]")
    size = sum(m[0] != "%%" for m in conversions.finditer(fmt))
    if not size:
        return tuple(fmt.splitlines())

    lines: list[str] = []
    for index in range(0, max(1, len(values)), size):
        chunk = iter(values[index : index + size])
        lines.append(conversions.sub(lambda m: _printf_value(m[0], chunk), fmt))
    return tuple("".join(lines).splitlines())


def _declaration_assignments(words: tuple[str, ...]) -> Iterator[str]:
    for operand in words[1:]:
        if words[0] == _EXPORT and operand.startswith("-") and "n" in operand:
            return
        if operand.startswith("+") and "x" in operand:
            return
        if operand.startswith("-") or _NAME.fullmatch(operand):
            continue
        yield operand


def _assignment_words(cmd: Command) -> Iterator[str]:
    parsed = launch(cmd.tokens)
    yield from parsed.assignments
    words = parsed.tokens
    if words and words[0] == _BUILTIN:
        words = words[1:]
    if not words:
        return
    head = words[0]
    if head.lower().startswith("$env:"):
        yield "".join(words)
    elif head in _ENV_OUTPUT:
        yield from _output_assignments(replace(cmd, tokens=words))
    elif head in _DECLARATIONS:
        yield from _declaration_assignments(words)
    elif head == _SET:
        yield from words[1:2]
    else:
        for operand in words:
            if not _ASSIGN.fullmatch(operand):
                break
            yield operand


def _shell_settings(cmd: Command) -> Iterator[Setting]:
    for word in _assignment_words(cmd):
        if match := _ASSIGN.fullmatch(word):
            yield Setting(cmd.path, cmd.line, match[1], match[2], raw=cmd.raw)


def _python_value(node: ast.expr) -> str:
    if isinstance(node, ast.Constant):
        if isinstance(node.value, bytes):
            return node.value.decode("utf-8", errors="replace")
        return "" if node.value is None else str(node.value)
    return "<dynamic>"


_COPY = "copy"


def _environment(node: ast.expr, copies: set[str]) -> bool:
    if isinstance(node, ast.Name) and node.id in copies:
        return True
    return bool(re.search(r"(?:^|_)(?:env|environb?|environment)(?:_|$)", call_name(node), re.I))


def _dict_settings(src: SourceFile, node: ast.expr) -> Iterator[Setting]:
    # dict constructors, unpacking and unions all apply later keys last.
    yield from {entry.name: entry for entry in _mapping_entries(src, node)}.values()


def _mapping_entries(src: SourceFile, node: ast.expr) -> Iterator[Setting]:
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
        yield from _mapping_entries(src, node.left)
        yield from _mapping_entries(src, node.right)
    elif isinstance(node, ast.Call) and call_name(node.func) == _DICT:
        yield from _method_settings(src, node)
    elif isinstance(node, (ast.List, ast.Tuple)):
        for pair in node.elts:
            if (
                isinstance(pair, (ast.List, ast.Tuple))
                and len(pair.elts) == 2
                and isinstance(pair.elts[0], ast.Constant)
            ):
                yield Setting(src.path, pair.lineno, _python_value(pair.elts[0]), _python_value(pair.elts[1]))
    elif isinstance(node, ast.Dict):
        for key, value in zip(node.keys, node.values):
            if key is None:
                yield from _mapping_entries(src, value)
            elif isinstance(key, ast.Constant):
                yield Setting(src.path, key.lineno, _python_value(key), _python_value(value))


def _mapping_sources(node: ast.expr) -> Iterator[ast.expr]:
    """Only unpacked values and positional dict arguments supply mapping keys."""
    if isinstance(node, ast.Dict):
        for key, value in zip(node.keys, node.values):
            if key is None:
                yield value
    elif isinstance(node, ast.Call) and call_name(node.func) == _DICT:
        yield from node.args
        yield from (kw.value for kw in node.keywords if kw.arg is None)


def _environment_source(node: ast.expr, copies: set[str]) -> bool:
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
        return _environment_source(node.left, copies) or _environment_source(node.right, copies)
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == _COPY:
        return _environment_source(node.func.value, copies)
    if isinstance(node, (ast.Name, ast.Attribute)):
        return _environment(node, copies)
    return any(_environment_source(arg, copies) for arg in _mapping_sources(node))


def _assignment_settings(
    src: SourceFile, node: ast.Assign | ast.AnnAssign | ast.AugAssign, copies: set[str], bindings: set[ast.Name]
) -> Iterator[Setting]:
    if node.value is None:
        return
    for target in node.targets if isinstance(node, ast.Assign) else [node.target]:
        if isinstance(target, ast.Name):
            if target in bindings or _environment_source(node.value, copies):
                copies.add(target.id)
            else:
                copies.discard(target.id)
        if (
            isinstance(target, ast.Subscript)
            and isinstance(target.slice, ast.Constant)
            and _environment(target.value, copies)
        ):
            yield Setting(src.path, node.lineno, _python_value(target.slice), _python_value(node.value))
        elif _environment(target, copies):
            yield from _dict_settings(src, node.value)


_OS = "os"
_PUTENV = "putenv"


def _putenv_names(tree: ast.Module) -> set[str]:
    names = {"os.putenv"}
    for node in walk(tree):
        if isinstance(node, ast.Import):
            names.update(f"{alias.asname}.putenv" for alias in node.names if alias.name == _OS and alias.asname)
        elif isinstance(node, ast.ImportFrom) and node.module == _OS and not node.level:
            names.update(alias.asname or alias.name for alias in node.names if alias.name == _PUTENV)
    return names


def _writes_env(func: ast.expr, putenv: set[str], copies: set[str]) -> bool:
    if isinstance(func, ast.Name):
        return func.id in putenv
    if not isinstance(func, ast.Attribute):
        return False
    if func.attr == _PUTENV:
        return isinstance(func.value, ast.Name) and f"{func.value.id}.putenv" in putenv
    return func.attr in _ENV_METHODS and _environment(func.value, copies)


_SCOPES = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)


def _environment_bindings(tree: ast.Module) -> set[ast.Name]:
    """Bind each env=name use to the preceding assignment in this lexical scope."""
    uses = {
        kw.value
        for call in subprocess_calls(tree)
        for kw in call.keywords
        if kw.arg == _ENV_KEY and isinstance(kw.value, ast.Name)
    }
    # Scan backwards so each binding has a start and a final use. Augmented
    # updates mutate the same mapping and do not start a new binding.
    boundaries: set[ast.Name] = set()

    def visit(node: ast.AST, pending: dict[str, ast.Name]) -> None:
        if isinstance(node, _SCOPES):
            pending = {}
        if isinstance(node, ast.Name) and node in uses:
            pending.setdefault(node.id, node)
        if isinstance(node, (ast.Assign, ast.AnnAssign)):
            for target in node.targets if isinstance(node, ast.Assign) else [node.target]:
                if isinstance(target, ast.Name) and target.id in pending:
                    boundaries.update((target, pending.pop(target.id)))
        for child in reversed(list(ast.iter_child_nodes(node))):
            visit(child, pending)

    if uses:
        visit(tree, {})
    return boundaries


def _python_settings(src: SourceFile) -> Iterator[Setting]:
    tree = parse_python(src.text)
    if tree is None:
        return
    yield from _visit_settings(src, tree, _putenv_names(tree), set(), _environment_bindings(tree))


def _visit_settings(
    src: SourceFile, node: ast.AST, putenv: set[str], copies: set[str], bindings: set[ast.Name]
) -> Iterator[Setting]:
    """Process writes in source order. Keep local bindings within their lexical scope."""
    if isinstance(node, _SCOPES):
        copies = set()
    if isinstance(node, (ast.Assign, ast.AnnAssign)):
        yield from _assignment_settings(src, node, copies, bindings)
    elif isinstance(node, ast.AugAssign) and isinstance(node.op, ast.Add) and isinstance(node.target, ast.Subscript):
        yield from _assignment_settings(src, node, copies, bindings)
    elif isinstance(node, ast.AugAssign) and isinstance(node.op, ast.BitOr) and _environment(node.target, copies):
        yield from _dict_settings(src, node.value)
    elif isinstance(node, ast.keyword) and node.arg == _ENV_KEY:
        if isinstance(node.value, ast.Name) and node.value in bindings:
            copies.discard(node.value.id)
        yield from _dict_settings(src, node.value)
    elif isinstance(node, ast.Call) and _writes_env(node.func, putenv, copies):
        yield from {entry.name: entry for entry in _method_settings(src, node)}.values()
    for child in ast.iter_child_nodes(node):
        yield from _visit_settings(src, child, putenv, copies, bindings)


def _method_settings(src: SourceFile, node: ast.Call) -> Iterator[Setting]:
    for arg in node.args:
        yield from _dict_settings(src, arg)
    for kw in node.keywords:
        if kw.arg:
            yield Setting(src.path, kw.lineno, kw.arg, _python_value(kw.value))
        else:
            yield from _dict_settings(src, kw.value)
    if len(node.args) == 2 and isinstance(node.args[0], ast.Constant):
        yield Setting(src.path, node.lineno, _python_value(node.args[0]), _python_value(node.args[1]))


def _config_arguments(cmd: Command) -> Iterator[str]:
    program = resolve_program(cmd.tokens)
    if not program.via_soldr and program.name != _CARGO:
        return
    args = iter(build_arguments(cmd.tokens))
    for arg in args:
        if arg == "--":
            break
        if arg == "--config":
            value = next(args, "")
        elif arg.startswith("--config="):
            value = arg.partition("=")[2]
        else:
            continue
        yield value


def _inline_config(cmd: Command) -> Iterator[Setting]:
    for value in _config_arguments(cmd):
        for stmt in parse_toml_statements(value):
            yield from _config_entries(cmd.path, cmd.line, stmt.cursor)


_CARGO = "cargo"


def _command_settings(scan: Scan) -> Iterator[Setting]:
    for cmd in scan.commands:
        if "--config" in cmd.raw or any(t.startswith("--config") for t in cmd.tokens):
            yield from _inline_config(cmd)
        if cmd.python_input or cmd.path.endswith((".py", ".toml")):
            yield from _shell_settings(cmd)
        for tokens in inline_shell(resolve_program(cmd.tokens), keep_assignments=True):
            yield from _shell_settings(Command(tokens, cmd.path, cmd.line, cmd.raw))


def settings(scan: Scan, configs: set[str]) -> Iterator[Setting]:
    yield from _command_settings(scan)
    for src in scan.sources:
        if src.path in configs:
            yield from _config_settings(src)
        elif SourceKind(src.kind) is SourceKind.PYTHON:
            yield from _python_settings(src)
        else:
            lines = yaml_command_lines(src.text) if SourceKind(src.kind) is SourceKind.YAML else shell_lines(src.text)
            for cmd in assignment_commands(src.path, lines):
                yield from _shell_settings(cmd)
        if SourceKind(src.kind) is SourceKind.YAML:
            yield from _yaml_settings(src)


def _yaml_settings(src: SourceFile) -> Iterator[Setting]:
    fields = execution_fields(src.text)
    if fields is not None:
        for field in fields.environment:
            yield Setting(src.path, field.span.line, field.key, field.value.strip(), yaml_mapping=True)
        return
    # Without YAML tooling, keep the line fallback out of command payloads.
    commands = {item.line for item in yaml_command_lines(src.text)}
    for n, line in enumerate(src.text.splitlines(), 1):
        if n in commands or line.lstrip().startswith("#"):
            continue
        for match in _MAPPING.finditer(line):
            yield Setting(src.path, n, match[1], match[2].strip().strip("'\""), yaml_mapping=True)
