"""Static evidence for the Forge CI Python lint toolchain."""

import ast
import json
import re
import shlex
import tomllib
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from ci_lint.run_cache import parse_module, walk
from ci_lint.soldr_lint_steps import pins_soldr_below
from ci_lint.toml_cursor import TomlValue
from ci_lint.yaml_io import YamlValue, load_yaml_file

LEGACY_TOOLS = frozenset({"black", "flake8", "isort", "mypy", "pylint", "pyright"})
TYPECHECK_TOOLS = frozenset({"basedpyright", "pyrighter"})
LINT_TOOLS = LEGACY_TOOLS | TYPECHECK_TOOLS | {"ruff", "shellcheck"}
ENTRYPOINTS = frozenset(
    {
        "ci-attestations.yml",
        "ci.py",
        "lint",
        "lint.py",
        "push",
        "Makefile",
        "justfile",
        "Justfile",
        "tox.ini",
        "noxfile.py",
        "package.json",
        "local-gate.toml",
        ".pre-commit-config.yaml",
        ".pre-commit-config.yml",
    }
)
VALUE_OPTIONS = frozenset(
    {
        "--with",
        "--with-editable",
        "--with-requirements",
        "--python",
        "-p",
        "--project",
        "--directory",
        "--group",
        "--only-group",
        "--from",
    }
)


def _toml(path: Path) -> dict[str, TomlValue]:
    try:
        return tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def has_basedpyright_config(repo: Path) -> bool:
    tools = _toml(repo / "pyproject.toml").get("tool", {})
    if isinstance(tools, dict) and (
        isinstance(tools.get("pyrighter"), dict) or isinstance(tools.get("basedpyright"), dict)
    ):
        return True
    try:
        return isinstance(json.loads((repo / "pyrightconfig.json").read_text(encoding="utf-8")), dict)
    except (OSError, ValueError):
        return False


def _rules(options: dict[str, TomlValue], first: str, second: str) -> set[str]:
    out: set[str] = set()
    for key in (first, second):
        val = options.get(key)
        if isinstance(val, list):
            for value in val:
                if isinstance(value, str):
                    out.add(value)
    return out


def selects_imports(options: dict[str, TomlValue]) -> bool:
    selected = _rules(options, "select", "extend-select")
    ignored = _rules(options, "ignore", "extend-ignore")
    return bool({"I", "ALL"} & selected) and not {"I", "I001"} & ignored


def ruff_config(repo: Path) -> dict[str, TomlValue]:
    for name in (".ruff.toml", "ruff.toml", "pyproject.toml"):
        path = repo / name
        if path.is_file():
            config: TomlValue = _toml(path)
            if name == "pyproject.toml" and isinstance(config, dict):
                tools = config.get("tool", {})
                config = tools.get("ruff", {}) if isinstance(tools, dict) else {}
            lint = config.get("lint", config) if isinstance(config, dict) else {}
            return lint if isinstance(lint, dict) else {}
    return {}


def lint_command(tokens: list[str], tools: frozenset[str] = LINT_TOOLS) -> tuple[str, ...]:
    """Recognize literal invocations, excluding tool dependency arguments."""
    words = iter(tokens)
    for token in words:
        if not token or re.match(r"^[A-Za-z_][A-Za-z_0-9]*=", token):
            continue
        if token in VALUE_OPTIONS:
            next(words, None)
            continue
        if token.startswith(("-", "@")) or token in {"uv", "uvx", "run", "exec", "env", "poetry", "pipenv", "command"}:
            continue
        name = PurePosixPath(token).name
        if re.fullmatch(r"python(?:3(?:\.\d+)?)?", name):
            if next(words, None) != "-m":
                return ()
            name = next(words, "")
        if name in tools:
            return (name, *words)
        return ()
    return ()


def _split_shell_tokens(text: str) -> Iterator[list[str]]:
    for line in text.replace("\\\n", " ").splitlines():
        lexer = shlex.shlex(line.lstrip().lstrip("@"), posix=True, punctuation_chars=";&|")
        lexer.whitespace_split = True
        try:
            tokens = list(lexer)
        except ValueError:
            continue
        start = 0
        for end, token in enumerate([*tokens, ";"]):
            if token and all(char in ";&|" for char in token):
                segment = tokens[start:end]
                if segment:
                    yield segment
                start = end + 1


def shell_commands(text: str, tools: frozenset[str] = LINT_TOOLS) -> Iterator[tuple[str, ...]]:
    if not any(tool in text for tool in tools):
        return
    for segment in _split_shell_tokens(text):
        command = lint_command(segment, tools)
        if command:
            yield command


def _cargo_extra_entries(data: dict[str, TomlValue]) -> list[object]:
    out: list[object] = []
    for section in ("workspace", "package"):
        table = data.get(section)
        meta = table.get("metadata") if isinstance(table, dict) else None
        soldr = meta.get("soldr") if isinstance(meta, dict) else None
        lint = soldr.get("lint") if isinstance(soldr, dict) else None
        extra = lint.get("extra") if isinstance(lint, dict) else None
        if isinstance(extra, list):
            out.extend(extra)
    return out


def _extra_entry_commands(entry: object) -> list[list[str]]:
    if isinstance(entry, dict):
        entry = entry.get("command") or entry.get("argv") or entry.get("run")
    if isinstance(entry, list) and entry and all(isinstance(word, str) for word in entry):
        return [list(entry)]
    if isinstance(entry, str):
        return list(_split_shell_tokens(entry))
    return []


def soldr_lint_extra_commands(cargo_toml: Path) -> list[list[str]]:
    """Return raw argv lists declared in [workspace.metadata.soldr.lint].extra."""
    if not cargo_toml.is_file() or cargo_toml.is_symlink():
        return []
    out: list[list[str]] = []
    for entry in _cargo_extra_entries(_toml(cargo_toml)):
        out.extend(_extra_entry_commands(entry))
    return out


def surface_pins_soldr_below(repo: Path, surface: list[str], since: tuple[int, ...]) -> bool:
    """A workflow or action on the lint surface pins its lint job's soldr below `since`."""
    documents = (load_yaml_file(repo / path).document for path in surface if path.startswith(".github/"))
    return any(pins_soldr_below(document, since) for document in documents)


def runner_commands(path: Path) -> Iterator[list[str]]:
    """Argv lists a script hands to `subprocess` or to a runner function it defines
    itself (`run([sys.executable, "-m", "basedpyright"])`). Non-literal words are empty."""
    try:
        tree = parse_module(path.read_text(encoding="utf-8"))
    except (OSError, SyntaxError, ValueError):
        return
    own = {node.name for node in tree.body if isinstance(node, ast.FunctionDef)}
    for node in walk(tree):
        if not isinstance(node, ast.Call) or not node.args or not isinstance(node.args[0], (ast.List, ast.Tuple)):
            continue
        func = node.func
        local = isinstance(func, ast.Name) and func.id in own
        if local or isinstance(func, ast.Attribute) and ast.unparse(func.value) == "subprocess":
            yield _literal_words(node.args[0].elts)


def _literal_words(items: list[ast.expr]) -> list[str]:
    return [item.value if isinstance(item, ast.Constant) and isinstance(item.value, str) else "" for item in items]


@dataclass(frozen=True)
class _CommandsCacheKey:
    path: str
    mtime_ns: int
    size: int
    tools: frozenset[str]


_COMMANDS_CACHE_MAX = 1024
_COMMANDS_CACHE: dict[_CommandsCacheKey, tuple[tuple[str, ...], ...]] = {}


def _may_contain_tool_literal(text: str, tools: frozenset[str]) -> bool:
    for tool in tools:
        if f'"{tool}"' in text or f"'{tool}'" in text or f"/{tool}" in text:
            return True
    return False


def _python(text: str, tools: frozenset[str]) -> Iterator[tuple[str, ...]]:
    if not _may_contain_tool_literal(text, tools):
        return
    try:
        tree = parse_module(text)
    except SyntaxError:
        return
    for node in walk(tree):
        if isinstance(node, (ast.List, ast.Tuple)):
            command = lint_command(_literal_words(node.elts), tools)
            if command:
                yield command


def _structured(node: YamlValue, tools: frozenset[str]) -> Iterator[tuple[str, ...]]:
    if isinstance(node, dict):
        for key, value in node.items():
            if key in {"run", "entry"} and isinstance(value, str):
                yield from shell_commands(value, tools)
            elif key in {"run", "command"} and isinstance(value, list) and all(isinstance(word, str) for word in value):
                command = lint_command([str(word) for word in value], tools)
                if command:
                    yield command
            elif key == "id" and isinstance(value, str) and value in tools:
                yield (value,)
            else:
                yield from _structured(value, tools)
    elif isinstance(node, list):
        for value in node:
            yield from _structured(value, tools)


def lint_surface(path: str) -> bool:
    file = PurePosixPath(path)
    if {"tests", "fixtures", "vendor", "_vender"} & set(file.parts[:-1]):
        return False
    return (
        file.name in ENTRYPOINTS
        or path == "Cargo.toml"
        or path.startswith((".github/workflows/", ".github/actions/"))
        and file.suffix in {".yaml", ".yml"}
        or file.parts[0] in {"ci", "scripts", "tools", ".github"}
        and file.suffix == ".py"
        and not file.name.startswith("test")
        and "tests" not in file.parts
    )


def _package_json_commands(text: str, tools: frozenset[str]) -> Iterator[tuple[str, ...]]:
    try:
        scripts = json.loads(text).get("scripts", {})
    except (ValueError, AttributeError):
        return
    if isinstance(scripts, dict):
        for value in scripts.values():
            if isinstance(value, str):
                yield from shell_commands(value, tools)


def _cargo_commands(path: Path, tools: frozenset[str]) -> Iterator[tuple[str, ...]]:
    for argv in soldr_lint_extra_commands(path):
        command = lint_command(argv, tools)
        if command:
            yield command


def _commands_uncached(path: Path, tools: frozenset[str]) -> list[tuple[str, ...]]:
    if path.suffix in {".yml", ".yaml"}:
        return list(_structured(load_yaml_file(path).document, tools))
    if path.name == "local-gate.toml":
        return list(_structured(_toml(path), tools))
    if path.name == "Cargo.toml":
        return list(_cargo_commands(path, tools))
    text = path.read_text(encoding="utf-8", errors="replace")
    if path.name == "package.json":
        return list(_package_json_commands(text, tools))
    if path.suffix == ".py" or text.startswith("#!") and "python" in text.splitlines()[0]:
        return list(_python(text, tools))
    return list(shell_commands(text, tools))


def commands(path: Path, tools: frozenset[str] = LINT_TOOLS) -> Iterator[tuple[str, ...]]:
    if not path.is_file() or path.is_symlink():
        return
    try:
        st = path.stat()
    except OSError:
        return
    key = _CommandsCacheKey(str(path.resolve()), st.st_mtime_ns, st.st_size, tools)
    cached = _COMMANDS_CACHE.get(key)
    if cached is not None:
        yield from cached
        return
    found = tuple(_commands_uncached(path, tools))
    if len(_COMMANDS_CACHE) >= _COMMANDS_CACHE_MAX:
        _COMMANDS_CACHE.clear()
    _COMMANDS_CACHE[key] = found
    yield from found


def ruff_import_check(command: tuple[str, ...], config: dict[str, TomlValue]) -> bool:
    options: dict[str, TomlValue] = {
        match.group(1): list(match.group(2).split(","))
        for match in re.finditer(r"--(select|extend-select|ignore|extend-ignore)[ =]([^ ]+)", shlex.join(command[2:]))
    }
    return selects_imports({**config, **options})
