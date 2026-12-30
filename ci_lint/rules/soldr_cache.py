"""GEN-048. Keep the managed Soldr cache enabled in every CI lane."""

from __future__ import annotations

import ast
import re
from enum import Enum
from pathlib import Path

from ci_lint.finding import Finding
from ci_lint.repo_files import list_repo_files, read_source_text
from ci_lint.rules.command_scan import (
    Scan,
    SourceFile,
    call_name,
    commands_in,
    excluded_dir,
    parse_python,
    resolve_program,
    scan_repo,
    shell_lines,
    yaml_command_lines,
)


class _Kind(Enum):
    PYTHON = "python"
    YAML = "yaml"
    TOML = "toml"
    SHELL = "shell"
    DOCKER = "docker"


_PATH_CALLS = frozenset({"which", "str", "Path", "fspath"})
_TYPED_FLAG = "no_cache"
_FLAG = "--no-cache"
_ENV = "SOLDR_CACHE_ENABLED"
_OFF = frozenset({"0", "false", "off", "no"})
_EXE = re.compile(r"(?i)(?:.*[/\\])?soldr(?:\.exe)?|\$\{?(?:env:)?soldr(?:_?(?:bin|exe|under_?test|path|driver))?\}?")
_DISABLED = re.compile(
    r"""(?ix)^\s*(?:(?:export|env|set)\s+|\$env:)?SOLDR_CACHE_ENABLED\s*=\s*['"]?(?:0|false|off|no)['"]?(?:\s|;|$)"""
)
_YAML_OFF = re.compile(
    r"""(?ix)^\s*(?:env:\s*\{\s*)?['"]?SOLDR_CACHE_ENABLED['"]?\s*:\s*['"]?(?:0|false|off|no)['"]?(?:\s*[,}\#]|\s*$)"""
)
_INTERPRETERS = frozenset({"sh", "bash", "pwsh", "powershell", "python", "python3", "source", "."})
_LAUNCH = frozenset({"output", "run", "check_call", "check_output", "Popen", "call", "run_captured", "subprocess_run"})


def _bypass(tokens: tuple[str, ...]) -> bool:
    # A flag after the argument separator belongs to the child program.
    if _FLAG not in tokens:
        return False
    argv = tokens[: tokens.index(_FLAG)]
    if "--" in argv:
        return False
    normalized = tuple("soldr" if _EXE.fullmatch(word) else word for word in argv)
    return resolve_program(normalized).via_soldr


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


def _typed_bypass(node: ast.Call) -> bool:
    if not re.fullmatch(r"(?:Async)?Soldr\w*Request", call_name(node.func)):
        return False
    for kw in node.keywords:
        if kw.arg != _TYPED_FLAG:
            continue
        value = kw.value
        if isinstance(value, ast.Constant):
            return value.value is True
        # A negated managed-mode switch opts into a bypass, unlike a
        # transparent wrapper forwarding its caller's no_cache parameter.
        return isinstance(value, ast.UnaryOp) and isinstance(value.op, ast.Not)
    return False


def _aliases(tree: ast.Module) -> set[str]:
    """Include path factories returning a Soldr executable, e.g. a matrix driver."""
    factories = {
        fn.name
        for fn in ast.walk(tree)
        if isinstance(fn, ast.FunctionDef)
        if any(isinstance(stmt, ast.Return) and stmt.value and _soldr_path(stmt.value, set()) for stmt in fn.body)
    }
    aliases: set[str] = set()
    for node in ast.walk(tree):
        if not isinstance(node, ast.Assign):
            continue
        factory = any(isinstance(c, ast.Call) and call_name(c.func) in factories for c in ast.walk(node.value))
        if factory or _soldr_path(node.value, aliases):
            aliases.update(t.id for t in node.targets if isinstance(t, ast.Name))
    return aliases


def _disabled_env(node: ast.Assign) -> bool:
    if not isinstance(node.value, ast.Constant) or str(node.value.value).lower() not in _OFF:
        return False
    return any(
        isinstance(t, ast.Subscript) and isinstance(t.slice, ast.Constant) and t.slice.value == _ENV
        for t in node.targets
    )


def _python_lines(text: str) -> set[int]:
    """Recognize literal argv, conditional flag splats, and Soldr path variables."""
    tree = parse_python(text)
    if tree is None:
        return set()
    aliases = _aliases(tree)
    lines = {
        node.lineno
        for node in ast.walk(tree)
        if (isinstance(node, ast.Assign) and _disabled_env(node))
        or (isinstance(node, ast.Call) and _typed_bypass(node))
    }
    lines.update(_argv_lines(tree, aliases))
    return lines


def _argv_lines(tree: ast.Module, aliases: set[str]) -> set[int]:
    lines: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.List, ast.Tuple)):
            argv = node.elts
        elif isinstance(node, ast.Call) and call_name(node.func) in _LAUNCH:
            argv = node.args
        else:
            continue
        if not argv or not _soldr_path(argv[0], aliases):
            continue
        for arg in argv[1:]:
            if isinstance(arg, ast.Constant) and arg.value == "--":
                break
            values = ast.walk(arg) if isinstance(arg, ast.Starred) else (arg,)
            if any(isinstance(v, ast.Constant) and v.value == _FLAG for v in values):
                lines.add(node.lineno)
    return lines


def _extra_scripts(root: Path, scan: Scan) -> list[SourceFile]:
    """Follow literal local script invocations outside standard CI roots."""
    paths = set(list_repo_files(root)) - {src.path for src in scan.sources}
    extra: list[SourceFile] = []
    pending = list(scan.commands)
    while pending:
        cmd = pending.pop()
        program = resolve_program(cmd.tokens)
        if program.name in _INTERPRETERS:
            name = next((arg for arg in program.args if not arg.startswith("-")), "")
        else:
            name = cmd.tokens[0] if cmd.tokens else ""
        path = name.removeprefix("./").replace("\\", "/")
        if path not in paths or excluded_dir(path) or Path(path).suffix not in {"", ".py", ".sh", ".ps1", ".bash"}:
            continue
        paths.remove(path)
        if (root / path).is_symlink():
            continue
        text = read_source_text(root / path)
        if not text:
            continue
        python = path.endswith(".py")
        extra.append(SourceFile(path, "python" if python else "shell", text))
        pending.extend(commands_in("ci/step.py" if python else "ci/step.sh", text))
    return extra


def _lines(source: SourceFile) -> set[int]:
    if not any(marker in source.text for marker in (_FLAG, _ENV, _TYPED_FLAG)):
        return set()
    if _Kind(source.kind) is _Kind.PYTHON:
        return _python_lines(source.text)
    lines = yaml_command_lines(source.text) if _Kind(source.kind) is _Kind.YAML else shell_lines(source.text)
    hits = {line.line for line in lines if _DISABLED.match(line.text)}
    if _Kind(source.kind) is _Kind.YAML:
        hits.update(n for n, line in enumerate(source.text.splitlines(), 1) if _YAML_OFF.match(line))
    return hits


def check_gen_048(repo_root: Path, scan: Scan | None = None) -> list[Finding]:
    scan = scan or scan_repo(repo_root)
    hits: dict[str, set[int]] = {}
    for cmd in scan.commands:
        if _bypass(cmd.tokens):
            hits.setdefault(cmd.path, set()).add(cmd.line)
    for src in scan.sources:
        hits.setdefault(src.path, set()).update(_lines(src))
    for src in _extra_scripts(repo_root, scan):
        lines = _lines(src)
        name = "ci/step.py" if _Kind(src.kind) is _Kind.PYTHON else "ci/step.sh"
        lines.update(cmd.line for cmd in commands_in(name, src.text) if _bypass(cmd.tokens))
        hits[src.path] = lines
    return [
        Finding(
            rule="GEN-048",
            path=path,
            line=line,
            message="CI disables the managed Soldr cache.",
            fix="Remove Soldr --no-cache or SOLDR_CACHE_ENABLED=0 and use the managed cache.",
        )
        for path in sorted(hits)
        for line in sorted(hits[path])
    ]
