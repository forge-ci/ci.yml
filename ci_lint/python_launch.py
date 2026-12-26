"""Static sys.path writes and direct Python script launches (PY-006/007).

Resolve simple bindings in source order. Only inspect command positions and
literal script paths, without executing Python, shell or workflow expressions.
"""

from __future__ import annotations

import ast
import re
import shlex
from dataclasses import dataclass
from pathlib import PurePath


@dataclass(frozen=True)
class Violation:
    rule: str
    line: int
    reason: str


@dataclass(frozen=True)
class _Command:
    line: int
    words: tuple[str, ...]
    shebang: bool = False


_PYTHON = re.compile(r"python(?:[23](?:\.\d+)*)?(?:\.exe)?", re.I)
_MUTATORS = {
    "append",
    "extend",
    "insert",
    "pop",
    "remove",
    "clear",
    "reverse",
    "sort",
    "__setitem__",
    "__delitem__",
    "__iadd__",
    "__imul__",
}
_RUNNERS = {f"subprocess.{name}" for name in ("run", "call", "check_call", "check_output", "Popen")}


def _local_script(word: str) -> bool:
    return (
        word.lower().endswith((".py", ".pyw"))
        and not word.startswith(("/", "~", "http:", "https:"))
        and not re.match(r"^[A-Za-z]:", word)
    )


def _script(args: tuple[str, ...]) -> bool:
    while args:
        first = args[0]
        if first == "--":
            return len(args) > 1 and _local_script(args[1])
        if first in ("-W", "-X", "--check-hash-based-pycs"):
            args = args[2:]
        elif re.fullmatch(r"-[bBdEhiIOPqRsSuvx]+|-[WX].+", first):
            args = args[1:]
        else:
            return not first.startswith("-") and _local_script(first)
    return False


def _direct(command: _Command) -> bool:
    words = command.words
    if not words:
        return False
    executable = re.split(r"[/\\]", words[0])[-1]
    return bool(_PYTHON.fullmatch(executable)) and (command.shebang or _script(words[1:]))


def _split(text: str) -> list[str]:
    lexer = shlex.shlex(text, posix=True, punctuation_chars=";&|<>")
    lexer.whitespace_split = True
    try:
        return list(lexer)
    except ValueError:
        return []


def _unwrap(words: list[str]) -> tuple[str, ...]:
    while words:
        first = words[0]
        if first in {"exec", "command", "then", "if", "do", "!", "&"} or re.fullmatch(r"\w+=.*", first):
            words = words[1:]
        elif first.rsplit("/", 1)[-1] == "env":
            words = words[1:]
            if words[:1] == ["-S"]:
                words = words[1:]
        else:
            break
    return tuple(words)


def _commands(tokens: list[str], line: int) -> list[_Command]:
    commands: list[_Command] = []
    start = 0
    for i, token in enumerate(tokens):
        if token in {";", "&&", "||", "|"}:
            commands.append(_Command(line, _unwrap(tokens[start:i])))
            start = i + 1
    commands.append(_Command(line, _unwrap(tokens[start:])))
    return commands


_RUN = re.compile(r"^(\s*)(?:-\s+)?run:\s*(.*)$")


def _block(lines: list[str], result: list[str], start: int, indent: int, folded: bool) -> int:
    """Fold adjacent ordinary lines, preserving breaks around more-indented text."""
    width = None
    i = start
    while i < len(lines):
        line = lines[i]
        if not line.strip():
            i += 1
            continue
        depth = len(line) - len(line.lstrip())
        if depth <= indent:
            return i
        if width is None:
            width = depth
        first = i
        i += 1
        if folded and depth == width:
            # Keep the next command's physical line after a shell separator.
            while i < len(lines) and not lines[i - 1].rstrip().endswith((";", "&&", "|")):
                following = lines[i]
                if not following.strip() or len(following) - len(following.lstrip()) != width:
                    break
                i += 1
        result[first] = " ".join(part[width:] for part in lines[first:i])
    return i


def _workflow(lines: list[str]) -> list[str]:
    """Preserve physical line numbers for ordinary inline and block run steps."""
    result = [""] * len(lines)
    end = 0
    for i, line in enumerate(lines):
        if i < end:
            continue
        match = _RUN.match(line)
        if not match:
            continue
        value = match[2].strip()
        if value.startswith(("|", ">")):
            end = _block(lines, result, i + 1, line.index("run:"), value.startswith(">"))
        elif len(value) >= 2 and value[0] in "'\"" and value[-1] == value[0] and value.count(value[0]) == 2:
            result[i] = value[1:-1]
        else:
            result[i] = value
    return result


def _shell(lines: list[str], start: int = 1) -> list[_Command]:
    commands: list[_Command] = []
    delimiter = ""
    pending = ""
    first_line = start
    for number, line in enumerate(lines, start):
        if delimiter:
            if line.strip() == delimiter:
                delimiter = ""
            continue
        if not pending:
            first_line = number
        pending += line
        if pending.endswith("\\"):
            pending = pending[:-1]
            continue
        tokens = _split(pending)
        pending = ""
        if "<<" in tokens and tokens.index("<<") + 1 < len(tokens):
            delimiter = tokens[tokens.index("<<") + 1].removeprefix("-")
        commands.extend(_commands(tokens, first_line))
    return commands


class _Python(ast.NodeVisitor):
    def __init__(self) -> None:
        self.names: dict[str, str | _Command] = {name: name for name in ("sys", "subprocess", "run_captured")}
        self.commands: list[_Command] = []
        self.writes: list[int] = []

    def _name(self, node: ast.expr) -> str:
        if isinstance(node, ast.Name):
            binding = self.names.get(node.id, "")
            return binding if isinstance(binding, str) else ""
        if isinstance(node, ast.Attribute):
            return f"{self._name(node.value)}.{node.attr}"
        return ""

    def visit_Import(self, node: ast.Import) -> None:
        for item in node.names:
            root = item.name.split(".")[0]
            self.names[item.asname or root] = item.name if item.asname else root

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        for item in node.names:
            self.names[item.asname or item.name] = f"{node.module}.{item.name}"

    def visit_Name(self, node: ast.Name) -> None:
        if isinstance(node.ctx, (ast.Store, ast.Del)):
            self.names.pop(node.id, None)

    def _assign(self, targets: list[ast.expr], value: ast.expr) -> None:
        alias = self._argv(value) or self._name(value)
        self.visit(value)
        for target in targets:
            self.visit(target)
            if isinstance(target, ast.Name) and alias:
                self.names[target.id] = alias

    def visit_Assign(self, node: ast.Assign) -> None:
        self._assign(node.targets, node.value)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        self.visit(node.annotation)
        if node.value is not None:
            self._assign([node.target], node.value)

    def visit_Attribute(self, node: ast.Attribute) -> None:
        if isinstance(node.ctx, (ast.Store, ast.Del)) and self._name(node) == "sys.path":
            self.writes.append(node.lineno)
        self.generic_visit(node)

    def visit_Subscript(self, node: ast.Subscript) -> None:
        if isinstance(node.ctx, (ast.Store, ast.Del)) and self._name(node.value) == "sys.path":
            self.writes.append(node.lineno)
        self.generic_visit(node)

    def visit_AugAssign(self, node: ast.AugAssign) -> None:
        if isinstance(node.target, ast.Name) and self._name(node.target) == "sys.path":
            self.writes.append(node.lineno)
            self.visit(node.value)
        else:
            self.generic_visit(node)

    def visit_FunctionDef(self, node: ast.FunctionDef | ast.AsyncFunctionDef | ast.Lambda) -> None:
        if not isinstance(node, ast.Lambda):
            for decorator in node.decorator_list:
                self.visit(decorator)
            if node.returns is not None:
                self.visit(node.returns)
            self.names.pop(node.name, None)
        self.visit(node.args)
        outer = self.names
        self.names = outer.copy()
        for arg in ast.walk(node.args):
            if isinstance(arg, ast.arg):
                self.names.pop(arg.arg, None)
        if isinstance(node, ast.Lambda):
            self.visit(node.body)
        else:
            for statement in node.body:
                self.visit(statement)
        self.names = outer

    visit_AsyncFunctionDef = visit_FunctionDef
    visit_Lambda = visit_FunctionDef

    def visit_ListComp(self, node: ast.ListComp | ast.SetComp | ast.DictComp | ast.GeneratorExp) -> None:
        outer = self.names
        self.names = outer.copy()
        for generator in node.generators:
            self.visit(generator.iter)
            self.visit(generator.target)
            for condition in generator.ifs:
                self.visit(condition)
        if isinstance(node, ast.DictComp):
            self.visit(node.key)
            self.visit(node.value)
        else:
            self.visit(node.elt)
        self.names = outer

    visit_SetComp = visit_ListComp
    visit_DictComp = visit_ListComp
    visit_GeneratorExp = visit_ListComp

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        self.names.pop(node.name, None)
        outer = self.names
        self.names = outer.copy()
        self.generic_visit(node)
        self.names = outer

    def _word(self, node: ast.expr) -> str:
        if isinstance(node, ast.FormattedValue):
            return self._word(node.value)
        if self._name(node) == "sys.executable":
            return "python"
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return node.value
        if isinstance(node, ast.JoinedStr):
            return "".join(self._word(part) for part in node.values)
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
            return self._word(node.right)
        if isinstance(node, ast.Call) and node.args and _path_wrapper(node.func):
            return self._word(node.args[-1])
        return "?"

    def _argv(self, node: ast.expr | None) -> _Command | None:
        if isinstance(node, (ast.List, ast.Tuple)):
            return _Command(node.lineno, tuple(self._word(item) for item in node.elts))
        if isinstance(node, ast.Name):
            binding = self.names.get(node.id)
            if isinstance(binding, _Command):
                return binding
        return None

    def _launch(self, node: ast.Call) -> None:
        arg = (
            node.args[0]
            if node.args
            else next((kw.value for kw in node.keywords if kw.arg in {"args", "argv", "cmd", "command"}), None)
        )
        if argv := self._argv(arg):
            self.commands.append(_Command(node.lineno, argv.words))
        elif isinstance(arg, (ast.Constant, ast.JoinedStr)):
            self.commands.extend(_shell(self._word(arg).splitlines(), node.lineno))

    def visit_Call(self, node: ast.Call) -> None:
        name = self._name(node.func)
        owner, _, method = name.rpartition(".")
        if owner == "sys.path" and method in _MUTATORS:
            self.writes.append(node.lineno)
        if name in _RUNNERS or name == "run_captured" or name.endswith(".run_captured"):
            self._launch(node)
        self.generic_visit(node)


def _path_wrapper(func: ast.expr) -> bool:
    if isinstance(func, ast.Name):
        return func.id in {"str", "Path"}
    return isinstance(func, ast.Attribute) and func.attr == "Path"


def scan_source(path: str, source: str) -> list[Violation]:
    lines = source.splitlines()
    suffix = PurePath(path).suffix.lower()
    commands: list[_Command] = []
    parsed = _Python()
    if lines and lines[0].startswith("#!"):
        commands.append(_Command(1, _unwrap(_split(lines[0][2:])), shebang=True))
    if suffix in {".yaml", ".yml"}:
        commands.extend(_shell(_workflow(lines)))
    elif suffix in {".sh", ".bash", ".zsh", ".ps1"} or (
        commands and not suffix and re.search(r"\b(?:ba|da|z)?sh\b", lines[0])
    ):
        commands.extend(_shell(lines))
    elif suffix in {".py", ".pyw", ""}:
        try:
            tree = ast.parse(source, filename=path)
        except SyntaxError:
            pass
        else:
            parsed.visit(tree)
            commands.extend(parsed.commands)

    findings = [
        Violation("PY-006", line, "Do not mutate sys.path. Install the package or use a module entrypoint.")
        for line in parsed.writes
    ]
    for command in commands:
        if _direct(command):
            reason = (
                "Use #!/usr/bin/env -S uv run --script for Python entrypoints."
                if command.shebang
                else "Launch the Python script with uv run, e.g. uv run python script.py."
            )
            findings.append(Violation("PY-007", command.line, reason))
    return sorted(findings, key=lambda v: v.line)
