"""Soldr-style typed boundaries for ci_lint's own Python implementation.

Compare code sites, not line numbers or a transferable file-wide allowance.
The original inventory is from cfced7d. Never record a newly introduced site.
"""

from __future__ import annotations

import ast
import re
import sys
from collections import Counter
from dataclasses import dataclass
from enum import Enum
from pathlib import Path


class Rule(Enum):
    TAG = "STR001: compare enum members, not string tags"
    FIELD = "STR002: use a domain type for this closed-set field or parameter"
    ENUM_ESCAPE = "STR003: serialize enum members only at an I/O edge"
    LITERAL = "STR004: replace string alternatives with a plain Enum"
    STRING_ENUM = "STR005: do not mix strings into an Enum"
    RECORD = "DICT001: use a frozen dataclass for internal records"
    LAUNCH = "CMD001: use a named typed operation, not a raw command launcher"
    ARGV = "CMD002: use a validated request, not a tool argument list"


@dataclass(frozen=True)
class Hit:
    path: str
    line: int
    scope: str
    rule: Rule
    fingerprint: str

    def key(self) -> str:
        return f"{self.path} {self.scope} {self.rule.name} {self.fingerprint}"

    def render(self) -> str:
        return f"{self.path}:{self.line}: {self.rule.value} ({self.scope})"


_DOMAIN = re.compile(
    r"(?:^|_)(?:mode|kind|state|status|phase|tier|policy|outcome|verdict|severity|role|backend|action)$"
)
_TAG = re.compile(r"[a-zA-Z][a-zA-Z0-9_:-]*$")
_LAUNCH = frozenset(
    {
        "subprocess.run",
        "subprocess.Popen",
        "subprocess.call",
        "subprocess.check_call",
        "subprocess.check_output",
        "subprocess.getoutput",
        "subprocess.getstatusoutput",
        "os.system",
        "os.popen",
        "asyncio.create_subprocess_exec",
        "asyncio.create_subprocess_shell",
    }
)
_SEQUENCES = frozenset({"list", "tuple", "List", "Tuple", "Sequence"})
# Only the Git wire decoder handles legacy argv. These permissions never
# extend to process creation, dict records or the rest of the owning file.
_GIT_DECODERS = frozenset({"<module>.parse_operation", "<module>.parse_fixture_read"})
_ENUM_FIELDS = frozenset({"value", "name"})
_LITERAL_TYPES = frozenset({"Literal", "typing.Literal", "typing_extensions.Literal"})
_TOOL_NAMES = frozenset({"git", "gh", "soldr"})
_LAUNCH_HELPERS = frozenset({"run_captured", "_git", "_gh"})
_STRING_TYPES = frozenset({"str", "str|None", "None|str", "Optional[str]", "typing.Optional[str]"})
_ARGV = frozenset({"argv", "args", "cmd", "command", "git_args", "gh_args"})
_ENUM_BASES = frozenset({"Enum", "IntEnum", "StrEnum", "Flag", "IntFlag"})
_SERIALIZE = frozenset({"json.dumps", "json.dump", "yaml.safe_dump"})


def _name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return ""


def _string(node: ast.AST) -> str:
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else ""


def _tag(node: ast.expr) -> bool:
    values = node.elts if isinstance(node, (ast.List, ast.Set, ast.Tuple)) else [node]
    return any(_TAG.fullmatch(_string(value)) for value in values)


def _enum_access(node: ast.Attribute) -> bool:
    owner = node.value
    return (
        node.attr in _ENUM_FIELDS
        and isinstance(owner, ast.Attribute)
        and owner.attr.isupper()
        and _name(owner.value)[:1].isupper()
    )


def _raw_command(name: str) -> bool:
    return (
        name in _LAUNCH
        or name.startswith(("os.exec", "os.spawn", "os.posix_spawn"))
        or name.rsplit(".", 1)[-1] in _LAUNCH_HELPERS
    )


def _fingerprint(node: ast.expr) -> str:
    import hashlib

    digest = hashlib.sha256()
    for item in ast.walk(node):
        digest.update(type(item).__name__.encode())
        for field, value in ast.iter_fields(item):
            if value is None or value == []:
                continue
            digest.update(field.encode())
            if isinstance(value, list):
                digest.update(str(len(value)).encode())
            elif not isinstance(value, ast.AST):
                digest.update(repr(value).encode())
        digest.update(b"\0")
    return digest.hexdigest()[:16]


class _Scan(ast.NodeVisitor):
    def __init__(self, path: str, enum_types: frozenset[str]) -> None:
        self.path = path
        self.hits: list[Hit] = []
        self.aliases: dict[str, str] = {}
        self.argv_aliases: set[str] = set()
        self.enum_types = set(enum_types)
        self.enum_parameters: set[str] = set()
        self.scope = "<module>"
        self.wire = False

    def add(self, node: ast.expr, rule: Rule) -> None:
        # Locations change during formatting. ast.dump also changes between Python
        # releases, so compare the nodes and scalar fields, ignoring empty fields.
        if self.path == "ci_lint/git2_reader.py" and self.scope in _GIT_DECODERS and rule in {Rule.ARGV, Rule.TAG}:
            return
        fingerprint = _fingerprint(node)
        self.hits.append(Hit(self.path, node.lineno, self.scope, rule, fingerprint))

    def visit_Import(self, node: ast.Import) -> None:
        for item in node.names:
            if item.asname:
                self.aliases[item.asname] = item.name

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        for item in node.names:
            self.aliases[item.asname or item.name] = f"{node.module}.{item.name}"

    def qualified(self, node: ast.expr) -> str:
        if isinstance(node, ast.Attribute):
            return f"{self.qualified(node.value)}.{node.attr}"
        name = _name(node)
        return self.aliases.get(name, name)

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        bases = {self.qualified(b).split(".")[-1] for b in node.bases}
        if bases & _ENUM_BASES:
            self.enum_types.add(node.name)
        if "StrEnum" in bases or {"str", "Enum"} <= bases:
            self.add(node.bases[0], Rule.STRING_ENUM)
        previous = self.scope
        self.scope = f"{previous}.{node.name}"
        self.generic_visit(node)
        self.scope = previous

    def visit_FunctionDef(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        previous, wire = self.scope, self.wire
        aliases, params = self.aliases, self.enum_parameters
        self.aliases = aliases.copy()
        self.enum_parameters = set()
        self.scope = f"{previous}.{node.name}"
        self.wire = False
        self.generic_visit(node)
        self.aliases, self.enum_parameters = aliases, params
        self.scope, self.wire = previous, wire

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_arg(self, node: ast.arg) -> None:
        if node.annotation and not self.wire:
            self.annotation(node.arg, node.annotation)
        self.generic_visit(node)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        self.annotation(_name(node.target), node.annotation)
        if node.value:
            self.assignment([node.target], node.value)
        self.generic_visit(node)

    def argv_type(self, node: ast.expr) -> bool:
        if isinstance(node, ast.Name):
            return node.id in self.argv_aliases
        if not isinstance(node, ast.Subscript):
            return False
        outer = self.qualified(node.value).rsplit(".", 1)[-1]
        item = node.slice.elts[0] if isinstance(node.slice, ast.Tuple) and node.slice.elts else node.slice
        return outer in _SEQUENCES and _name(item) == str.__name__

    def annotation(self, name: str, annotation: ast.expr) -> None:
        text = ast.unparse(annotation).replace(" ", "").strip("'\"")
        if isinstance(annotation, ast.Constant) and isinstance(annotation.value, str):
            try:
                annotation = ast.parse(annotation.value, mode="eval").body
            except SyntaxError:
                return
        names = (self.qualified(n) for n in ast.walk(annotation) if isinstance(n, (ast.Name, ast.Attribute)))
        if any(n in self.enum_types for n in names):
            self.enum_parameters.add(name)
        if _DOMAIN.search(name) and text in _STRING_TYPES:
            self.add(annotation, Rule.FIELD)
        if name in _ARGV and not self.scope.endswith(".main") and self.argv_type(annotation):
            self.add(annotation, Rule.ARGV)

    def visit_Subscript(self, node: ast.Subscript) -> None:
        if self.qualified(node.value) in _LITERAL_TYPES and isinstance(node.slice, ast.Tuple):
            if sum(bool(_string(v)) for v in node.slice.elts) >= 2:
                self.add(node, Rule.LITERAL)
        self.generic_visit(node)

    def visit_Compare(self, node: ast.Compare) -> None:
        left = node.left
        for op, right in zip(node.ops, node.comparators, strict=True):
            # A string key in a mapping is not a closed-set comparison.
            equality = isinstance(op, (ast.Eq, ast.NotEq)) and _tag(left) != _tag(right)
            membership = (
                isinstance(op, (ast.In, ast.NotIn))
                and isinstance(right, (ast.List, ast.Set, ast.Tuple))
                and _tag(right)
            )
            if not self.wire and (equality or membership):
                self.add(node, Rule.TAG)
                break
            left = right
        self.generic_visit(node)

    def visit_MatchValue(self, node: ast.MatchValue) -> None:
        if not self.wire and _tag(node.value):
            self.add(node.value, Rule.TAG)
        self.generic_visit(node)

    def visit_Attribute(self, node: ast.Attribute) -> None:
        enum_param = isinstance(node.value, ast.Name) and node.value.id in self.enum_parameters
        if not self.wire and (_enum_access(node) or (enum_param and node.attr in _ENUM_FIELDS)):
            self.add(node, Rule.ENUM_ESCAPE)
        self.generic_visit(node)

    def visit_Return(self, node: ast.Return) -> None:
        wire = self.wire
        self.wire |= self.scope.endswith((".to_json", ".to_json_dict", ".to_wire", ".serialize"))
        if (
            not self.wire
            and isinstance(node.value, ast.Dict)
            and all(isinstance(v, ast.Constant) for v in node.value.values)
        ):
            self.add(node.value, Rule.RECORD)
        self.generic_visit(node)
        self.wire = wire

    def visit_Dict(self, node: ast.Dict) -> None:
        if (
            not self.wire
            and node.keys
            and all(isinstance(k, ast.Constant) and isinstance(k.value, str) for k in node.keys)
        ):
            if any(not isinstance(v, ast.Constant) for v in node.values):
                self.add(node, Rule.RECORD)
        self.generic_visit(node)

    def visit_List(self, node: ast.List | ast.Tuple) -> None:
        if node.elts and _string(node.elts[0]) in _TOOL_NAMES and len(node.elts) > 1:
            self.add(node, Rule.ARGV)
        self.generic_visit(node)

    visit_Tuple = visit_List

    def assignment(self, targets: list[ast.expr], value: ast.expr) -> None:
        if not self.wire and isinstance(value, ast.Dict) and value.keys:
            if any(not _name(t).isupper() for t in targets) and all(isinstance(v, ast.Constant) for v in value.values):
                self.add(value, Rule.RECORD)
        for t in targets:
            if isinstance(t, ast.Name) and self.argv_type(value):
                self.argv_aliases.add(t.id)
            if (
                isinstance(t, ast.Name)
                and isinstance(value, (ast.Name, ast.Attribute))
                and _raw_command(self.qualified(value))
            ):
                self.aliases[t.id] = self.qualified(value)

    def visit_Assign(self, node: ast.Assign) -> None:
        self.assignment(node.targets, node.value)
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        target = self.qualified(node.func)
        if _raw_command(target):
            self.add(node, Rule.LAUNCH)
        if not self.wire and target == dict.__name__ and not node.args:
            self.add(node, Rule.RECORD)
        wire = self.wire
        self.wire |= target in _SERIALIZE
        self.generic_visit(node)
        self.wire = wire


def scan_source(path: str, source: str, *, enum_types: frozenset[str] = frozenset()) -> list[Hit]:
    scan = _Scan(path, enum_types)
    scan.visit(ast.parse(source, filename=path))
    return scan.hits


def inventory(root: Path) -> list[Hit]:
    sources: dict[str, str] = {}
    enums: set[str] = set()
    for path in sorted((root / "ci_lint").rglob("*.py")):
        rel = path.relative_to(root).as_posix()
        if path.is_symlink() or "/tests/" in rel:
            continue
        text = sources[rel] = path.read_text(encoding="utf-8")
        if "Enum" in text or "Flag" in text:
            module = rel.removesuffix(".py").replace("/", ".").removesuffix(".__init__")
            for node in ast.parse(text, filename=rel).body:
                if isinstance(node, ast.ClassDef) and any(_name(b) in _ENUM_BASES for b in node.bases):
                    enums.add(f"{module}.{node.name}")
    known = frozenset(enums)
    return [hit for rel, source in sources.items() for hit in scan_source(rel, source, enum_types=known)]


def check_tree(root: Path) -> list[str]:
    baseline = root / "ci_lint/tests/typed_boundaries_baseline.txt"
    allowed = Counter(baseline.read_text(encoding="utf-8").splitlines())
    problems: list[str] = []
    for hit in inventory(root):
        key = hit.key()
        if allowed[key]:
            allowed[key] -= 1
        else:
            problems.append(hit.render())
    problems.extend(f"remove stale exception: {k}" for k in allowed.elements())
    return problems


def main() -> int:
    import argparse

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inventory", action="store_true", help="also list existing sites with repair advice")
    options = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    if options.inventory:
        for hit in inventory(root):
            print(hit.render())
    errors = check_tree(root)
    for error in errors:
        print(error, file=sys.stderr)
    return int(bool(errors))


if __name__ == "__main__":
    raise SystemExit(main())
