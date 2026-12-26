"""PY-005. Track workflow containers and unchecked fields within one Python scope.

Keep provenance separate from policy. A loader or an ambiguous key alone
doesn't establish that an arbitrary mapping describes a workflow.
"""

from __future__ import annotations

import ast
from collections.abc import Iterator
from dataclasses import dataclass
from enum import IntEnum

_FUNCTION = (ast.FunctionDef, ast.AsyncFunctionDef)
_CONTEXT = {"workflow", "workflows", "wf", "job", "jobs", "step", "steps"}
_CONTAINERS = {"jobs", "steps", "with", "needs", "env", "strategy", "matrix", "permissions", "outputs"}
_KEYS = _CONTAINERS | {
    "if",
    "on",
    "uses",
    "run",
    "runs-on",
    "working-directory",
    "shell",
    "continue-on-error",
}
_RAW = {"raw", "document", "payload", "data", "yaml", "mapping", "doc"}


@dataclass(frozen=True)
class Violation:
    line: int
    reason: str


class _Kind(IntEnum):
    CLEAN = 0
    FIELD = 1
    RAW = 2
    POLICY = 3


def _name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return ""


def _words(name: str) -> set[str]:
    return set(name.lower().strip("_").split("_"))


def _nodes(scope: ast.AST) -> Iterator[ast.AST]:
    """Walk one lexical scope, leaving nested definitions to their own pass."""
    for child in ast.iter_child_nodes(scope):
        if not isinstance(child, (*_FUNCTION, ast.ClassDef)):
            yield child
            yield from _nodes(child)


def _frozen(cls: ast.ClassDef) -> bool:
    return any(
        isinstance(dec, ast.Call)
        and _name(dec.func) == "dataclass"
        and any(k.arg == "frozen" and isinstance(k.value, ast.Constant) and k.value.value is True for k in dec.keywords)
        for dec in cls.decorator_list
    )


_LOAD_METHODS = {"safe_load", "load", "full_load", "safe_load_all", "load_all", "full_load_all"}


def _qualified(node: ast.expr) -> str:
    if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
        return f"{node.value.id}.{node.attr}"
    return node.id if isinstance(node, ast.Name) else ""


def _loaders(nodes: list[ast.AST]) -> set[str]:
    modules = {"yaml"}
    names: set[str] = set()
    for node in nodes:
        if isinstance(node, ast.Import):
            modules.update(a.asname or a.name for a in node.names if a.name == "yaml")
        if isinstance(node, ast.ImportFrom) and node.module == "yaml":
            names.update(a.asname or a.name for a in node.names if a.name in _LOAD_METHODS)
    for node in nodes:
        if isinstance(node, ast.Assign):
            source = _qualified(node.value)
            targets = {t.id for t in node.targets if isinstance(t, ast.Name)}
            if source in modules:
                modules.update(targets)
            elif source in names or source.partition(".")[0] in modules and _name(node.value) in _LOAD_METHODS:
                names.update(targets)
    return names | {f"{module}.{method}" for module in modules for method in _LOAD_METHODS}


def _receiver(node: ast.AST) -> ast.expr | None:
    if isinstance(node, ast.Subscript):
        return node.value
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "get" and node.args:
        return node.func.value
    return None


def _without_default(node: ast.expr) -> ast.expr:
    if isinstance(node, ast.BoolOp) and isinstance(node.op, ast.Or):
        return node.values[0]
    return node


def _key(node: ast.AST) -> str:
    key = (
        node.slice
        if isinstance(node, ast.Subscript)
        else node.args[0]
        if isinstance(node, ast.Call) and node.args
        else None
    )
    return key.value if isinstance(key, ast.Constant) and isinstance(key.value, str) else ""


# Jobs and steps also occur together in API responses. Without a loader,
# require a key specific to the workflow definition.
_DEFINITION = _KEYS - {"jobs", "steps", "run", "on", "outputs", "permissions"}


def _workflow_hint(node: ast.AST) -> bool:
    return (
        isinstance(node, ast.Constant)
        and isinstance(node.value, str)
        and (".github/workflows/" in node.value or node.value.lstrip().startswith("jobs:"))
    )


def _stored_map(node: ast.AST | None) -> bool:
    return (
        isinstance(node, ast.Attribute)
        and node.attr.strip("_") in {"env", "with"}
        and bool(_words(_name(node.value)) & _CONTEXT)
    )


def _workflow_loader(name: str) -> bool:
    words = _words(name)
    return bool(words & {"workflow", "workflows", "wf"} and words & {"read", "load"})


def _type_tests(test: ast.expr) -> Iterator[str]:
    if isinstance(test, ast.BoolOp) and isinstance(test.op, ast.Or):
        for part in test.values:
            yield from _type_tests(part)
    elif isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
        call = test.operand
        if isinstance(call, ast.Call) and _name(call.func) == "isinstance" and call.args:
            yield _name(call.args[0])
    elif isinstance(test, ast.BoolOp) and isinstance(test.op, ast.And):
        # Optional or union fields may have several negative type tests.
        names = [next(_type_tests(part), "") for part in test.values]
        if (
            names
            and names[-1]
            and all(
                name == names[-1]
                or isinstance(part, ast.Compare)
                and any(_name(n) == names[-1] for n in ast.walk(part))
                for name, part in zip(names, test.values, strict=True)
            )
        ):
            yield names[-1]


def _job_source(base: ast.Subscript) -> ast.expr | None:
    # Workflow jobs use identifiers. Actions REST jobs use array offsets.
    if isinstance(base.slice, ast.Constant) and isinstance(base.slice.value, int):
        return None
    return _receiver(base.value) if _key(base.value) == "jobs" else None


def _raw_fields(cls: ast.ClassDef) -> Iterator[Violation]:
    record = cls.name.lower().strip("_")
    if not record.endswith(("workflow", "step", "job", "environment")):
        return
    fields = {_name(n.target).strip("_") for n in cls.body if isinstance(n, ast.AnnAssign)}
    # A generic data map and a Job suffix also describe background workers.
    ambiguous_job = record.endswith("job") and record != "job" and "workflow" not in record
    job_keys = {"steps", "runs_on", "needs", "strategy", "uses", "env", "with"}
    for field in cls.body:
        if not isinstance(field, ast.AnnAssign):
            continue
        name = _name(field.target).strip("_")
        types = {_name(n) for n in ast.walk(field.annotation)}
        if ambiguous_job and name == "data" and not fields & job_keys and not types & {"YamlValue", "YamlMap"}:
            continue
        if name in _RAW | {"env", "with"} and types & {
            "dict",
            "Mapping",
            "Dict",
            "Any",
            "object",
            "YamlValue",
            "YamlMap",
        }:
            yield Violation(field.lineno, "workflow record stores an undecoded field")


@dataclass(frozen=True)
class _Module:
    loaders: frozenset[str]
    frozen: frozenset[str]
    decoders: frozenset[str]
    validators: frozenset[str]


def _constructs_record(scope: ast.AST, frozen: frozenset[str]) -> bool:
    returns = [n.value for n in _nodes(scope) if isinstance(n, ast.Return) and n.value]
    return bool(returns) and all(isinstance(v, ast.Call) and _name(v.func) in frozen for v in returns)


class _Scope:
    def __init__(self, scope: ast.AST, module: _Module, owner: str):
        self.nodes = list(_nodes(scope))
        self.module = module
        self.values: dict[str, _Kind] = {}
        self.constructors = module.frozen | ({"cls"} if owner in module.frozen else set())
        self.validated: set[str] = set()
        self.scalars: set[str] = set()
        self.context = owner.lower().endswith(("workflow", "job", "step"))
        self.lazy = False
        self.guards = {
            part
            for n in self.nodes
            if isinstance(n, ast.If) and any(isinstance(s, ast.Raise) for s in n.body)
            for part in ast.walk(n.test)
        }
        self.parameters: set[str] = set()
        self.dispatch = {n.test for n in self.nodes if isinstance(n, ast.IfExp)}
        self.other_keys: set[str] = set()
        if isinstance(scope, _FUNCTION):
            words = _words(scope.name)
            decoding = bool(
                words & {"parse", "decode", "load", "build"}
                and (
                    scope.name.endswith(("_job", "_workflow", "_step"))
                    or scope.name in module.decoders
                    and any(
                        isinstance(n, ast.Call)
                        and _name(n.func).lower().endswith(("workflow", "job", "step", "environment"))
                        for n in self.nodes
                    )
                )
            )
            self.context |= decoding
            self.lazy = scope.name.lstrip("_").startswith(("check", "assert"))
            self.lazy |= any(_name(d) in {"property", "cached_property"} for d in scope.decorator_list)
            for arg in (*scope.args.posonlyargs, *scope.args.args, *scope.args.kwonlyargs):
                self.parameters.add(arg.arg)
                if (decoding or self.context and scope.name in {"parse", "decode", "from_yaml"}) and arg.arg.strip(
                    "_"
                ) in _RAW | {"value"}:
                    self.values[arg.arg] = _Kind.RAW
                if arg.annotation and any("yaml" in _name(n).lower() for n in ast.walk(arg.annotation)):
                    self.context = True
        self.reads: list[ast.expr] = []
        self.issues: list[Violation] = []

    def seed(self) -> None:
        aliases = {name: name for name in self.parameters}
        self.lookups: set[str] = set()
        for node in self.nodes:
            if _workflow_hint(node):
                self.context = True
            if isinstance(node, ast.Assign) and isinstance(node.value, ast.Name) and node.value.id in aliases:
                aliases.update((t.id, aliases[node.value.id]) for t in node.targets if isinstance(t, ast.Name))
            base = _receiver(node)
            if (
                isinstance(base, ast.Name)
                and _key(node)
                and _key(node) not in _KEYS | {"name", "run-name", "defaults", "concurrency", "runs"}
            ):
                self.other_keys.add(base.id)
            if base is None or _key(node) not in _KEYS:
                continue
            if isinstance(base, ast.Name):
                self.lookups.add(base.id)
                root = aliases.get(base.id, base.id)
                if _words(root) & (_CONTEXT | _RAW) and (
                    self.context
                    or root in self.parameters
                    and (
                        _key(node) in _DEFINITION or _key(node) in {"jobs", "on"} and _words(root) & {"workflow", "wf"}
                    )
                ):
                    self.context = True
                    self.values[root] = _Kind.RAW
            elif _key(node) == "steps" and isinstance(base, ast.Subscript):
                source = _job_source(base)
                if isinstance(source, ast.Name) and source.id in self.parameters:
                    self.context = True
                    self.values[source.id] = _Kind.RAW

    def workflow_read(self, node: ast.expr) -> bool:
        base = _receiver(node)
        # A generic YAML document with a jobs index and non-workflow
        # top-level keys needs corroboration from a nested workflow key.
        if _key(node) == "jobs" and isinstance(base, ast.Name) and base.id in self.other_keys:
            return False
        return _stored_map(base) or _key(node) in _KEYS

    def reference(self, node: ast.Name | ast.Attribute) -> _Kind:
        if isinstance(node, ast.Name):
            return self.values.get(node.id, _Kind.CLEAN)
        if node.attr.strip("_") in _RAW and (self.context or _words(_name(node.value)) & _CONTEXT):
            return _Kind.RAW
        return _Kind.CLEAN

    def kind(self, node: ast.expr) -> _Kind:
        if isinstance(node, (ast.Name, ast.Attribute)):
            return self.reference(node)
        base = _receiver(node)
        if base is not None:
            if _key(node) == "steps" and _key(_without_default(base)) == "runs":
                # Composite action metadata has runs.steps, distinct from jobs.<id>.steps.
                return _Kind.CLEAN
            if (
                self.kind(base) == _Kind.CLEAN
                and not _stored_map(base)
                and not (isinstance(base, ast.Call) and _workflow_loader(_name(base.func)))
            ):
                return _Kind.CLEAN
            return _Kind.RAW if _key(node) in _CONTAINERS or not _key(node) else _Kind.FIELD
        if isinstance(node, ast.Call):
            return self.call_kind(node)
        if isinstance(node, ast.Compare) and (
            node in self.guards
            or any(isinstance(op, (ast.Is, ast.IsNot)) for op in node.ops)
            or isinstance(node.ops[0], (ast.In, ast.NotIn))
            and self.kind(node.left) == _Kind.CLEAN
        ):
            return _Kind.CLEAN
        if isinstance(node, ast.IfExp):
            return self.branch_kind(node)
        value = max((self.kind(c) for c in ast.iter_child_nodes(node) if isinstance(c, ast.expr)), default=_Kind.CLEAN)
        if isinstance(node, ast.Compare) and node not in self.dispatch:
            # A validator proves type, not policy. Keep the wire origin of
            # a validated scalar when computing a boolean policy field.
            if value or any(self.wire_scalar(n) for n in ast.walk(node)):
                return _Kind.POLICY
        return value

    def wire_scalar(self, node: ast.AST) -> bool:
        if isinstance(node, ast.Name):
            return node.id in self.scalars
        return (
            isinstance(node, ast.Call)
            and _name(node.func) not in self.constructors | self.module.decoders
            and any(self.kind(a) == _Kind.FIELD for a in node.args)
        )

    def branch_kind(self, node: ast.IfExp) -> _Kind:
        test = (
            node.test.values[0]
            if isinstance(node.test, ast.BoolOp) and isinstance(node.test.op, ast.And)
            else node.test
        )
        if (
            isinstance(test, ast.Call)
            and _name(test.func) == "isinstance"
            and test.args
            and isinstance(node.body, ast.Name)
            and node.body.id == _name(test.args[0])
        ):
            return self.kind(node.orelse)
        return max(self.kind(node.body), self.kind(node.orelse))

    def call_kind(self, call: ast.Call) -> _Kind:
        name = _name(call.func)
        # A child decoder is analyzed independently, even when its caller
        # can treat the resulting record as typed.
        if _qualified(call.func) in self.module.loaders:
            return _Kind.RAW
        args = [*call.args, *(k.value for k in call.keywords)]
        if isinstance(call.func, ast.Attribute):
            args.append(call.func.value)
        value = max((self.kind(a) for a in args), default=_Kind.CLEAN)
        if value == _Kind.POLICY or name in {"cast", "dict", "list", "tuple", "copy", "items", "values"}:
            return value
        if name == "isinstance":
            return _Kind.CLEAN
        if _words(name) & {"mapping", "map", "dict", "list"}:
            return value
        if not self.lazy and (
            name in self.module.decoders
            or name in self.module.validators
            or name.lstrip("_").startswith(("require_", "validate_", "decode_", "expect_"))
        ):
            return _Kind.CLEAN
        if not self.lazy and value == _Kind.FIELD and name.lstrip("_").startswith("parse_"):
            return _Kind.CLEAN
        if name in self.module.frozen or name[:1].isupper() or name == "cls":
            return max(
                (
                    self.kind(a)
                    for a in args
                    if not (isinstance(a, ast.Name) and a.id in self.validated and self.kind(a) == _Kind.FIELD)
                ),
                default=_Kind.CLEAN,
            )
        return value

    def bind_iteration(self, target: ast.expr, iterable: ast.expr) -> None:
        if (
            isinstance(target, (ast.Tuple, ast.List))
            and len(target.elts) == 2
            and isinstance(iterable, ast.Call)
            and isinstance(iterable.func, ast.Attribute)
            and iterable.func.attr == "items"
        ):
            target = target.elts[1]
        self.bind(target, iterable)

    def bind(self, target: ast.expr, value: ast.expr) -> None:
        kind = self.kind(value)
        if isinstance(target, ast.Name):
            self.validated.discard(target.id)
            self.scalars.discard(target.id)
            if not kind and self.wire_scalar(value):
                self.scalars.add(target.id)
            if isinstance(value, ast.Call) and _workflow_loader(_name(value.func)) and target.id in self.lookups:
                self.context = True
                kind = _Kind.RAW
            if kind and _words(target.id) & {"workflow", "workflows", "wf"}:
                self.context = True
            self.values[target.id] = kind
        elif isinstance(target, (ast.Attribute, ast.Subscript)) and kind and self.context:
            self.issues.append(Violation(target.lineno, "raw workflow data stored for later decoding"))

    def check_call(self, node: ast.Call) -> None:
        name = _name(node.func)
        if self.lazy and name.lstrip("_").startswith(("decode_", "parse_", "require_", "validate_")):
            if any(
                self.kind(a)
                or (
                    isinstance(a, ast.Attribute)
                    and (self.context or _words(_name(a.value)) & _CONTEXT)
                    and a.attr.strip("_") in _KEYS | {"condition", "inputs", "environment"}
                )
                for a in node.args
            ):
                self.context = True
                self.issues.append(Violation(node.lineno, "decode workflow data before entering a property or check"))
        if name in {"append", "extend", "update", "setdefault"} and any(self.kind(a) for a in node.args):
            self.issues.append(Violation(node.lineno, "raw workflow data stored in a collection"))

    def inspect(self, node: ast.AST) -> None:
        if isinstance(node, ast.If) and node.test in self.guards:
            self.validated.update(_type_tests(node.test))
        if isinstance(node, ast.Call):
            self.check_call(node)
        if isinstance(node, ast.Assign):
            for target in node.targets:
                self.bind(target, node.value)
        elif isinstance(node, ast.AnnAssign) and node.value:
            self.bind(node.target, node.value)
        elif isinstance(node, (ast.For, ast.comprehension)):
            self.bind_iteration(node.target, node.iter)
        elif isinstance(node, ast.expr) and _receiver(node) is not None and self.kind(node):
            self.reads.append(node)
            if self.workflow_read(node):
                self.context = True
        elif (
            isinstance(node, ast.Compare)
            and self.kind(node)
            and not any(isinstance(c, ast.Constant) and c.value is None for c in node.comparators)
        ):
            self.issues.append(Violation(node.lineno, "workflow policy comparison before typed decoding"))

    def check(self) -> list[Violation]:
        self.seed()
        for node in self.nodes:
            self.inspect(node)
        if not self.context:
            return []
        returns = [n.value for n in self.nodes if isinstance(n, ast.Return) and n.value]
        eager = bool(returns) and not self.lazy
        for value in returns:
            if self.kind(value) in {_Kind.RAW, _Kind.FIELD}:
                self.issues.append(Violation(value.lineno, "workflow return leaks raw data or unchecked fields"))
            if not isinstance(value, ast.Call) or _name(value.func) not in self.constructors:
                eager = False
        # Point a consumer at the first wire access, rather than every
        # downstream comparison or collection that depends on that read.
        if self.reads and not eager:
            first = next(
                (r for r in self.reads if _key(r) in _DEFINITION | {"steps"}),
                next((r for r in self.reads if self.workflow_read(r)), self.reads[0]),
            )
            return [Violation(first.lineno, "raw workflow lookup outside an eager frozen dataclass decoder")]
        return self.issues


def scan_source(source: str) -> list[Violation]:
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return []
    nodes = list(ast.walk(tree))
    classes = [n for n in nodes if isinstance(n, ast.ClassDef)]
    frozen = frozenset(c.name for c in classes if _frozen(c))
    functions = [n for n in nodes if isinstance(n, _FUNCTION)]
    decoders = frozenset(n.name for n in functions if frozen and _constructs_record(n, frozen))
    validators = frozenset(
        n.name
        for n in functions
        if n.returns
        and not any(_name(t) in {"dict", "Mapping", "Any", "object", "YamlValue"} for t in ast.walk(n.returns))
        and any(isinstance(t, (ast.Raise, ast.If, ast.IfExp, ast.For)) for t in _nodes(n))
    )
    module = _Module(frozenset(_loaders(nodes)), frozen, decoders, validators)
    owners = {method: c.name for c in classes for method in c.body if isinstance(method, _FUNCTION)}
    issues = _Scope(tree, module, "").check()
    for cls in classes:
        issues.extend(_raw_fields(cls))
    for node in functions:
        issues.extend(_Scope(node, module, owners.get(node, "")).check())
    return sorted(set(issues), key=lambda v: (v.line, v.reason))
