"""GEN-047: keep product compilation off pull requests, queues and branch pushes.

Follow local reusable workflows from their callers. Opaque output guards need
review. Job names, runner labels and mentions in logs are never build evidence.
"""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field
from enum import Enum, IntEnum
from pathlib import Path

from ci_lint import gha_ast as gha
from ci_lint.finding import Finding, Status
from ci_lint.rules.command_scan import (
    call_name,
    cargo_subcommand,
    commands_in,
    element_token,
    parse_python,
    resolve_program,
)
from ci_lint.workflow_scan import ParsedYamlFile, as_dict, get_on_section, load_workflows


class Reach(IntEnum):
    NO = 0
    UNKNOWN = 1
    YES = 2


def local_path(uses: str) -> str:
    """A `uses:` path without `./` or GitHub's self-repository `$/`."""
    return uses.removeprefix("./").removeprefix("$/")


def _combine(left: Reach, right: Reach, *, either: bool = False) -> Reach:
    return max(left, right) if either else min(left, right)


_BRANCH = "branch"
_REF = ("github", "ref")
_EVENT = ("github", "event_name")
_REF_TYPE = ("github", "ref_type")
# Events whose `github.ref` is never a branch a workflow would name.
_NO_BRANCH_REF = frozenset({"pull_request", "merge_group"})
_DEFAULT_REFS = frozenset({"refs/heads/main", "refs/heads/master"})
_ON_DEFAULT_BRANCH = frozenset({"schedule"})  # events that run on the default branch
_POSITIVE = frozenset({"success", "always"})
_NEGATIVE = frozenset({"failure", "cancelled"})
_STARTS_WITH = "startswith"
_CONTAINS = "contains"
# A label or a title tag is a request any pull request can make.
_OPT_IN = frozenset({"labels", "title"})


def _compare(node: gha.BinaryOpNode, event: str) -> Reach:
    for prop, literal in ((node.left, node.right), (node.right, node.left)):
        if not isinstance(literal, gha.LiteralNode):
            continue
        chain = gha.prop_chain(prop)
        if chain == _EVENT:
            equal = literal.value == event
        elif chain == _REF_TYPE:
            equal = literal.value == _BRANCH
        elif chain == _REF and str(literal.value).startswith("refs/tags/"):
            equal = False
        elif chain == _REF and str(literal.value).startswith("refs/heads/") and event in _NO_BRANCH_REF:
            equal = False
        elif chain == _REF and event in _ON_DEFAULT_BRANCH and literal.value in _DEFAULT_REFS:
            equal = True
        else:
            continue
        return Reach.YES if equal == (node.op is gha.BinaryOp.EQ) else Reach.NO
    return Reach.UNKNOWN


def _condition(node: gha.ExprNode, event: str) -> Reach:
    if isinstance(node, gha.LiteralNode):
        return Reach.YES if node.value else Reach.NO
    if isinstance(node, gha.UnaryOpNode) and node.op is gha.UnaryOp.NOT:
        return Reach(2 - _condition(node.operand, event))
    if isinstance(node, gha.BinaryOpNode):
        if node.op in (gha.BinaryOp.EQ, gha.BinaryOp.NE):
            return _compare(node, event)
        if node.op in (gha.BinaryOp.AND, gha.BinaryOp.OR):
            return _combine(
                _condition(node.left, event), _condition(node.right, event), either=node.op is gha.BinaryOp.OR
            )
    if isinstance(node, gha.CallNode):
        return _call(node, event)
    return Reach.UNKNOWN


def condition_reach(node: gha.ExprNode, event: str) -> Reach:
    """Whether a parsed `if:` expression holds on `event` (unknown values stay unknown)."""

    return _condition(node, event)


def _call(node: gha.CallNode, event: str) -> Reach:
    name = node.name.lower()
    if name in _POSITIVE:
        return Reach.YES
    if name in _NEGATIVE:
        return Reach.NO
    if len(node.args) != 2:
        return Reach.UNKNOWN
    subject, arg = node.args
    if name == _STARTS_WITH and gha.prop_chain(subject) == _REF:
        if isinstance(arg, gha.LiteralNode) and str(arg.value).startswith("refs/tags/"):
            return Reach.NO
    if name == _CONTAINS and _OPT_IN.intersection(gha.prop_chain(subject) or ()):
        return Reach.YES if event.startswith("pull_request") else Reach.NO
    return Reach.UNKNOWN


def _guard(condition: gha.ScalarField | None, event: str) -> Reach:
    if condition is None:
        return Reach.YES
    expr = condition.value.strip().removeprefix("${{").removesuffix("}}").strip()
    parsed = gha.parse_expression(expr)
    return _condition(parsed.node, event) if parsed.node else Reach.UNKNOWN


def _has_override(condition: gha.ScalarField | None) -> bool:
    if condition is None:
        return False
    expr = condition.value.strip().removeprefix("${{").removesuffix("}}").strip()
    parsed = gha.parse_expression(expr)
    return bool(parsed.node and gha.expr_calls_status_override(parsed.node))


def _job_guard(workflow: gha.WorkflowAst, job: gha.JobAst, event: str) -> Reach:
    """A skipped prerequisite also skips dependents unless a status function overrides it."""
    queue = [job]
    visited: set[str] = set()
    reach = Reach.YES
    while queue:
        current = queue.pop()
        if current.job_id in visited:
            continue
        visited.add(current.job_id)
        reach = _combine(reach, _guard(current.if_field, event))
        if reach is Reach.NO:
            return reach
        if not _has_override(current.if_field):
            for name in current.needs:
                parent = workflow.job_by_id(name)
                if parent:
                    queue.append(parent)
    return reach


def parse_events(source: ParsedYamlFile) -> list[str]:
    triggers = get_on_section(as_dict(source.document))
    events = [e for e in ("pull_request", "pull_request_target", "merge_group") if e in triggers]
    push = as_dict(triggers.get("push"))
    tags_only = bool({"tags", "tags-ignore"} & push.keys() and not {"branches", "branches-ignore"} & push.keys())
    if "push" in triggers and not tags_only:
        events.append("push")
    return events


_BUILD = frozenset({"build", "b", "test", "t", "bench", "rustc", "run", "r", "zigbuild"})
_CROSS_VERBS = frozenset({"build", "test", "run"})  # `cargo xwin clippy` is lint
_MATURIN_ACTION = "PyO3/maturin-action@"
_MATURIN_BUILDS = frozenset({"", "build", "publish"})
_COMMAND_INPUT = frozenset({"command"})
_XWIN = frozenset({"xwin"})
_COMMANDS = frozenset(
    {
        ("uv", "build"),
        ("maturin", "build"),
        ("maturin", "develop"),
        ("cmake", "--build"),
        ("dotnet", "build"),
        ("dotnet", "publish"),
        ("dotnet", "test"),
        ("go", "build"),
        ("go", "test"),
        ("pip", "wheel"),
    }
)
_INTERPRETERS = frozenset({"python", "python3", "bash", "sh", "pwsh", "powershell"})
_LAUNCHERS = frozenset({"run", "Popen", "check_call", "call", "subprocess_run", "run_captured"})
_ENTRY = "main"
_MAIN_GUARD = "__name__ == '__main__'"


class _Tool(Enum):
    CARGO = "cargo"
    BUILD = "build"
    NEXTEST = "nextest"

    @classmethod
    def parse(cls, name: str) -> _Tool | None:
        try:
            return cls(name)
        except ValueError:
            return None


_SOLDR_VERBS = frozenset({"build", "test", "ci-test", "wheel"})
_NODE_TOOLS = frozenset({"npm", "pnpm", "yarn"})
_NEXTEST_VERBS = frozenset({"run", "archive"})
_NODE_BUILD = ("run", "build")


def _build(tokens: tuple[str, ...]) -> bool:
    prog = resolve_program(tokens)
    args = prog.args
    if {"--help", "--version", "--explain-plan"}.intersection(args):
        return False
    if _Tool.parse(prog.name) is _Tool.CARGO:
        cargo = cargo_subcommand(args)
        if _Tool.parse(cargo.name) is _Tool.NEXTEST:
            return bool(cargo.args and cargo.args[0] in _NEXTEST_VERBS)
        if cargo.name in _XWIN:
            return bool(cargo.args and cargo.args[0] in _CROSS_VERBS)
        return cargo.name in _BUILD
    if prog.via_soldr and prog.name in _SOLDR_VERBS:
        return True
    if prog.name in _NODE_TOOLS:
        return args[:2] == _NODE_BUILD or args[:1] == _NODE_BUILD[1:]
    if _Tool.parse(prog.name) is _Tool.BUILD:
        return "-m" in tokens
    return bool(args and (prog.name, args[0]) in _COMMANDS)


def _python_build(source: str) -> bool:
    """Only literal process launches on the top-level or main entry path."""
    tree = parse_python(source)
    if tree is None:
        return False
    pending = list(tree.body)
    main = next((s for s in pending if isinstance(s, ast.FunctionDef) and s.name == _ENTRY), None)
    while pending:
        stmt = pending.pop()
        if isinstance(stmt, ast.If) and ast.unparse(stmt.test) == _MAIN_GUARD:
            pending.extend(stmt.body)
        elif isinstance(stmt, (ast.Expr, ast.Return, ast.Assign)) and isinstance(stmt.value, ast.Call):
            call = stmt.value
            if main and call_name(call.func) == _ENTRY:
                pending.extend(main.body)
                main = None
            elif _launch_builds(call):
                return True
    return False


def _launch_builds(call: ast.Call) -> bool:
    if call_name(call.func) not in _LAUNCHERS:
        return False
    if not call.args or not isinstance(call.args[0], (ast.List, ast.Tuple)):
        return False
    return _build(tuple(element_token(item) for item in call.args[0].elts))


def _script_build(root: Path, tokens: tuple[str, ...]) -> bool:
    program = resolve_program(tokens)
    if program.name in _INTERPRETERS:
        script = next((arg for arg in program.args if not arg.startswith("-")), "")
    else:
        script = tokens[0] if tokens else ""
    path = root / script
    if path.suffix not in {".py", ".sh", ".bash", ".ps1"}:
        return False
    try:
        if not path.resolve().is_relative_to(root.resolve()) or not path.is_file():
            return False
        source = path.read_text(encoding="utf-8")
    except (OSError, ValueError, RuntimeError):
        return False
    if path.suffix == ".py":
        return _python_build(source)
    return _shell_build(root, source, scripts=False)


def _shell_build(root: Path, text: str, *, scripts: bool = True) -> bool:
    # Restrict to straight-line commands. Shell function definitions and
    # runtime event dispatch inside scripts require separate flow analysis.
    prefix = re.split(r"(?m)^\s*(?:if\b|case\b|function\b|\w+\s*\(\s*\))", text, maxsplit=1)[0]
    return any(
        _build(cmd.tokens) or (scripts and _script_build(root, cmd.tokens)) for cmd in commands_in("ci/step.sh", prefix)
    )


@dataclass(frozen=True)
class _Route:
    path: str
    event: str
    reach: Reach
    callers: tuple[str, ...] = field(default=(), compare=False)


def _step_reach(root: Path, event: str, job: gha.JobAst) -> Reach:
    result = Reach.NO
    for step in job.steps:
        if step.uses and step.uses.value.startswith(_MATURIN_ACTION):
            command = next((f.value for f in step.with_inputs if f.key in _COMMAND_INPUT), "")
            if command in _MATURIN_BUILDS:
                result = _combine(result, _guard(step.if_field, event), either=True)
        if step.run_field and _shell_build(root, step.run_field.value):
            result = _combine(result, _guard(step.if_field, event), either=True)
    return result


def _read_workflow(root: Path, path: str) -> gha.WorkflowAst | None:
    try:
        return gha.parse_workflow_ast(path, (root / path).read_text(encoding="utf-8")).workflow
    except (OSError, ValueError):
        return None


def _finding(route: _Route, job: str, reach: Reach) -> Finding:
    chain = " -> ".join((*route.callers, f"{route.path}#{job}"))
    certainty = "reaches" if reach is Reach.YES else "may reach"
    return Finding(
        rule="GEN-047",
        path=route.path,
        status=Status.VIOLATION if reach is Reach.YES else Status.NEEDS_REVIEW,
        message=f"{route.event} {certainty} a product build via {chain}.",
        fix="Limit product builds to nightly or release validation. Use soldr lint for PR and queue checks.",
    )


def check_gen_047(repo_root: Path) -> list[Finding]:
    """Resolve reachable local workflow calls once per event and guard strength."""
    sources = load_workflows(repo_root)
    workflows = {item.path: _read_workflow(repo_root, item.path) for item in sources}
    pending = [_Route(item.path, event, Reach.YES) for item in sources for event in parse_events(item)]
    seen: set[_Route] = set()
    findings: list[Finding] = []
    while pending:
        route = pending.pop()
        if route in seen:
            continue
        seen.add(route)
        workflow = workflows[route.path]
        if not workflow:
            continue
        for job in workflow.jobs:
            job_id = job.job_id
            reach = _combine(route.reach, _job_guard(workflow, job, route.event))
            if reach is Reach.NO:
                continue
            callee = local_path(job.uses.value) if job.uses else ""
            if callee in workflows:
                callers = (*route.callers, f"{route.path}#{job_id}")
                pending.append(_Route(callee, route.event, reach, callers))
            step = _step_reach(repo_root, route.event, job)
            if step is not Reach.NO:
                findings.append(_finding(route, job_id, _combine(step, reach)))
    return findings
