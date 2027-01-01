"""GEN-050: macOS and Windows runners are for nightly and release runs only.

A job on a macOS or Windows runner must not be reachable from `pull_request`,
`pull_request_target`, `merge_group` or a branch push, in any workflow, through
labels, title tags, path filters or reusable workflows. A declared macOS or
Windows target also needs a scheduled job on that OS (a dispatch is not
coverage), and every publishing job must `needs:` one.

Linux jobs that cross-build for those targets are GEN-047's. Cross-target
`soldr lint` on Linux is the required PR proof and is never a finding here.

Runner values are followed per event through literals, matrices, ternaries,
`inputs`, job outputs, local reusable workflows and `ci-lint plan` platform
lanes. Anything else is `needs_review`.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, replace
from enum import Enum
from pathlib import Path

from ci_lint import gha_ast as gha
from ci_lint.exceptions import apply_exceptions
from ci_lint.finding import Finding, Status
from ci_lint.rules.platform_workflows import (
    Checkout,
    Job,
    Matrix,
    Value,
    Workflow,
    parse_checkout,
    parse_json,
)
from ci_lint.rules.product_builds import Reach, _combine, _condition, _job_guard
from ci_lint.rules.workflows import is_pool_select_runs_on
from ci_lint.schema import CiToml, load_ci_toml

RULE = "GEN-050"
COVERAGE_PATH = ".github/workflows"
_MAX_DEPTH = 8


class Os(Enum):
    MACOS = "macOS"
    WINDOWS = "Windows"

    def __str__(self) -> str:
        return self.value


def _names(oses: frozenset[Os]) -> str:
    return "/".join(sorted(map(str, oses)))


# Events that receive `inputs`, and the ones a PR title can steer.
_DISPATCHED = frozenset({"workflow_dispatch"})
_PR_EVENTS = frozenset({"pull_request", "pull_request_target"})
_MATRIX_ROOTS = frozenset({"matrix"})
_NEEDS_ROOTS = frozenset({"needs"})
_OUTPUT_KEYS = frozenset({"outputs"})
_VARS_ROOTS = frozenset({"vars"})
_INPUT_ROOTS = frozenset({"inputs", "github.event.inputs"})
_RELEASE_EVENTS: tuple[str, ...] = ("release", "workflow_dispatch", "push", "schedule", "workflow_run")


_LABEL_RE = re.compile(r"^(macos|windows|win)($|-)", re.IGNORECASE)
_MAC_LABELS = frozenset({"macos"})
_JSON_ROUNDTRIP = frozenset({"fromjson", "tojson"})
_WHOLE_EXPR_RE = re.compile(r"^\$\{\{(?P<body>(?:(?!\}\}).)*)\}\}$", re.DOTALL)
_FORGE_VAR_RE = re.compile(r"^FORGE_\w*LABELS$")


@dataclass(frozen=True)
class _Marker:
    pattern: re.Pattern[str]
    os: Os


_TARGET_MARKERS = (_Marker(re.compile("apple-darwin"), Os.MACOS), _Marker(re.compile("-windows-"), Os.WINDOWS))
# A Linux job that runs the platform's binaries (TEST-006 Darling, Wine).
_EMULATORS = (
    _Marker(re.compile(r"darling|docker-mac", re.IGNORECASE), Os.MACOS),
    _Marker(re.compile(r"\bwine(64)?\b|winvm|dockur/windows", re.IGNORECASE), Os.WINDOWS),
)
_PUBLISH_USES_RE = re.compile(
    r"^(softprops/action-gh-release|pypa/gh-action-pypi-publish|actions/create-release|ncipollo/release-action)@"
)
_PUBLISH_RUN_RE = re.compile(
    r"^[^#\n]*?(\bgh release (create|upload)\b|\b(cargo|uv|npm|maturin) publish\b|\btwine upload\b)"
    r"(?![^\n]*--dry-run)",
    re.MULTILINE,
)
# A publisher may require platform evidence by asking about another run.
_RUN_QUERY_RE = re.compile(
    r"\bgh run\b|actions/runs|actions/workflows|check-runs|release-gate|ci-lint release"
    r"|(?<!github\.)(?<!github_)run[-_]id\b",
    re.IGNORECASE,
)
_DISPATCH_RE = re.compile(r"\bgh workflow run\b|/dispatches\b")

_FIX_PATH = (
    "move the job to a `schedule` (nightly) and the release path; on pull requests prove the "
    "platform with cross-target `soldr lint` on Linux"
)
_FIX_NIGHTLY = "add a `schedule` job that builds and tests this platform (`workflow_dispatch` alone is not coverage)"
_FIX_RELEASE = "make the publishing job `needs:` a job that builds and tests this platform on the release commit"


def _label_os(label: str) -> Os | None:
    match = _LABEL_RE.match(label.strip())
    if not match:
        return None
    return Os.MACOS if match.group(1).lower() in _MAC_LABELS else Os.WINDOWS


@dataclass(frozen=True)
class _Values:
    """Runner labels an expression can produce, and whether it may produce others."""

    labels: frozenset[str] = frozenset()
    unresolved: bool = False

    def __or__(self, other: _Values) -> _Values:
        return _Values(self.labels | other.labels, self.unresolved or other.unresolved)


_UNRESOLVED = _Values(unresolved=True)
_NOTHING = _Values()


@dataclass(frozen=True)
class _Scope:
    """Where a value is evaluated."""

    workflow: Workflow
    job: Job
    event: str
    caller: _Scope | None = None
    depth: int = 0

    def deeper(self) -> _Scope:
        return replace(self, depth=self.depth + 1)


def _strings(value: Value) -> frozenset[str]:
    if value.text is not None:
        return frozenset({value.text})
    return frozenset().union(*(_strings(item) for item in value.items))


def _evaluate(value: Value, scope: _Scope) -> _Values:
    """Every runner label `value` (a runs-on, matrix or input value) can be."""
    if scope.depth > _MAX_DEPTH:
        return _UNRESOLVED
    if value.text is None:
        found = _NOTHING
        for item in value.items:
            found |= _evaluate(item, scope)
        return found
    return _expression(value.text, scope)


def _expression(raw: str, scope: _Scope) -> _Values:
    text = raw.strip()
    if "${{" not in text:
        return _literal(text)
    match = _WHOLE_EXPR_RE.match(text)
    if not match:
        # `macos-${{ matrix.v }}` still names its OS; `ubuntu-${{ ... }}` is Linux.
        if _label_os(text):
            return _Values(frozenset({text}))
        return _NOTHING if text.startswith("ubuntu-") else _UNRESOLVED
    node = gha.parse_expression(match.group("body").strip()).node
    return _node(node, scope) if node else _UNRESOLVED


def _literal(text: str) -> _Values:
    if text[:1] in ("[", "{", '"'):
        try:
            return _Values(_strings(parse_json(text)))
        except ValueError:
            pass
    return _Values(frozenset({text}))


def _truth(node: gha.ExprNode, event: str) -> Reach:
    if isinstance(node, gha.LiteralNode):
        return Reach.YES if node.value else Reach.NO
    if isinstance(node, gha.BinaryOpNode) and node.op in (gha.BinaryOp.AND, gha.BinaryOp.OR):
        either = node.op is gha.BinaryOp.OR
        return _combine(_truth(node.left, event), _truth(node.right, event), either=either)
    return _condition(node, event)


def _node(node: gha.ExprNode, scope: _Scope) -> _Values:
    if isinstance(node, gha.LiteralNode):
        return _literal(node.value) if isinstance(node.value, str) else _NOTHING
    if isinstance(node, gha.BinaryOpNode) and node.op is gha.BinaryOp.AND:
        return _NOTHING if _truth(node.left, scope.event) is Reach.NO else _node(node.right, scope)
    if isinstance(node, gha.BinaryOpNode) and node.op is gha.BinaryOp.OR:
        left = _truth(node.left, scope.event)
        if left is Reach.YES:
            return _node(node.left, scope)
        if left is Reach.NO:
            return _node(node.right, scope)
        return _node(node.left, scope) | _node(node.right, scope)
    if isinstance(node, gha.CallNode):
        if node.name.lower() in _JSON_ROUNDTRIP and len(node.args) == 1:
            return _node(node.args[0], scope)
        return _UNRESOLVED
    chain = gha.prop_chain(node)
    return _property(chain, scope) if chain else _UNRESOLVED


def _property(chain: tuple[str, ...], scope: _Scope) -> _Values:
    # Read the ends first: pyrighter narrows `chain` to `tuple[()]` after a `len()` test.
    root, last, prefix = chain[0], chain[-1], ".".join(chain[:-1])
    if root in _MATRIX_ROOTS and prefix:
        return _matrix(chain[1], chain[2:], scope)
    if prefix in _INPUT_ROOTS:
        return _input(last, scope)
    if prefix in _VARS_ROOTS:
        return _NOTHING if _FORGE_VAR_RE.match(last) else _UNRESOLVED
    if root in _NEEDS_ROOTS and len(chain) == 4 and chain[2] in _OUTPUT_KEYS:
        return _needs_output(chain, scope)
    return _UNRESOLVED


def _needs_output(chain: tuple[str, ...], scope: _Scope) -> _Values:
    if is_pool_select_runs_on("${{ " + ".".join(chain) + " }}", scope.workflow.pool_jobs):
        return _NOTHING  # a Dell lease: Linux
    job = scope.workflow.job(chain[1])
    output = next((pair.value for pair in job.outputs if pair.name == chain[3]), None) if job else None
    value = output.text if output else None
    if job is None or value is None or "steps." in value:
        return _UNRESOLVED
    return _expression(value, replace(scope.deeper(), job=job))


def _pick(value: Value, fields: tuple[str, ...]) -> Value:
    for name in fields:
        if not value.keys:
            break
        value = value.get(name) or Value()
    return value


def _matrix(head: str, fields: tuple[str, ...], scope: _Scope) -> _Values:
    matrix: Matrix = scope.job.matrix
    inner = scope.deeper()
    if matrix.expression is not None:
        return _expression(matrix.expression, inner)
    found = _NOTHING
    known = False
    for dimension in matrix.dimensions:
        if dimension.head != head:
            continue
        known = True
        if dimension.expression is not None:
            found |= _expression(dimension.expression, inner)
        for item in dimension.items:
            found |= _evaluate(_pick(item, fields), inner)
    if matrix.include_expression is not None:
        found, known = found | _expression(matrix.include_expression, inner), True
    for leg in matrix.legs:
        for pair in leg:
            if pair.name == head:
                known = True
                found |= _evaluate(_pick(pair.value, fields), inner)
    return found if known else _UNRESOLVED


def _input(name: str, scope: _Scope) -> _Values:
    inner = scope.deeper()
    if scope.caller is not None:
        passed = next((pair for pair in scope.caller.job.passed if pair.name == name), None)
        if passed is not None:
            return _evaluate(passed.value, replace(scope.caller, depth=inner.depth))
        declared = scope.workflow.call_inputs
    elif scope.event in _DISPATCHED:
        declared = scope.workflow.dispatch_inputs
    else:
        return _NOTHING  # no inputs: the expression sees an empty value
    spec = next((item for item in declared if item.name == name), None)
    if spec is None:
        return _NOTHING
    return _evaluate(spec.default, inner) | _evaluate(spec.options, inner)


def _plan_lane_oses(ci: CiToml, event: str) -> frozenset[Os]:
    """OSes a `ci-lint plan` platform-lanes matrix can run for `event`. A pull
    request title derives a tag for every declared platform; pushes and queues
    carry no tags."""
    runners = [p.runs_on for p in ci.platforms.values()]
    if event not in _PR_EVENTS:
        from ci_lint.plan import PlanError, compute_plan

        try:
            plan = compute_plan(ci, event_name=event, ref="refs/heads/main")
        except (PlanError, KeyError, ValueError):
            pass
        else:
            runners = [lane.runs_on for lane in plan.platform_lanes]
    return frozenset(os_ for os_ in map(_label_os, runners) if os_)


@dataclass(frozen=True)
class _Runner:
    oses: frozenset[Os]
    unresolved: bool = False
    planned: bool = False  # chosen by a `ci-lint plan` platform lane


def _runner(ci: CiToml | None, scope: _Scope) -> _Runner:
    runs_on = scope.job.runs_on
    if runs_on is None:
        return _Runner(frozenset())
    lane = scope.job.lane_key
    if ci is not None and lane is not None and f"matrix.{lane}.runs_on" in str(runs_on):
        return _Runner(_plan_lane_oses(ci, scope.event), planned=True)
    values = _evaluate(runs_on, scope)
    oses = frozenset(os_ for os_ in map(_label_os, values.labels) if os_)
    unresolved = values.unresolved
    if unresolved and runs_on.text and is_pool_select_runs_on(runs_on.text, scope.workflow.pool_jobs):
        unresolved = False  # a Dell lease: Linux
    return _Runner(oses, unresolved)


@dataclass(frozen=True)
class _Visit:
    scope: _Scope
    reach: Reach
    chain: tuple[str, ...]


@dataclass(frozen=True)
class _Entry:
    path: str
    caller: _Scope | None
    reach: Reach
    chain: tuple[str, ...]


def _walk(repo: Checkout, path: str, event: str) -> list[_Visit]:
    """Every job `event` on workflow `path` may start, local callees included."""
    visits: list[_Visit] = []
    pending = [_Entry(path, None, Reach.YES, ())]
    while pending:
        entry = pending.pop()
        workflow = repo.workflow(entry.path)
        if workflow is None or len(entry.chain) > _MAX_DEPTH:
            continue
        for parsed in workflow.ast.jobs:
            job = workflow.job(parsed.job_id)
            reach = _combine(entry.reach, _job_guard(workflow.ast, parsed, event))
            if job is None or reach is Reach.NO:
                continue
            scope = _Scope(workflow, job, event, entry.caller, len(entry.chain))
            chain = (*entry.chain, f"{entry.path}#{job.job_id}")
            visits.append(_Visit(scope, reach, chain))
            if repo.workflow(job.uses) is not None:
                pending.append(_Entry(job.uses, scope, reach, chain))
    return visits


def _external_runner_oses(repo: Checkout, scope: _Scope) -> frozenset[Os]:
    """OSes handed to a reusable workflow that is not in this checkout."""
    if not scope.job.uses or repo.workflow(scope.job.uses) is not None:
        return frozenset()
    values = _NOTHING
    for pair in scope.job.passed:
        values |= _evaluate(pair.value, scope)
    return frozenset(os_ for os_ in map(_label_os, values.labels) if os_)


@dataclass(frozen=True)
class _Hit:
    status: Status
    events: tuple[str, ...]
    message: str
    oses: frozenset[Os] = frozenset()


def _path_hit(repo: Checkout, visit: _Visit) -> _Hit | None:
    event = visit.scope.event
    chain = " -> ".join(visit.chain)
    external = _external_runner_oses(repo, visit.scope)
    if external:
        message = f"may pass a {_names(external)} runner to an external reusable workflow via {chain}"
        return _Hit(Status.NEEDS_REVIEW, (event,), message, external)
    runner = _runner(repo.ci, visit.scope)
    reach = visit.reach
    # A title tag makes the planner's own guard true; only event guards can exclude it.
    if runner.planned and event in _PR_EVENTS:
        reach = Reach.YES
    if runner.oses:
        how = " through a `[ci-<platform>]` title tag" if runner.planned else ""
        status = Status.VIOLATION if reach is Reach.YES else Status.NEEDS_REVIEW
        verb = "reaches" if reach is Reach.YES else "may reach"
        return _Hit(status, (event,), f"{verb} a {_names(runner.oses)} runner{how} via {chain}", runner.oses)
    if runner.unresolved:
        value = "/".join(sorted(_strings(visit.scope.job.runs_on))) if visit.scope.job.runs_on else ""
        return _Hit(Status.NEEDS_REVIEW, (event,), f"reaches {chain} whose runner `{value}` cannot be resolved")
    return None


@dataclass(frozen=True)
class _Where:
    """Callers of a shared callee can pick different platforms: one hit each."""

    path: str
    job_id: str
    oses: str


def _path_findings(repo: Checkout) -> list[Finding]:
    hits: dict[_Where, _Hit] = {}
    for workflow in repo.workflows:
        for event in workflow.change_events:
            for visit in _walk(repo, workflow.path, event):
                hit = _path_hit(repo, visit)
                if hit is None:
                    continue
                key = _Where(visit.scope.workflow.path, visit.scope.job.job_id, _names(hit.oses))
                known = hits.get(key)
                if known is None or (known.status is not Status.VIOLATION and hit.status is Status.VIOLATION):
                    hits[key] = hit
                elif known.status is hit.status and event not in known.events:
                    hits[key] = replace(known, events=(*known.events, event))
    return [
        Finding(
            rule=RULE,
            path=where.path,
            status=hit.status,
            message=f"{'/'.join(hit.events)} {hit.message}.",
            fix=_FIX_PATH,
        )
        for where, hit in sorted(hits.items(), key=lambda item: (item[0].path, item[0].job_id, item[0].oses))
    ]


# ── coverage ─────────────────────────────────────────────────────────────


@dataclass(frozen=True)
class _Declared:
    os: Os
    where: str


def _declared(repo: Checkout) -> list[_Declared]:
    """Platforms the repository declares or already runs on, and where."""
    found: dict[Os, str] = {}
    for target in repo.targets:
        oses = {m.os for m in _TARGET_MARKERS if m.pattern.search(target.triple)}
        for os_ in oses | {_label_os(target.runs_on)}:
            if os_:
                found.setdefault(os_, target.where)
    for workflow in repo.workflows:
        for job in workflow.jobs:
            for os_ in _runner(repo.ci, _Scope(workflow, job, "workflow_dispatch")).oses:
                found.setdefault(os_, f"{workflow.path}#{job.job_id}")
    return [_Declared(os_, found[os_]) for os_ in sorted(found, key=str)]


@dataclass(frozen=True)
class _Coverage:
    oses: frozenset[Os] = frozenset()
    maybe: bool = False

    def __or__(self, other: _Coverage) -> _Coverage:
        return _Coverage(self.oses | other.oses, self.maybe or other.maybe)


def _job_coverage(repo: Checkout, visit: _Visit) -> _Coverage:
    runner = _runner(repo.ci, visit.scope)
    job = visit.scope.job
    text = " ".join((job.script, *(_strings(job.runs_on) if job.runs_on else ())))
    oses = set(runner.oses) | {m.os for m in _EMULATORS if m.pattern.search(text)}
    external = bool(job.uses) and repo.workflow(job.uses) is None
    maybe = runner.unresolved or external or bool(_DISPATCH_RE.search(text))
    if visit.reach is not Reach.YES and not runner.planned:
        return _Coverage(frozenset(), maybe or bool(oses))
    return _Coverage(frozenset(oses), maybe)


def _nightly(repo: Checkout) -> _Coverage:
    total = _Coverage()
    for workflow in repo.workflows:
        if "schedule" not in workflow.triggers:
            continue
        for visit in _walk(repo, workflow.path, "schedule"):
            total |= _job_coverage(repo, visit)
    return total


def _publishes(job: Job) -> bool:
    return any(_PUBLISH_USES_RE.match(uses) for uses in job.step_uses) or any(
        _PUBLISH_RUN_RE.search(run) for run in job.step_runs
    )


def _requirement(repo: Checkout, scope: _Scope) -> _Coverage:
    """Coverage of `scope.job` and everything it `needs:`, callees included."""
    pending, seen, total = [scope.job.job_id], set[str](), _Coverage()
    while pending:
        name = pending.pop()
        job = scope.workflow.job(name)
        if name in seen or job is None:
            continue
        seen.add(name)
        pending.extend(job.needs)
        mine = replace(scope, job=job)
        members = [_Visit(mine, Reach.YES, ())]
        callee = repo.workflow(job.uses)
        if callee is not None and scope.depth < _MAX_DEPTH:
            entered = mine.deeper()
            members += [
                _Visit(_Scope(callee, inner, scope.event, entered, entered.depth), Reach.YES, ())
                for inner in callee.jobs
            ]
        for member in members:
            total |= _job_coverage(repo, member)
        if _RUN_QUERY_RE.search(job.source):
            total |= _Coverage(maybe=True)
    return total


@dataclass(frozen=True)
class _Publisher:
    path: str
    job_id: str
    coverage: _Coverage
    native: bool  # the publishing job itself runs on macOS or Windows


@dataclass(frozen=True)
class _Release:
    workflow: Workflow
    caller: _Scope | None
    inherited: _Coverage
    depth: int


def _publishers(repo: Checkout) -> list[_Publisher]:
    found: list[_Publisher] = []
    for entry in repo.workflows:
        event = next((name for name in _RELEASE_EVENTS if name in entry.triggers), None)
        if event is None:
            continue
        pending = [_Release(entry, None, _Coverage(maybe="workflow_run" in entry.triggers), 0)]
        while pending:
            release = pending.pop()
            for job in release.workflow.jobs:
                scope = _Scope(release.workflow, job, event, release.caller, release.depth)
                coverage = release.inherited | _requirement(repo, scope)
                if _publishes(job):
                    native = bool(_runner(repo.ci, scope).oses)
                    found.append(_Publisher(release.workflow.path, job.job_id, coverage, native))
                callee = repo.workflow(job.uses)
                if callee is not None and release.depth < _MAX_DEPTH:
                    pending.append(_Release(callee, scope.deeper(), coverage, release.depth + 1))
    return found


def _coverage_finding(path: str, status: Status, message: str, fix: str) -> Finding:
    return Finding(rule=RULE, path=path, status=status, message=message, fix=fix)


def _release_findings(publishers: list[_Publisher], declared: _Declared) -> list[Finding]:
    """A Linux publisher must `needs:` the platform itself. Per-platform
    publishers (each on its own runner) count together."""
    os_, where = declared.os, declared.where
    linux = [p for p in publishers if not p.native]
    covered = any(os_ in p.coverage.oses for p in publishers)
    if linux:
        missing = [p for p in linux if os_ not in p.coverage.oses]
    else:
        missing = [] if covered else publishers
    findings: list[Finding] = []
    for path in sorted({p.path for p in missing}):
        mine = [p for p in missing if p.path == path]
        # Another workflow of this repository may be the one that gates the release.
        provable = not covered and not all(p.coverage.maybe for p in mine)
        status = Status.VIOLATION if provable else Status.NEEDS_REVIEW
        jobs = ", ".join(sorted({p.job_id for p in mine}))
        message = f"{os_} is declared ({where}) but publishing job(s) {jobs} do not require a job on it."
        findings.append(_coverage_finding(path, status, message, _FIX_RELEASE))
    return findings


def _coverage_findings(repo: Checkout) -> list[Finding]:
    declared = _declared(repo)
    if not declared:
        return []
    nightly = _nightly(repo)
    publishers = _publishers(repo)
    findings: list[Finding] = []
    for item in declared:
        if item.os not in nightly.oses:
            status = Status.NEEDS_REVIEW if nightly.maybe else Status.VIOLATION
            proven = "no scheduled job is proven to run" if nightly.maybe else "no scheduled job runs"
            message = f"{item.os} is declared ({item.where}) but {proven} on it."
            findings.append(_coverage_finding(COVERAGE_PATH, status, message, _FIX_NIGHTLY))
        findings.extend(_release_findings(publishers, item))
    return findings


def check_gen_050(repo_root: Path) -> list[Finding]:
    repo = parse_checkout(repo_root)
    return _path_findings(repo) + _coverage_findings(repo)


def check_gen_050_waived(repo_root: Path) -> list[Finding]:
    """For runners that do not apply `[[exceptions]]` themselves (local-gate lint)."""
    findings = check_gen_050(repo_root)
    ci = load_ci_toml(repo_root).ci if (repo_root / "ci.toml").is_file() else None
    if ci is None:
        return findings
    return [f for f in apply_exceptions(ci, findings).findings if f.rule == RULE]
