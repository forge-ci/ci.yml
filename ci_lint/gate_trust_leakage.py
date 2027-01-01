# pyright: strict
"""GATE-008 static attested-PR lint-leakage enforcement.

Detects two classes of duplicate hosted lint on cryptographically verified PRs:

- **Check A (`unskip-gated-lint-pool`):** an upstream helper job `H` (such as
  `lint-pool` / `pool-lint`) whose only non-summary/non-janitor consumers are
  `[gate.trust].skip` / `ci-attestations.yml` skip jobs lacks an attestation
  skip gate in its job-level `if:` (or consumes a `# ci-plan:` boolean not
  coupled to attestation skip in the planner AST).
- **Check B (`attested-pr-lint-leakage` / `stage3-lint-coupling` /
  `attestation-bypass-clause`):** a `# ci-plan:` Python planner strips
  `skip_<job>` on verified non-full PRs by conjoining Stage-3/E2E/target-tier
  flags (`not has_stage3_e2e`, `not run_e2e_bootstrap`, `not run_test_tier`,
  etc.) or restricting PR skips to `MINIMAL` mode (`mode is CiModeKind.MINIMAL`)
  instead of permitting all non-`FULL` modes.
"""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import TYPE_CHECKING

from ci_lint.finding import Finding, Status
from ci_lint.run_cache import parse_module, walk

if TYPE_CHECKING:
    from ci_lint.gate_trust import WorkflowFacts, WorkflowJob
    from ci_lint.gha_ast import JobAst

TRUSTED_OUTPUT = "trusted"
_PLAN_OUTPUT_KEYS: frozenset[str] = frozenset({"plan"})
_LOCAL_GATE_VERIFY_TOKEN = "local-gate verify"
_PY_SUFFIXES: frozenset[str] = frozenset({".py"})
_PUSH_KEYS: frozenset[str] = frozenset({"push"})
_WORKFLOW_CALL_KEYS: frozenset[str] = frozenset({"workflow_call"})
_TRUST_NEVER_MODES: frozenset[str] = frozenset({"never"})
_PLAN_GET_METHODS: frozenset[str] = frozenset({"get"})

_PLANNER_EXACT_IDS: frozenset[str] = frozenset(
    {
        "plan",
        "planner",
        "route",
        "router",
        "prepare",
        "precheck",
        "ci-mode",
        "path-selection",
        "ci-pre",
        "verify",
    }
)
_PLANNER_PREFIXES: tuple[str, ...] = ("plan-", "route-", "gate-")
_PLANNER_SUFFIXES: tuple[str, ...] = ("-plan", "-planner", "-route", "-router", "-gate")
_TERMINAL_EXACT_IDS: frozenset[str] = frozenset(
    {
        "gate",
        "ci-summary",
        "summary",
        "summarize",
        "full-coverage",
        "ci-ok",
        "cache-janitor",
        "queue-cache-janitor",
        "release-completeness",
    }
)
_TERMINAL_SUFFIXES: tuple[str, ...] = ("-gate", "-summary", "-janitor", "-notify", "-notifier")
_PR_ATTEST_VAR_NAMES: frozenset[str] = frozenset(
    {
        "pr_attested_skip",
        "pr_attested",
        "trusted_writer_pr_attested",
        "owner_verified",
        "pr_trusted",
        "attested_pr",
        "pr_attested_lint",
    }
)
_ATTEST_VERDICT_ATTRS: frozenset[str] = frozenset({"owner_verdict", "attestation_verdict", "owner_verified"})
_VERIFIED_MEMBER_NAMES: frozenset[str] = frozenset({"VERIFIED", "TRUSTED"})
_MINIMAL_MEMBER_NAMES: frozenset[str] = frozenset({"MINIMAL"})
_MINIMAL_WIRE_VALUES: frozenset[str] = frozenset({"minimal"})
_TEST_TIER_MEMBER_NAMES: frozenset[str] = frozenset({"TEST"})
_TEST_WIRE_VALUES: frozenset[str] = frozenset({"test"})
_MODE_ATTR_NAMES: frozenset[str] = frozenset({"mode", "ci_mode"})
_STAGE3_COUPLING_TOKENS: tuple[str, ...] = (
    "stage3",
    "stage_3",
    "e2e_bootstrap",
    "test_tier",
    "target_scope",
    "target_e2e",
    "target_lanes",
)
_E2E_COUPLING_PREFIXES: tuple[str, ...] = ("has_", "with_", "needs_")
_ALLOW_FULL_NAMES: frozenset[str] = frozenset({"run_full_e2e", "is_full", "full_mode"})
_TRUST_COUPLED_NAMES: frozenset[str] = frozenset(
    {
        "trusted",
        "pr_attested_skip",
        "pr_attested",
        "trusted_writer_pr_attested",
        "queue_attested_skip",
        "gate_skip_lint",
        "owner_verified",
        "pr_trusted",
    }
)


class BypassClauseKind(Enum):
    """Static violation categories for `# ci-plan:` attested-PR lint leakage."""

    STAGE3_COUPLING = "stage3-lint-coupling"
    MODE_MINIMAL = "attestation-bypass-clause"

    def to_wire(self) -> str:
        return self.value


@dataclass(frozen=True)
class PlannerBypassHit:
    clause: BypassClauseKind
    line: int
    detail: str


@dataclass(frozen=True)
class _VarBinding:
    name: str
    exprs: tuple[ast.expr, ...]


@dataclass(frozen=True)
class _FnBindings:
    by_name: dict[str, _VarBinding]
    pr_attest_vars: frozenset[str]


@dataclass(frozen=True)
class _SkipSite:
    expr: ast.expr
    guards: tuple[ast.expr, ...]


@dataclass(frozen=True)
class _PlanFieldRef:
    producer: str
    field: str


@dataclass(frozen=True)
class _PlanGateScan:
    covers_all: bool
    plan_run_refs: tuple[_PlanFieldRef, ...]


@dataclass(frozen=True)
class _GateDecisions:
    direct_producers: tuple[str, ...]
    plan_run_refs: tuple[_PlanFieldRef, ...]
    covered_skips: frozenset[str]
    covers_all: bool


@dataclass(frozen=True)
class _PlannerTarget:
    script_path: str
    dataclass_name: str
    skip_field: str


@dataclass(frozen=True)
class _LeakageScope:
    workflow: str
    skip_ids: frozenset[str]
    workflows: WorkflowFacts
    verify_id: str | None
    repo_root: Path | None


@dataclass(frozen=True)
class _RepoSkipTargets:
    skip_refs: tuple[str, ...]
    verify_job: str | None


def _norm_job_id(job_id: str) -> str:
    return job_id.strip().lower().replace("_", "-")


def _job_ast_uses_tojson_needs(job: JobAst) -> bool:
    scalars = (
        *job.env,
        *job.outputs,
        *job.with_inputs,
        *job.strategy_scalars,
        *(s for step in job.steps for s in (*step.env, *step.with_inputs)),
        *(step.run_field for step in job.steps if step.run_field is not None),
        *(step.if_field for step in job.steps if step.if_field is not None),
    )
    return any("tojson(needs)" in field.value.lower() for field in scalars)


def _job_ast_is_terminal(job: JobAst) -> bool:
    norm = _norm_job_id(job.job_id)
    if norm in _TERMINAL_EXACT_IDS or norm.endswith(_TERMINAL_SUFFIXES):
        return True
    return _job_ast_uses_tojson_needs(job)


def _job_is_planner(job_id: str, runs_verify: bool, has_directive: bool) -> bool:
    if runs_verify or has_directive:
        return True
    norm = _norm_job_id(job_id)
    return norm in _PLANNER_EXACT_IDS or norm.startswith(_PLANNER_PREFIXES) or norm.endswith(_PLANNER_SUFFIXES)


def _push_triggered_from_repo(repo_root: Path, callees: dict[str, frozenset[str]]) -> frozenset[str]:
    from ci_lint.workflow_scan import as_dict, get_on_section, load_workflows  # noqa: PLC0415
    from ci_lint.yaml_io import LoadStatus  # noqa: PLC0415

    triggered: set[str] = set()
    reusable: set[str] = set()
    for wf in load_workflows(repo_root):
        if wf.status is not LoadStatus.OK:
            continue
        name = Path(wf.path).name
        on_keys = set(get_on_section(as_dict(wf.document)))
        if _PUSH_KEYS & on_keys:
            triggered.add(name)
        if _WORKFLOW_CALL_KEYS & on_keys:
            reusable.add(name)
    pending = list(triggered)
    while pending:
        for callee in (callees.get(pending.pop(), frozenset()) & reusable) - triggered:
            triggered.add(callee)
            pending.append(callee)
    return frozenset(triggered)


def load_workflow_facts(repo_root: Path, *, push_triggered: frozenset[str] | None = None) -> WorkflowFacts:
    """Parse all `.github/workflows/*.yml` files under `repo_root` into typed `WorkflowFacts`."""
    from ci_lint.gate_trust import WorkflowFacts, WorkflowJob  # noqa: PLC0415
    from ci_lint.gha_ast import parse_workflow_ast  # noqa: PLC0415
    from ci_lint.workflow_scan import discover_workflow_files  # noqa: PLC0415

    jobs: list[WorkflowJob] = []
    callees: dict[str, frozenset[str]] = {}
    for wf_path in discover_workflow_files(repo_root):
        wf_name = wf_path.name
        try:
            text = wf_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        parsed = parse_workflow_ast(f".github/workflows/{wf_name}", text)
        if parsed.workflow is None:
            continue
        called: set[str] = set()
        for job in parsed.workflow.jobs:
            if job.uses is not None and job.uses.value.startswith("./.github/workflows/"):
                called.add(job.uses.value.split("@", 1)[0].rsplit("/", 1)[-1])
            runs_verify = any(
                step.run_field is not None and _LOCAL_GATE_VERIFY_TOKEN in step.run_field.value for step in job.steps
            )
            binding = job.plan_binding
            jobs.append(
                WorkflowJob(
                    workflow=wf_name,
                    job_id=job.job_id,
                    condition=job.if_field.value if job.if_field is not None else None,
                    runs_verify=runs_verify,
                    needs=job.needs,
                    is_planner=_job_is_planner(job.job_id, runs_verify, binding is not None),
                    is_terminal=_job_ast_is_terminal(job),
                    plan_script=binding.script_path if binding is not None else None,
                    plan_class=binding.dataclass_name if binding is not None else None,
                    plan_output_key=binding.output_key if binding is not None else "plan",
                )
            )
        callees[wf_name] = frozenset(called)
    resolved_push = _push_triggered_from_repo(repo_root, callees) if push_triggered is None else push_triggered
    return WorkflowFacts(jobs=tuple(jobs), push_triggered=resolved_push)


def strip_expr_wrapper(condition: str) -> str:
    text = condition.strip()
    if text.startswith("${{") and text.endswith("}}"):
        return text[3:-2].strip()
    return text


def skip_names_for(job_id: str) -> frozenset[str]:
    norm = job_id.replace("-", "_")
    return frozenset({f"skip_{job_id}", f"skip_{norm}"})


def run_names_for(job_id: str) -> frozenset[str]:
    norm = job_id.replace("-", "_")
    return frozenset({f"run_{job_id}", f"run_{norm}", f"allow_{job_id}", f"allow_{norm}"})


def decision_producers(job: WorkflowJob) -> list[str]:
    """Return every `needs.<producer>` job ID referenced as a trust/skip decision
    in `job.condition`: flat `needs.<producer>.outputs.(trusted|skip_<job>)` or
    typed JSON plan `fromJSON(needs.<producer>.outputs.plan [|| '{}']).(trusted|skip_<job>|run_<job>)`."""

    condition = job.condition or ""
    if not condition.strip():
        return []
    skip_pat = "|".join(re.escape(name) for name in sorted(skip_names_for(job.job_id)))
    decision_re = re.compile(rf"needs\.([A-Za-z_][A-Za-z0-9_-]*)\.outputs\.(?:{TRUSTED_OUTPUT}|{skip_pat})\b")
    producers: set[str] = set(decision_re.findall(condition))
    from ci_lint.gha_ast import OutputNamespace, extract_fromjson_accesses, parse_expression  # noqa: PLC0415

    parsed = parse_expression(strip_expr_wrapper(condition))
    if parsed.node is not None:
        accepted_fields = frozenset({TRUSTED_OUTPUT}) | skip_names_for(job.job_id) | run_names_for(job.job_id)
        for access in extract_fromjson_accesses(parsed.node):
            if (
                access.namespace is OutputNamespace.NEEDS
                and access.output_key in _PLAN_OUTPUT_KEYS
                and access.fields
                and access.fields[0] in accepted_fields
            ):
                producers.add(access.producer_id)
    return sorted(producers)


def _scan_plan_gate_accesses(
    job: WorkflowJob,
    condition: str,
    target_skip_ids: tuple[str, ...],
    direct_producers: set[str],
    covered_skips: set[str],
) -> _PlanGateScan:
    from ci_lint.gha_ast import OutputNamespace, extract_fromjson_accesses, parse_expression  # noqa: PLC0415

    parsed = parse_expression(strip_expr_wrapper(condition))
    if parsed.node is None:
        return _PlanGateScan(False, ())
    covers_all = False
    plan_run_refs: list[_PlanFieldRef] = []
    helper_runs = run_names_for(job.job_id)
    for access in extract_fromjson_accesses(parsed.node):
        if access.namespace is not OutputNamespace.NEEDS or not access.fields:
            continue
        if access.output_key not in _PLAN_OUTPUT_KEYS:
            continue
        field_name = access.fields[0]
        if field_name == TRUSTED_OUTPUT:
            direct_producers.add(access.producer_id)
            covers_all = True
            continue
        matched_skip = next((sid for sid in target_skip_ids if field_name in skip_names_for(sid)), None)
        if matched_skip is not None:
            direct_producers.add(access.producer_id)
            covered_skips.add(matched_skip)
            continue
        if field_name in helper_runs or any(field_name in run_names_for(sid) for sid in target_skip_ids):
            plan_run_refs.append(_PlanFieldRef(access.producer_id, field_name))
    return _PlanGateScan(covers_all, tuple(plan_run_refs))


def _extract_gate_decisions(job: WorkflowJob, target_skip_ids: tuple[str, ...]) -> _GateDecisions:
    """Analyze whether `job.condition` gates on attestation skip for `target_skip_ids`."""
    condition = job.condition or ""
    if not condition.strip():
        return _GateDecisions((), (), frozenset(), False)
    direct_producers: set[str] = set()
    covered_skips: set[str] = set()
    trusted_re = re.compile(rf"needs\.([A-Za-z_][A-Za-z0-9_-]*)\.outputs\.{TRUSTED_OUTPUT}\b")
    trusted_producers = trusted_re.findall(condition)
    direct_producers.update(trusted_producers)
    covers_all = bool(trusted_producers)

    for skip_id in target_skip_ids:
        pat = "|".join(re.escape(name) for name in sorted(skip_names_for(skip_id)))
        skip_re = re.compile(rf"needs\.([A-Za-z_][A-Za-z0-9_-]*)\.outputs\.(?:{pat})\b")
        found = skip_re.findall(condition)
        if found:
            direct_producers.update(found)
            covered_skips.add(skip_id)

    plan_scan = _scan_plan_gate_accesses(job, condition, target_skip_ids, direct_producers, covered_skips)
    return _GateDecisions(
        direct_producers=tuple(sorted(direct_producers)),
        plan_run_refs=plan_scan.plan_run_refs,
        covered_skips=frozenset(covered_skips),
        covers_all=covers_all or plan_scan.covers_all,
    )


# ── Static Python AST checks for `# ci-plan:` planners (Check B + coupling) ──


def _safe_parse_planner_ast(repo_root: Path | None, script_path: str | None) -> ast.Module | None:
    if repo_root is None or not script_path:
        return None
    candidate = (repo_root / script_path).resolve()
    root_resolved = repo_root.resolve()
    try:
        candidate.relative_to(root_resolved)
    except ValueError:
        return None
    if not candidate.is_file() or candidate.suffix not in _PY_SUFFIXES:
        return None
    try:
        return parse_module(candidate.read_text(encoding="utf-8"), filename=script_path)
    except (OSError, SyntaxError):
        return None


def _expr_idents(node: ast.expr) -> frozenset[str]:
    names: set[str] = set()
    for item in walk(node):
        if isinstance(item, ast.Name):
            names.add(item.id)
        elif isinstance(item, ast.Attribute):
            names.add(item.attr)
        elif isinstance(item, ast.Call) and isinstance(item.func, ast.Attribute) and item.args:
            if item.func.attr in _PLAN_GET_METHODS and isinstance(item.args[0], ast.Constant):
                if isinstance(item.args[0].value, str):
                    names.add(item.args[0].value)
        elif isinstance(item, ast.Subscript) and isinstance(item.slice, ast.Constant):
            if isinstance(item.slice.value, str):
                names.add(item.slice.value)
    return frozenset(names)


def _is_verified_verdict_cmp(node: ast.expr) -> bool:
    if not isinstance(node, ast.Compare) or len(node.ops) != 1 or len(node.comparators) != 1:
        return False
    if not isinstance(node.ops[0], (ast.Is, ast.Eq)):
        return False
    sides = (node.left, node.comparators[0])
    has_verdict = any(bool(_expr_idents(side) & _ATTEST_VERDICT_ATTRS) for side in sides)
    has_verified = any(bool(_expr_idents(side) & _VERIFIED_MEMBER_NAMES) for side in sides)
    return has_verdict and has_verified


def _expr_mentions_pr_attest(node: ast.expr) -> bool:
    for item in walk(node):
        if isinstance(item, ast.Name) and item.id in _PR_ATTEST_VAR_NAMES:
            return True
        if isinstance(item, ast.Attribute) and item.attr in _PR_ATTEST_VAR_NAMES:
            return True
        if isinstance(item, ast.Compare) and _is_verified_verdict_cmp(item):
            return True
    return False


def _collect_fn_assigns(stmts: list[ast.stmt], out: dict[str, list[ast.expr]]) -> None:
    for stmt in stmts:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        if isinstance(stmt, ast.Assign):
            for target in stmt.targets:
                if isinstance(target, ast.Name):
                    out.setdefault(target.id, []).append(stmt.value)
        elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name) and stmt.value is not None:
            out.setdefault(stmt.target.id, []).append(stmt.value)
        elif isinstance(stmt, ast.If):
            _collect_fn_assigns(stmt.body, out)
            _collect_fn_assigns(stmt.orelse, out)


def _extract_fn_bindings(fn: ast.FunctionDef) -> _FnBindings:
    raw: dict[str, list[ast.expr]] = {}
    _collect_fn_assigns(fn.body, raw)
    by_name = {name: _VarBinding(name, tuple(exprs)) for name, exprs in raw.items()}
    pr_vars: set[str] = set(_PR_ATTEST_VAR_NAMES)
    for name, binding in by_name.items():
        if name.startswith(("skip_", "run_")):
            continue
        if any(_expr_mentions_pr_attest(expr) for expr in binding.exprs):
            pr_vars.add(name)
    for _ in range(4):
        added = False
        for name, binding in by_name.items():
            if name in pr_vars or name.startswith(("skip_", "run_")):
                continue
            if any(bool(_expr_idents(expr) & pr_vars) for expr in binding.exprs):
                pr_vars.add(name)
                added = True
        if not added:
            break
    return _FnBindings(by_name=by_name, pr_attest_vars=frozenset(pr_vars))


def _flatten_and(node: ast.expr) -> tuple[ast.expr, ...]:
    if isinstance(node, ast.BoolOp) and isinstance(node.op, ast.And):
        out: list[ast.expr] = []
        for value in node.values:
            out.extend(_flatten_and(value))
        return tuple(out)
    return (node,)


def _is_stage3_coupling_ident(name: str) -> bool:
    low = name.lower()
    if low in _ALLOW_FULL_NAMES:
        return False
    if any(tok in low for tok in _STAGE3_COUPLING_TOKENS):
        return True
    return "e2e" in low and "full" not in low and low.startswith(_E2E_COUPLING_PREFIXES)


def _stage3_coupling_name(node: ast.expr) -> str | None:
    operand: ast.expr | None = None
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
        operand = node.operand
    elif isinstance(node, ast.Compare) and len(node.ops) == 1 and isinstance(node.ops[0], (ast.Is, ast.Eq)):
        right = node.comparators[0]
        if isinstance(right, ast.Constant) and right.value is False:
            operand = node.left
        elif isinstance(node.left, ast.Constant) and node.left.value is False:
            operand = right
    if operand is None:
        return None
    for ident in sorted(_expr_idents(operand)):
        if _is_stage3_coupling_ident(ident):
            return ident
    return None


def _is_mode_expr(node: ast.expr) -> bool:
    if isinstance(node, ast.Name):
        return node.id.lower() in _MODE_ATTR_NAMES
    if isinstance(node, ast.Attribute):
        return node.attr.lower() in _MODE_ATTR_NAMES
    return False


def _is_mode_literal(node: ast.expr, members: frozenset[str], wire_values: frozenset[str]) -> bool:
    if isinstance(node, ast.Attribute):
        return node.attr in members
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value.lower() in wire_values
    return False


def _is_mode_minimal_restriction(node: ast.expr) -> bool:
    if not isinstance(node, ast.Compare) or len(node.ops) != 1 or len(node.comparators) != 1:
        return False
    left, op, right = node.left, node.ops[0], node.comparators[0]
    if isinstance(op, (ast.Is, ast.Eq)):
        return (_is_mode_expr(left) and _is_mode_literal(right, _MINIMAL_MEMBER_NAMES, _MINIMAL_WIRE_VALUES)) or (
            _is_mode_expr(right) and _is_mode_literal(left, _MINIMAL_MEMBER_NAMES, _MINIMAL_WIRE_VALUES)
        )
    if isinstance(op, (ast.IsNot, ast.NotEq)):
        return (_is_mode_expr(left) and _is_mode_literal(right, _TEST_TIER_MEMBER_NAMES, _TEST_WIRE_VALUES)) or (
            _is_mode_expr(right) and _is_mode_literal(left, _TEST_TIER_MEMBER_NAMES, _TEST_WIRE_VALUES)
        )
    return False


def _conjunct_carries_pr_attest(node: ast.expr, bindings: _FnBindings) -> bool:
    if isinstance(node, ast.Name):
        return node.id in bindings.pr_attest_vars
    if isinstance(node, ast.BoolOp) and isinstance(node.op, ast.Or):
        return any(_conjunct_carries_pr_attest(v, bindings) for v in node.values)
    if isinstance(node, ast.BoolOp) and isinstance(node.op, ast.And):
        return any(_conjunct_carries_pr_attest(v, bindings) for v in node.values)
    return _expr_mentions_pr_attest(node)


def _check_single_conjunct(node: ast.expr, bindings: _FnBindings) -> list[PlannerBypassHit]:
    hits: list[PlannerBypassHit] = []
    stage3_name = _stage3_coupling_name(node)
    if stage3_name is not None:
        hits.append(
            PlannerBypassHit(
                BypassClauseKind.STAGE3_COUPLING,
                getattr(node, "lineno", 1),
                f"conjoins attested PR skip with `not {stage3_name}`",
            )
        )
        return hits
    if _is_mode_minimal_restriction(node):
        hits.append(
            PlannerBypassHit(
                BypassClauseKind.MODE_MINIMAL,
                getattr(node, "lineno", 1),
                f"restricts attested PR skip with `{ast.unparse(node)}` instead of allowing all non-FULL modes",
            )
        )
        return hits
    if isinstance(node, ast.Name) and node.id in bindings.by_name:
        for bound in bindings.by_name[node.id].exprs:
            if _is_mode_minimal_restriction(bound):
                hits.append(
                    PlannerBypassHit(
                        BypassClauseKind.MODE_MINIMAL,
                        getattr(node, "lineno", 1),
                        f"restricts attested PR skip via `{node.id}` (`{ast.unparse(bound)}`)",
                    )
                )
    return hits


def _analyze_conjuncts(
    conjuncts: tuple[ast.expr, ...],
    bindings: _FnBindings,
    seen: frozenset[str],
) -> list[PlannerBypassHit]:
    if not any(_conjunct_carries_pr_attest(c, bindings) for c in conjuncts):
        return []
    hits: list[PlannerBypassHit] = []
    for item in conjuncts:
        hits.extend(_check_single_conjunct(item, bindings))
        if isinstance(item, ast.BoolOp) and isinstance(item.op, ast.Or):
            for branch in item.values:
                if _conjunct_carries_pr_attest(branch, bindings):
                    hits.extend(_analyze_skip_expr(branch, (), bindings, seen))
    return hits


def _analyze_skip_expr(
    expr: ast.expr,
    guards: tuple[ast.expr, ...],
    bindings: _FnBindings,
    seen: frozenset[str],
) -> list[PlannerBypassHit]:
    if isinstance(expr, ast.Name) and expr.id in bindings.by_name and expr.id not in seen:
        next_seen = seen | {expr.id}
        return [
            hit
            for bound in bindings.by_name[expr.id].exprs
            for hit in _analyze_skip_expr(bound, guards, bindings, next_seen)
        ]
    if isinstance(expr, ast.BoolOp) and isinstance(expr.op, ast.Or):
        return [hit for branch in expr.values for hit in _analyze_skip_expr(branch, guards, bindings, seen)]
    if isinstance(expr, ast.IfExp):
        return _analyze_skip_ifexp(expr, guards, bindings, seen)
    return _analyze_conjuncts((*guards, *_flatten_and(expr)), bindings, seen)


def _analyze_skip_ifexp(
    expr: ast.IfExp,
    guards: tuple[ast.expr, ...],
    bindings: _FnBindings,
    seen: frozenset[str],
) -> list[PlannerBypassHit]:
    if isinstance(expr.orelse, ast.Constant) and expr.orelse.value is False:
        return _analyze_skip_expr(expr.body, (*guards, *_flatten_and(expr.test)), bindings, seen)
    if isinstance(expr.body, ast.Constant) and expr.body.value is False:
        negated = ast.UnaryOp(op=ast.Not(), operand=expr.test)
        ast.copy_location(negated, expr.test)
        return _analyze_skip_expr(expr.orelse, (*guards, negated), bindings, seen)
    return _analyze_skip_expr(expr.body, guards, bindings, seen) + _analyze_skip_expr(
        expr.orelse, guards, bindings, seen
    )


def _collect_skip_sites(
    stmts: list[ast.stmt],
    skip_field: str,
    guards: tuple[ast.expr, ...],
    out: list[_SkipSite],
) -> None:
    for stmt in stmts:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        if isinstance(stmt, ast.Assign):
            if any(isinstance(t, ast.Name) and t.id == skip_field for t in stmt.targets):
                out.append(_SkipSite(stmt.value, guards))
        elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name) and stmt.value is not None:
            if stmt.target.id == skip_field:
                out.append(_SkipSite(stmt.value, guards))
        elif isinstance(stmt, ast.If):
            test_guards = (*guards, *_flatten_and(stmt.test))
            _collect_skip_sites(stmt.body, skip_field, test_guards, out)
            negated = ast.UnaryOp(op=ast.Not(), operand=stmt.test)
            ast.copy_location(negated, stmt.test)
            _collect_skip_sites(stmt.orelse, skip_field, (*guards, negated), out)


def _ctor_kwarg_exprs(fn: ast.FunctionDef, dataclass_name: str, field_name: str) -> tuple[ast.expr, ...]:
    exprs: list[ast.expr] = []
    for node in walk(fn):
        if not isinstance(node, ast.Call):
            continue
        callee = (
            node.func.id
            if isinstance(node.func, ast.Name)
            else (node.func.attr if isinstance(node.func, ast.Attribute) else "")
        )
        if callee != dataclass_name:
            continue
        for kw in node.keywords:
            if kw.arg == field_name:
                exprs.append(kw.value)
    return tuple(exprs)


def _find_planner_bypass_hits(tree: ast.Module, dataclass_name: str, skip_field: str) -> tuple[PlannerBypassHit, ...]:
    seen_hits: set[PlannerBypassHit] = set()
    hits: list[PlannerBypassHit] = []
    for node in tree.body:
        if not isinstance(node, ast.FunctionDef):
            continue
        bindings = _extract_fn_bindings(node)
        sites: list[_SkipSite] = []
        _collect_skip_sites(node.body, skip_field, (), sites)
        for kw_expr in _ctor_kwarg_exprs(node, dataclass_name, skip_field):
            if not (isinstance(kw_expr, ast.Name) and kw_expr.id == skip_field):
                sites.append(_SkipSite(kw_expr, ()))
        for site in sites:
            for hit in _analyze_skip_expr(site.expr, site.guards, bindings, frozenset()):
                if hit not in seen_hits:
                    seen_hits.add(hit)
                    hits.append(hit)
    return tuple(hits)


def _plan_field_coupled_to_skip(
    tree: ast.Module,
    dataclass_name: str,
    field_name: str,
    skip_fields: frozenset[str],
    *,
    seen_fields: frozenset[str] = frozenset(),
) -> bool:
    """Return True if `dataclass_name(..., <field_name>=...)` depends on any `skip_field`
    or attestation-skip variable in the planner AST (or delegates to another plan field
    in the same module that does). Fail-open only if no constructor is found."""
    targets = skip_fields | _TRUST_COUPLED_NAMES
    found_ctor = False
    referenced_fields: set[str] = set()
    for node in tree.body:
        if not isinstance(node, ast.FunctionDef):
            continue
        kw_exprs = _ctor_kwarg_exprs(node, dataclass_name, field_name)
        if not kw_exprs:
            continue
        found_ctor = True
        bindings = _extract_fn_bindings(node)
        for expr in kw_exprs:
            reached = _expr_reachable_idents(expr, bindings)
            if reached & targets:
                return True
            referenced_fields.update(reached)
    if not found_ctor:
        return True
    next_seen = seen_fields | {field_name}
    for candidate in sorted(referenced_fields - next_seen):
        if candidate.startswith(("run_", "allow_")) and _any_ctor_field_coupled(
            tree, candidate, skip_fields, next_seen
        ):
            return True
    return False


def _any_ctor_field_coupled(
    tree: ast.Module,
    field_name: str,
    skip_fields: frozenset[str],
    seen_fields: frozenset[str],
) -> bool:
    targets = skip_fields | _TRUST_COUPLED_NAMES
    for node in tree.body:
        if not isinstance(node, ast.FunctionDef):
            continue
        bindings = _extract_fn_bindings(node)
        for call in walk(node):
            if not isinstance(call, ast.Call):
                continue
            for kw in call.keywords:
                if kw.arg == field_name and (_expr_reachable_idents(kw.value, bindings) & targets):
                    return True
    return False


def _expr_reachable_idents(expr: ast.expr, bindings: _FnBindings) -> frozenset[str]:
    frontier = list(_expr_idents(expr))
    visited: set[str] = set()
    while frontier:
        ident = frontier.pop()
        if ident in visited:
            continue
        visited.add(ident)
        binding = bindings.by_name.get(ident)
        if binding is not None:
            for bound in binding.exprs:
                frontier.extend(_expr_idents(bound))
    return frozenset(visited)


# ── Check A (exclusive helper jobs) & Check B (planner boundary) ─────────────


def _helper_plan_refs_valid(
    scope: _LeakageScope,
    helper: WorkflowJob,
    plan_refs: tuple[_PlanFieldRef, ...],
    fed_skips: tuple[str, ...],
) -> list[Finding]:
    """Validate `fromJSON(needs.<P>.outputs.plan).run_*` references on helper `H`."""
    path = f".github/workflows/{scope.workflow}"
    findings: list[Finding] = []
    expected_skips = frozenset(name for sid in fed_skips for name in skip_names_for(sid))
    for ref in plan_refs:
        producer = scope.workflows.job(scope.workflow, ref.producer)
        if producer is None or (not producer.runs_verify and producer.job_id != scope.verify_id):
            what = "no such job" if producer is None else "that job never runs `local-gate verify`"
            findings.append(
                Finding(
                    rule="GATE-008",
                    path=path,
                    status=Status.VIOLATION,
                    message=(
                        f"unskip-gated-lint-pool: helper job '{helper.job_id}' consumes "
                        f"needs.{ref.producer}.outputs.plan.{ref.field} but {scope.workflow} has {what}"
                    ),
                    fix=f"gate '{helper.job_id}' on the workflow's verify/planner job outputs",
                )
            )
            continue
        tree = _safe_parse_planner_ast(scope.repo_root, producer.plan_script)
        if tree is not None and producer.plan_class is not None:
            if not _plan_field_coupled_to_skip(tree, producer.plan_class, ref.field, expected_skips):
                findings.append(
                    Finding(
                        rule="GATE-008",
                        path=path,
                        status=Status.VIOLATION,
                        message=(
                            f"unskip-gated-lint-pool: helper job '{helper.job_id}' (feeds only "
                            f"{', '.join(fed_skips)}) gates on `plan.{ref.field}`, but "
                            f"`{producer.plan_script}` does not couple `{ref.field}` to attestation skip"
                        ),
                        fix=(
                            f"couple `{ref.field}` to `not skip_{fed_skips[0].replace('-', '_')}` in "
                            f"`{producer.plan_script}` or add `!skip_{fed_skips[0].replace('-', '_')}` to "
                            f"`{helper.job_id}.if`"
                        ),
                    )
                )
    return findings


def _check_one_exclusive_helper(
    scope: _LeakageScope,
    helper: WorkflowJob,
    fed_skips: tuple[str, ...],
) -> list[Finding]:
    path = f".github/workflows/{scope.workflow}"
    decisions = _extract_gate_decisions(helper, fed_skips)
    direct_ok = decisions.covers_all or all(sid in decisions.covered_skips for sid in fed_skips)
    if direct_ok:
        out: list[Finding] = []
        for producer_id in decisions.direct_producers:
            backing = scope.workflows.job(scope.workflow, producer_id)
            if backing is None or (not backing.runs_verify and backing.job_id != scope.verify_id):
                what = "no such job" if backing is None else "that job never runs `local-gate verify`"
                out.append(
                    Finding(
                        rule="GATE-008",
                        path=path,
                        status=Status.VIOLATION,
                        message=(
                            f"unskip-gated-lint-pool: helper job '{helper.job_id}' consumes "
                            f"needs.{producer_id}.outputs.* but {scope.workflow} has {what}"
                        ),
                        fix=f"gate '{helper.job_id}' on the workflow's verify job outputs",
                    )
                )
        return out
    if decisions.plan_run_refs:
        return _helper_plan_refs_valid(scope, helper, decisions.plan_run_refs, fed_skips)
    skip_label = ", ".join(fed_skips)
    first_skip = f"skip_{fed_skips[0].replace('-', '_')}"
    return [
        Finding(
            rule="GATE-008",
            path=path,
            status=Status.VIOLATION,
            message=(
                f"unskip-gated-lint-pool (attested-pr-lint-leakage): helper job '{helper.job_id}' "
                f"feeds only [gate.trust].skip job(s) ({skip_label}) but its job-level if: lacks an "
                f"attestation skip gate, so it still wakes a runner on attested PRs"
            ),
            fix=(
                f"add `needs.<verify>.outputs.{first_skip} != 'true'` (or `trusted != 'true'`, or a "
                f"`# ci-plan:` boolean coupled to `!{first_skip}`) to `{helper.job_id}.if`"
            ),
        )
    ]


def _check_exclusive_helpers(scope: _LeakageScope) -> list[Finding]:
    """Check A (`unskip-gated-lint-pool`): every upstream helper job `H` in `J.needs`
    whose ONLY non-terminal consumers are `[gate.trust].skip` jobs must also skip when attested."""
    wf_jobs = {j.job_id: j for j in scope.workflows.jobs if j.workflow == scope.workflow}
    consumers: dict[str, list[WorkflowJob]] = {}
    for job in wf_jobs.values():
        for dep in job.needs:
            consumers.setdefault(dep, []).append(job)

    checked: set[str] = set()
    findings: list[Finding] = []
    for skip_id in sorted(scope.skip_ids):
        skip_job = wf_jobs.get(skip_id)
        if skip_job is None:
            continue
        for dep_id in skip_job.needs:
            if dep_id in checked or dep_id in scope.skip_ids or dep_id == scope.verify_id:
                continue
            helper = wf_jobs.get(dep_id)
            if helper is None or helper.runs_verify or helper.is_planner:
                continue
            non_terminal = [c.job_id for c in consumers.get(dep_id, []) if not c.is_terminal]
            if not non_terminal or not all(cid in scope.skip_ids for cid in non_terminal):
                continue
            checked.add(dep_id)
            fed_skips = tuple(sorted(set(non_terminal)))
            findings.extend(_check_one_exclusive_helper(scope, helper, fed_skips))
    return findings


def _check_skip_job_plan_coupling(scope: _LeakageScope) -> list[Finding]:
    """Verify a skip job that relies solely on `plan.run_<J>` is coupled to `skip_<J>` in the planner AST."""
    findings: list[Finding] = []
    path = f".github/workflows/{scope.workflow}"
    for skip_id in sorted(scope.skip_ids):
        job = scope.workflows.job(scope.workflow, skip_id)
        if job is None:
            continue
        decisions = _extract_gate_decisions(job, (skip_id,))
        if decisions.covers_all or skip_id in decisions.covered_skips or not decisions.plan_run_refs:
            continue
        expected_skips = skip_names_for(skip_id)
        for ref in decisions.plan_run_refs:
            producer = scope.workflows.job(scope.workflow, ref.producer)
            if producer is None or producer.plan_script is None or producer.plan_class is None:
                continue
            tree = _safe_parse_planner_ast(scope.repo_root, producer.plan_script)
            if tree is None:
                continue
            if not _plan_field_coupled_to_skip(tree, producer.plan_class, ref.field, expected_skips):
                findings.append(
                    Finding(
                        rule="GATE-008",
                        path=path,
                        status=Status.VIOLATION,
                        message=(
                            f"attested-pr-lint-leakage: skip job '{skip_id}' gates only on "
                            f"`plan.{ref.field}`, but `{producer.plan_script}` does not couple "
                            f"`{ref.field}` to attestation skip"
                        ),
                        fix=(
                            f"couple `{ref.field}` to `not skip_{skip_id.replace('-', '_')}` in "
                            f"`{producer.plan_script}` or add `!skip_{skip_id.replace('-', '_')}` to "
                            f"`{skip_id}.if`"
                        ),
                    )
                )
    return findings


def _check_ci_plan_leakage(scope: _LeakageScope) -> list[Finding]:
    """Check B (`attested-pr-lint-leakage` / `stage3-lint-coupling` / `attestation-bypass-clause`):
    inspect `# ci-plan:` Python planners in skip-job workflows for attested-PR bypass clauses."""
    findings = _check_skip_job_plan_coupling(scope)
    if scope.repo_root is None:
        return findings
    planners = [
        j
        for j in scope.workflows.jobs
        if j.workflow == scope.workflow and j.plan_script is not None and j.plan_class is not None
    ]
    seen_targets: set[_PlannerTarget] = set()
    for planner in planners:
        assert planner.plan_script is not None and planner.plan_class is not None
        tree = _safe_parse_planner_ast(scope.repo_root, planner.plan_script)
        if tree is None:
            continue
        for skip_id in sorted(scope.skip_ids):
            skip_field = f"skip_{skip_id.replace('-', '_')}"
            target = _PlannerTarget(planner.plan_script, planner.plan_class, skip_field)
            if target in seen_targets:
                continue
            seen_targets.add(target)
            for hit in _find_planner_bypass_hits(tree, planner.plan_class, skip_field):
                findings.append(
                    Finding(
                        rule="GATE-008",
                        path=planner.plan_script,
                        line=hit.line,
                        status=Status.VIOLATION,
                        message=(
                            f"attested-pr-lint-leakage ({hit.clause.to_wire()}): `{skip_field}` in "
                            f"`{planner.plan_script}` {hit.detail}; cryptographically verified non-full "
                            f"PRs must still skip `{scope.workflow}:{skip_id}` (duplicate-hosted-lint)"
                        ),
                        fix=(
                            f"allow `pr_attested_skip` on all non-FULL PRs regardless of Stage-3/target "
                            f"lanes (scope `MINIMAL`/`not has_stage3_e2e` strictly to `queue_attested_skip` "
                            f"if needed, and bridge skipped `{skip_id}` on downstream serial jobs)"
                        ),
                    )
                )
    return findings


def check_workflow_leakage(
    skip_refs: tuple[str, ...],
    workflows: WorkflowFacts,
    *,
    verify_job: str | None = None,
    repo_root: Path | None = None,
) -> list[Finding]:
    """Run Check A and Check B across every workflow referenced by `skip_refs`."""
    by_wf: dict[str, set[str]] = {}
    for ref in skip_refs:
        workflow, sep, job_id = ref.partition(":")
        if sep and workflow and job_id:
            by_wf.setdefault(workflow, set()).add(job_id)
    verify_wf, _, verify_id = verify_job.partition(":") if verify_job else ("", "", "")
    findings: list[Finding] = []
    for workflow in sorted(by_wf):
        scope = _LeakageScope(
            workflow=workflow,
            skip_ids=frozenset(by_wf[workflow]),
            workflows=workflows,
            verify_id=verify_id if verify_wf == workflow and verify_id else None,
            repo_root=repo_root,
        )
        findings.extend(_check_exclusive_helpers(scope))
        findings.extend(_check_ci_plan_leakage(scope))
    return findings


def _resolve_repo_skip_targets(repo_root: Path) -> _RepoSkipTargets:
    has_local_gate = (repo_root / "local-gate.toml").is_file()
    has_attestations = (repo_root / "ci-attestations.yml").is_file()
    if not has_local_gate and not has_attestations:
        return _RepoSkipTargets((), None)
    from ci_lint.attestations import load_definition as load_attestation_definition  # noqa: PLC0415
    from ci_lint.local_gate import load_gate_config  # noqa: PLC0415

    if has_local_gate:
        cfg = load_gate_config(repo_root).config
        if cfg is not None and cfg.trust is not None:
            if cfg.trust.mode in _TRUST_NEVER_MODES:
                return _RepoSkipTargets((), None)
            verify_job = str(cfg.verify) if cfg.verify is not None else None
            return _RepoSkipTargets(cfg.trust.skip, verify_job)
    if has_attestations:
        att_loaded = load_attestation_definition(repo_root, lanes=None)
        if att_loaded is not None and att_loaded.definition is not None:
            return _RepoSkipTargets(att_loaded.definition.all_skip_jobs(), None)
    return _RepoSkipTargets((), None)


def check_gate_008_repo(repo_root: Path) -> list[Finding]:
    """Static GATE-008 attested-PR lint-leakage check for repositories declaring
    `local-gate.toml` (`[gate.trust]`) or standalone `ci-attestations.yml`."""
    targets = _resolve_repo_skip_targets(repo_root)
    if not targets.skip_refs:
        return []

    workflows = load_workflow_facts(repo_root)
    findings: list[Finding] = []
    for ref in targets.skip_refs:
        workflow, sep, job_id = ref.partition(":")
        job = workflows.job(workflow, job_id) if sep else None
        if job is None or decision_producers(job):
            continue
        norm_id = job_id.replace("-", "_")
        findings.append(
            Finding(
                rule="GATE-008",
                path=f".github/workflows/{workflow}",
                status=Status.VIOLATION,
                message=(
                    f"attested-pr-lint-leakage: skip job '{job_id}' has no job-level if: "
                    f"consuming skip_{norm_id} (or trusted), so attested PRs never skip it"
                ),
                fix=f"add `!cancelled() && needs.<verify>.outputs.skip_{norm_id} != 'true'` to `{job_id}.if`",
            )
        )
    findings.extend(
        check_workflow_leakage(targets.skip_refs, workflows, verify_job=targets.verify_job, repo_root=repo_root)
    )
    return findings
