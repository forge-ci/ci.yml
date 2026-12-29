# pyright: strict
"""GEN-043 (forge-ci/soldr#5404, PR forge-ci/soldr#5409, #5468, #5522): two-stage typed
workflow decision gates (docs/policy-general.md#typed-workflow-decision-gates-gen-043).

Complex stringly-typed boolean logic in GitHub Actions YAML `if:` and
`outputs:` expressions silently drops upstream job failures, drifts across
duplicate copies, and cannot be unit-tested. Workflows must split gating into
two stages:

- Stage 1 (Typed Decision Producer): a single pure, stdlib-only, unit-tested
  Python planner/gate step ingests raw GitHub context (`github.*`, `vars.*`,
  `inputs.*`, `event.json`, `toJSON(needs)`) once and emits flat outputs.
- Stage 2 (Thin YAML Consumers): downstream jobs read only pre-computed
  decisions (for example `needs.plan.outputs.run_lint == 'true'`, or the
  canonical 4-op transitive-skip-safe form
  `always() && !cancelled() && needs.<gate>.outputs.<flag> == 'true'`).

Five static clauses are enforced with merge-base ratchet semantics
(`ci_lint.rules.new_since_base`):

- GEN-043a (`complex-gate`): job `if:` or `outputs:` expression exceeds the
  complexity budget (`> 3` ops among `&&`, `||`, `==`, `!=`, `!`, `<`, `>`,
  `<=`, `>=`; mixes `&&` and `||`; or grouping paren nesting depth `> 1`).
  Exempts canonical Stage-2 single-gate consumers:
  - typed JSON unbridged: `fromJSON(needs.<job>.outputs.plan).<field>`
  - typed JSON bridged (`GEN-043e`):
    `always() && !cancelled() && needs.<gate>.result == 'success' && fromJSON(needs.<gate>.outputs.plan).<field>`
    (or `|| '{}'` fallback form)
  - legacy flat 4-op: `always() && !cancelled() && needs.<gate>.outputs.<flag> == 'true'`.
- GEN-043b (`raw-context-in-gate`): non-planner job `if:` mixes `needs.*`
  with raw GitHub context (`github.*`, `vars.*`, `inputs.*`, `secrets.*`), or
  references `>= 2` distinct raw contexts directly in a consumer gate.
- GEN-043c (`unguarded-always`): multi-`needs` (`>= 2`) non-terminal/non-gate
  job uses `always()` without explicitly checking `!cancelled()` and every
  non-config `needs.<job>.result`.
- GEN-043d (`duplicated-multi-op-gate`): multi-op (`>= 2` logical boolean ops
  `&&`/`||`) job `if:` expression duplicated verbatim across multiple jobs in
  the same workflow file (canonical Stage-2 single-gate consumers are exempt).
- GEN-043e (`transitive-skip-consumer`): downstream job relying on GitHub
  Actions implicit `success()` (either omitted `if:` or an `if:` lacking
  `always()`/`!cancelled()`/`failure()`) when a transitive ancestor `A` has a
  conditional `if:` bridged by a status-overriding job `B` (`A -> ... -> B ->
  ... -> C`), causing implicit `success()` on `C` to be silently poisoned by
  `A`'s skip even after `B` runs and succeeds.
- GEN-043f (`typed-plan-contract`, `ci_lint.rules.typed_plan`): bans fail-open
  `needs.<job>.outputs.<k> != 'false'`, bans unguarded `fromJSON(steps/needs.<id>.outputs.<k>)`
  in job `outputs:` blocks and on bridged `always()`/`failure()`/`!cancelled()` jobs
  (forge-ci/soldr#5798), verifies missing `needs:` and `# ci-plan: <script.py>::<DataclassName>`
  frozen `@dataclass` field/type/Enum contracts via static Python `ast`, and flags orphaned
  outputs plus `>= 3` flat `== 'true'` migration notices as `needs_review`.
- GEN-043g (`mandatory-typed-plan-consumer`, `ci_lint.rules.typed_plan` + `ci_lint.gha_ast`):
  direct `violation` (zero baseline) enforced purely via GitHub Actions YAML + `${{ ... }}`
  Expression AST crawling (`ci_lint.gha_ast.walk_workflow`/`walk_expr`). On every downstream job
  transitively depending on a `# ci-plan:` planner job (across `if:`, `outputs:`, `env:`, `with:`,
  and every step's `if:`, `env:`, `with:`, `run:`; cleanly exempting `# ci-plan:` planner jobs,
  top-level `run-name:`/`concurrency:`/`env:`, and `runs-on:` for `RUN-004`), bans raw single-event
  payload references (`github.event.{pull_request,merge_group,push,inputs,workflow_run}.*`) and
  raw event/ref decision predicates (`github.event_name ==/!=`, `github.ref ==/!=`,
  `github.ref_name ==/!=`), while validating `fromJSON(needs.<planner>.outputs.plan).<field>`
  against the Python `*Plan` dataclass AST.

A violation added since the git merge base is `violation`; one already present
at the merge base is `needs_review`. A same-line `# ci-lint: allow GEN-043
<reason>` on the job header, `if:`, or output key line excuses that site.
"""

from __future__ import annotations

import argparse
import json
import re
import tempfile
from collections import deque
from collections.abc import Mapping
from dataclasses import dataclass
from enum import Enum
from pathlib import Path

from ci_lint.finding import Finding, Status
from ci_lint.rules.new_since_base import Base, Hit, mark_new
from ci_lint.rules.typed_plan import check_typed_plan_contract
from ci_lint.workflow_scan import as_dict, jobs_of, load_workflows, steps_of
from ci_lint.yaml_io import LoadStatus, YamlValue, load_yaml_file

RULE = "GEN-043"
MAX_OPS = 3
MAX_PAREN_DEPTH = 1
MIN_DUP_BOOL_OPS = 2


class GateClause(Enum):
    """Sub-clauses of GEN-043."""

    COMPLEX_GATE = "GEN-043a"
    RAW_CONTEXT = "GEN-043b"
    UNGUARDED_ALWAYS = "GEN-043c"
    DUPLICATED_GATE = "GEN-043d"
    TRANSITIVE_SKIP = "GEN-043e"
    TYPED_PLAN_CONTRACT = "GEN-043f"
    MANDATORY_TYPED_PLAN_CONSUMER = "GEN-043g"


class TransitiveSkipKind(Enum):
    """How a downstream job relies on GitHub Actions implicit `success()`."""

    OMITTED_IF = "omitted-if"
    STAGE2_OUTPUT_CONSUMER = "stage2-output-consumer"
    CONDITIONAL_IMPLICIT_SUCCESS = "conditional-implicit-success"


class _TokenKind(Enum):
    STRING = "str"
    AND = "and"
    OR = "or"
    CMP = "cmp"
    NOT = "not"
    LPAREN = "lparen"
    RPAREN = "rparen"
    IDENT = "ident"
    DOT = "dot"


_RAW_CONTEXT_ROOTS: frozenset[str] = frozenset({"github", "vars", "inputs", "secrets"})
_ALLOW_RE = re.compile(rf"ci-lint:\s*allow\s+{RULE}\s+(?P<reason>.*)")
_EXPR_BLOCK_RE = re.compile(r"\$\{\{(.*?)\}\}", re.DOTALL)
_TOKEN_RE = re.compile(
    r"(?P<str>'(?:''|[^'])*')"
    r"|(?P<and>&&)"
    r"|(?P<or>\|\|)"
    r"|(?P<cmp>==|!=|<=|>=|<|>)"
    r"|(?P<not>!)"
    r"|(?P<lparen>\()"
    r"|(?P<rparen>\))"
    r"|(?P<ident>[A-Za-z_][A-Za-z0-9_*-]*(?:\.[A-Za-z0-9_*-]+)*)"
    r"|(?P<dot>\.)"
)
_NON_SKIPPING_STATUS_RE = re.compile(r"\b(?:always|success)\s*\(\s*\)|!\s*\bcancelled\s*\(\s*\)")
_POOL_SELECT_ACTION = "forge-ci/ci.yml/actions/pool-select"
_CI_LINT_GATE_RE = re.compile(r"\bci[-_]lint\s+(?:plan|gate|cache\s+janitor)\b")

_PLANNER_EXACT: frozenset[str] = frozenset(
    {
        "plan",
        "planner",
        "route",
        "router",
        "prepare",
        "precheck",
        "gate",
        "ci-mode",
        "path-selection",
        "ci-pre",
        "ci-summary",
        "summary",
        "summarize",
        "full-coverage",
        "ci-ok",
        "cancel-superseded",
        "cache-janitor",
        "queue-cache-janitor",
        "cache-budget",
        "owner-attestation",
        "release-completeness",
    }
)
_PLANNER_SUFFIXES: tuple[str, ...] = ("-gate", "-plan", "-planner", "-route", "-router", "-summary", "-janitor")
_PLANNER_PREFIXES: tuple[str, ...] = ("plan-", "route-", "gate-")

_TERMINAL_EXACT: frozenset[str] = frozenset(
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

_CONFIG_EXACT: frozenset[str] = frozenset(
    {
        "route",
        "router",
        "plan",
        "planner",
        "prepare",
        "precheck",
        "ci-mode",
        "path-selection",
        "ci-pre",
        "gate",
    }
)
_CONFIG_SUFFIXES: tuple[str, ...] = ("-gate", "-plan", "-route")
_CONFIG_PREFIXES: tuple[str, ...] = ("plan-", "route-", "gate-")

_CANONICAL_STAGE2_FORM = "always() && !cancelled() && needs.<gate>.outputs.<flag> == 'true'"
_FIX_TWO_STAGE = (
    "move decision logic into a Stage-1 Python planner/gate job emitting flat outputs, "
    "and read a single pre-computed output here (or add a same-line `# ci-lint: allow GEN-043 <reason>`)"
)
_FIX_TRANSITIVE_SKIP = (
    "use the canonical transitive-skip-safe Stage-2 gate consumer form "
    f"`{_CANONICAL_STAGE2_FORM}` (or `!cancelled() && needs.<gate>.outputs.<flag> == 'true'`, "
    "or add a same-line `# ci-lint: allow GEN-043 <reason>`)"
)


@dataclass(frozen=True)
class ExprMetrics:
    """Static complexity and context summary for one GitHub Actions expression."""

    and_count: int
    or_count: int
    cmp_count: int
    not_count: int
    max_paren_depth: int
    has_always: bool
    has_not_cancelled: bool
    has_needs: bool
    raw_contexts: frozenset[str]
    checked_need_results: frozenset[str]
    normalized: str
    consumed_need_outputs: frozenset[str] = frozenset()
    is_canonical_stage2_consumer: bool = False
    overrides_implicit_success: bool = False

    @property
    def bool_ops(self) -> int:
        return self.and_count + self.or_count

    @property
    def total_ops(self) -> int:
        return self.and_count + self.or_count + self.cmp_count + self.not_count

    @property
    def mixes_and_or(self) -> bool:
        return self.and_count > 0 and self.or_count > 0


@dataclass(frozen=True)
class WorkflowJobNode:
    """Typed DAG node for one workflow job, parsed eagerly before evaluating GEN-043e."""

    job_id: str
    needs: tuple[str, ...]
    has_conditional_if: bool
    overrides_implicit_success: bool
    is_disabled: bool = False


@dataclass(frozen=True)
class TransitiveSkipChain:
    """Minimal bridged path `A -> ... -> B -> ... -> C` where conditional ancestor `A`
    can be skipped, bridge `B` explicitly overrides implicit `success()`, and downstream
    `C` falls back to GitHub Actions implicit `success()`."""

    skippable_ancestor: str
    bridge_job: str
    consumer_job: str
    path: tuple[str, ...]

    def format_chain(self) -> str:
        return " -> ".join(self.path)


@dataclass(frozen=True)
class _Token:
    kind: _TokenKind
    value: str


@dataclass(frozen=True)
class _JobLoc:
    header_line: int | None
    header_raw: str
    if_line: int | None
    if_raw: str


@dataclass(frozen=True)
class _WalkFrame:
    job_id: str
    path: tuple[str, ...]


@dataclass(frozen=True)
class _BridgePath:
    bridge_id: str
    path_to_consumer: tuple[str, ...]


@dataclass(frozen=True)
class _DupSite:
    job_id: str
    line: int | None
    expr: str


@dataclass(frozen=True)
class _IdentSummary:
    has_always: bool
    has_not_cancelled: bool
    has_cancelled: bool
    has_failure: bool
    has_needs: bool
    raw_contexts: frozenset[str]
    checked_need_results: frozenset[str]
    consumed_need_outputs: frozenset[str]

    @property
    def overrides_implicit_success(self) -> bool:
        return self.has_always or self.has_cancelled or self.has_failure


def strip_gha_wrapper(expr: str) -> str:
    text = expr.strip()
    if text.startswith("${{") and text.endswith("}}"):
        return text[3:-2].strip()
    return text


def extract_expressions(value: str) -> list[str]:
    """Return every `${{ ... }}` body embedded in a YAML output string."""

    return [match.group(1).strip() for match in _EXPR_BLOCK_RE.finditer(value)]


def _tokenize(body: str) -> list[_Token]:
    tokens: list[_Token] = []
    for match in _TOKEN_RE.finditer(body):
        kind_name = match.lastgroup
        if kind_name is not None:
            tokens.append(_Token(_TokenKind(kind_name), match.group(0)))
    return tokens


def _max_group_paren_depth(tokens: list[_Token]) -> int:
    stack: list[bool] = []
    depth = 0
    max_depth = 0
    prev_kind: _TokenKind | None = None
    for tok in tokens:
        if tok.kind is _TokenKind.LPAREN:
            is_group = prev_kind is not _TokenKind.IDENT
            stack.append(is_group)
            if is_group:
                depth += 1
                max_depth = max(max_depth, depth)
        elif tok.kind is _TokenKind.RPAREN and stack:
            if stack.pop():
                depth -= 1
        prev_kind = tok.kind
    return max_depth


def _is_call(tokens: list[_Token], idx: int) -> bool:
    return idx + 1 < len(tokens) and tokens[idx + 1].kind is _TokenKind.LPAREN


def _record_needs_ref(parts: list[str], checked_results: set[str], consumed_outputs: set[str]) -> None:
    if len(parts) >= 3 and parts[2].lower() == "result":
        checked_results.add(parts[1])
    elif len(parts) >= 4 and parts[2].lower() == "outputs":
        consumed_outputs.add(parts[1])


def _analyze_idents(tokens: list[_Token]) -> _IdentSummary:
    has_always = False
    has_not_cancelled = False
    has_cancelled = False
    has_failure = False
    has_needs = False
    raw_contexts: set[str] = set()
    checked_results: set[str] = set()
    consumed_outputs: set[str] = set()

    for idx, tok in enumerate(tokens):
        if tok.kind is not _TokenKind.IDENT:
            continue
        low = tok.value.lower()
        if _is_call(tokens, idx):
            has_always = has_always or low == "always"
            has_failure = has_failure or low == "failure"
            if low == "cancelled":
                has_cancelled = True
                has_not_cancelled = has_not_cancelled or (idx > 0 and tokens[idx - 1].kind is _TokenKind.NOT)
            continue
        parts = tok.value.split(".")
        root = parts[0].lower()
        if root in _RAW_CONTEXT_ROOTS:
            raw_contexts.add(low)
        elif root == "needs":
            has_needs = True
            _record_needs_ref(parts, checked_results, consumed_outputs)

    return _IdentSummary(
        has_always=has_always,
        has_not_cancelled=has_not_cancelled,
        has_cancelled=has_cancelled,
        has_failure=has_failure,
        has_needs=has_needs,
        raw_contexts=frozenset(raw_contexts),
        checked_need_results=frozenset(checked_results),
        consumed_need_outputs=frozenset(consumed_outputs),
    )


def _split_and_clauses(tokens: list[_Token]) -> list[list[_Token]]:
    clauses: list[list[_Token]] = []
    current: list[_Token] = []
    depth = 0
    for tok in tokens:
        if tok.kind is _TokenKind.LPAREN:
            depth += 1
        elif tok.kind is _TokenKind.RPAREN and depth > 0:
            depth -= 1
        if tok.kind is _TokenKind.AND and depth == 0:
            clauses.append(current)
            current = []
        else:
            current.append(tok)
    clauses.append(current)
    return clauses


def _has_top_level_or(tokens: list[_Token]) -> bool:
    depth = 0
    for tok in tokens:
        if tok.kind is _TokenKind.LPAREN:
            depth += 1
        elif tok.kind is _TokenKind.RPAREN and depth > 0:
            depth -= 1
        elif tok.kind is _TokenKind.OR and depth == 0:
            return True
    return False


def _is_always_clause(clause: list[_Token]) -> bool:
    return (
        len(clause) == 3
        and clause[0].kind is _TokenKind.IDENT
        and clause[0].value.lower() == "always"
        and clause[1].kind is _TokenKind.LPAREN
        and clause[2].kind is _TokenKind.RPAREN
    )


def _is_not_cancelled_clause(clause: list[_Token]) -> bool:
    return (
        len(clause) == 4
        and clause[0].kind is _TokenKind.NOT
        and clause[1].kind is _TokenKind.IDENT
        and clause[1].value.lower() == "cancelled"
        and clause[2].kind is _TokenKind.LPAREN
        and clause[3].kind is _TokenKind.RPAREN
    )


def _is_single_gate_output_cmp(clause: list[_Token]) -> bool:
    if len(clause) != 3:
        return False
    lhs, op, rhs = clause
    if lhs.kind is not _TokenKind.IDENT or op.kind is not _TokenKind.CMP or rhs.kind is not _TokenKind.STRING:
        return False
    parts = lhs.value.split(".")
    if len(parts) != 4 or parts[0].lower() != "needs" or parts[2].lower() != "outputs":
        return False
    if not parts[1] or not parts[3]:
        return False
    return op.value == "==" and rhs.value.lower() == "'true'"


def _result_success_gate(clause: list[_Token]) -> str | None:
    if len(clause) != 3:
        return None
    lhs, op, rhs = clause
    if lhs.kind is not _TokenKind.IDENT or op.kind is not _TokenKind.CMP or rhs.kind is not _TokenKind.STRING:
        return None
    parts = lhs.value.split(".")
    if len(parts) != 3 or parts[0].lower() != "needs" or parts[2].lower() != "result":
        return None
    if op.value == "==" and rhs.value.lower() == "'success'" and parts[1]:
        return parts[1]
    return None


@dataclass(frozen=True)
class _TypedPlanClause:
    gate_job: str
    has_fallback: bool


def _needs_output_job(token: _Token) -> str | None:
    if token.kind is not _TokenKind.IDENT:
        return None
    parts = token.value.split(".")
    if len(parts) == 4 and parts[0].lower() == "needs" and parts[2].lower() == "outputs" and parts[1] and parts[3]:
        return parts[1]
    return None


def _is_optional_literal_cmp(rest: list[_Token]) -> bool:
    if not rest:
        return True
    return (
        len(rest) == 2
        and rest[0].kind is _TokenKind.CMP
        and rest[0].value in {"==", "!="}
        and rest[1].kind is _TokenKind.STRING
    )


def _parse_typed_plan_clause(clause: list[_Token]) -> _TypedPlanClause | None:
    """Match `[!]fromJSON(needs.<job>.outputs.<key> [|| '{}']).<field> [(==|!=) '<lit>']`."""

    idx = 1 if clause and clause[0].kind is _TokenKind.NOT else 0
    if idx + 5 >= len(clause):
        return None
    if clause[idx].kind is not _TokenKind.IDENT or clause[idx].value.lower() != "fromjson":
        return None
    if clause[idx + 1].kind is not _TokenKind.LPAREN:
        return None
    gate_job = _needs_output_job(clause[idx + 2])
    if gate_job is None:
        return None
    pos = idx + 3
    has_fallback = (
        pos + 1 < len(clause) and clause[pos].kind is _TokenKind.OR and clause[pos + 1].kind is _TokenKind.STRING
    )
    if has_fallback:
        pos += 2
    if pos + 2 >= len(clause):
        return None
    if (
        clause[pos].kind is not _TokenKind.RPAREN
        or clause[pos + 1].kind is not _TokenKind.DOT
        or clause[pos + 2].kind is not _TokenKind.IDENT
    ):
        return None
    return _TypedPlanClause(gate_job, has_fallback) if _is_optional_literal_cmp(clause[pos + 3 :]) else None


def _is_canonical_flat_stage2(clauses: list[list[_Token]]) -> bool:
    if len(clauses) != 3:
        return False
    saw_always = False
    saw_not_cancelled = False
    saw_output_cmp = False
    for clause in clauses:
        if _is_always_clause(clause) and not saw_always:
            saw_always = True
        elif _is_not_cancelled_clause(clause) and not saw_not_cancelled:
            saw_not_cancelled = True
        elif _is_single_gate_output_cmp(clause) and not saw_output_cmp:
            saw_output_cmp = True
        else:
            return False
    return saw_always and saw_not_cancelled and saw_output_cmp


def _is_canonical_typed_plan_stage2(clauses: list[list[_Token]]) -> bool:
    if len(clauses) == 1:
        return _parse_typed_plan_clause(clauses[0]) is not None
    saw_always = False
    saw_not_cancelled = False
    result_gate: str | None = None
    plan_clause: _TypedPlanClause | None = None
    for clause in clauses:
        if _is_always_clause(clause) and not saw_always:
            saw_always = True
        elif _is_not_cancelled_clause(clause) and not saw_not_cancelled:
            saw_not_cancelled = True
        elif (gate := _result_success_gate(clause)) is not None and result_gate is None:
            result_gate = gate
        elif (parsed := _parse_typed_plan_clause(clause)) is not None and plan_clause is None:
            plan_clause = parsed
        else:
            return False
    if plan_clause is None or not saw_not_cancelled:
        return False
    if result_gate is not None:
        return result_gate == plan_clause.gate_job
    return plan_clause.has_fallback


def _is_canonical_stage2_consumer(tokens: list[_Token], max_paren_depth: int) -> bool:
    """Return True iff `tokens` is a canonical Stage-2 single-gate consumer:
    - typed JSON unbridged: `fromJSON(needs.<job>.outputs.plan).<field>`
    - typed JSON bridged (`GEN-043e`):
      `always() && !cancelled() && needs.<gate>.result == 'success' && fromJSON(needs.<gate>.outputs.plan).<field>`
      (or `|| '{}'` guarded form)
    - legacy flat 4-op: `always() && !cancelled() && needs.<gate>.outputs.<flag> == 'true'`."""

    if max_paren_depth > 0 or _has_top_level_or(tokens):
        return False
    clauses = _split_and_clauses(tokens)
    return _is_canonical_flat_stage2(clauses) or _is_canonical_typed_plan_stage2(clauses)


def analyze_expression(raw: str) -> ExprMetrics:
    """Tokenize and measure one GitHub Actions expression (ignoring string literals)."""

    body = strip_gha_wrapper(raw)
    tokens = _tokenize(body)
    non_str = [t for t in tokens if t.kind is not _TokenKind.STRING]
    and_count = sum(1 for t in non_str if t.kind is _TokenKind.AND)
    or_count = sum(1 for t in non_str if t.kind is _TokenKind.OR)
    cmp_count = sum(1 for t in non_str if t.kind is _TokenKind.CMP)
    not_count = sum(1 for t in non_str if t.kind is _TokenKind.NOT)
    max_paren_depth = _max_group_paren_depth(non_str)
    idents = _analyze_idents(non_str)
    return ExprMetrics(
        and_count=and_count,
        or_count=or_count,
        cmp_count=cmp_count,
        not_count=not_count,
        max_paren_depth=max_paren_depth,
        has_always=idents.has_always,
        has_not_cancelled=idents.has_not_cancelled,
        has_needs=idents.has_needs,
        raw_contexts=idents.raw_contexts,
        checked_need_results=idents.checked_need_results,
        normalized=" ".join(body.split()),
        consumed_need_outputs=idents.consumed_need_outputs,
        is_canonical_stage2_consumer=_is_canonical_stage2_consumer(tokens, max_paren_depth),
        overrides_implicit_success=idents.overrides_implicit_success,
    )


def _norm_id(job_id: str) -> str:
    return job_id.strip().lower().replace("_", "-")


def _job_uses_tojson_needs(job: dict[str, YamlValue]) -> bool:
    return "tojson(needs)" in json.dumps(job, sort_keys=True).lower()


def _job_runs_planner_tool(job: dict[str, YamlValue]) -> bool:
    for step in steps_of(job):
        uses = step.get("uses")
        if isinstance(uses, str) and uses.strip().partition("@")[0].lower() == _POOL_SELECT_ACTION:
            return True
        run = step.get("run")
        if isinstance(run, str) and _CI_LINT_GATE_RE.search(run):
            return True
    return False


def _is_planner_or_gate_job(job_id: str, job: dict[str, YamlValue]) -> bool:
    norm = _norm_id(job_id)
    if norm in _PLANNER_EXACT or norm.endswith(_PLANNER_SUFFIXES) or norm.startswith(_PLANNER_PREFIXES):
        return True
    return _job_uses_tojson_needs(job) or _job_runs_planner_tool(job)


def _is_terminal_or_gate_job(job_id: str, job: dict[str, YamlValue]) -> bool:
    norm = _norm_id(job_id)
    if norm in _TERMINAL_EXACT or norm.endswith(_TERMINAL_SUFFIXES):
        return True
    return _job_uses_tojson_needs(job) or _job_runs_planner_tool(job)


def _is_config_job_id(job_id: str) -> bool:
    norm = _norm_id(job_id)
    return norm in _CONFIG_EXACT or norm.endswith(_CONFIG_SUFFIXES) or norm.startswith(_CONFIG_PREFIXES)


def _needs_list(job: dict[str, YamlValue]) -> list[str]:
    needs = job.get("needs")
    if isinstance(needs, str):
        return [needs]
    if isinstance(needs, list):
        return [str(item) for item in needs if isinstance(item, str)]
    return []


def _is_always_false_if(condition: YamlValue) -> bool:
    if condition is False:
        return True
    if isinstance(condition, str):
        return strip_gha_wrapper(condition).lower() == "false"
    return False


def _has_conditional_if(condition: YamlValue) -> bool:
    if condition is False:
        return True
    if not isinstance(condition, str):
        return False
    expr = strip_gha_wrapper(condition)
    if not expr or expr.lower() == "true":
        return False
    reduced = _NON_SKIPPING_STATUS_RE.sub("", expr)
    reduced = re.sub(r"[\s()&|]+", "", reduced)
    return bool(reduced)


def _overrides_implicit_success(condition: YamlValue) -> bool:
    return isinstance(condition, str) and analyze_expression(condition).overrides_implicit_success


def _build_dag_nodes(doc: YamlValue) -> tuple[WorkflowJobNode, ...]:
    return tuple(
        WorkflowJobNode(
            job_id=jid,
            needs=tuple(_needs_list(job)),
            has_conditional_if=_has_conditional_if(job.get("if")),
            overrides_implicit_success=_overrides_implicit_success(job.get("if")),
            is_disabled=_is_always_false_if(job.get("if")),
        )
        for jid, job in jobs_of(as_dict(doc)).items()
    )


def _find_bridge_paths(by_id: Mapping[str, WorkflowJobNode], consumer: WorkflowJobNode) -> list[_BridgePath]:
    """BFS backwards from `consumer` to find the shortest path from every
    nearest reachable status-bridging job (`overrides_implicit_success=True`)."""

    queue: deque[_WalkFrame] = deque(_WalkFrame(dep, (dep, consumer.job_id)) for dep in consumer.needs)
    visited: set[str] = {consumer.job_id}
    bridge_paths: list[_BridgePath] = []
    while queue:
        frame = queue.popleft()
        if frame.job_id in visited:
            continue
        visited.add(frame.job_id)
        cur = by_id.get(frame.job_id)
        if cur is None:
            continue
        if cur.overrides_implicit_success:
            bridge_paths.append(_BridgePath(frame.job_id, frame.path))
            continue
        for dep in cur.needs:
            queue.append(_WalkFrame(dep, (dep, *frame.path)))
    return bridge_paths


def _find_conditional_chains_for_bridge(
    by_id: Mapping[str, WorkflowJobNode],
    bridge_path: _BridgePath,
    consumer_id: str,
) -> list[TransitiveSkipChain]:
    """BFS backwards from `bridge_path.bridge_id` to find every conditional ancestor `A`."""

    bridge = by_id[bridge_path.bridge_id]
    queue: deque[_WalkFrame] = deque(_WalkFrame(dep, (dep, bridge_path.bridge_id)) for dep in bridge.needs)
    visited: set[str] = {bridge_path.bridge_id, consumer_id}
    chains: list[TransitiveSkipChain] = []
    while queue:
        frame = queue.popleft()
        if frame.job_id in visited:
            continue
        visited.add(frame.job_id)
        cur = by_id.get(frame.job_id)
        if cur is None:
            continue
        if cur.has_conditional_if:
            chains.append(
                TransitiveSkipChain(
                    skippable_ancestor=frame.job_id,
                    bridge_job=bridge_path.bridge_id,
                    consumer_job=consumer_id,
                    path=frame.path + bridge_path.path_to_consumer[1:],
                )
            )
        for dep in cur.needs:
            queue.append(_WalkFrame(dep, (dep, *frame.path)))
    return chains


def evaluate_transitive_skip_chains(
    nodes: tuple[WorkflowJobNode, ...],
    consumer_id: str,
    *,
    overrides_implicit_success: bool | None = None,
) -> tuple[TransitiveSkipChain, ...]:
    """Pure DAG decision function for GEN-043e: return minimal `A -> ... -> B -> ... -> C`
    chains where conditional ancestor `A` is bridged by `B` (`always()`/`!cancelled()`/`failure()`)
    while downstream `consumer_id` (`C`) falls back to GitHub Actions implicit `success()`."""

    by_id = {node.job_id: node for node in nodes}
    consumer = by_id.get(consumer_id)
    if consumer is None or consumer.is_disabled or not consumer.needs:
        return ()
    effective_override = (
        consumer.overrides_implicit_success if overrides_implicit_success is None else overrides_implicit_success
    )
    if effective_override:
        return ()

    bridge_paths = _find_bridge_paths(by_id, consumer)
    if not bridge_paths:
        return ()

    best_by_ancestor: dict[str, TransitiveSkipChain] = {}
    for bridge_path in bridge_paths:
        for chain in _find_conditional_chains_for_bridge(by_id, bridge_path, consumer_id):
            prev = best_by_ancestor.get(chain.skippable_ancestor)
            if prev is None or (len(chain.path), chain.path) < (len(prev.path), prev.path):
                best_by_ancestor[chain.skippable_ancestor] = chain

    return tuple(
        sorted(
            best_by_ancestor.values(),
            key=lambda c: (len(c.path), c.skippable_ancestor, c.bridge_job, c.path),
        )
    )


def evaluate_transitive_skip_ancestors(
    nodes: tuple[WorkflowJobNode, ...],
    consumer_id: str,
    consumed_gates: frozenset[str] = frozenset(),
    *,
    has_always: bool = False,
) -> tuple[str, ...]:
    """Pure DAG helper for GEN-043e: return sorted conditional transitive
    ancestors reachable through a status-bridged dependency."""

    del consumed_gates
    if has_always:
        return ()
    chains = evaluate_transitive_skip_chains(nodes, consumer_id)
    return tuple(sorted({chain.skippable_ancestor for chain in chains}))


def _allowed(raw: str) -> bool:
    return any(re.search(r"\w", m.group("reason")) for m in _ALLOW_RE.finditer(raw))


def _line_indent(line: str) -> int:
    return len(line) - len(line.lstrip())


def _find_job_header(lines: list[str], job_id: str) -> int | None:
    pattern = re.compile(rf"^(?P<q>['\"]?){re.escape(job_id)}(?P=q)\s*:")
    in_jobs = False
    job_indent: int | None = None
    for idx, raw in enumerate(lines):
        stripped = raw.lstrip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = _line_indent(raw)
        if indent == 0:
            in_jobs = re.match(r"^jobs\s*:", stripped) is not None
            job_indent = None
            continue
        if not in_jobs:
            continue
        if job_indent is None:
            job_indent = indent
        if indent == job_indent and pattern.match(stripped):
            return idx
    return None


def _find_child_key(lines: list[str], parent_idx: int, key: str) -> int | None:
    parent_indent = _line_indent(lines[parent_idx])
    child_indent: int | None = None
    pattern = re.compile(rf"^(?P<q>['\"]?){re.escape(key)}(?P=q)\s*:")
    for idx in range(parent_idx + 1, len(lines)):
        raw = lines[idx]
        stripped = raw.lstrip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = _line_indent(raw)
        if indent <= parent_indent:
            break
        if child_indent is None:
            child_indent = indent
        if indent == child_indent and pattern.match(stripped):
            return idx
    return None


def _job_loc(lines: list[str], job_id: str) -> _JobLoc:
    header_idx = _find_job_header(lines, job_id)
    if header_idx is None:
        return _JobLoc(None, "", None, "")
    if_idx = _find_child_key(lines, header_idx, "if")
    return _JobLoc(
        header_line=header_idx + 1,
        header_raw=lines[header_idx],
        if_line=if_idx + 1 if if_idx is not None else None,
        if_raw=lines[if_idx] if if_idx is not None else "",
    )


def _output_key_loc(lines: list[str], job_id: str, out_key: str) -> _JobLoc:
    header_idx = _find_job_header(lines, job_id)
    if header_idx is None:
        return _JobLoc(None, "", None, "")
    outputs_idx = _find_child_key(lines, header_idx, "outputs")
    key_idx = _find_child_key(lines, outputs_idx, out_key) if outputs_idx is not None else None
    return _JobLoc(
        header_line=header_idx + 1,
        header_raw=lines[header_idx],
        if_line=key_idx + 1 if key_idx is not None else None,
        if_raw=lines[key_idx] if key_idx is not None else "",
    )


def _complexity_reasons(metrics: ExprMetrics) -> list[str]:
    reasons: list[str] = []
    if metrics.total_ops > MAX_OPS:
        reasons.append(f"{metrics.total_ops} operators (max {MAX_OPS})")
    if metrics.mixes_and_or:
        reasons.append("mixes && and ||")
    if metrics.max_paren_depth > MAX_PAREN_DEPTH:
        reasons.append(f"paren nesting depth {metrics.max_paren_depth} (max {MAX_PAREN_DEPTH})")
    return reasons


def _check_clause_a_if(wf_path: str, job_id: str, loc: _JobLoc, metrics: ExprMetrics) -> list[Hit]:
    if metrics.is_canonical_stage2_consumer:
        return []
    reasons = _complexity_reasons(metrics)
    if not reasons:
        return []
    msg = (
        f"{GateClause.COMPLEX_GATE.value} (complex-gate): job '{job_id}' `if:` exceeds complexity budget "
        f"({', '.join(reasons)})"
    )
    return [
        Hit(
            kind=f"{GateClause.COMPLEX_GATE.value}:{job_id}:if",
            finding=Finding(RULE, msg, _FIX_TWO_STAGE, path=wf_path, line=loc.if_line or loc.header_line),
        )
    ]


def _check_clause_a_outputs(wf_path: str, lines: list[str], job_id: str, job: dict[str, YamlValue]) -> list[Hit]:
    hits: list[Hit] = []
    for out_key, out_val in as_dict(job.get("outputs")).items():
        if not isinstance(out_val, str):
            continue
        oloc = _output_key_loc(lines, job_id, out_key)
        if _allowed(oloc.header_raw) or _allowed(oloc.if_raw):
            continue
        for expr in extract_expressions(out_val):
            reasons = _complexity_reasons(analyze_expression(expr))
            if not reasons:
                continue
            msg = (
                f"{GateClause.COMPLEX_GATE.value} (complex-gate): job '{job_id}' `outputs.{out_key}` "
                f"exceeds complexity budget ({', '.join(reasons)})"
            )
            hits.append(
                Hit(
                    kind=f"{GateClause.COMPLEX_GATE.value}:{job_id}:outputs.{out_key}",
                    finding=Finding(RULE, msg, _FIX_TWO_STAGE, path=wf_path, line=oloc.if_line or oloc.header_line),
                )
            )
            break
    return hits


def _check_clause_b(
    wf_path: str, job_id: str, job: dict[str, YamlValue], loc: _JobLoc, metrics: ExprMetrics
) -> list[Hit]:
    if _is_planner_or_gate_job(job_id, job):
        return []
    raw_list = sorted(metrics.raw_contexts)
    if metrics.has_needs and raw_list:
        detail = f"mixes `needs.*` with raw context ({', '.join(raw_list)})"
    elif len(raw_list) >= 2:
        detail = f"references {len(raw_list)} raw contexts directly ({', '.join(raw_list)})"
    else:
        return []
    msg = f"{GateClause.RAW_CONTEXT.value} (raw-context-in-gate): consumer job '{job_id}' `if:` {detail}"
    return [
        Hit(
            kind=f"{GateClause.RAW_CONTEXT.value}:{job_id}",
            finding=Finding(RULE, msg, _FIX_TWO_STAGE, path=wf_path, line=loc.if_line or loc.header_line),
        )
    ]


def _check_clause_c(
    wf_path: str, job_id: str, job: dict[str, YamlValue], loc: _JobLoc, metrics: ExprMetrics
) -> list[Hit]:
    needs = _needs_list(job)
    if not metrics.has_always or len(needs) < 2 or _is_terminal_or_gate_job(job_id, job):
        return []
    missing: list[str] = []
    if not metrics.has_not_cancelled:
        missing.append("!cancelled()")
    for dep in needs:
        if not _is_config_job_id(dep) and dep not in metrics.checked_need_results:
            missing.append(f"needs.{dep}.result")
    if not missing:
        return []
    msg = (
        f"{GateClause.UNGUARDED_ALWAYS.value} (unguarded-always): job '{job_id}' uses `always()` with "
        f"{len(needs)} `needs:` without checking {', '.join(missing)}"
    )
    fix = (
        "replace `always()` with a Stage-1 gate job that inspects `toJSON(needs)` and emits a single "
        "boolean output, or guard with `!cancelled()` and every non-config `needs.<job>.result` "
        f"(or add a same-line `# ci-lint: allow {RULE} <reason>`)"
    )
    return [
        Hit(
            kind=f"{GateClause.UNGUARDED_ALWAYS.value}:{job_id}",
            finding=Finding(RULE, msg, fix, path=wf_path, line=loc.if_line or loc.header_line),
        )
    ]


def _check_clause_d(wf_path: str, dup_sites: list[_DupSite]) -> list[Hit]:
    grouped: dict[str, list[_DupSite]] = {}
    for site in dup_sites:
        grouped.setdefault(site.expr, []).append(site)
    hits: list[Hit] = []
    for expr, sites in sorted(grouped.items()):
        if len(sites) < 2:
            continue
        first = sites[0].job_id
        for dup in sites[1:]:
            msg = (
                f"{GateClause.DUPLICATED_GATE.value} (duplicated-multi-op-gate): job '{dup.job_id}' duplicates "
                f"multi-op `if:` from job '{first}' ({len(sites)} jobs in {wf_path})"
            )
            hits.append(
                Hit(
                    kind=f"{GateClause.DUPLICATED_GATE.value}:{expr}",
                    finding=Finding(RULE, msg, _FIX_TWO_STAGE, path=wf_path, line=dup.line),
                )
            )
    return hits


def _classify_transitive_skip_kind(cond: YamlValue, metrics: ExprMetrics | None) -> TransitiveSkipKind:
    if cond is None:
        return TransitiveSkipKind.OMITTED_IF
    if metrics is not None and metrics.consumed_need_outputs:
        return TransitiveSkipKind.STAGE2_OUTPUT_CONSUMER
    return TransitiveSkipKind.CONDITIONAL_IMPLICIT_SUCCESS


def _transitive_skip_fix(kind: TransitiveSkipKind, needs: tuple[str, ...]) -> str:
    if kind is TransitiveSkipKind.STAGE2_OUTPUT_CONSUMER:
        return _FIX_TRANSITIVE_SKIP
    if kind is TransitiveSkipKind.OMITTED_IF:
        if len(needs) == 1:
            return (
                f"add an explicit status-check `if:` such as "
                f"`if: ${{{{ !cancelled() && needs.{needs[0]}.result == 'success' }}}}` "
                f"(or `{_CANONICAL_STAGE2_FORM}`, or add a same-line `# ci-lint: allow {RULE} <reason>`)"
            )
        return (
            f"add an explicit status-check `if:` (such as `{_CANONICAL_STAGE2_FORM}`, or `!cancelled()` "
            f"checking every direct `needs.<job>.result`, or add a same-line `# ci-lint: allow {RULE} <reason>`)"
        )
    return (
        f"guard `if:` with `!cancelled()` (e.g. `!cancelled() && ...`) or use the canonical "
        f"transitive-skip-safe Stage-2 form `{_CANONICAL_STAGE2_FORM}` "
        f"(or add a same-line `# ci-lint: allow {RULE} <reason>`)"
    )


def _check_clause_e(
    wf_path: str,
    job_id: str,
    job: dict[str, YamlValue],
    loc: _JobLoc,
    metrics: ExprMetrics | None,
    nodes: tuple[WorkflowJobNode, ...],
) -> list[Hit]:
    chains = evaluate_transitive_skip_chains(
        nodes,
        job_id,
        overrides_implicit_success=metrics.overrides_implicit_success if metrics is not None else False,
    )
    if not chains:
        return []
    preview = ", ".join(c.format_chain() for c in chains[:4]) + (
        f", ... (+{len(chains) - 4} more)" if len(chains) > 4 else ""
    )
    kind = _classify_transitive_skip_kind(job.get("if"), metrics)
    if kind is TransitiveSkipKind.OMITTED_IF:
        lead = f"job '{job_id}' has no `if:` (uses GitHub Actions implicit `success()`)"
    elif kind is TransitiveSkipKind.STAGE2_OUTPUT_CONSUMER and metrics is not None:
        gates = ", ".join(sorted(metrics.consumed_need_outputs))
        lead = f"Stage-2 job '{job_id}' consumes `needs.<{gates}>.outputs.*` without `always()`/`!cancelled()`"
    else:
        lead = f"job '{job_id}' `if:` omits `always()`/`!cancelled()` (falls back to implicit `success()`)"
    msg = (
        f"{GateClause.TRANSITIVE_SKIP.value} (transitive-skip-consumer): {lead}, while bridged chain(s) "
        f"[{preview}] include a conditional ancestor that can be skipped and poison GitHub Actions "
        f"implicit `success()` even after the bridge succeeds"
    )
    fix = _transitive_skip_fix(kind, tuple(_needs_list(job)))
    return [
        Hit(
            kind=f"{GateClause.TRANSITIVE_SKIP.value}:{job_id}",
            finding=Finding(RULE, msg, fix, path=wf_path, line=loc.if_line or loc.header_line),
        )
    ]


def _scan_workflow_doc(wf_path: str, doc: YamlValue, text: str) -> list[Hit]:
    lines = text.splitlines()
    hits: list[Hit] = []
    dup_candidates: list[_DupSite] = []
    all_jobs = jobs_of(as_dict(doc))
    dag_nodes = _build_dag_nodes(doc)

    for job_id, job in all_jobs.items():
        hits.extend(_check_clause_a_outputs(wf_path, lines, job_id, job))
        loc = _job_loc(lines, job_id)
        if _allowed(loc.header_raw) or _allowed(loc.if_raw):
            continue
        cond = job.get("if")
        if not isinstance(cond, str):
            hits.extend(_check_clause_e(wf_path, job_id, job, loc, None, dag_nodes))
            continue
        metrics = analyze_expression(cond)
        hits.extend(_check_clause_a_if(wf_path, job_id, loc, metrics))
        hits.extend(_check_clause_b(wf_path, job_id, job, loc, metrics))
        hits.extend(_check_clause_c(wf_path, job_id, job, loc, metrics))
        hits.extend(_check_clause_e(wf_path, job_id, job, loc, metrics, dag_nodes))
        if metrics.bool_ops >= MIN_DUP_BOOL_OPS and not metrics.is_canonical_stage2_consumer:
            dup_candidates.append(_DupSite(job_id, loc.if_line or loc.header_line, metrics.normalized))

    hits.extend(_check_clause_d(wf_path, dup_candidates))
    return hits


def _parse_yaml_text(text: str) -> YamlValue | None:
    from ci_lint.yaml_io import load_yaml_text

    loaded = load_yaml_text(text)
    if loaded is not None:
        return loaded.document if loaded.status == LoadStatus.OK else None
    with tempfile.TemporaryDirectory(prefix="ci-gen043-") as scratch:
        staged = Path(scratch) / "workflow.yml"
        staged.write_text(text, encoding="utf-8")
        file_loaded = load_yaml_file(staged)
        return file_loaded.document if file_loaded.status == LoadStatus.OK else None


def _kinds_in_text(rel: str, text: str) -> list[str]:
    doc = _parse_yaml_text(text)
    if doc is None:
        return []
    return [hit.kind for hit in _scan_workflow_doc(rel, doc, text)]


def check_gen_043(
    repo_root: Path,
    *,
    base: Base | None = None,
    env: Mapping[str, str] | None = None,
) -> list[Finding]:
    """GEN-043: enforce two-stage typed workflow decision gates (a..e with merge-base
    ratchet, plus direct GEN-043f typed-plan contract and GEN-043g mandatory typed-plan
    consumer AST verification)."""

    hits: list[Hit] = []
    contract_findings: list[Finding] = []
    for wf in load_workflows(repo_root):
        if wf.status != LoadStatus.OK or wf.document is None:
            continue
        try:
            text = (repo_root / wf.path).read_text(encoding="utf-8")
        except OSError:
            text = ""
        hits.extend(_scan_workflow_doc(wf.path, wf.document, text))
        contract_findings.extend(check_typed_plan_contract(repo_root, wf.path, wf.document, text))
    return [*mark_new(repo_root, hits, _kinds_in_text, base, env), *contract_findings]


# --- `ci-lint workflow-gates` -------------------------------------------------


def _cmd_workflow_gates(args: argparse.Namespace) -> int:
    findings = check_gen_043(Path(args.repo).resolve(), base=Base(args.base_ref, args.base_sha))
    for finding in findings:
        print(finding.render())
    new = sum(1 for f in findings if f.status == Status.VIOLATION)
    print(f"ci-lint workflow-gates: {new} violation(s), {len(findings) - new} needs_review")
    return 1 if new else 0


def register(sub: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:  # pyright: ignore[reportPrivateUsage]
    parser = sub.add_parser("workflow-gates", help="GEN-043: two-stage typed workflow decision gates")
    parser.add_argument("--repo", default=".", help="repository root (default: .)")
    parser.add_argument("--base-ref", default=Base().ref, help="ref whose merge base counts as existing")
    parser.add_argument("--base-sha", default=None, help="explicit base commit, for a shallow checkout")
    parser.set_defaults(func=_cmd_workflow_gates)
