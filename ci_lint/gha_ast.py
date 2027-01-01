# pyright: strict
"""Reusable GitHub Actions YAML + `${{ ... }}` Expression AST & Walker.

Provides three composable, zero-execution static analysis layers for
`.github/workflows/*.yml`:

1. **Line-preserving YAML Workflow AST** (`yaml.compose` -> frozen dataclasses):
   `WorkflowAst`, `JobAst`, `StepAst`, `ScalarField`, `PlanBinding`, and
   `SourceSpan` carrying exact 1-indexed `line`/`col`/`end_line` from PyYAML
   `Node.start_mark`/`end_mark` plus a quote-aware inline comment ledger.
2. **Recursive-descent `${{ ... }}` Expression Parser & AST**:
   Extracts every `${{ ... }}` template (tracking single-quoted `''` string
   escapes so `'a }} b'` never splits prematurely) and parses into typed frozen
   AST nodes (`IdentNode`, `LiteralNode`, `PropAccessNode`, `IndexAccessNode`,
   `CallNode`, `UnaryOpNode`, `BinaryOpNode`).
3. **AST Walkers & Structural Queries**:
   `walk_workflow` crawls jobs across typed `ConsumerSlot` positions with exact
   source line attribution; `walk_expr`, `prop_chain`, `maximal_prop_chains`,
   `extract_fromjson_accesses`, `expr_calls_status_override`, and
   `expr_guarantees_need_success` support policy rules such as `GEN-043f` and
   `GEN-043g` without regex scraping over raw YAML lines.

Module import remains standard-library-only; PyYAML is imported lazily inside
`parse_workflow_ast`.
"""

from __future__ import annotations

import re
from collections import deque
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from enum import Enum
from functools import lru_cache
from typing import Protocol, cast, runtime_checkable

from ci_lint.run_cache import per_run

_CI_PLAN_RE = re.compile(r"#\s*ci-plan:\s*(?P<script>[^\s#:]+)::(?P<cls>[A-Za-z_][A-Za-z0-9_]*)")
_KEY_PREFIX_RE = re.compile(r"^\s*(?P<k>[A-Za-z0-9_-]+)\s*:")
_NUMBER_RE = re.compile(r"0[xX][0-9a-fA-F]+|[0-9]+(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?")
_IDENT_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_-]*")
_PROP_RE = re.compile(r"[A-Za-z0-9_-]+")

_JOBS_KEY_SET: frozenset[str] = frozenset({"jobs"})
_TRUE_WORDS: frozenset[str] = frozenset({"true"})
_FALSE_WORDS: frozenset[str] = frozenset({"false"})
_NULL_WORDS: frozenset[str] = frozenset({"null"})
_FROMJSON_NAMES: frozenset[str] = frozenset({"fromjson"})
_STATUS_OVERRIDE_CALLS: frozenset[str] = frozenset({"always", "failure", "cancelled"})
_NEEDS_ROOTS: frozenset[str] = frozenset({"needs"})
_STEPS_ROOTS: frozenset[str] = frozenset({"steps"})
_OUTPUTS_SEGMENTS: frozenset[str] = frozenset({"outputs"})
_RESULT_SEGMENTS: frozenset[str] = frozenset({"result"})
_SUCCESS_LITERALS: frozenset[str] = frozenset({"success"})
_DEFAULT_PLAN_KEY = "plan"


class ConsumerSlot(Enum):
    """Typed YAML position inside a workflow job where expressions may appear."""

    JOB_IF = "job.if"
    JOB_OUTPUTS = "job.outputs"
    JOB_ENV = "job.env"
    JOB_WITH = "job.with"
    JOB_RUNS_ON = "job.runs-on"
    JOB_TIMEOUT_MINUTES = "job.timeout-minutes"
    JOB_STRATEGY = "job.strategy"
    STEP_IF = "step.if"
    STEP_ENV = "step.env"
    STEP_WITH = "step.with"
    STEP_RUN = "step.run"

    def __str__(self) -> str:
        return str(self.value)


# Downstream slots subject to GEN-043g (deliberately excludes JOB_RUNS_ON so
# canonical RUN-004 `vars.FORGE_QUICK_LABELS` runner selectors stay clean).
DOWNSTREAM_GATED_SLOTS: frozenset[ConsumerSlot] = frozenset(
    {
        ConsumerSlot.JOB_IF,
        ConsumerSlot.JOB_OUTPUTS,
        ConsumerSlot.JOB_ENV,
        ConsumerSlot.JOB_WITH,
        ConsumerSlot.STEP_IF,
        ConsumerSlot.STEP_ENV,
        ConsumerSlot.STEP_WITH,
        ConsumerSlot.STEP_RUN,
    }
)


class LiteralKind(Enum):
    """Kind of a GitHub Actions expression literal."""

    STR = "str"
    BOOL = "bool"
    NUMBER = "number"
    NULL = "null"


class UnaryOp(Enum):
    """Unary expression operator."""

    NOT = "!"
    NEG = "-"
    POS = "+"

    def __str__(self) -> str:
        return str(self.value)


class BinaryOp(Enum):
    """Binary expression operator."""

    OR = "||"
    AND = "&&"
    EQ = "=="
    NE = "!="
    LT = "<"
    LE = "<="
    GT = ">"
    GE = ">="

    def __str__(self) -> str:
        return str(self.value)


class OutputNamespace(Enum):
    """Output context namespace referenced inside `fromJSON(...)`."""

    NEEDS = "needs"
    STEPS = "steps"

    def __str__(self) -> str:
        return str(self.value)


class _JobKey(Enum):
    NEEDS = "needs"
    USES = "uses"
    IF = "if"
    RUNS_ON = "runs-on"
    TIMEOUT_MINUTES = "timeout-minutes"
    OUTPUTS = "outputs"
    ENV = "env"
    WITH = "with"
    STRATEGY = "strategy"
    STEPS = "steps"


class _StepKey(Enum):
    ID = "id"
    NAME = "name"
    USES = "uses"
    IF = "if"
    RUN = "run"
    ENV = "env"
    WITH = "with"


class _TokKind(Enum):
    STR = "str"
    NUMBER = "number"
    IDENT = "ident"
    OR = "||"
    AND = "&&"
    EQ = "=="
    NE = "!="
    LE = "<="
    GE = ">="
    LT = "<"
    GT = ">"
    NOT = "!"
    MINUS = "-"
    PLUS = "+"
    LPAREN = "("
    RPAREN = ")"
    LBRACKET = "["
    RBRACKET = "]"
    DOT = "."
    COMMA = ","
    STAR = "*"
    EOF = "eof"


_CMP_BINARY_OPS: frozenset[BinaryOp] = frozenset(
    {BinaryOp.EQ, BinaryOp.NE, BinaryOp.LT, BinaryOp.LE, BinaryOp.GT, BinaryOp.GE}
)
_EQ_TOK_KINDS: frozenset[_TokKind] = frozenset({_TokKind.EQ, _TokKind.NE})
_CMP_TOK_KINDS: frozenset[_TokKind] = frozenset({_TokKind.LT, _TokKind.LE, _TokKind.GT, _TokKind.GE})
_UNARY_TOK_KINDS: frozenset[_TokKind] = frozenset({_TokKind.NOT, _TokKind.MINUS, _TokKind.PLUS})


# --- Layer 1: Line-preserving YAML Workflow AST -------------------------------


@dataclass(frozen=True)
class SourceSpan:
    """1-indexed source location span inside a workflow YAML file."""

    line: int
    col: int
    end_line: int


@dataclass(frozen=True)
class CommentEntry:
    """One parsed YAML comment line (1-indexed)."""

    line: int
    text: str


@dataclass(frozen=True)
class ScalarField:
    """One YAML scalar value with exact source span and inline comment."""

    key: str
    value: str
    span: SourceSpan
    inline_comment: str
    raw_line: str
    is_bare_expr: bool = False


@dataclass(frozen=True)
class PlanBinding:
    """Parsed `# ci-plan: <script.py>::<DataclassName>` binding on a job."""

    job_id: str
    script_path: str
    dataclass_name: str
    output_key: str
    line: int


@dataclass(frozen=True)
class StepAst:
    """Typed AST node for one step inside a workflow job."""

    index: int
    step_id: str | None
    name: ScalarField | None
    uses: ScalarField | None
    if_field: ScalarField | None
    run_field: ScalarField | None
    env: tuple[ScalarField, ...]
    with_inputs: tuple[ScalarField, ...]
    span: SourceSpan
    raw_header_line: str


@dataclass(frozen=True)
class JobAst:
    """Typed AST node for one workflow job."""

    job_id: str
    span: SourceSpan
    raw_header_line: str
    needs: tuple[str, ...]
    uses: ScalarField | None
    if_field: ScalarField | None
    runs_on: ScalarField | None
    timeout_minutes: ScalarField | None
    outputs: tuple[ScalarField, ...]
    env: tuple[ScalarField, ...]
    with_inputs: tuple[ScalarField, ...]
    strategy_scalars: tuple[ScalarField, ...]
    steps: tuple[StepAst, ...]
    plan_binding: PlanBinding | None


@dataclass(frozen=True)
class WorkflowAst:
    """Line-preserving structural AST of one GitHub Actions workflow YAML file."""

    path: str
    jobs: tuple[JobAst, ...]
    lines: tuple[str, ...]
    comments: tuple[CommentEntry, ...]

    def job_by_id(self, job_id: str) -> JobAst | None:
        for job in self.jobs:
            if job.job_id == job_id:
                return job
        return None

    def planner_job_ids(self) -> frozenset[str]:
        return frozenset(job.job_id for job in self.jobs if job.plan_binding is not None)

    def plan_bindings(self) -> tuple[PlanBinding, ...]:
        return tuple(job.plan_binding for job in self.jobs if job.plan_binding is not None)

    def downstream_of_planners(self) -> frozenset[str]:
        """Return every job ID that transitively `needs:` at least one `# ci-plan:`
        planner job, excluding Stage-1 `# ci-plan:` planner jobs themselves."""

        planners = self.planner_job_ids()
        if not planners:
            return frozenset()
        dependents: dict[str, list[str]] = {}
        for job in self.jobs:
            for dep in job.needs:
                dependents.setdefault(dep, []).append(job.job_id)

        reachable: set[str] = set()
        queue: deque[str] = deque(planners)
        while queue:
            cur = queue.popleft()
            for nxt in dependents.get(cur, ()):
                if nxt not in reachable:
                    reachable.add(nxt)
                    queue.append(nxt)
        return frozenset(jid for jid in reachable if jid not in planners)

    def line_text(self, line: int) -> str:
        if 1 <= line <= len(self.lines):
            return self.lines[line - 1]
        return ""


@dataclass(frozen=True)
class WorkflowParseResult:
    """Outcome of composing a workflow YAML file into a `WorkflowAst`."""

    workflow: WorkflowAst | None
    error: str | None = None


# --- Layer 2: Recursive-descent `${{ ... }}` Expression AST -------------------


@dataclass(frozen=True)
class IdentNode:
    """Bare identifier, e.g. `github`, `needs`, `ci-mode`."""

    name: str


@dataclass(frozen=True)
class LiteralNode:
    """String, boolean, numeric, or null literal."""

    kind: LiteralKind
    value: str | bool | None


@dataclass(frozen=True)
class PropAccessNode:
    """Property dereference `obj.prop` (including wildcard `obj.*`)."""

    obj: ExprNode
    prop: str


@dataclass(frozen=True)
class IndexAccessNode:
    """Index dereference `obj[index]`."""

    obj: ExprNode
    index: ExprNode


@dataclass(frozen=True)
class CallNode:
    """Function call `name(arg1, arg2, ...)`."""

    name: str
    args: tuple[ExprNode, ...]


@dataclass(frozen=True)
class UnaryOpNode:
    """Unary prefix operation `!operand`, `-operand`, `+operand`."""

    op: UnaryOp
    operand: ExprNode


@dataclass(frozen=True)
class BinaryOpNode:
    """Binary infix operation `left <op> right`."""

    op: BinaryOp
    left: ExprNode
    right: ExprNode


ExprNode = IdentNode | LiteralNode | PropAccessNode | IndexAccessNode | CallNode | UnaryOpNode | BinaryOpNode


@dataclass(frozen=True)
class ExprParseResult:
    """Outcome of parsing one GitHub Actions expression body."""

    node: ExprNode | None
    error: str | None = None


@dataclass(frozen=True)
class ExtractedExpr:
    """One extracted and parsed `${{ ... }}` (or bare `if:`) expression."""

    raw: str
    line: int
    raw_line: str
    ast: ExprNode | None
    error: str | None = None


# --- Layer 3: Walker Output Types ---------------------------------------------


@dataclass(frozen=True)
class WalkedExpr:
    """One expression encountered while crawling a `WorkflowAst`."""

    job: JobAst
    slot: ConsumerSlot
    scalar: ScalarField
    step: StepAst | None
    expr: ExtractedExpr


@dataclass(frozen=True)
class FromJsonAccess:
    """Structured `fromJSON(needs/steps.<id>.outputs.<key> [|| fallback]).<fields>` node."""

    namespace: OutputNamespace
    producer_id: str
    output_key: str
    fields: tuple[str, ...]
    has_fallback: bool
    cmp_op: BinaryOp | None
    cmp_literal: str | None
    guarded_by_result_success: bool


# --- PyYAML Node Protocols (isolated wire boundary for strict pyrighter) ------


@runtime_checkable
class _YamlMark(Protocol):
    @property
    def line(self) -> int: ...

    @property
    def column(self) -> int: ...


@runtime_checkable
class _YamlNode(Protocol):
    @property
    def start_mark(self) -> _YamlMark: ...

    @property
    def end_mark(self) -> _YamlMark: ...


@dataclass(frozen=True)
class _MappingPair:
    key: _YamlNode
    value: _YamlNode


@dataclass(frozen=True)
class _ComposeOutcome:
    root: _YamlNode | None
    error: str | None


def _is_scalar(node: _YamlNode) -> bool:
    return isinstance(getattr(node, "value", None), str)


def _is_mapping(node: _YamlNode) -> bool:
    val = getattr(node, "value", None)
    return isinstance(val, list) and (not val or isinstance(val[0], tuple))


def _is_sequence(node: _YamlNode) -> bool:
    val = getattr(node, "value", None)
    return isinstance(val, list) and (not val or not isinstance(val[0], tuple))


def _scalar_value(node: _YamlNode) -> str:
    val = getattr(node, "value", "")
    return val if isinstance(val, str) else ""


def _mapping_pairs(node: _YamlNode) -> tuple[_MappingPair, ...]:
    raw_val: object = getattr(node, "value", None)
    if not isinstance(raw_val, list):
        return ()
    items = cast(list[object], raw_val)
    pairs: list[_MappingPair] = []
    for item in items:
        if isinstance(item, tuple):
            entry = cast(tuple[object, ...], item)
            if len(entry) == 2 and isinstance(entry[0], _YamlNode) and isinstance(entry[1], _YamlNode):
                pairs.append(_MappingPair(entry[0], entry[1]))
    return tuple(pairs)


def _sequence_items(node: _YamlNode) -> tuple[_YamlNode, ...]:
    raw_val: object = getattr(node, "value", None)
    if not isinstance(raw_val, list):
        return ()
    items = cast(list[object], raw_val)
    return tuple(item for item in items if isinstance(item, _YamlNode))


def _compose_yaml_root(text: str) -> _ComposeOutcome:
    try:
        import yaml  # pyright: ignore[reportMissingTypeStubs]
    except ImportError:
        return _ComposeOutcome(None, "PyYAML is not installed")
    loader: object = getattr(yaml, "CSafeLoader", yaml.SafeLoader)
    compose_fn = cast(Callable[..., object], getattr(yaml, "compose"))
    try:
        raw_root = compose_fn(text, Loader=loader)
    except (yaml.YAMLError, ValueError) as exc:
        return _ComposeOutcome(None, f"PyYAML compose error: {exc}")
    if not isinstance(raw_root, _YamlNode):
        return _ComposeOutcome(None, None)
    return _ComposeOutcome(raw_root, None)


# --- Comment ledger & `# ci-plan:` resolution ---------------------------------


def _advance_single_quote(raw_line: str, idx: int) -> int:
    n = len(raw_line)
    idx += 1
    while idx < n:
        if raw_line[idx] == "'":
            if idx + 1 < n and raw_line[idx + 1] == "'":
                idx += 2
                continue
            return idx + 1
        idx += 1
    return n


def _advance_double_quote(raw_line: str, idx: int) -> int:
    n = len(raw_line)
    idx += 1
    while idx < n:
        ch = raw_line[idx]
        if ch == "\\" and idx + 1 < n:
            idx += 2
            continue
        if ch == '"':
            return idx + 1
        idx += 1
    return n


def extract_inline_comment(raw_line: str) -> str:
    idx = 0
    n = len(raw_line)
    while idx < n:
        ch = raw_line[idx]
        if ch == "'":
            idx = _advance_single_quote(raw_line, idx)
        elif ch == '"':
            idx = _advance_double_quote(raw_line, idx)
        elif ch == "#" and (idx == 0 or raw_line[idx - 1].isspace()):
            return raw_line[idx:]
        else:
            idx += 1
    return ""


def _build_comment_ledger(lines: tuple[str, ...]) -> tuple[CommentEntry, ...]:
    entries: list[CommentEntry] = []
    for idx, raw in enumerate(lines):
        comment = extract_inline_comment(raw)
        if comment:
            entries.append(CommentEntry(line=idx + 1, text=comment))
    return tuple(entries)


def _line_at(lines: tuple[str, ...], line_no: int) -> str:
    if 1 <= line_no <= len(lines):
        return lines[line_no - 1]
    return ""


def _span_of(node: _YamlNode, total_lines: int) -> SourceSpan:
    start_line = max(1, node.start_mark.line + 1)
    start_col = max(1, node.start_mark.column + 1)
    end_line = max(start_line, min(total_lines, node.end_mark.line + 1)) if total_lines else start_line
    return SourceSpan(line=start_line, col=start_col, end_line=end_line)


def _node_end_line_inclusive(node: _YamlNode, lines: tuple[str, ...]) -> int:
    total_lines = len(lines)
    if not total_lines:
        return 1
    start_line = max(1, node.start_mark.line + 1)
    end_idx = node.end_mark.line
    if node.end_mark.column == 0 and end_idx > node.start_mark.line:
        end_idx -= 1
    end_line = max(start_line, min(total_lines, end_idx + 1))
    # PyYAML's mapping end_mark extends past trailing blank/comment lines
    # that belong to the following sibling (such as `# ci-plan:` above the next job).
    while end_line > start_line:
        stripped = _line_at(lines, end_line).strip()
        if not stripped or stripped.startswith("#"):
            end_line -= 1
        else:
            break
    return end_line


def _resolve_plan_binding(
    job_id: str,
    header_line: int,
    end_line: int,
    lines: tuple[str, ...],
    comments_by_line: dict[int, str],
) -> PlanBinding | None:
    header_comment = comments_by_line.get(header_line, "")
    match = _CI_PLAN_RE.search(header_comment)
    if match is not None:
        return PlanBinding(job_id, match.group("script"), match.group("cls"), _DEFAULT_PLAN_KEY, header_line)

    cursor = header_line - 1
    while cursor >= 1 and _line_at(lines, cursor).lstrip().startswith("#"):
        match = _CI_PLAN_RE.search(comments_by_line.get(cursor, ""))
        if match is not None:
            return PlanBinding(job_id, match.group("script"), match.group("cls"), _DEFAULT_PLAN_KEY, cursor)
        cursor -= 1

    for line_no in range(header_line + 1, end_line + 1):
        comment = comments_by_line.get(line_no, "")
        match = _CI_PLAN_RE.search(comment)
        if match is not None:
            key_match = _KEY_PREFIX_RE.match(_line_at(lines, line_no))
            out_key = key_match.group("k") if key_match else _DEFAULT_PLAN_KEY
            return PlanBinding(job_id, match.group("script"), match.group("cls"), out_key, line_no)
    return None


# --- Layer 1 YAML Node -> Frozen AST Builders ---------------------------------


def _parse_job_key(raw: str) -> _JobKey | None:
    try:
        return _JobKey(raw)
    except ValueError:
        return None


def _parse_step_key(raw: str) -> _StepKey | None:
    try:
        return _StepKey(raw)
    except ValueError:
        return None


def _make_scalar(
    key: str,
    val_node: _YamlNode,
    key_node: _YamlNode | None,
    lines: tuple[str, ...],
    comments_by_line: dict[int, str],
    *,
    is_bare_expr: bool = False,
) -> ScalarField:
    total = len(lines)
    val_span = _span_of(val_node, total)
    end_line = _node_end_line_inclusive(val_node, lines)
    anchor_line = key_node.start_mark.line + 1 if key_node is not None else val_span.line
    span = SourceSpan(line=anchor_line, col=val_span.col, end_line=max(anchor_line, end_line))
    comment = comments_by_line.get(anchor_line, "") or comments_by_line.get(val_span.line, "")
    return ScalarField(
        key=key,
        value=_scalar_value(val_node),
        span=span,
        inline_comment=comment,
        raw_line=_line_at(lines, anchor_line),
        is_bare_expr=is_bare_expr,
    )


def _collect_mapping_scalars(
    node: _YamlNode,
    lines: tuple[str, ...],
    comments_by_line: dict[int, str],
) -> tuple[ScalarField, ...]:
    if not _is_mapping(node):
        return ()
    out: list[ScalarField] = []
    for pair in _mapping_pairs(node):
        if _is_scalar(pair.key) and _is_scalar(pair.value):
            out.append(_make_scalar(_scalar_value(pair.key), pair.value, pair.key, lines, comments_by_line))
    return tuple(out)


def _collect_nested_scalars(
    node: _YamlNode,
    lines: tuple[str, ...],
    comments_by_line: dict[int, str],
    prefix: str = "",
) -> tuple[ScalarField, ...]:
    out: list[ScalarField] = []
    if _is_scalar(node):
        out.append(_make_scalar(prefix, node, None, lines, comments_by_line))
    elif _is_mapping(node):
        for pair in _mapping_pairs(node):
            k_text = _scalar_value(pair.key) if _is_scalar(pair.key) else ""
            if _is_scalar(pair.value):
                out.append(_make_scalar(k_text, pair.value, pair.key, lines, comments_by_line))
            else:
                out.extend(_collect_nested_scalars(pair.value, lines, comments_by_line, k_text))
    elif _is_sequence(node):
        for item in _sequence_items(node):
            out.extend(_collect_nested_scalars(item, lines, comments_by_line, prefix))
    return tuple(out)


def _parse_needs(node: _YamlNode) -> tuple[str, ...]:
    if _is_scalar(node):
        val = _scalar_value(node).strip()
        return (val,) if val else ()
    if _is_sequence(node):
        return tuple(_scalar_value(item).strip() for item in _sequence_items(node) if _is_scalar(item))
    return ()


@dataclass
class _StepBuilder:
    step_id: str | None = None
    name: ScalarField | None = None
    uses: ScalarField | None = None
    if_field: ScalarField | None = None
    run_field: ScalarField | None = None
    env: tuple[ScalarField, ...] = ()
    with_inputs: tuple[ScalarField, ...] = ()


def _apply_step_pair(
    builder: _StepBuilder,
    pair: _MappingPair,
    lines: tuple[str, ...],
    comments_by_line: dict[int, str],
) -> None:
    if not _is_scalar(pair.key):
        return
    key = _parse_step_key(_scalar_value(pair.key))
    if key is _StepKey.ID and _is_scalar(pair.value):
        builder.step_id = _scalar_value(pair.value)
    elif key is _StepKey.NAME and _is_scalar(pair.value):
        builder.name = _make_scalar("name", pair.value, pair.key, lines, comments_by_line)
    elif key is _StepKey.USES and _is_scalar(pair.value):
        builder.uses = _make_scalar("uses", pair.value, pair.key, lines, comments_by_line)
    elif key is _StepKey.IF and _is_scalar(pair.value):
        builder.if_field = _make_scalar("if", pair.value, pair.key, lines, comments_by_line, is_bare_expr=True)
    elif key is _StepKey.RUN and _is_scalar(pair.value):
        builder.run_field = _make_scalar("run", pair.value, pair.key, lines, comments_by_line)
    elif key is _StepKey.ENV:
        builder.env = _collect_mapping_scalars(pair.value, lines, comments_by_line)
    elif key is _StepKey.WITH:
        builder.with_inputs = _collect_mapping_scalars(pair.value, lines, comments_by_line)


def _parse_step(
    index: int,
    step_node: _YamlNode,
    lines: tuple[str, ...],
    comments_by_line: dict[int, str],
) -> StepAst | None:
    if not _is_mapping(step_node):
        return None
    start_line = max(1, step_node.start_mark.line + 1)
    end_line = _node_end_line_inclusive(step_node, lines)
    builder = _StepBuilder()
    for pair in _mapping_pairs(step_node):
        _apply_step_pair(builder, pair, lines, comments_by_line)
    return StepAst(
        index=index,
        step_id=builder.step_id,
        name=builder.name,
        uses=builder.uses,
        if_field=builder.if_field,
        run_field=builder.run_field,
        env=builder.env,
        with_inputs=builder.with_inputs,
        span=SourceSpan(start_line, max(1, step_node.start_mark.column + 1), end_line),
        raw_header_line=_line_at(lines, start_line),
    )


def _parse_steps(
    node: _YamlNode,
    lines: tuple[str, ...],
    comments_by_line: dict[int, str],
) -> tuple[StepAst, ...]:
    if not _is_sequence(node):
        return ()
    out: list[StepAst] = []
    for idx, item in enumerate(_sequence_items(node)):
        parsed = _parse_step(idx, item, lines, comments_by_line)
        if parsed is not None:
            out.append(parsed)
    return tuple(out)


@dataclass
class _JobBuilder:
    needs: tuple[str, ...] = ()
    uses: ScalarField | None = None
    if_field: ScalarField | None = None
    runs_on: ScalarField | None = None
    timeout_minutes: ScalarField | None = None
    outputs: tuple[ScalarField, ...] = ()
    env: tuple[ScalarField, ...] = ()
    with_inputs: tuple[ScalarField, ...] = ()
    strategy_scalars: tuple[ScalarField, ...] = ()
    steps: tuple[StepAst, ...] = ()


def _apply_job_scalar_key(
    builder: _JobBuilder,
    key: _JobKey,
    pair: _MappingPair,
    lines: tuple[str, ...],
    comments_by_line: dict[int, str],
) -> None:
    if not _is_scalar(pair.value):
        return
    if key is _JobKey.USES:
        builder.uses = _make_scalar("uses", pair.value, pair.key, lines, comments_by_line)
    elif key is _JobKey.IF:
        builder.if_field = _make_scalar("if", pair.value, pair.key, lines, comments_by_line, is_bare_expr=True)
    elif key is _JobKey.RUNS_ON:
        builder.runs_on = _make_scalar("runs-on", pair.value, pair.key, lines, comments_by_line)
    elif key is _JobKey.TIMEOUT_MINUTES:
        builder.timeout_minutes = _make_scalar("timeout-minutes", pair.value, pair.key, lines, comments_by_line)


def _apply_job_pair(
    builder: _JobBuilder,
    pair: _MappingPair,
    lines: tuple[str, ...],
    comments_by_line: dict[int, str],
) -> None:
    if not _is_scalar(pair.key):
        return
    key = _parse_job_key(_scalar_value(pair.key))
    if key is None:
        return
    if key is _JobKey.NEEDS:
        builder.needs = _parse_needs(pair.value)
    elif key is _JobKey.OUTPUTS:
        builder.outputs = _collect_mapping_scalars(pair.value, lines, comments_by_line)
    elif key is _JobKey.ENV:
        builder.env = _collect_mapping_scalars(pair.value, lines, comments_by_line)
    elif key is _JobKey.WITH:
        builder.with_inputs = _collect_mapping_scalars(pair.value, lines, comments_by_line)
    elif key is _JobKey.STRATEGY:
        builder.strategy_scalars = _collect_nested_scalars(pair.value, lines, comments_by_line, "strategy")
    elif key is _JobKey.STEPS:
        builder.steps = _parse_steps(pair.value, lines, comments_by_line)
    else:
        _apply_job_scalar_key(builder, key, pair, lines, comments_by_line)


def _parse_job(
    job_id: str,
    key_node: _YamlNode,
    val_node: _YamlNode,
    lines: tuple[str, ...],
    comments_by_line: dict[int, str],
    max_end_line: int | None = None,
) -> JobAst:
    header_line = max(1, key_node.start_mark.line + 1)
    header_col = max(1, key_node.start_mark.column + 1)
    end_line = _node_end_line_inclusive(val_node, lines)
    if max_end_line is not None and end_line > max_end_line:
        end_line = max(header_line, max_end_line)
    while end_line > header_line:
        stripped = _line_at(lines, end_line).strip()
        if not stripped or stripped.startswith("#"):
            end_line -= 1
        else:
            break
    builder = _JobBuilder()
    for pair in _mapping_pairs(val_node):
        _apply_job_pair(builder, pair, lines, comments_by_line)
    binding = _resolve_plan_binding(job_id, header_line, end_line, lines, comments_by_line)
    return JobAst(
        job_id=job_id,
        span=SourceSpan(header_line, header_col, max(header_line, end_line)),
        raw_header_line=_line_at(lines, header_line),
        needs=builder.needs,
        uses=builder.uses,
        if_field=builder.if_field,
        runs_on=builder.runs_on,
        timeout_minutes=builder.timeout_minutes,
        outputs=builder.outputs,
        env=builder.env,
        with_inputs=builder.with_inputs,
        strategy_scalars=builder.strategy_scalars,
        steps=builder.steps,
        plan_binding=binding,
    )


_RUNS_KEY = "runs"


def composite_steps(text: str) -> tuple[StepAst, ...]:
    """Preserve the source site of each composite action step."""
    root = _compose_yaml_root(text).root
    if root is None or not _is_mapping(root):
        return ()
    lines = tuple(text.splitlines())
    comments = {entry.line: entry.text for entry in _build_comment_ledger(lines)}
    for pair in _mapping_pairs(root):
        if not _is_scalar(pair.key) or _scalar_value(pair.key) != _RUNS_KEY or not _is_mapping(pair.value):
            continue
        for field in _mapping_pairs(pair.value):
            if _is_scalar(field.key) and _scalar_value(field.key) in _STEPS_ROOTS:
                return _parse_steps(field.value, lines, comments)
    return ()


@per_run
def parse_workflow_ast(path: str, text: str) -> WorkflowParseResult:
    """Compose a workflow YAML file into a line-preserving `WorkflowAst`."""

    composed = _compose_yaml_root(text)
    if composed.error is not None:
        return WorkflowParseResult(None, composed.error)
    lines = tuple(text.splitlines())
    comments = _build_comment_ledger(lines)
    comments_by_line = {entry.line: entry.text for entry in comments}
    if composed.root is None or not _is_mapping(composed.root):
        return WorkflowParseResult(WorkflowAst(path, (), lines, comments), None)

    jobs: list[JobAst] = []
    for pair in _mapping_pairs(composed.root):
        if not _is_scalar(pair.key) or _scalar_value(pair.key) not in _JOBS_KEY_SET:
            continue
        if not _is_mapping(pair.value):
            continue
        job_pairs = tuple(jp for jp in _mapping_pairs(pair.value) if _is_scalar(jp.key) and _is_mapping(jp.value))
        for idx, job_pair in enumerate(job_pairs):
            next_limit = job_pairs[idx + 1].key.start_mark.line if idx + 1 < len(job_pairs) else None
            jobs.append(
                _parse_job(
                    _scalar_value(job_pair.key),
                    job_pair.key,
                    job_pair.value,
                    lines,
                    comments_by_line,
                    max_end_line=next_limit,
                )
            )
    return WorkflowParseResult(WorkflowAst(path, tuple(jobs), lines, comments), None)


# --- Layer 2: Template Extractor & Recursive-Descent Expression Parser --------


@dataclass(frozen=True)
class _ExprTok:
    kind: _TokKind
    text: str


@dataclass(frozen=True)
class _RawTemplate:
    body: str
    occurrence: int


def _scan_template_end(text: str, start: int) -> int | None:
    idx = start
    n = len(text)
    in_str = False
    while idx < n:
        ch = text[idx]
        if in_str:
            if ch == "'":
                if idx + 1 < n and text[idx + 1] == "'":
                    idx += 2
                    continue
                in_str = False
            idx += 1
            continue
        if ch == "'":
            in_str = True
            idx += 1
        elif ch == "}" and idx + 1 < n and text[idx + 1] == "}":
            return idx
        else:
            idx += 1
    return None


def _scan_raw_templates(text: str) -> tuple[_RawTemplate, ...]:
    found: list[_RawTemplate] = []
    idx = 0
    n = len(text)
    occ = 0
    while idx < n:
        pos = text.find("${{", idx)
        if pos < 0:
            break
        end = _scan_template_end(text, pos + 3)
        if end is None:
            break
        found.append(_RawTemplate(text[pos + 3 : end].strip(), occ))
        occ += 1
        idx = end + 2
    return tuple(found)


def _locate_template_line(lines: tuple[str, ...], span: SourceSpan, occurrence: int) -> int:
    if span.end_line <= span.line:
        return span.line
    seen = 0
    for line_no in range(span.line, span.end_line + 1):
        raw = _line_at(lines, line_no)
        pos = 0
        while True:
            hit = raw.find("${{", pos)
            if hit < 0:
                break
            if seen == occurrence:
                return line_no
            seen += 1
            pos = hit + 3
    return span.line


def _parse_two_char_tok(pair: str) -> _TokKind | None:
    try:
        return _TokKind(pair)
    except ValueError:
        return None


def _parse_one_char_tok(ch: str) -> _TokKind | None:
    try:
        return _TokKind(ch)
    except ValueError:
        return None


@dataclass(frozen=True)
class _QuotedScan:
    text: str | None
    next_idx: int


@dataclass(frozen=True)
class _LexStep:
    token: _ExprTok | None
    next_idx: int
    after_dot: bool
    error: str | None = None


@dataclass(frozen=True)
class _LexOutcome:
    tokens: tuple[_ExprTok, ...] | None
    error: str | None = None


def _scan_quoted_string(text: str, start: int) -> _QuotedScan:
    chars: list[str] = []
    idx = start + 1
    n = len(text)
    while idx < n:
        ch = text[idx]
        if ch == "'":
            if idx + 1 < n and text[idx + 1] == "'":
                chars.append("'")
                idx += 2
                continue
            return _QuotedScan("".join(chars), idx + 1)
        chars.append(ch)
        idx += 1
    return _QuotedScan(None, idx)


def _lex_after_dot(body: str, idx: int) -> _LexStep | None:
    if body[idx] == "*":
        return _LexStep(_ExprTok(_TokKind.STAR, "*"), idx + 1, False)
    prop_m = _PROP_RE.match(body, idx)
    if prop_m is not None:
        return _LexStep(_ExprTok(_TokKind.IDENT, prop_m.group(0)), prop_m.end(), False)
    return None


def _lex_one_token(body: str, idx: int, after_dot: bool) -> _LexStep:
    ch = body[idx]
    if ch == "'":
        quoted = _scan_quoted_string(body, idx)
        if quoted.text is None:
            return _LexStep(None, quoted.next_idx, False, "unterminated single-quoted string")
        return _LexStep(_ExprTok(_TokKind.STR, quoted.text), quoted.next_idx, False)
    if after_dot:
        dot_step = _lex_after_dot(body, idx)
        if dot_step is not None:
            return dot_step
    two_kind = _parse_two_char_tok(body[idx : idx + 2]) if idx + 1 < len(body) else None
    if two_kind is not None:
        return _LexStep(_ExprTok(two_kind, body[idx : idx + 2]), idx + 2, False)
    one_kind = _parse_one_char_tok(ch)
    if one_kind is not None:
        return _LexStep(_ExprTok(one_kind, ch), idx + 1, one_kind is _TokKind.DOT)
    num_m = _NUMBER_RE.match(body, idx)
    if num_m is not None:
        return _LexStep(_ExprTok(_TokKind.NUMBER, num_m.group(0)), num_m.end(), False)
    ident_m = _IDENT_RE.match(body, idx)
    if ident_m is not None:
        return _LexStep(_ExprTok(_TokKind.IDENT, ident_m.group(0)), ident_m.end(), False)
    return _LexStep(None, idx + 1, False, f"unexpected character {ch!r} at offset {idx}")


def _tokenize_expr(body: str) -> _LexOutcome:
    tokens: list[_ExprTok] = []
    idx = 0
    n = len(body)
    after_dot = False
    while idx < n:
        if body[idx].isspace():
            idx += 1
            continue
        step = _lex_one_token(body, idx, after_dot)
        if step.error is not None or step.token is None:
            return _LexOutcome(None, step.error or "lexer failed")
        tokens.append(step.token)
        idx = step.next_idx
        after_dot = step.after_dot
    tokens.append(_ExprTok(_TokKind.EOF, ""))
    return _LexOutcome(tuple(tokens), None)


def _tok_to_binary_op(kind: _TokKind) -> BinaryOp:
    if kind is _TokKind.OR:
        return BinaryOp.OR
    if kind is _TokKind.AND:
        return BinaryOp.AND
    if kind is _TokKind.EQ:
        return BinaryOp.EQ
    if kind is _TokKind.NE:
        return BinaryOp.NE
    if kind is _TokKind.LT:
        return BinaryOp.LT
    if kind is _TokKind.LE:
        return BinaryOp.LE
    if kind is _TokKind.GT:
        return BinaryOp.GT
    return BinaryOp.GE


def _tok_to_unary_op(kind: _TokKind) -> UnaryOp:
    if kind is _TokKind.NOT:
        return UnaryOp.NOT
    if kind is _TokKind.MINUS:
        return UnaryOp.NEG
    return UnaryOp.POS


class _ExprParseError(Exception):
    pass


class _ExprParser:
    def __init__(self, tokens: tuple[_ExprTok, ...]) -> None:
        self._tokens = tokens
        self._pos = 0

    def _peek(self) -> _ExprTok:
        return self._tokens[self._pos]

    def _advance(self) -> _ExprTok:
        tok = self._tokens[self._pos]
        if tok.kind is not _TokKind.EOF:
            self._pos += 1
        return tok

    def _expect(self, kind: _TokKind) -> _ExprTok:
        tok = self._peek()
        if tok.kind is not kind:
            raise _ExprParseError(f"expected {kind} but got {tok.text!r}")
        return self._advance()

    def parse(self) -> ExprNode:
        node = self._parse_or()
        if self._peek().kind is not _TokKind.EOF:
            raise _ExprParseError(f"unexpected trailing token {self._peek().text!r}")
        return node

    def _parse_or(self) -> ExprNode:
        left = self._parse_and()
        while self._peek().kind is _TokKind.OR:
            self._advance()
            left = BinaryOpNode(BinaryOp.OR, left, self._parse_and())
        return left

    def _parse_and(self) -> ExprNode:
        left = self._parse_eq()
        while self._peek().kind is _TokKind.AND:
            self._advance()
            left = BinaryOpNode(BinaryOp.AND, left, self._parse_eq())
        return left

    def _parse_eq(self) -> ExprNode:
        left = self._parse_cmp()
        while self._peek().kind in _EQ_TOK_KINDS:
            op = _tok_to_binary_op(self._advance().kind)
            left = BinaryOpNode(op, left, self._parse_cmp())
        return left

    def _parse_cmp(self) -> ExprNode:
        left = self._parse_unary()
        while self._peek().kind in _CMP_TOK_KINDS:
            op = _tok_to_binary_op(self._advance().kind)
            left = BinaryOpNode(op, left, self._parse_unary())
        return left

    def _parse_unary(self) -> ExprNode:
        if self._peek().kind in _UNARY_TOK_KINDS:
            op = _tok_to_unary_op(self._advance().kind)
            return UnaryOpNode(op, self._parse_unary())
        return self._parse_postfix()

    def _parse_call_args(self) -> tuple[ExprNode, ...]:
        self._expect(_TokKind.LPAREN)
        args: list[ExprNode] = []
        if self._peek().kind is not _TokKind.RPAREN:
            args.append(self._parse_or())
            while self._peek().kind is _TokKind.COMMA:
                self._advance()
                args.append(self._parse_or())
        self._expect(_TokKind.RPAREN)
        return tuple(args)

    def _parse_postfix(self) -> ExprNode:
        node = self._parse_primary()
        while True:
            nxt = self._peek().kind
            if nxt is _TokKind.DOT:
                self._advance()
                prop_tok = self._peek()
                if prop_tok.kind in {_TokKind.IDENT, _TokKind.STAR}:
                    self._advance()
                    node = PropAccessNode(node, prop_tok.text)
                else:
                    raise _ExprParseError(f"expected property name after '.', got {prop_tok.text!r}")
            elif nxt is _TokKind.LBRACKET:
                self._advance()
                idx_expr = self._parse_or()
                self._expect(_TokKind.RBRACKET)
                node = IndexAccessNode(node, idx_expr)
            elif nxt is _TokKind.LPAREN and isinstance(node, IdentNode):
                node = CallNode(node.name, self._parse_call_args())
            else:
                break
        return node

    def _parse_primary(self) -> ExprNode:
        tok = self._peek()
        if tok.kind is _TokKind.STR:
            self._advance()
            return LiteralNode(LiteralKind.STR, tok.text)
        if tok.kind is _TokKind.NUMBER:
            self._advance()
            return LiteralNode(LiteralKind.NUMBER, tok.text)
        if tok.kind is _TokKind.IDENT:
            self._advance()
            low = tok.text.lower()
            if low in _TRUE_WORDS:
                return LiteralNode(LiteralKind.BOOL, True)
            if low in _FALSE_WORDS:
                return LiteralNode(LiteralKind.BOOL, False)
            if low in _NULL_WORDS:
                return LiteralNode(LiteralKind.NULL, None)
            return IdentNode(tok.text)
        if tok.kind is _TokKind.LPAREN:
            self._advance()
            inner = self._parse_or()
            self._expect(_TokKind.RPAREN)
            return inner
        raise _ExprParseError(f"unexpected token {tok.text!r}")


def parse_expression(body: str) -> ExprParseResult:
    """Parse one GitHub Actions expression body (without `${{ }}`) into an `ExprNode`."""

    trimmed = body.strip()
    if not trimmed:
        return ExprParseResult(None, "empty expression")
    lexed = _tokenize_expr(trimmed)
    if lexed.error is not None or lexed.tokens is None:
        return ExprParseResult(None, lexed.error or "lexer failed")
    try:
        node = _ExprParser(lexed.tokens).parse()
    except _ExprParseError as exc:
        return ExprParseResult(None, str(exc))
    return ExprParseResult(node, None)


def extract_template_exprs(scalar: ScalarField, lines: tuple[str, ...]) -> tuple[ExtractedExpr, ...]:
    """Extract and parse every `${{ ... }}` template (or bare `if:`) in `scalar`."""

    templates = _scan_raw_templates(scalar.value)
    if templates:
        out: list[ExtractedExpr] = []
        for tpl in templates:
            line_no = _locate_template_line(lines, scalar.span, tpl.occurrence)
            parsed = parse_expression(tpl.body)
            out.append(ExtractedExpr(tpl.body, line_no, _line_at(lines, line_no), parsed.node, parsed.error))
        return tuple(out)
    if scalar.is_bare_expr and scalar.value.strip():
        body = scalar.value.strip()
        parsed = parse_expression(body)
        return (ExtractedExpr(body, scalar.span.line, scalar.raw_line, parsed.node, parsed.error),)
    return ()


# --- Layer 3: AST Walkers & Structural Queries --------------------------------


@dataclass(frozen=True)
class _JobScalarSlot:
    slot: ConsumerSlot
    scalar: ScalarField
    step: StepAst | None


def _iter_step_scalars(step: StepAst) -> Iterator[_JobScalarSlot]:
    if step.if_field is not None:
        yield _JobScalarSlot(ConsumerSlot.STEP_IF, step.if_field, step)
    for field in step.env:
        yield _JobScalarSlot(ConsumerSlot.STEP_ENV, field, step)
    for field in step.with_inputs:
        yield _JobScalarSlot(ConsumerSlot.STEP_WITH, field, step)
    if step.run_field is not None:
        yield _JobScalarSlot(ConsumerSlot.STEP_RUN, step.run_field, step)


def _iter_job_header_scalars(job: JobAst) -> Iterator[_JobScalarSlot]:
    if job.if_field is not None:
        yield _JobScalarSlot(ConsumerSlot.JOB_IF, job.if_field, None)
    if job.runs_on is not None:
        yield _JobScalarSlot(ConsumerSlot.JOB_RUNS_ON, job.runs_on, None)
    if job.timeout_minutes is not None:
        yield _JobScalarSlot(ConsumerSlot.JOB_TIMEOUT_MINUTES, job.timeout_minutes, None)
    for field in job.outputs:
        yield _JobScalarSlot(ConsumerSlot.JOB_OUTPUTS, field, None)
    for field in job.env:
        yield _JobScalarSlot(ConsumerSlot.JOB_ENV, field, None)
    for field in job.with_inputs:
        yield _JobScalarSlot(ConsumerSlot.JOB_WITH, field, None)
    for field in job.strategy_scalars:
        yield _JobScalarSlot(ConsumerSlot.JOB_STRATEGY, field, None)


def _iter_job_scalars(job: JobAst) -> Iterator[_JobScalarSlot]:
    yield from _iter_job_header_scalars(job)
    for step in job.steps:
        yield from _iter_step_scalars(step)


def walk_workflow(
    workflow: WorkflowAst,
    *,
    slots: frozenset[ConsumerSlot] | None = None,
    job_ids: frozenset[str] | None = None,
) -> Iterator[WalkedExpr]:
    """Crawl `workflow` across the selected jobs and `ConsumerSlot` positions,
    yielding every extracted & parsed expression with its exact source location."""

    for job in workflow.jobs:
        if job_ids is not None and job.job_id not in job_ids:
            continue
        for entry in _iter_job_scalars(job):
            if slots is not None and entry.slot not in slots:
                continue
            for expr in extract_template_exprs(entry.scalar, workflow.lines):
                yield WalkedExpr(job=job, slot=entry.slot, scalar=entry.scalar, step=entry.step, expr=expr)


def walk_expr(node: ExprNode) -> Iterator[ExprNode]:
    """Pre-order traversal yielding `node` and every nested `ExprNode`."""

    yield node
    if isinstance(node, PropAccessNode):
        yield from walk_expr(node.obj)
    elif isinstance(node, IndexAccessNode):
        yield from walk_expr(node.obj)
        yield from walk_expr(node.index)
    elif isinstance(node, CallNode):
        for arg in node.args:
            yield from walk_expr(arg)
    elif isinstance(node, UnaryOpNode):
        yield from walk_expr(node.operand)
    elif isinstance(node, BinaryOpNode):
        yield from walk_expr(node.left)
        yield from walk_expr(node.right)


def prop_chain(node: ExprNode) -> tuple[str, ...] | None:
    """Return the static dotted/indexed identifier chain for `node`, or `None`.

    Handles both `a.b.c` (`PropAccessNode`) and `a['b'].c` (`IndexAccessNode`
    with a string `LiteralNode`). Returns `None` if the root is not an `IdentNode`.
    """

    segments: list[str] = []
    cur: ExprNode = node
    while True:
        if isinstance(cur, PropAccessNode):
            segments.append(cur.prop)
            cur = cur.obj
        elif isinstance(cur, IndexAccessNode):
            if (
                isinstance(cur.index, LiteralNode)
                and cur.index.kind is LiteralKind.STR
                and isinstance(cur.index.value, str)
            ):
                segments.append(cur.index.value)
                cur = cur.obj
            else:
                return None
        elif isinstance(cur, IdentNode):
            segments.append(cur.name)
            segments.reverse()
            return tuple(segments)
        else:
            return None


def _collect_maximal_chains(node: ExprNode, out: list[tuple[str, ...]]) -> None:
    if isinstance(node, (PropAccessNode, IndexAccessNode)):
        chain = prop_chain(node)
        if chain is not None:
            out.append(chain)
            return
        if isinstance(node, PropAccessNode):
            _collect_maximal_chains(node.obj, out)
        else:
            _collect_maximal_chains(node.obj, out)
            _collect_maximal_chains(node.index, out)
        return
    if isinstance(node, CallNode):
        for arg in node.args:
            _collect_maximal_chains(arg, out)
    elif isinstance(node, UnaryOpNode):
        _collect_maximal_chains(node.operand, out)
    elif isinstance(node, BinaryOpNode):
        _collect_maximal_chains(node.left, out)
        _collect_maximal_chains(node.right, out)


def maximal_prop_chains(node: ExprNode) -> tuple[tuple[str, ...], ...]:
    """Collect every maximal static property chain under `node` without repeating prefixes."""

    out: list[tuple[str, ...]] = []
    _collect_maximal_chains(node, out)
    return tuple(out)


def expr_calls_status_override(root: ExprNode) -> bool:
    """True iff `root` calls `always()`, `failure()`, or `cancelled()`."""

    return any(isinstance(sub, CallNode) and sub.name.lower() in _STATUS_OVERRIDE_CALLS for sub in walk_expr(root))


def _split_top_and_clauses(node: ExprNode) -> tuple[ExprNode, ...]:
    if isinstance(node, BinaryOpNode) and node.op is BinaryOp.AND:
        return (*_split_top_and_clauses(node.left), *_split_top_and_clauses(node.right))
    return (node,)


def _is_need_result_success(clause: ExprNode, producer_id: str) -> bool:
    if not isinstance(clause, BinaryOpNode) or clause.op is not BinaryOp.EQ:
        return False
    return _side_is_need_success(clause.left, clause.right, producer_id) or _side_is_need_success(
        clause.right, clause.left, producer_id
    )


def _side_is_need_success(lhs: ExprNode, rhs: ExprNode, producer_id: str) -> bool:
    chain = prop_chain(lhs)
    if chain is None or len(chain) != 3:
        return False
    if chain[0].lower() not in _NEEDS_ROOTS or chain[1] != producer_id or chain[2].lower() not in _RESULT_SEGMENTS:
        return False
    return (
        isinstance(rhs, LiteralNode)
        and rhs.kind is LiteralKind.STR
        and isinstance(rhs.value, str)
        and rhs.value.lower() in _SUCCESS_LITERALS
    )


def expr_guarantees_need_success(root: ExprNode, producer_id: str) -> bool:
    """True iff `root` has no top-level `||` and requires `needs.<producer_id>.result == 'success'`."""

    if isinstance(root, BinaryOpNode) and root.op is BinaryOp.OR:
        return False
    return any(_is_need_result_success(clause, producer_id) for clause in _split_top_and_clauses(root))


@dataclass(frozen=True)
class _OutputRef:
    namespace: OutputNamespace
    producer_id: str
    output_key: str


def _extract_output_ref(node: ExprNode) -> _OutputRef | None:
    chain = prop_chain(node)
    if chain is None or len(chain) != 4:
        return None
    root_low = chain[0].lower()
    if chain[2].lower() not in _OUTPUTS_SEGMENTS:
        return None
    if root_low in _NEEDS_ROOTS:
        return _OutputRef(OutputNamespace.NEEDS, chain[1], chain[3])
    if root_low in _STEPS_ROOTS:
        return _OutputRef(OutputNamespace.STEPS, chain[1], chain[3])
    return None


@dataclass(frozen=True)
class _UnwrappedFromJson:
    call: CallNode
    fields: tuple[str, ...]


@dataclass(frozen=True)
class _FromJsonArgInfo:
    ref: _OutputRef
    has_fallback: bool


def _unwrap_fromjson_target(node: ExprNode) -> _UnwrappedFromJson | None:
    fields: list[str] = []
    cur: ExprNode = node
    while True:
        if isinstance(cur, PropAccessNode):
            fields.append(cur.prop)
            cur = cur.obj
        elif isinstance(cur, IndexAccessNode):
            if (
                isinstance(cur.index, LiteralNode)
                and cur.index.kind is LiteralKind.STR
                and isinstance(cur.index.value, str)
            ):
                fields.append(cur.index.value)
                cur = cur.obj
            else:
                return None
        elif isinstance(cur, CallNode) and cur.name.lower() in _FROMJSON_NAMES and len(cur.args) == 1:
            fields.reverse()
            return _UnwrappedFromJson(cur, tuple(fields))
        else:
            return None


def _fromjson_arg_ref(arg: ExprNode) -> _FromJsonArgInfo | None:
    direct = _extract_output_ref(arg)
    if direct is not None:
        return _FromJsonArgInfo(direct, False)
    if isinstance(arg, BinaryOpNode) and arg.op is BinaryOp.OR:
        for sub in walk_expr(arg.left):
            ref = _extract_output_ref(sub)
            if ref is not None:
                return _FromJsonArgInfo(ref, True)
    return None


def _literal_text(node: ExprNode) -> str | None:
    if not isinstance(node, LiteralNode):
        return None
    if node.kind is LiteralKind.STR and isinstance(node.value, str):
        return node.value
    if node.kind is LiteralKind.NUMBER and isinstance(node.value, str):
        return node.value
    if node.kind is LiteralKind.BOOL and isinstance(node.value, bool):
        return "true" if node.value else "false"
    return None


def _collect_fromjson_in_node(
    node: ExprNode,
    guarded_producers: frozenset[str],
    out: list[FromJsonAccess],
) -> None:
    if isinstance(node, BinaryOpNode) and node.op in _CMP_BINARY_OPS:
        if _try_record_fromjson_cmp(node.left, node.op, node.right, guarded_producers, out):
            return
        if _try_record_fromjson_cmp(node.right, node.op, node.left, guarded_producers, out):
            return

    unwrapped = _unwrap_fromjson_target(node)
    if unwrapped is not None:
        arg_info = _fromjson_arg_ref(unwrapped.call.args[0])
        if arg_info is not None:
            ref = arg_info.ref
            out.append(
                FromJsonAccess(
                    namespace=ref.namespace,
                    producer_id=ref.producer_id,
                    output_key=ref.output_key,
                    fields=unwrapped.fields,
                    has_fallback=arg_info.has_fallback,
                    cmp_op=None,
                    cmp_literal=None,
                    guarded_by_result_success=ref.producer_id in guarded_producers,
                )
            )
            return

    _recurse_fromjson(node, guarded_producers, out)


def _try_record_fromjson_cmp(
    target: ExprNode,
    op: BinaryOp,
    other: ExprNode,
    guarded_producers: frozenset[str],
    out: list[FromJsonAccess],
) -> bool:
    unwrapped = _unwrap_fromjson_target(target)
    if unwrapped is None:
        return False
    arg_info = _fromjson_arg_ref(unwrapped.call.args[0])
    if arg_info is None:
        return False
    ref = arg_info.ref
    out.append(
        FromJsonAccess(
            namespace=ref.namespace,
            producer_id=ref.producer_id,
            output_key=ref.output_key,
            fields=unwrapped.fields,
            has_fallback=arg_info.has_fallback,
            cmp_op=op,
            cmp_literal=_literal_text(other),
            guarded_by_result_success=ref.producer_id in guarded_producers,
        )
    )
    _collect_fromjson_in_node(other, guarded_producers, out)
    return True


def _recurse_fromjson(node: ExprNode, guarded_producers: frozenset[str], out: list[FromJsonAccess]) -> None:
    if isinstance(node, PropAccessNode):
        _collect_fromjson_in_node(node.obj, guarded_producers, out)
    elif isinstance(node, IndexAccessNode):
        _collect_fromjson_in_node(node.obj, guarded_producers, out)
        _collect_fromjson_in_node(node.index, guarded_producers, out)
    elif isinstance(node, CallNode):
        for arg in node.args:
            _collect_fromjson_in_node(arg, guarded_producers, out)
    elif isinstance(node, UnaryOpNode):
        _collect_fromjson_in_node(node.operand, guarded_producers, out)
    elif isinstance(node, BinaryOpNode):
        _collect_fromjson_in_node(node.left, guarded_producers, out)
        _collect_fromjson_in_node(node.right, guarded_producers, out)


def _extract_result_success_producer(clause: ExprNode) -> str | None:
    if not isinstance(clause, BinaryOpNode) or clause.op is not BinaryOp.EQ:
        return None
    for lhs, rhs in ((clause.left, clause.right), (clause.right, clause.left)):
        chain = prop_chain(lhs)
        if (
            chain is not None
            and len(chain) == 3
            and chain[0].lower() in _NEEDS_ROOTS
            and chain[2].lower() in _RESULT_SEGMENTS
            and isinstance(rhs, LiteralNode)
            and rhs.kind is LiteralKind.STR
            and isinstance(rhs.value, str)
            and rhs.value.lower() in _SUCCESS_LITERALS
        ):
            return chain[1]
    return None


def extract_fromjson_accesses(root: ExprNode) -> tuple[FromJsonAccess, ...]:
    """Extract every `fromJSON(needs/steps.<id>.outputs.<key> [|| fallback]).<fields>`
    access under `root`, tracking left-to-right `needs.<id>.result == 'success'` guards."""

    out: list[FromJsonAccess] = []
    if isinstance(root, BinaryOpNode) and root.op is BinaryOp.OR:
        _collect_fromjson_in_node(root, frozenset(), out)
        return tuple(out)
    guarded: set[str] = set()
    for clause in _split_top_and_clauses(root):
        _collect_fromjson_in_node(clause, frozenset(guarded), out)
        producer = _extract_result_success_producer(clause)
        if producer is not None:
            guarded.add(producer)
    return tuple(out)


@dataclass(frozen=True)
class RunDirectory:
    span: SourceSpan
    command: str
    directory: str


@dataclass(frozen=True)
class ExecutionFields:
    environment: tuple[ScalarField, ...]
    runs: tuple[RunDirectory, ...]


def _child(node: _YamlNode | None, key: str) -> _YamlNode | None:
    if node is not None and _is_mapping(node):
        for pair in _mapping_pairs(node):
            if _is_scalar(pair.key) and _scalar_value(pair.key) == key:
                return pair.value
    return None


def _workdir(node: _YamlNode | None, default: str) -> str:
    directory = _child(node, "working-directory")
    return _scalar_value(directory) if directory is not None and _is_scalar(directory) else default


def _default_dir(node: _YamlNode, default: str) -> str:
    return _workdir(_child(_child(node, "defaults"), "run"), default)


def _scope_env(node: _YamlNode, lines: tuple[str, ...]) -> tuple[ScalarField, ...]:
    env = _child(node, "env")
    return _collect_mapping_scalars(env, lines, {}) if env is not None else ()


@lru_cache(maxsize=64)
def execution_fields(text: str) -> ExecutionFields | None:
    """Decode only actual env scopes, commands and run directories, including composite steps."""
    root = _compose_yaml_root(text).root
    if root is None:
        return None
    lines = tuple(text.splitlines())
    env = list(_scope_env(root, lines))
    runs: list[RunDirectory] = []
    default = _default_dir(root, ".")
    jobs = _child(root, "jobs")
    scopes = [pair.value for pair in _mapping_pairs(jobs)] if jobs and _is_mapping(jobs) else []
    composite = _child(root, "runs")
    if composite is not None:
        scopes.append(composite)
    for scope in scopes:
        env.extend(_scope_env(scope, lines))
        container = _child(scope, "container")
        if container is not None and _is_mapping(container):
            env.extend(_scope_env(container, lines))
        steps = _child(scope, "steps")
        if steps is None or not _is_sequence(steps):
            continue
        directory = _default_dir(scope, default)
        for step in _sequence_items(steps):
            env.extend(_scope_env(step, lines))
            run = _child(step, "run")
            if run is not None and _is_scalar(run):
                runs.append(RunDirectory(_span_of(run, len(lines)), _scalar_value(run), _workdir(step, directory)))
    return ExecutionFields(tuple(env), tuple(runs))
