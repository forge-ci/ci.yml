# pyright: strict
"""GEN-043f (`typed-plan-contract`, forge-ci/soldr#5607): static contract verification
for typed JSON workflow plans and fail-safe Stage-2 consumers.

Pure static analysis (zero user-code execution) enforcing four rules:

1. (`violation`) Ban fail-open string-boolean comparisons
   `needs.<job>.outputs.<k> != 'false'` across `.github/workflows/*.yml`.
2. (`violation`) Ban unguarded `fromJSON(steps/needs.<id>.outputs.<k>)` in
   EVERY job `outputs:` block (GitHub Actions always evaluates `jobs.<id>.outputs`
   even after step failure or OOM-kill, crashing with `JsonReader` on `""`,
   `forge-ci/soldr#5798`), AND on bridged `always()` / `failure()` / `!cancelled()`
   jobs unless guarded by a preceding `needs.<job>.result == 'success' &&` (for
   `needs.*` outputs) or an inline `|| <fallback>` inside `fromJSON(...)`.
3. (`violation`) Verify missing `needs:` for `needs.<job>.outputs.*` consumers,
   and when a job declares `# ci-plan: <script.py>::<DataclassName>`, statically
   parse `<script.py>` via Python `ast` to verify:
   - `<DataclassName>` is a `@dataclass(frozen=True)`,
   - every `fromJSON(needs.<job>.outputs.<plan>).<field>` references an existing field,
   - context types match: bare `if:` predicate and `workflow_call` `type: boolean`
     input require `bool`; `timeout-minutes:` requires `int`; `== '<lit>'` /
     `!= '<lit>'` on an `Enum` field requires `'<lit>'` to be a valid member value.
4. (`needs_review`) Flag orphaned declared outputs (on `# ci-plan:` jobs or
   unused `outputs:` keys in multi-job workflows, ignoring `toJSON(needs)`
   consumers and diagnostic fields `reason`/`summary`) AND emit an actionable
   migration notice on workflows with `>= 3` flat `needs.<job>.outputs.<k> == 'true'`
   string-boolean gates.
"""

from __future__ import annotations

import ast
import json
import re
from dataclasses import dataclass
from enum import Enum
from pathlib import Path

from ci_lint.finding import Finding, Status
from ci_lint.gha_ast import (
    DOWNSTREAM_GATED_SLOTS,
    BinaryOp,
    BinaryOpNode,
    ConsumerSlot,
    ExprNode,
    FromJsonAccess,
    OutputNamespace,
    PlanBinding,
    StepAst,
    WalkedExpr,
    WorkflowAst,
    expr_calls_status_override,
    expr_guarantees_need_success,
    extract_fromjson_accesses,
    maximal_prop_chains,
    parse_expression,
    parse_workflow_ast,
    prop_chain,
    walk_expr,
    walk_workflow,
)
from ci_lint.run_cache import parse_module
from ci_lint.workflow_scan import as_dict, get_on_section, jobs_of
from ci_lint.yaml_io import LoadStatus, YamlValue, load_yaml_file

RULE = "GEN-043"
CLAUSE_F = "GEN-043f"
CLAUSE_G = "GEN-043g"
FLAT_MIGRATION_THRESHOLD = 3
_DIAGNOSTIC_OUTPUT_NAMES: frozenset[str] = frozenset({"reason", "summary"})

_ALLOW_RE = re.compile(rf"ci-lint:\s*allow\s+{RULE}\s+(?P<reason>.*)")
_ALLOW_G_RE = re.compile(rf"ci-lint:\s*allow\s+{RULE}g?\s+(?P<reason>.*)")
_GITHUB_ROOTS: frozenset[str] = frozenset({"github"})
_EVENT_SEGMENTS: frozenset[str] = frozenset({"event"})
_BANNED_SINGLE_EVENT_KEYS: frozenset[str] = frozenset({"pull_request", "merge_group", "push", "inputs", "workflow_run"})
_BANNED_DECISION_ATTRS: frozenset[str] = frozenset({"event_name", "ref", "ref_name"})
_DECISION_OPS: frozenset[BinaryOp] = frozenset({BinaryOp.EQ, BinaryOp.NE})
_CI_PLAN_RE = re.compile(r"#\s*ci-plan:\s*(?P<script>[^\s#:]+)::(?P<cls>[A-Za-z_][A-Za-z0-9_]*)")
_EXPR_BLOCK_RE = re.compile(r"\$\{\{(.*?)\}\}", re.DOTALL)
_NE_FALSE_RE = re.compile(
    r"\bneeds\.(?P<job>[A-Za-z0-9_-]+)\.outputs\.(?P<key>[A-Za-z0-9_-]+)\s*!=\s*'false'",
    re.IGNORECASE,
)
_EQ_TRUE_RE = re.compile(
    r"\bneeds\.(?P<job>[A-Za-z0-9_-]+)\.outputs\.(?P<key>[A-Za-z0-9_-]+)\s*==\s*'true'",
    re.IGNORECASE,
)
_NEEDS_OUT_RE = re.compile(r"\bneeds\.(?P<job>[A-Za-z0-9_-]+)\.outputs\.(?P<key>[A-Za-z0-9_-]+)\b")
_STEPS_OUT_RE = re.compile(r"\bsteps\.(?P<step>[A-Za-z0-9_-]+)\.outputs\.(?P<key>[A-Za-z0-9_-]+)\b")
_JOBS_OUT_RE = re.compile(r"\bjobs\.(?P<job>[A-Za-z0-9_-]+)\.outputs\.(?P<key>[A-Za-z0-9_-]+)\b")
_FROMJSON_CALL_RE = re.compile(
    r"(?P<neg>!\s*)?fromJSON\s*\(\s*(?P<inner>[^()]*?)\s*\)"
    r"(?:\.(?P<fields>[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*))?"
    r"(?:\s*(?P<op>==|!=|<=|>=|<|>)\s*(?P<lit>'(?:''|[^'])*'|[0-9]+|true|false))?",
    re.IGNORECASE,
)
_RESULT_SUCCESS_RE = re.compile(
    r"\bneeds\.(?P<job>[A-Za-z0-9_-]+)\.result\s*==\s*'success'",
    re.IGNORECASE,
)
_OVERRIDES_STATUS_RE = re.compile(r"\b(?:always|cancelled|failure)\s*\(\s*\)", re.IGNORECASE)
_SINGLE_QUOTED_RE = re.compile(r"'(?:''|[^'])*'")


class FieldKind(Enum):
    """Static Python type category extracted from a frozen `@dataclass` field."""

    BOOL = "bool"
    INT = "int"
    STR = "str"
    ENUM = "enum"
    SEQUENCE = "sequence"
    DATACLASS = "dataclass"
    UNKNOWN = "unknown"


class AccessContext(Enum):
    """Workflow position where a typed plan field is consumed."""

    IF_BARE = "if-bare"
    IF_CMP = "if-cmp"
    JOB_OUTPUT = "job-output"
    TIMEOUT_MINUTES = "timeout-minutes"
    WITH_INPUT = "with-input"
    RUNS_ON = "runs-on"
    OTHER = "other"


class FromJsonSourceKind(Enum):
    """Output namespace referenced inside `fromJSON(...)`."""

    NEEDS = "needs"
    STEPS = "steps"


@dataclass(frozen=True)
class PlanFieldSpec:
    """Static field metadata extracted from a Python frozen `@dataclass` via `ast`."""

    name: str
    kind: FieldKind
    enum_name: str | None = None
    enum_values: frozenset[str] = frozenset()
    nested_dataclass: str | None = None


@dataclass(frozen=True)
class PlanSchema:
    """Statically parsed `@dataclass(frozen=True)` plan contract."""

    script_path: str
    dataclass_name: str
    is_frozen: bool
    fields: tuple[PlanFieldSpec, ...]
    nested: tuple[PlanSchema, ...] = ()

    def field_by_name(self, name: str) -> PlanFieldSpec | None:
        for field in self.fields:
            if field.name == name:
                return field
        return None

    def nested_by_name(self, name: str) -> PlanSchema | None:
        for schema in self.nested:
            if schema.dataclass_name == name:
                return schema
        return None


@dataclass(frozen=True)
class SchemaParseOutcome:
    """Result of statically parsing `<script.py>::<DataclassName>`."""

    schema: PlanSchema | None
    error: str | None = None


@dataclass(frozen=True)
class PlanDirective:
    """Parsed `# ci-plan: <script.py>::<DataclassName>` directive on a workflow job."""

    job_id: str
    script_path: str
    dataclass_name: str
    output_key: str
    line: int


@dataclass(frozen=True)
class _EnumSpec:
    name: str
    values: frozenset[str]


@dataclass(frozen=True)
class _LineSpan:
    start: int
    end: int


@dataclass(frozen=True)
class _LineMatch:
    line: int | None
    raw: str


@dataclass(frozen=True)
class _DataclassState:
    is_dataclass: bool
    is_frozen: bool


@dataclass(frozen=True)
class _ExprSite:
    job_id: str
    context: AccessContext
    expr: str
    line: int | None
    raw_line: str
    with_input_name: str | None = None
    uses_workflow: str | None = None
    output_key_name: str | None = None
    expr_ast: ExprNode | None = None
    slot: ConsumerSlot | None = None
    step_header_raw: str = ""
    step_bridged: bool = False


@dataclass(frozen=True)
class _FromJsonMatch:
    source_kind: FromJsonSourceKind
    producer_job: str
    output_key: str
    fields: tuple[str, ...]
    has_fallback: bool
    cmp_op: str | None
    cmp_literal: str | None
    start: int
    ast_guarded: bool = False


@dataclass(frozen=True)
class _InputTypeSpec:
    name: str
    input_type: str


@dataclass(frozen=True)
class _ReusableInputs:
    specs: tuple[_InputTypeSpec, ...]

    def get(self, name: str) -> _InputTypeSpec | None:
        for spec in self.specs:
            if spec.name == name:
                return spec
        return None


@dataclass(frozen=True)
class _ConsumerCheckResult:
    findings: tuple[Finding, ...]
    consumed_fields: frozenset[str]


@dataclass(frozen=True)
class _WorkflowCallConsumed:
    output_pairs: frozenset[str]
    top_fields: frozenset[str]


def _allowed(raw: str) -> bool:
    return any(re.search(r"\w", m.group("reason")) for m in _ALLOW_RE.finditer(raw))


def _allowed_g(raw: str) -> bool:
    return any(re.search(r"\w", m.group("reason")) for m in _ALLOW_G_RE.finditer(raw))


def _slot_to_context(slot: ConsumerSlot) -> AccessContext:
    if slot is ConsumerSlot.JOB_IF:
        return AccessContext.IF_BARE
    if slot is ConsumerSlot.JOB_TIMEOUT_MINUTES:
        return AccessContext.TIMEOUT_MINUTES
    if slot is ConsumerSlot.JOB_RUNS_ON:
        return AccessContext.RUNS_ON
    if slot is ConsumerSlot.JOB_WITH:
        return AccessContext.WITH_INPUT
    if slot is ConsumerSlot.JOB_OUTPUTS:
        return AccessContext.JOB_OUTPUT
    return AccessContext.OTHER


def _step_is_bridged(step: StepAst | None) -> bool:
    if step is None or step.if_field is None:
        return False
    raw = step.if_field.value.strip()
    body = _strip_gha_wrapper(raw)
    parsed = parse_expression(body)
    return parsed.node is not None and expr_calls_status_override(parsed.node)


def _walked_to_site(walked: WalkedExpr) -> _ExprSite:
    ctx = _slot_to_context(walked.slot)
    uses_wf = walked.job.uses.value if walked.job.uses is not None else None
    with_name = walked.scalar.key if walked.slot is ConsumerSlot.JOB_WITH else None
    out_name = walked.scalar.key if walked.slot is ConsumerSlot.JOB_OUTPUTS else None
    step_hdr = walked.step.raw_header_line if walked.step is not None else ""
    return _ExprSite(
        job_id=walked.job.job_id,
        context=ctx,
        expr=walked.expr.raw,
        line=walked.expr.line,
        raw_line=walked.expr.raw_line,
        with_input_name=with_name,
        uses_workflow=uses_wf,
        output_key_name=out_name,
        expr_ast=walked.expr.ast,
        slot=walked.slot,
        step_header_raw=step_hdr,
        step_bridged=_step_is_bridged(walked.step),
    )


def _fromjson_from_ast(access: FromJsonAccess) -> _FromJsonMatch:
    src = FromJsonSourceKind.NEEDS if access.namespace is OutputNamespace.NEEDS else FromJsonSourceKind.STEPS
    return _FromJsonMatch(
        source_kind=src,
        producer_job=access.producer_id,
        output_key=access.output_key,
        fields=access.fields,
        has_fallback=access.has_fallback,
        cmp_op=str(access.cmp_op) if access.cmp_op is not None else None,
        cmp_literal=access.cmp_literal,
        start=0,
        ast_guarded=access.guarded_by_result_success,
    )


def _site_fromjson_matches(site: _ExprSite) -> tuple[_FromJsonMatch, ...]:
    if site.expr_ast is not None:
        return tuple(_fromjson_from_ast(item) for item in extract_fromjson_accesses(site.expr_ast))
    return _parse_fromjson_matches(site.expr)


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


def _job_line_span(lines: list[str], header_idx: int) -> _LineSpan:
    header_indent = _line_indent(lines[header_idx])
    end = len(lines)
    for idx in range(header_idx + 1, len(lines)):
        stripped = lines[idx].lstrip()
        if not stripped or stripped.startswith("#"):
            continue
        if _line_indent(lines[idx]) <= header_indent:
            end = idx
            break
    return _LineSpan(header_idx, end)


def _find_line_matching(lines: list[str], span: _LineSpan, needle: str) -> _LineMatch:
    for idx in range(span.start, span.end):
        if needle in lines[idx]:
            return _LineMatch(idx + 1, lines[idx])
    return _LineMatch(span.start + 1, lines[span.start] if span.start < len(lines) else "")


def _strip_gha_wrapper(expr: str) -> str:
    text = expr.strip()
    if text.startswith("${{") and text.endswith("}}"):
        return text[3:-2].strip()
    return text


def _extract_exprs(value: str, *, bare_if: bool = False) -> list[str]:
    found = [m.group(1).strip() for m in _EXPR_BLOCK_RE.finditer(value)]
    if found:
        return found
    return [_strip_gha_wrapper(value)] if bare_if and value.strip() else []


def _needs_set(job: dict[str, YamlValue]) -> frozenset[str]:
    needs = job.get("needs")
    if isinstance(needs, str):
        return frozenset({needs})
    if isinstance(needs, list):
        return frozenset(str(item) for item in needs if isinstance(item, str))
    return frozenset()


def _strip_quotes(expr: str) -> str:
    return _SINGLE_QUOTED_RE.sub("''", expr)


# --- Static Python AST schema parser (zero execution) -------------------------


def _ast_name(node: ast.expr) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return ""


def _is_enum_class(cls: ast.ClassDef) -> bool:
    return any(_ast_name(base) in {"Enum", "StrEnum", "IntEnum", "Flag", "IntFlag"} for base in cls.bases)


def _enum_member_values(cls: ast.ClassDef) -> frozenset[str]:
    values: set[str] = set()
    for item in cls.body:
        if not isinstance(item, ast.Assign) or len(item.targets) != 1:
            continue
        target = item.targets[0]
        if isinstance(target, ast.Name) and not target.id.startswith("_"):
            if isinstance(item.value, ast.Constant) and isinstance(item.value.value, (str, int, bool)):
                values.add(str(item.value.value))
    return frozenset(values)


def _extract_enums(tree: ast.Module) -> dict[str, _EnumSpec]:
    enums: dict[str, _EnumSpec] = {}
    for node in tree.body:
        if isinstance(node, ast.ClassDef) and _is_enum_class(node):
            enums[node.name] = _EnumSpec(node.name, _enum_member_values(node))
    return enums


def _dataclass_frozen_state(cls: ast.ClassDef) -> _DataclassState:
    for dec in cls.decorator_list:
        if isinstance(dec, ast.Call) and _ast_name(dec.func) == "dataclass":
            frozen = any(
                kw.arg == "frozen" and isinstance(kw.value, ast.Constant) and kw.value.value is True
                for kw in dec.keywords
            )
            return _DataclassState(True, frozen)
        if _ast_name(dec) == "dataclass":
            return _DataclassState(True, False)
    return _DataclassState(False, False)


def _unwrap_optional(node: ast.expr) -> ast.expr:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        try:
            return _unwrap_optional(ast.parse(node.value, mode="eval").body)
        except SyntaxError:
            return node
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
        sides = [s for s in (node.left, node.right) if not (isinstance(s, ast.Constant) and s.value is None)]
        if len(sides) == 1:
            return _unwrap_optional(sides[0])
    if isinstance(node, ast.Subscript) and _ast_name(node.value) == "Optional":
        return _unwrap_optional(node.slice)
    return node


def _classify_annotation(
    node: ast.expr,
    enums: dict[str, _EnumSpec],
    dataclass_names: frozenset[str],
) -> PlanFieldSpec:
    unwrapped = _unwrap_optional(node)
    if isinstance(unwrapped, ast.Subscript):
        base = _ast_name(unwrapped.value)
        if base in {"tuple", "Tuple", "list", "List", "Sequence", "frozenset", "set", "Set", "AbstractSet"}:
            return PlanFieldSpec(name="", kind=FieldKind.SEQUENCE)
        return PlanFieldSpec(name="", kind=FieldKind.UNKNOWN)
    name = _ast_name(unwrapped)
    scalar_map = {"bool": FieldKind.BOOL, "int": FieldKind.INT, "str": FieldKind.STR}
    if name in scalar_map:
        return PlanFieldSpec(name="", kind=scalar_map[name])
    if name in enums:
        spec = enums[name]
        return PlanFieldSpec(name="", kind=FieldKind.ENUM, enum_name=spec.name, enum_values=spec.values)
    if name in dataclass_names:
        return PlanFieldSpec(name="", kind=FieldKind.DATACLASS, nested_dataclass=name)
    return PlanFieldSpec(name="", kind=FieldKind.UNKNOWN)


def _extract_class_fields(
    cls: ast.ClassDef,
    by_name: dict[str, ast.ClassDef],
    enums: dict[str, _EnumSpec],
    dataclass_names: frozenset[str],
    visited: frozenset[str],
) -> tuple[PlanFieldSpec, ...]:
    if cls.name in visited:
        return ()
    next_visited = visited | {cls.name}
    merged: dict[str, PlanFieldSpec] = {}
    for base in cls.bases:
        base_cls = by_name.get(_ast_name(base))
        if base_cls is not None:
            for inherited in _extract_class_fields(base_cls, by_name, enums, dataclass_names, next_visited):
                merged[inherited.name] = inherited
    for stmt in cls.body:
        if not isinstance(stmt, ast.AnnAssign) or not isinstance(stmt.target, ast.Name):
            continue
        if stmt.target.id.startswith("_"):
            continue
        classified = _classify_annotation(stmt.annotation, enums, dataclass_names)
        merged[stmt.target.id] = PlanFieldSpec(
            name=stmt.target.id,
            kind=classified.kind,
            enum_name=classified.enum_name,
            enum_values=classified.enum_values,
            nested_dataclass=classified.nested_dataclass,
        )
    return tuple(merged.values())


def _safe_resolve_script(repo_root: Path, script_path: str) -> Path | None:
    candidate = (repo_root / script_path).resolve()
    root_resolved = repo_root.resolve()
    try:
        candidate.relative_to(root_resolved)
    except ValueError:
        return None
    return candidate


def parse_python_plan_schema(repo_root: Path, script_path: str, dataclass_name: str) -> SchemaParseOutcome:
    """Statically parse `<script.py>::<DataclassName>` using Python `ast` (zero execution)."""

    resolved = _safe_resolve_script(repo_root, script_path)
    if resolved is None:
        return SchemaParseOutcome(None, f"`# ci-plan:` path '{script_path}' escapes repository root")
    if not resolved.is_file():
        return SchemaParseOutcome(None, f"`# ci-plan:` script '{script_path}' does not exist")
    if resolved.suffix != ".py":
        return SchemaParseOutcome(None, None)
    try:
        tree = parse_module(resolved.read_text(encoding="utf-8"), filename=script_path)
    except (OSError, SyntaxError) as exc:
        return SchemaParseOutcome(None, f"`# ci-plan:` failed to parse '{script_path}': {exc}")

    enums = _extract_enums(tree)
    by_name: dict[str, ast.ClassDef] = {}
    frozen_flags: dict[str, bool] = {}
    for node in tree.body:
        if isinstance(node, ast.ClassDef):
            state = _dataclass_frozen_state(node)
            if state.is_dataclass:
                by_name[node.name] = node
                frozen_flags[node.name] = state.is_frozen

    target = by_name.get(dataclass_name)
    if target is None:
        return SchemaParseOutcome(None, f"`# ci-plan:` dataclass '{dataclass_name}' not found in '{script_path}'")

    dc_names = frozenset(by_name)
    nested_schemas = tuple(
        PlanSchema(
            script_path,
            name,
            frozen_flags[name],
            _extract_class_fields(cls_node, by_name, enums, dc_names, frozenset()),
        )
        for name, cls_node in sorted(by_name.items())
        if name != dataclass_name
    )
    fields = _extract_class_fields(target, by_name, enums, dc_names, frozenset())
    return SchemaParseOutcome(
        PlanSchema(
            script_path=script_path,
            dataclass_name=dataclass_name,
            is_frozen=frozen_flags[dataclass_name],
            fields=fields,
            nested=nested_schemas,
        ),
        None,
    )


# --- `# ci-plan:` directive extraction ----------------------------------------


def extract_plan_directives(lines: list[str], job_ids: tuple[str, ...]) -> tuple[PlanDirective, ...]:
    """Find every `# ci-plan: <script.py>::<DataclassName>` bound to a workflow job."""

    directives: list[PlanDirective] = []
    for job_id in job_ids:
        header_idx = _find_job_header(lines, job_id)
        if header_idx is None:
            continue
        found = _directive_for_job(lines, job_id, header_idx)
        if found is not None:
            directives.append(found)
    return tuple(directives)


def _directive_for_job(lines: list[str], job_id: str, header_idx: int) -> PlanDirective | None:
    match = _CI_PLAN_RE.search(lines[header_idx])
    if match is not None:
        return PlanDirective(job_id, match.group("script"), match.group("cls"), "plan", header_idx + 1)

    idx = header_idx - 1
    while idx >= 0 and lines[idx].lstrip().startswith("#"):
        match = _CI_PLAN_RE.search(lines[idx])
        if match is not None:
            return PlanDirective(job_id, match.group("script"), match.group("cls"), "plan", idx + 1)
        idx -= 1

    span = _job_line_span(lines, header_idx)
    for line_idx in range(header_idx + 1, span.end):
        match = _CI_PLAN_RE.search(lines[line_idx])
        if match is not None:
            key_match = re.match(r"^\s*(?P<k>[A-Za-z0-9_-]+)\s*:", lines[line_idx])
            out_key = key_match.group("k") if key_match else "plan"
            return PlanDirective(job_id, match.group("script"), match.group("cls"), out_key, line_idx + 1)
    return None


# --- Expression scanning helpers ----------------------------------------------


def _parse_fromjson_matches(expr: str) -> tuple[_FromJsonMatch, ...]:
    matches: list[_FromJsonMatch] = []
    for match in _FROMJSON_CALL_RE.finditer(expr):
        inner = match.group("inner").strip()
        needs_ref = _NEEDS_OUT_RE.search(inner)
        if needs_ref is not None:
            source_kind = FromJsonSourceKind.NEEDS
            producer = needs_ref.group("job")
            out_key = needs_ref.group("key")
        else:
            steps_ref = _STEPS_OUT_RE.search(inner)
            if steps_ref is None:
                continue
            source_kind = FromJsonSourceKind.STEPS
            producer = steps_ref.group("step")
            out_key = steps_ref.group("key")
        fields_raw = match.group("fields")
        fields = tuple(fields_raw.split(".")) if fields_raw else ()
        lit_raw = match.group("lit")
        lit: str | None = None
        if lit_raw is not None:
            lit = lit_raw[1:-1].replace("''", "'") if lit_raw.startswith("'") else lit_raw
        matches.append(
            _FromJsonMatch(
                source_kind=source_kind,
                producer_job=producer,
                output_key=out_key,
                fields=fields,
                has_fallback="||" in inner,
                cmp_op=match.group("op"),
                cmp_literal=lit,
                start=match.start(),
            )
        )
    return tuple(matches)


def _if_has_top_level_or(expr: str) -> bool:
    depth = 0
    cleaned = _strip_quotes(expr)
    idx = 0
    while idx < len(cleaned):
        ch = cleaned[idx]
        if ch == "(":
            depth += 1
        elif ch == ")" and depth > 0:
            depth -= 1
        elif depth == 0 and cleaned[idx : idx + 2] == "||":
            return True
        idx += 1
    return False


def _has_preceding_result_success(expr: str, producer_job: str, before_pos: int | None) -> bool:
    if _if_has_top_level_or(expr):
        return False
    prefix = expr if before_pos is None else expr[:before_pos]
    return any(m.group("job") == producer_job for m in _RESULT_SUCCESS_RE.finditer(prefix))


def _append_scalar_site(
    sites: list[_ExprSite],
    lines: list[str],
    span: _LineSpan,
    job_id: str,
    context: AccessContext,
    key_name: str,
    value: YamlValue,
    *,
    bare_if: bool = False,
) -> None:
    if not isinstance(value, str):
        return
    loc = _find_line_matching(lines, span, f"{key_name}:")
    for expr in _extract_exprs(value, bare_if=bare_if):
        sites.append(_ExprSite(job_id, context, expr, loc.line, loc.raw))


@dataclass(frozen=True)
class _JobOutputEntry:
    key: str
    value: str


def _parse_job_outputs(job: dict[str, YamlValue]) -> tuple[_JobOutputEntry, ...]:
    return tuple(
        _JobOutputEntry(out_key, out_val)
        for out_key, out_val in as_dict(job.get("outputs")).items()
        if isinstance(out_val, str)
    )


def _append_output_sites(
    sites: list[_ExprSite],
    lines: list[str],
    span: _LineSpan,
    job_id: str,
    entries: tuple[_JobOutputEntry, ...],
) -> None:
    for entry in entries:
        loc = _find_line_matching(lines, span, f"{entry.key}:")
        for expr in _extract_exprs(entry.value):
            sites.append(
                _ExprSite(
                    job_id,
                    AccessContext.JOB_OUTPUT,
                    expr,
                    loc.line,
                    loc.raw,
                    output_key_name=entry.key,
                )
            )


def _collect_job_expr_sites(lines: list[str], job_id: str, job: dict[str, YamlValue]) -> tuple[_ExprSite, ...]:
    header_idx = _find_job_header(lines, job_id)
    span = _job_line_span(lines, header_idx) if header_idx is not None else _LineSpan(0, len(lines))
    sites: list[_ExprSite] = []
    raw_uses = job.get("uses")
    uses_wf: str | None = raw_uses if isinstance(raw_uses, str) else None

    _append_scalar_site(sites, lines, span, job_id, AccessContext.IF_BARE, "if", job.get("if"), bare_if=True)
    _append_scalar_site(
        sites, lines, span, job_id, AccessContext.TIMEOUT_MINUTES, "timeout-minutes", job.get("timeout-minutes")
    )
    _append_scalar_site(sites, lines, span, job_id, AccessContext.RUNS_ON, "runs-on", job.get("runs-on"))

    for inp_key, inp_val in as_dict(job.get("with")).items():
        if isinstance(inp_val, str):
            loc = _find_line_matching(lines, span, f"{inp_key}:")
            for expr in _extract_exprs(inp_val):
                sites.append(_ExprSite(job_id, AccessContext.WITH_INPUT, expr, loc.line, loc.raw, inp_key, uses_wf))

    _append_output_sites(sites, lines, span, job_id, _parse_job_outputs(job))

    for key in ("strategy", "env", "steps"):
        val = job.get(key)
        if val is None:
            continue
        blob = json.dumps(val, sort_keys=True)
        for expr in _extract_exprs(blob):
            loc = _find_line_matching(lines, span, expr[:40])
            sites.append(_ExprSite(job_id, AccessContext.OTHER, expr, loc.line, loc.raw))

    return tuple(sites)


def _load_reusable_input_types(repo_root: Path, uses_wf: str | None) -> _ReusableInputs:
    if not uses_wf or not uses_wf.startswith("./"):
        return _ReusableInputs(())
    rel = uses_wf[2:].split("@", 1)[0]
    resolved = _safe_resolve_script(repo_root, rel)
    if resolved is None or not resolved.is_file():
        return _ReusableInputs(())
    loaded = load_yaml_file(resolved)
    if loaded.status != LoadStatus.OK or not isinstance(loaded.document, dict):
        return _ReusableInputs(())
    on_sec = get_on_section(loaded.document)
    inputs = as_dict(as_dict(on_sec.get("workflow_call")).get("inputs"))
    specs = tuple(
        _InputTypeSpec(name, str(cfg["type"]).strip().lower())
        for name, cfg in inputs.items()
        if isinstance(cfg, dict) and isinstance(cfg.get("type"), str)
    )
    return _ReusableInputs(specs)


# --- Rule 1: Ban fail-open `needs.<job>.outputs.<k> != 'false'` ---------------


def _check_rule1_ne_false(
    wf_path: str,
    job_id: str,
    header_raw: str,
    sites: tuple[_ExprSite, ...],
) -> list[Finding]:
    if _allowed(header_raw):
        return []
    findings: list[Finding] = []
    seen: set[str] = set()
    for site in sites:
        if _allowed(site.raw_line):
            continue
        for match in _NE_FALSE_RE.finditer(site.expr):
            dep = match.group("job")
            key = match.group("key")
            dedup = f"{dep}:{key}:{site.line}"
            if dedup in seen:
                continue
            seen.add(dedup)
            findings.append(
                Finding(
                    rule=RULE,
                    status=Status.VIOLATION,
                    path=wf_path,
                    line=site.line,
                    message=(
                        f"{CLAUSE_F} (typed-plan-contract): job '{job_id}' uses fail-open comparison "
                        f"`needs.{dep}.outputs.{key} != 'false'` (empty output from a skipped upstream job "
                        "evaluates as true)"
                    ),
                    fix=(
                        f"use a positive typed JSON boolean `fromJSON(needs.{dep}.outputs.plan).<field>` "
                        f"via `# ci-plan:` (or explicit `== 'true'`), never fail-open `!= 'false'`"
                    ),
                )
            )
    return findings


# --- Rule 2: Ban unguarded `fromJSON(steps/needs.<id>.outputs.<k>)` in job
# `outputs:` and on bridged `always()`/`failure()`/`cancelled()` jobs ----------


def _format_fromjson_ref(fj: _FromJsonMatch) -> str:
    prefix = "needs" if fj.source_kind is FromJsonSourceKind.NEEDS else "steps"
    return f"{prefix}.{fj.producer_job}.outputs.{fj.output_key}"


def _check_job_output_fromjson(wf_path: str, job_id: str, site: _ExprSite) -> list[Finding]:
    findings: list[Finding] = []
    out_label = site.output_key_name or "<output>"
    for fj in _site_fromjson_matches(site):
        if fj.has_fallback:
            continue
        ref = _format_fromjson_ref(fj)
        findings.append(
            Finding(
                rule=RULE,
                status=Status.VIOLATION,
                path=wf_path,
                line=site.line,
                message=(
                    f"{CLAUSE_F} (typed-plan-contract): job '{job_id}' `outputs.{out_label}` evaluates "
                    f"unguarded `fromJSON({ref})` without an empty-string fallback, which crashes output "
                    "evaluation with a JsonReader error if the step or upstream job fails or is OOM-killed"
                ),
                fix=f"add an inline fallback `fromJSON({ref} || '{{}}')` in `jobs.{job_id}.outputs.{out_label}`",
            )
        )
    return findings


def _is_bridged_need_guarded(site: _ExprSite, fj: _FromJsonMatch, cond_body: str, cond_ast: ExprNode | None) -> bool:
    if site.context is AccessContext.IF_BARE:
        return (
            fj.ast_guarded
            if site.expr_ast is not None
            else _has_preceding_result_success(site.expr, fj.producer_job, fj.start)
        )
    if cond_ast is not None:
        return expr_guarantees_need_success(cond_ast, fj.producer_job)
    return _has_preceding_result_success(cond_body, fj.producer_job, None)


def _check_bridged_site_fromjson(
    wf_path: str,
    job_id: str,
    cond_body: str,
    cond_ast: ExprNode | None,
    site: _ExprSite,
    *,
    steps_only: bool = False,
) -> list[Finding]:
    findings: list[Finding] = []
    for fj in _site_fromjson_matches(site):
        if fj.has_fallback:
            continue
        if steps_only and fj.source_kind is not FromJsonSourceKind.STEPS:
            continue
        if fj.source_kind is FromJsonSourceKind.NEEDS and _is_bridged_need_guarded(site, fj, cond_body, cond_ast):
            continue
        ref = _format_fromjson_ref(fj)
        fix = (
            f"guard with `needs.{fj.producer_job}.result == 'success' &&` before `fromJSON(...)` "
            f"(e.g. `workflow_dsl.when_gated(...)`) or add an inline fallback `fromJSON({ref} || '{{}}')`"
            if fj.source_kind is FromJsonSourceKind.NEEDS
            else f"add an inline fallback `fromJSON({ref} || '{{}}')`"
        )
        findings.append(
            Finding(
                rule=RULE,
                status=Status.VIOLATION,
                path=wf_path,
                line=site.line,
                message=(
                    f"{CLAUSE_F} (typed-plan-contract): bridged job '{job_id}' evaluates unguarded "
                    f"`fromJSON({ref})` under `always()`/`failure()`/`!cancelled()`, "
                    f"which crashes with a JsonReader error if '{fj.producer_job}' skips or fails"
                ),
                fix=fix,
            )
        )
    return findings


def _check_rule2_unguarded_fromjson(
    wf_path: str,
    job_id: str,
    header_raw: str,
    job: dict[str, YamlValue],
    sites: tuple[_ExprSite, ...],
) -> list[Finding]:
    if _allowed(header_raw):
        return []
    cond = job.get("if")
    cond_body = _strip_gha_wrapper(cond) if isinstance(cond, str) else ""
    cond_ast = parse_expression(cond_body).node if cond_body else None
    is_bridged = (
        expr_calls_status_override(cond_ast)
        if cond_ast is not None
        else (isinstance(cond, str) and _OVERRIDES_STATUS_RE.search(_strip_quotes(cond)) is not None)
    )
    findings: list[Finding] = []
    for site in sites:
        if _allowed(site.raw_line) or _allowed(site.step_header_raw):
            continue
        if site.context is AccessContext.JOB_OUTPUT:
            findings.extend(_check_job_output_fromjson(wf_path, job_id, site))
        elif is_bridged:
            findings.extend(_check_bridged_site_fromjson(wf_path, job_id, cond_body, cond_ast, site))
        elif site.step_bridged:
            findings.extend(_check_bridged_site_fromjson(wf_path, job_id, cond_body, cond_ast, site, steps_only=True))
    return findings


# --- Rule 3: Missing `needs:` & `# ci-plan:` static contract verification -----


def _check_rule3_missing_needs(
    wf_path: str,
    job_id: str,
    header_raw: str,
    job: dict[str, YamlValue],
    known_job_ids: frozenset[str],
    sites: tuple[_ExprSite, ...],
) -> list[Finding]:
    if _allowed(header_raw):
        return []
    declared_needs = _needs_set(job)
    findings: list[Finding] = []
    reported: set[str] = set()
    for site in sites:
        if _allowed(site.raw_line):
            continue
        fromjson_deps = {
            fj.producer_job for fj in _parse_fromjson_matches(site.expr) if fj.source_kind is FromJsonSourceKind.NEEDS
        }
        for ref in _NEEDS_OUT_RE.finditer(_strip_quotes(site.expr)):
            dep = ref.group("job")
            if dep in declared_needs or dep in reported:
                continue
            if dep not in known_job_ids and dep not in fromjson_deps:
                continue
            reported.add(dep)
            findings.append(
                Finding(
                    rule=RULE,
                    status=Status.VIOLATION,
                    path=wf_path,
                    line=site.line,
                    message=(
                        f"{CLAUSE_F} (typed-plan-contract): job '{job_id}' reads `needs.{dep}.outputs.*` "
                        f"but does not list '{dep}' in `needs:`"
                    ),
                    fix=f"add `{dep}` to `jobs.{job_id}.needs` (or use `workflow_dsl.when_plan`/`when_gated`)",
                )
            )
    return findings


def _resolve_field_path(schema: PlanSchema, field_path: tuple[str, ...]) -> PlanFieldSpec | None:
    cur_schema: PlanSchema | None = schema
    spec: PlanFieldSpec | None = None
    for idx, part in enumerate(field_path):
        if cur_schema is None:
            return None
        spec = cur_schema.field_by_name(part)
        if spec is None:
            return None
        if idx + 1 < len(field_path):
            if spec.kind is not FieldKind.DATACLASS or spec.nested_dataclass is None:
                return None
            cur_schema = schema.nested_by_name(spec.nested_dataclass)
    return spec


def _check_with_input_type(
    wf_path: str,
    repo_root: Path,
    site: _ExprSite,
    schema: PlanSchema,
    spec: PlanFieldSpec,
    field_label: str,
    reusable_cache: dict[str, _ReusableInputs],
) -> list[Finding]:
    if site.with_input_name is None or site.uses_workflow is None:
        return []
    if site.uses_workflow not in reusable_cache:
        reusable_cache[site.uses_workflow] = _load_reusable_input_types(repo_root, site.uses_workflow)
    inp_spec = reusable_cache[site.uses_workflow].get(site.with_input_name)
    if inp_spec is None:
        return []
    expected_map = {"boolean": FieldKind.BOOL, "number": FieldKind.INT}
    expected = expected_map.get(inp_spec.input_type)
    if expected is None or spec.kind is expected:
        return []
    return [
        Finding(
            rule=RULE,
            status=Status.VIOLATION,
            path=wf_path,
            line=site.line,
            message=(
                f"{CLAUSE_F} (typed-plan-contract): job '{site.job_id}' passes non-{expected.value} field "
                f"`{field_label}` ({spec.kind.value}) to `workflow_call` {inp_spec.input_type} input "
                f"'{site.with_input_name}'"
            ),
            fix=f"pass a `{expected.value}` field from `{schema.dataclass_name}` to `with.{site.with_input_name}`",
        )
    ]


def _check_enum_cmp(
    wf_path: str,
    site: _ExprSite,
    fj: _FromJsonMatch,
    spec: PlanFieldSpec,
    field_label: str,
) -> list[Finding]:
    if spec.kind is not FieldKind.ENUM or fj.cmp_op not in {"==", "!="} or fj.cmp_literal is None:
        return []
    if fj.cmp_literal in spec.enum_values:
        return []
    valid = ", ".join(repr(v) for v in sorted(spec.enum_values))
    return [
        Finding(
            rule=RULE,
            status=Status.VIOLATION,
            path=wf_path,
            line=site.line,
            message=(
                f"{CLAUSE_F} (typed-plan-contract): job '{site.job_id}' compares Enum field "
                f"`{field_label}` ({spec.enum_name}) against invalid member literal {fj.cmp_literal!r}"
            ),
            fix=f"use one of the declared `{spec.enum_name}` values: {valid}",
        )
    ]


def _check_field_context_type(
    wf_path: str,
    repo_root: Path,
    site: _ExprSite,
    fj: _FromJsonMatch,
    schema: PlanSchema,
    spec: PlanFieldSpec,
    reusable_cache: dict[str, _ReusableInputs],
) -> list[Finding]:
    findings: list[Finding] = []
    field_label = f"{schema.dataclass_name}.{'.'.join(fj.fields)}"

    if site.context is AccessContext.IF_BARE and fj.cmp_op is None and spec.kind is not FieldKind.BOOL:
        findings.append(
            Finding(
                rule=RULE,
                status=Status.VIOLATION,
                path=wf_path,
                line=site.line,
                message=(
                    f"{CLAUSE_F} (typed-plan-contract): job '{site.job_id}' uses non-bool field "
                    f"`{field_label}` ({spec.kind.value}) as a bare `if:` boolean predicate"
                ),
                fix=f"expose a `bool` field on `{schema.dataclass_name}` or compare `{field_label}` explicitly",
            )
        )

    if site.context is AccessContext.TIMEOUT_MINUTES and fj.cmp_op is None and spec.kind is not FieldKind.INT:
        findings.append(
            Finding(
                rule=RULE,
                status=Status.VIOLATION,
                path=wf_path,
                line=site.line,
                message=(
                    f"{CLAUSE_F} (typed-plan-contract): job '{site.job_id}' passes non-int field "
                    f"`{field_label}` ({spec.kind.value}) to `timeout-minutes:`"
                ),
                fix=f"annotate `{field_label}` as `int` on `{schema.dataclass_name}`",
            )
        )

    if site.context is AccessContext.WITH_INPUT and fj.cmp_op is None:
        findings.extend(_check_with_input_type(wf_path, repo_root, site, schema, spec, field_label, reusable_cache))

    findings.extend(_check_enum_cmp(wf_path, site, fj, spec, field_label))
    return findings


def _check_directive_consumers(
    wf_path: str,
    repo_root: Path,
    directive: PlanDirective,
    schema: PlanSchema,
    all_sites: tuple[_ExprSite, ...],
    reusable_cache: dict[str, _ReusableInputs],
) -> _ConsumerCheckResult:
    findings: list[Finding] = []
    consumed_top_fields: set[str] = set()
    available = ", ".join(f.name for f in schema.fields)

    for site in all_sites:
        if _allowed(site.raw_line) or _allowed(site.step_header_raw):
            continue
        for fj in _site_fromjson_matches(site):
            if (
                fj.source_kind is not FromJsonSourceKind.NEEDS
                or fj.producer_job != directive.job_id
                or fj.output_key != directive.output_key
                or not fj.fields
            ):
                continue
            consumed_top_fields.add(fj.fields[0])
            spec = _resolve_field_path(schema, fj.fields)
            if spec is None:
                dotted = ".".join(fj.fields)
                findings.append(
                    Finding(
                        rule=RULE,
                        status=Status.VIOLATION,
                        path=wf_path,
                        line=site.line,
                        message=(
                            f"{CLAUSE_F} (typed-plan-contract): job '{site.job_id}' reads unknown field "
                            f"`{dotted}` from `{schema.dataclass_name}` (`{schema.script_path}`)"
                        ),
                        fix=f"use a declared field on `{schema.dataclass_name}` ({available})",
                    )
                )
                continue
            findings.extend(_check_field_context_type(wf_path, repo_root, site, fj, schema, spec, reusable_cache))
    return _ConsumerCheckResult(tuple(findings), frozenset(consumed_top_fields))


# --- Rule 4: Orphaned outputs & flat `== 'true'` migration notice (`NEEDS_REVIEW`)


def _collect_workflow_call_consumed_outputs(doc: dict[str, YamlValue]) -> _WorkflowCallConsumed:
    outputs = as_dict(as_dict(get_on_section(doc).get("workflow_call")).get("outputs"))
    pairs: set[str] = set()
    fields: set[str] = set()
    for cfg in outputs.values():
        val = cfg.get("value") if isinstance(cfg, dict) else None
        if not isinstance(val, str):
            continue
        for ref in _JOBS_OUT_RE.finditer(val):
            pairs.add(f"{ref.group('job')}.{ref.group('key')}")
        for match in _FROMJSON_CALL_RE.finditer(val):
            jref = _JOBS_OUT_RE.search(match.group("inner").strip())
            fraw = match.group("fields")
            if jref is not None and fraw:
                fields.add(f"{jref.group('job')}.{fraw.split('.', 1)[0]}")
    return _WorkflowCallConsumed(frozenset(pairs), frozenset(fields))


def _orphaned_outputs_for_job(
    wf_path: str,
    lines: list[str],
    job_id: str,
    job: dict[str, YamlValue],
    consumed_pairs: frozenset[str],
) -> list[Finding]:
    outputs = as_dict(job.get("outputs"))
    if not outputs:
        return []
    header_idx = _find_job_header(lines, job_id)
    span = _job_line_span(lines, header_idx) if header_idx is not None else _LineSpan(0, len(lines))
    if header_idx is not None and _allowed(lines[header_idx]):
        return []
    findings: list[Finding] = []
    for out_key in outputs:
        if out_key.lower() in _DIAGNOSTIC_OUTPUT_NAMES or f"{job_id}.{out_key}" in consumed_pairs:
            continue
        loc = _find_line_matching(lines, span, f"{out_key}:")
        if _allowed(loc.raw):
            continue
        findings.append(
            Finding(
                rule=RULE,
                status=Status.NEEDS_REVIEW,
                path=wf_path,
                line=loc.line,
                message=(
                    f"{CLAUSE_F} (typed-plan-contract): orphaned output `outputs.{out_key}` on job '{job_id}' "
                    "is never consumed by any downstream job or `workflow_call.outputs`"
                ),
                fix=f"remove unused output `{out_key}` or consume it from a downstream job",
            )
        )
    return findings


def _check_rule4_orphaned_outputs(
    wf_path: str,
    lines: list[str],
    doc: dict[str, YamlValue],
    all_sites: tuple[_ExprSite, ...],
    text: str,
    directive_jobs: frozenset[str],
) -> list[Finding]:
    if "tojson(needs)" in text.lower():
        return []
    wf_call = _collect_workflow_call_consumed_outputs(doc)
    consumed: set[str] = set(wf_call.output_pairs)
    for site in all_sites:
        for ref in _NEEDS_OUT_RE.finditer(site.expr):
            consumed.add(f"{ref.group('job')}.{ref.group('key')}")
    consumed_frozen = frozenset(consumed)

    all_jobs = jobs_of(doc)
    multi_job = len(all_jobs) >= 2
    findings: list[Finding] = []
    for job_id, job in all_jobs.items():
        if multi_job or job_id in directive_jobs:
            findings.extend(_orphaned_outputs_for_job(wf_path, lines, job_id, job, consumed_frozen))
    return findings


def _check_rule4_orphaned_plan_fields(
    wf_path: str,
    directive: PlanDirective,
    schema: PlanSchema,
    consumed_fields: frozenset[str],
    wf_call_fields: frozenset[str],
    has_tojson_needs: bool,
) -> list[Finding]:
    if has_tojson_needs:
        return []
    findings: list[Finding] = []
    for field in schema.fields:
        if field.name.lower() in _DIAGNOSTIC_OUTPUT_NAMES:
            continue
        if field.name in consumed_fields or f"{directive.job_id}.{field.name}" in wf_call_fields:
            continue
        findings.append(
            Finding(
                rule=RULE,
                status=Status.NEEDS_REVIEW,
                path=wf_path,
                line=directive.line,
                message=(
                    f"{CLAUSE_F} (typed-plan-contract): `# ci-plan:` field `{schema.dataclass_name}.{field.name}` "
                    f"on job '{directive.job_id}' is not consumed by any downstream job"
                ),
                fix=(
                    f"consume `fromJSON(needs.{directive.job_id}.outputs.{directive.output_key}).{field.name}` "
                    "in a downstream job, or drop the unused field (diagnostic `reason`/`summary` are exempt)"
                ),
            )
        )
    return findings


def _check_rule4_flat_migration_notice(
    wf_path: str, lines: list[str], all_sites: tuple[_ExprSite, ...]
) -> list[Finding]:
    if lines and _allowed(lines[0]):
        return []
    flat_count = 0
    first_line: int | None = None
    for site in all_sites:
        if _allowed(site.raw_line):
            continue
        matches = list(_EQ_TRUE_RE.finditer(site.expr))
        if matches:
            flat_count += len(matches)
            if first_line is None:
                first_line = site.line
    if flat_count < FLAT_MIGRATION_THRESHOLD:
        return []
    return [
        Finding(
            rule=RULE,
            status=Status.NEEDS_REVIEW,
            path=wf_path,
            line=first_line,
            message=(
                f"{CLAUSE_F} (typed-plan-contract): workflow uses {flat_count} flat string-boolean gates "
                "(`needs.<job>.outputs.<k> == 'true'`); migrate to a single typed JSON `plan` output "
                "with `# ci-plan: <script.py>::<DataclassName>`"
            ),
            fix=(
                "serialize one frozen `@dataclass` via `workflow_dsl.write_typed_plan(...)`, bind "
                "`# ci-plan: <script.py>::<DataclassName>` on the planner job, and consume real booleans "
                "via `fromJSON(needs.<job>.outputs.plan).<field>` (or `workflow_dsl.when_plan`/`when_gated`)"
            ),
        )
    ]


def _check_one_directive(
    wf_path: str,
    repo_root: Path,
    directive: PlanDirective,
    all_sites: tuple[_ExprSite, ...],
    reusable_cache: dict[str, _ReusableInputs],
    wf_call_fields: frozenset[str],
    has_tojson_needs: bool,
) -> list[Finding]:
    outcome = parse_python_plan_schema(repo_root, directive.script_path, directive.dataclass_name)
    if outcome.error is not None:
        return [
            Finding(
                rule=RULE,
                status=Status.VIOLATION,
                path=wf_path,
                line=directive.line,
                message=f"{CLAUSE_F} (typed-plan-contract): {outcome.error}",
                fix="point `# ci-plan:` at a valid `@dataclass(frozen=True)` inside a tracked Python module",
            )
        ]
    if outcome.schema is None:
        return []
    findings: list[Finding] = []
    if not outcome.schema.is_frozen:
        findings.append(
            Finding(
                rule=RULE,
                status=Status.VIOLATION,
                path=wf_path,
                line=directive.line,
                message=(
                    f"{CLAUSE_F} (typed-plan-contract): `# ci-plan:` target `{outcome.schema.dataclass_name}` "
                    f"in '{outcome.schema.script_path}' must be declared `@dataclass(frozen=True)`"
                ),
                fix=f"decorate `{outcome.schema.dataclass_name}` with `@dataclass(frozen=True)`",
            )
        )
    consumer = _check_directive_consumers(wf_path, repo_root, directive, outcome.schema, all_sites, reusable_cache)
    findings.extend(consumer.findings)
    findings.extend(
        _check_rule4_orphaned_plan_fields(
            wf_path, directive, outcome.schema, consumer.consumed_fields, wf_call_fields, has_tojson_needs
        )
    )
    return findings


# --- GEN-043g (`mandatory-typed-plan-consumer`): pure AST crawl ---------------


def _slot_label(walked: WalkedExpr) -> str:
    slot = walked.slot
    key = walked.scalar.key
    if slot is ConsumerSlot.JOB_IF:
        return "if:"
    if slot is ConsumerSlot.JOB_OUTPUTS:
        return f"outputs.{key}"
    if slot is ConsumerSlot.JOB_ENV:
        return f"env.{key}"
    if slot is ConsumerSlot.JOB_WITH:
        return f"with.{key}"
    if slot is ConsumerSlot.STEP_IF:
        return "step.if:"
    if slot is ConsumerSlot.STEP_ENV:
        return f"step.env.{key}"
    if slot is ConsumerSlot.STEP_WITH:
        return f"step.with.{key}"
    return "step.run:"


def _walked_allowed_g(walked: WalkedExpr) -> bool:
    if _allowed_g(walked.job.raw_header_line) or _allowed_g(walked.scalar.raw_line) or _allowed_g(walked.expr.raw_line):
        return True
    return walked.step is not None and _allowed_g(walked.step.raw_header_line)


def _check_g_single_event_payloads(
    wf_path: str,
    walked: WalkedExpr,
    expr_ast: ExprNode,
    planner_hint: str,
    seen: set[str],
) -> list[Finding]:
    findings: list[Finding] = []
    label = _slot_label(walked)
    for chain in maximal_prop_chains(expr_ast):
        if len(chain) < 3:
            continue
        if (
            chain[0].lower() not in _GITHUB_ROOTS
            or chain[1].lower() not in _EVENT_SEGMENTS
            or chain[2].lower() not in _BANNED_SINGLE_EVENT_KEYS
        ):
            continue
        dotted = ".".join(chain)
        dedup = f"payload:{walked.job.job_id}:{walked.expr.line}:{dotted.lower()}"
        if dedup in seen:
            continue
        seen.add(dedup)
        findings.append(
            Finding(
                rule=RULE,
                status=Status.VIOLATION,
                path=wf_path,
                line=walked.expr.line,
                message=(
                    f"{CLAUSE_G} (mandatory-typed-plan-consumer): downstream job '{walked.job.job_id}' `{label}` "
                    f"reads raw single-event payload `{dotted}` instead of a typed plan field from [{planner_hint}]"
                ),
                fix=(
                    f"project `{dotted}` once inside a Stage-1 `# ci-plan:` planner job ({planner_hint}) and "
                    "consume it via `fromJSON(needs.<planner>.outputs.plan).<field>` "
                    "(or add a same-line `# ci-lint: allow GEN-043g <reason>`)"
                ),
            )
        )
    return findings


def _banned_decision_attr(node: ExprNode) -> str | None:
    chain = prop_chain(node)
    if chain is None or len(chain) != 2:
        return None
    if chain[0].lower() in _GITHUB_ROOTS and chain[1].lower() in _BANNED_DECISION_ATTRS:
        return f"{chain[0]}.{chain[1]}"
    return None


def _check_g_decision_predicates(
    wf_path: str,
    walked: WalkedExpr,
    expr_ast: ExprNode,
    planner_hint: str,
    seen: set[str],
) -> list[Finding]:
    findings: list[Finding] = []
    label = _slot_label(walked)
    for sub in walk_expr(expr_ast):
        if not isinstance(sub, BinaryOpNode) or sub.op not in _DECISION_OPS:
            continue
        target = _banned_decision_attr(sub.left) or _banned_decision_attr(sub.right)
        if target is None:
            continue
        op_str = str(sub.op)
        dedup = f"pred:{walked.job.job_id}:{walked.expr.line}:{target.lower()}:{op_str}"
        if dedup in seen:
            continue
        seen.add(dedup)
        findings.append(
            Finding(
                rule=RULE,
                status=Status.VIOLATION,
                path=wf_path,
                line=walked.expr.line,
                message=(
                    f"{CLAUSE_G} (mandatory-typed-plan-consumer): downstream job '{walked.job.job_id}' `{label}` "
                    f"evaluates raw event/ref decision predicate `{target} {op_str} ...` instead of a typed plan "
                    f"field from [{planner_hint}]"
                ),
                fix=(
                    f"compute a typed boolean/Enum field for `{target}` once in a Stage-1 `# ci-plan:` planner job "
                    f"({planner_hint}) and consume `fromJSON(needs.<planner>.outputs.plan).<field>` "
                    "(or add a same-line `# ci-lint: allow GEN-043g <reason>`)"
                ),
            )
        )
    return findings


def check_mandatory_typed_plan_consumer(workflow: WorkflowAst) -> list[Finding]:
    """Evaluate `GEN-043g` (`mandatory-typed-plan-consumer`) purely by crawling the
    GHA YAML + Expression AST on every job transitively downstream of a `# ci-plan:` job."""

    planners = workflow.planner_job_ids()
    if not planners:
        return []
    downstream = workflow.downstream_of_planners()
    if not downstream:
        return []
    planner_hint = ", ".join(sorted(planners))
    findings: list[Finding] = []
    seen: set[str] = set()
    for walked in walk_workflow(workflow, slots=DOWNSTREAM_GATED_SLOTS, job_ids=downstream):
        if _walked_allowed_g(walked) or walked.expr.ast is None:
            continue
        findings.extend(_check_g_single_event_payloads(workflow.path, walked, walked.expr.ast, planner_hint, seen))
        findings.extend(_check_g_decision_predicates(workflow.path, walked, walked.expr.ast, planner_hint, seen))
    return findings


def _binding_to_directive(binding: PlanBinding) -> PlanDirective:
    return PlanDirective(
        job_id=binding.job_id,
        script_path=binding.script_path,
        dataclass_name=binding.dataclass_name,
        output_key=binding.output_key,
        line=binding.line,
    )


@dataclass(frozen=True)
class _JobAstSites:
    job_id: str
    sites: tuple[_ExprSite, ...]


def _collect_ast_job_sites(workflow: WorkflowAst) -> tuple[_JobAstSites, ...]:
    grouped: dict[str, list[_ExprSite]] = {job.job_id: [] for job in workflow.jobs}
    for walked in walk_workflow(workflow):
        grouped.setdefault(walked.job.job_id, []).append(_walked_to_site(walked))
    return tuple(_JobAstSites(jid, tuple(items)) for jid, items in grouped.items())


def _ast_unavailable_finding(wf_path: str, error: str | None) -> Finding:
    detail = error or "workflow AST could not be constructed"
    return Finding(
        rule=RULE,
        status=Status.VIOLATION,
        path=wf_path,
        message=(
            f"{CLAUSE_G} (mandatory-typed-plan-consumer): cannot build workflow AST for '{wf_path}' "
            f"({detail}); failing closed so {CLAUSE_G} cannot silently skip"
        ),
        fix=(
            "install PyYAML (e.g. `uv run --no-project --with pyyaml ...` or packaged `ci-lint`) "
            f"and ensure valid YAML syntax so {CLAUSE_G} AST analysis can run"
        ),
    )


# --- Public entry point for `workflow_gates.py` -------------------------------


def check_typed_plan_contract(repo_root: Path, wf_path: str, doc: YamlValue, text: str) -> list[Finding]:
    """Evaluate `GEN-043f` (`typed-plan-contract`) and `GEN-043g`
    (`mandatory-typed-plan-consumer`) for one workflow."""

    doc_dict = as_dict(doc)
    all_jobs = jobs_of(doc_dict)
    known_job_ids = frozenset(all_jobs)
    lines = text.splitlines()
    parsed = parse_workflow_ast(wf_path, text)
    workflow = parsed.workflow
    ast_sites_map: dict[str, tuple[_ExprSite, ...]] | None = (
        {entry.job_id: entry.sites for entry in _collect_ast_job_sites(workflow)} if workflow is not None else None
    )
    findings: list[Finding] = []
    all_sites_list: list[_ExprSite] = []

    for job_id, job in all_jobs.items():
        if ast_sites_map is not None:
            sites = ast_sites_map.get(job_id, ())
            job_ast = workflow.job_by_id(job_id) if workflow is not None else None
            header_raw = job_ast.raw_header_line if job_ast is not None else ""
        else:
            sites = _collect_job_expr_sites(lines, job_id, job)
            header_idx = _find_job_header(lines, job_id)
            header_raw = lines[header_idx] if header_idx is not None else ""
        all_sites_list.extend(sites)
        findings.extend(_check_rule1_ne_false(wf_path, job_id, header_raw, sites))
        findings.extend(_check_rule2_unguarded_fromjson(wf_path, job_id, header_raw, job, sites))
        findings.extend(_check_rule3_missing_needs(wf_path, job_id, header_raw, job, known_job_ids, sites))

    all_sites = tuple(all_sites_list)
    directives = (
        tuple(_binding_to_directive(b) for b in workflow.plan_bindings())
        if workflow is not None
        else extract_plan_directives(lines, tuple(all_jobs))
    )
    reusable_cache: dict[str, _ReusableInputs] = {}
    wf_call = _collect_workflow_call_consumed_outputs(doc_dict)
    has_tojson_needs = "tojson(needs)" in text.lower()

    for directive in directives:
        findings.extend(
            _check_one_directive(
                wf_path, repo_root, directive, all_sites, reusable_cache, wf_call.top_fields, has_tojson_needs
            )
        )

    findings.extend(
        _check_rule4_orphaned_outputs(
            wf_path, lines, doc_dict, all_sites, text, frozenset(d.job_id for d in directives)
        )
    )
    findings.extend(_check_rule4_flat_migration_notice(wf_path, lines, all_sites))
    if workflow is not None:
        findings.extend(check_mandatory_typed_plan_consumer(workflow))
    else:
        findings.append(_ast_unavailable_finding(wf_path, parsed.error))
    return findings
