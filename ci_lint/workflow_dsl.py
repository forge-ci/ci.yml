# pyright: strict
"""Typed GitHub Actions workflow DSL and JSON plan serializer (`GEN-043f`, forge-ci/soldr#5607).

Provides stdlib-only, `# pyright: strict` primitives for Two-Stage Typed Workflow
Decision Gates (docs/policy-general.md#typed-workflow-decision-gates-gen-043):

1. Stage-1 serialization: `write_typed_plan(plan, output_path)` encodes any frozen
   `@dataclass` (with `bool`, `int`, `str`, `Enum`, `tuple`/`list`, and nested
   frozen `@dataclass` fields) into a single-line JSON `GITHUB_OUTPUT` line.
2. Stage-2 typed expression AST: `PlanRef[T]` (`plan_ref(job_id, SchemaCls)`) +
   `plan.field(lambda p: p.flag)` gives full `basedpyright`/`pyrighter` `--strict`
   autocomplete, field-typo rejection, and `Expr[bool]` / `Expr[int]` / `Expr[Enum]`
   type checking with zero `Any`.
3. Canonical gate builders:
   - `when_plan(expr: Expr[bool]) -> GateExpr`: unbridged Stage-2 consumer
     `${{ fromJSON(needs.<job>.outputs.plan).<field> }}` + automatic `needs:`.
   - `when_gated(expr: Expr[bool]) -> GateExpr`: `GEN-043e`-safe bridged consumer
     `${{ always() && !cancelled() && needs.<job>.result == 'success' && fromJSON(needs.<job>.outputs.plan).<field> }}`
     + automatic `needs:`.
4. Canonical `RUN-004`/`RUN-006`-compliant runner builders:
   `forge_quick_runs_on()`, `forge_pool_runs_on()`, `routed_quick_runs_on()`.
5. Deterministic thin-orchestrator YAML rendering and `--check` drift detection:
   `WorkflowSpec`, `JobSpec`, `StepSpec`, `render_workflow_yaml()`, `check_workflow_sync()`.
"""

from __future__ import annotations

import dataclasses
import difflib
import json
import re
import typing
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Generic, TypeAlias, TypeVar, cast

JsonScalar: TypeAlias = None | bool | int | float | str
JsonValue: TypeAlias = JsonScalar | list["JsonValue"] | dict[str, "JsonValue"]

T = TypeVar("T")
TSchema = TypeVar("TSchema")
TVal = TypeVar("TVal")

_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_-]*$")
_YAML_SPECIAL_SCALARS: frozenset[str] = frozenset({"true", "false", "yes", "no", "on", "off", "null", "~", ""})
_YAML_PLAIN_OK_RE = re.compile(r"^[A-Za-z0-9_./@-][A-Za-z0-9_./@ -]*$")
_GHA_EXPR_PREFIX = "${{"


def _validate_identifier(value: str, *, label: str) -> None:
    if not _IDENT_RE.match(value):
        raise ValueError(f"invalid {label}: {value!r} (expected {_IDENT_RE.pattern})")


def _is_frozen_dataclass_type(cls: type[object]) -> bool:
    if not dataclasses.is_dataclass(cls):
        return False
    params = getattr(cls, "__dataclass_params__", None)
    return bool(getattr(params, "frozen", False))


def _validate_frozen_dataclass_type(cls: type[object]) -> None:
    if not _is_frozen_dataclass_type(cls):
        raise TypeError(f"{cls!r} must be a @dataclass(frozen=True) class")


def _is_frozen_dataclass_instance(obj: object) -> bool:
    if not dataclasses.is_dataclass(obj) or isinstance(obj, type):
        return False
    params = getattr(type(obj), "__dataclass_params__", None)
    return bool(getattr(params, "frozen", False))


def to_plan_json_value(value: object) -> JsonValue:
    """Recursively convert a frozen `@dataclass` plan or field into a JSON-safe value."""

    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    if isinstance(value, Enum):
        return to_plan_json_value(value.value)
    if isinstance(value, (list, tuple)):
        seq = cast(Sequence[object], value)
        return [to_plan_json_value(item) for item in seq]
    if _is_frozen_dataclass_instance(value):
        assert dataclasses.is_dataclass(value) and not isinstance(value, type)
        out: dict[str, JsonValue] = {}
        for field in dataclasses.fields(value):
            out[field.name] = to_plan_json_value(getattr(value, field.name))
        return out
    raise TypeError(
        f"unsupported typed-plan value of type {type(value).__name__!r}; "
        "use frozen @dataclass, Enum, bool, int, float, str, None, list, or tuple"
    )


def serialize_typed_plan(plan: object) -> str:
    """Serialize a frozen `@dataclass` plan into compact single-line JSON."""

    if not _is_frozen_dataclass_instance(plan):
        raise TypeError(f"typed plan must be a @dataclass(frozen=True) instance, got {type(plan).__name__!r}")
    payload = to_plan_json_value(plan)
    encoded = json.dumps(payload, separators=(",", ":"), ensure_ascii=True)
    if "\n" in encoded or "\r" in encoded:  # pragma: no cover - ensure_ascii escapes newlines
        raise ValueError("serialized typed plan must be single-line JSON")
    return encoded


def write_typed_plan(plan: object, output_path: Path | str | None, *, key: str = "plan") -> str:
    """Serialize a frozen `@dataclass` plan and append `<key>=<json>` to `GITHUB_OUTPUT`."""

    _validate_identifier(key, label="output key")
    encoded = serialize_typed_plan(plan)
    if output_path is not None:
        with Path(output_path).open("a", encoding="utf-8") as fh:
            fh.write(f"{key}={encoded}\n")
    return encoded


def _gha_literal(value: object) -> str:
    if isinstance(value, Enum):
        return _gha_literal(value.value)
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, str):
        escaped = value.replace("'", "''")
        return f"'{escaped}'"
    raise TypeError(f"unsupported GitHub Actions expression literal of type {type(value).__name__!r}")


def _merge_unique(groups: tuple[tuple[str, ...], ...]) -> tuple[str, ...]:
    seen: set[str] = set()
    ordered: list[str] = []
    for group in groups:
        for item in group:
            if item not in seen:
                seen.add(item)
                ordered.append(item)
    return tuple(ordered)


@dataclass(frozen=True)
class Expr(Generic[T]):
    """Statically typed GitHub Actions expression AST node."""

    raw: str
    needs_jobs: tuple[str, ...] = ()

    def as_gha(self) -> str:
        return f"${{{{ {self.raw} }}}}"

    def eq(self, value: T) -> Expr[bool]:
        return Expr(f"{self.raw} == {_gha_literal(value)}", self.needs_jobs)

    def ne(self, value: T) -> Expr[bool]:
        return Expr(f"{self.raw} != {_gha_literal(value)}", self.needs_jobs)


BoolExpr: TypeAlias = Expr[bool]


@dataclass(frozen=True)
class PlanField(Expr[T]):
    """Typed reference to a field of a Stage-1 frozen dataclass JSON `plan` output."""

    job_id: str = ""
    output_key: str = "plan"
    field_path: tuple[str, ...] = ()


def not_expr(expr: Expr[bool]) -> Expr[bool]:
    """Logical negation of a typed boolean expression."""

    inner = f"({expr.raw})" if (" " in expr.raw and not expr.raw.startswith("!")) else expr.raw
    return Expr(f"!{inner}", expr.needs_jobs)


def and_expr(*exprs: Expr[bool]) -> Expr[bool]:
    """Logical conjunction of one or more typed boolean expressions."""

    if not exprs:
        raise ValueError("and_expr requires at least one Expr[bool]")
    joined = " && ".join(e.raw for e in exprs)
    return Expr(joined, _merge_unique(tuple(e.needs_jobs for e in exprs)))


def _resolve_field_type(schema: type[object], field_name: str) -> type[object] | None:
    try:
        hints = typing.get_type_hints(schema)
    except Exception:
        return None
    hint = hints.get(field_name)
    return hint if isinstance(hint, type) else None


class _FieldRecorder:
    """Internal runtime path recorder for `PlanRef.field(lambda p: p.flag)`."""

    def __init__(self, schema: type[object], path: tuple[str, ...] = ()) -> None:
        self._schema = schema
        self._path = path

    @property
    def path(self) -> tuple[str, ...]:
        return self._path

    def __getattr__(self, name: str) -> _FieldRecorder:
        if not dataclasses.is_dataclass(self._schema):
            raise AttributeError(f"{self._schema.__name__} is not a dataclass (accessing {name!r})")
        known = {f.name for f in dataclasses.fields(self._schema)}
        if name not in known:
            raise AttributeError(f"{self._schema.__name__} has no field {name!r}")
        nested = _resolve_field_type(self._schema, name)
        next_schema = nested if (nested is not None and _is_frozen_dataclass_type(nested)) else object
        return _FieldRecorder(next_schema, (*self._path, name))


@dataclass(frozen=True)
class PlanBinding:
    """Static `# ci-plan: <script.py>::<DataclassName>` binding emitted above a planner job."""

    script_path: str
    dataclass_name: str
    output_key: str = "plan"

    def comment(self) -> str:
        return f"# ci-plan: {self.script_path}::{self.dataclass_name}"


@dataclass(frozen=True)
class PlanRef(Generic[TSchema]):
    """Statically typed handle to a Stage-1 planner job's JSON `plan` output."""

    job_id: str
    schema: type[TSchema]
    output_key: str = "plan"
    script_path: str | None = None

    def __post_init__(self) -> None:
        _validate_frozen_dataclass_type(self.schema)
        _validate_identifier(self.job_id, label="job_id")
        _validate_identifier(self.output_key, label="output_key")

    def field(self, getter: Callable[[TSchema], TVal]) -> PlanField[TVal]:
        """Extract a statically typed `PlanField[TVal]` via attribute access on `TSchema`."""

        recorder = _FieldRecorder(self.schema)
        result = getter(cast(TSchema, recorder))
        if not isinstance(result, _FieldRecorder) or not result.path:
            raise TypeError("PlanRef.field getter must return a field attribute of the schema parameter")
        field_expr = ".".join(result.path)
        raw = f"fromJSON(needs.{self.job_id}.outputs.{self.output_key}).{field_expr}"
        return PlanField(
            raw=raw,
            needs_jobs=(self.job_id,),
            job_id=self.job_id,
            output_key=self.output_key,
            field_path=result.path,
        )

    def binding(self, script_path: str | None = None) -> PlanBinding:
        resolved = script_path or self.script_path
        if not resolved:
            raise ValueError("PlanRef.binding requires script_path on PlanRef or as an argument")
        return PlanBinding(script_path=resolved, dataclass_name=self.schema.__name__, output_key=self.output_key)


def plan_ref(
    job_id: str,
    schema: type[TSchema],
    *,
    output_key: str = "plan",
    script_path: str | None = None,
) -> PlanRef[TSchema]:
    """Create a statically typed `PlanRef[TSchema]` for a Stage-1 planner/gate job."""

    return PlanRef(job_id=job_id, schema=schema, output_key=output_key, script_path=script_path)


@dataclass(frozen=True)
class GateExpr:
    """Rendered Stage-2 job `if:` gate plus its automatically inferred `needs:` dependencies."""

    expression: str
    needs: tuple[str, ...]
    is_bridged: bool = False


def when_plan(expr: Expr[bool]) -> GateExpr:
    """Unbridged Stage-2 consumer gate: `${{ fromJSON(needs.<job>.outputs.plan).<field> }}`."""

    return GateExpr(expression=expr.as_gha(), needs=expr.needs_jobs, is_bridged=False)


def when_gated(expr: Expr[bool], *, gate_job: str | None = None) -> GateExpr:
    """Bridged (`GEN-043e`-safe) Stage-2 consumer gate:
    `${{ always() && !cancelled() && needs.<gate>.result == 'success' && <expr> }}`."""

    if gate_job is not None:
        _validate_identifier(gate_job, label="gate_job")
        gate = gate_job
    elif len(expr.needs_jobs) == 1:
        gate = expr.needs_jobs[0]
    else:
        raise ValueError("when_gated requires an expression referencing exactly one job, or an explicit gate_job=")
    needs = _merge_unique(((gate,), expr.needs_jobs))
    rendered = f"${{{{ always() && !cancelled() && needs.{gate}.result == 'success' && {expr.raw} }}}}"
    return GateExpr(expression=rendered, needs=needs, is_bridged=True)


# --- Canonical `RUN-004` / `RUN-006` runner expressions -----------------------


def forge_quick_runs_on(
    *,
    fallback: str = "ubuntu-24.04",
    trust_guard: bool = True,
    private: bool = False,
) -> str | tuple[str, ...]:
    """Return a `RUN-004`/`RUN-006`-compliant `forge-quick` `runs-on:` expression."""

    if private:
        return ("self-hosted", "forge-quick")
    if trust_guard:
        return (
            "${{ vars.FORGE_QUICK_LABELS != '' && "
            "((!github.base_ref && !github.event.pull_request) || "
            "github.event.pull_request.head.repo.full_name == github.repository) "
            f"&& fromJSON(vars.FORGE_QUICK_LABELS) || '{fallback}' }}}}"
        )
    return f"${{{{ vars.FORGE_QUICK_LABELS != '' && fromJSON(vars.FORGE_QUICK_LABELS) || '{fallback}' }}}}"


def forge_pool_runs_on(
    *,
    fallback: str = "ubuntu-24.04",
    trust_guard: bool = True,
    private: bool = False,
) -> str | tuple[str, ...]:
    """Return a `forge-pool` `runs-on:` expression with hosted fallback."""

    if private:
        return ("self-hosted", "forge-pool")
    if trust_guard:
        return (
            "${{ vars.FORGE_POOL_LABELS != '' && "
            "((!github.base_ref && !github.event.pull_request) || "
            "github.event.pull_request.head.repo.full_name == github.repository) "
            f"&& fromJSON(vars.FORGE_POOL_LABELS) || '{fallback}' }}}}"
        )
    return f"${{{{ vars.FORGE_POOL_LABELS != '' && fromJSON(vars.FORGE_POOL_LABELS) || '{fallback}' }}}}"


def routed_quick_runs_on(
    router_job: str,
    *,
    output_key: str = "quick-runs-on",
    fallback: str = "ubuntu-24.04",
) -> str:
    """Return a `RUN-004`/`RUN-006`-compliant indirect `quick-runs-on` expression."""

    _validate_identifier(router_job, label="router_job")
    _validate_identifier(output_key, label="output_key")
    return f"${{{{ fromJSON(needs.{router_job}.outputs.{output_key} || '\"{fallback}\"') }}}}"


# --- Typed thin-orchestrator workflow spec & deterministic YAML renderer ------

ScalarOrExpr: TypeAlias = str | bool | int | Expr[bool] | Expr[int] | Expr[str]


@dataclass(frozen=True)
class KeyValue:
    """Typed key/value pair for workflow `permissions:`, `outputs:`, `with:`, and `env:`."""

    key: str
    value: ScalarOrExpr


@dataclass(frozen=True)
class ConcurrencySpec:
    """Typed workflow `concurrency:` block."""

    group: str
    cancel_in_progress: bool | str = True


@dataclass(frozen=True)
class StepSpec:
    """Typed workflow job step."""

    name: str | None = None
    id: str | None = None
    if_expr: str | None = None
    uses: str | None = None
    run: str | None = None
    continue_on_error: bool = False
    with_inputs: tuple[KeyValue, ...] = ()
    env: tuple[KeyValue, ...] = ()


@dataclass(frozen=True)
class JobSpec:
    """Typed workflow job; automatically merges `needs:` from `gate`, `timeout_minutes`, and `with_inputs`."""

    job_id: str
    name: str | None = None
    needs: tuple[str, ...] = ()
    gate: GateExpr | None = None
    if_expr: str | None = None
    runs_on: str | tuple[str, ...] | None = None
    timeout_minutes: int | Expr[int] | None = None
    uses: str | None = None
    with_inputs: tuple[KeyValue, ...] = ()
    permissions: tuple[KeyValue, ...] = ()
    outputs: tuple[KeyValue, ...] = ()
    env: tuple[KeyValue, ...] = ()
    steps: tuple[StepSpec, ...] = ()
    plan_binding: PlanBinding | None = None

    def __post_init__(self) -> None:
        _validate_identifier(self.job_id, label="job_id")
        if self.gate is not None and self.if_expr is not None:
            raise ValueError(f"job {self.job_id!r} cannot set both `gate` and `if_expr`")

    def effective_needs(self) -> tuple[str, ...]:
        groups: list[tuple[str, ...]] = [self.needs]
        if self.gate is not None:
            groups.append(self.gate.needs)
        if isinstance(self.timeout_minutes, Expr):
            groups.append(self.timeout_minutes.needs_jobs)
        for item in self.with_inputs:
            if isinstance(item.value, Expr):
                groups.append(item.value.needs_jobs)
        return _merge_unique(tuple(groups))

    def effective_if(self) -> str | None:
        return self.gate.expression if self.gate is not None else self.if_expr


@dataclass(frozen=True)
class WorkflowSpec:
    """Typed GitHub Actions workflow specification for deterministic YAML rendering."""

    name: str
    on_block: str
    jobs: tuple[JobSpec, ...]
    run_name: str | None = None
    concurrency: ConcurrencySpec | None = None
    permissions: tuple[KeyValue, ...] = ()
    header_comment: str | None = None


@dataclass(frozen=True)
class SyncResult:
    """Result of `check_workflow_sync(spec, yaml_path)`."""

    in_sync: bool
    path: str
    diff: str


def _yaml_quote_str(text: str) -> str:
    escaped = text.replace("'", "''")
    return f"'{escaped}'"


def _yaml_scalar(value: ScalarOrExpr) -> str:
    if isinstance(value, Expr):
        return _yaml_scalar(value.as_gha())
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if value.startswith(_GHA_EXPR_PREFIX) and "\n" not in value and ": " not in value and " #" not in value:
        return value
    if value.lower() in _YAML_SPECIAL_SCALARS or not _YAML_PLAIN_OK_RE.match(value):
        return _yaml_quote_str(value)
    return value


def _render_kv_block(title: str, entries: tuple[KeyValue, ...], indent: int) -> list[str]:
    if not entries:
        return []
    pad = " " * indent
    inner = " " * (indent + 2)
    lines = [f"{pad}{title}:"]
    for entry in entries:
        val = entry.value
        if isinstance(val, str) and "\n" in val:
            lines.append(f"{inner}{entry.key}: |")
            for sub in val.splitlines():
                lines.append(f"{inner}  {sub}" if sub else "")
        else:
            lines.append(f"{inner}{entry.key}: {_yaml_scalar(val)}")
    return lines


@dataclass(frozen=True)
class _RenderedEntry:
    key: str
    rendered: str


def _render_step(step: StepSpec, indent: int) -> list[str]:
    pad = " " * indent
    cont = " " * (indent + 2)
    entries: list[_RenderedEntry] = []
    if step.name is not None:
        entries.append(_RenderedEntry("name", _yaml_scalar(step.name)))
    if step.id is not None:
        entries.append(_RenderedEntry("id", _yaml_scalar(step.id)))
    if step.if_expr is not None:
        entries.append(_RenderedEntry("if", _yaml_scalar(step.if_expr)))
    if step.uses is not None:
        entries.append(_RenderedEntry("uses", _yaml_scalar(step.uses)))
    if step.continue_on_error:
        entries.append(_RenderedEntry("continue-on-error", "true"))

    lines: list[str] = []
    for idx, entry in enumerate(entries):
        prefix = f"{pad}- " if idx == 0 else cont
        lines.append(f"{prefix}{entry.key}: {entry.rendered}")

    lines.extend(_render_kv_block("with", step.with_inputs, indent + 2))
    lines.extend(_render_kv_block("env", step.env, indent + 2))
    if step.run is not None:
        prefix = f"{pad}- " if not lines else cont
        if "\n" in step.run:
            lines.append(f"{prefix}run: |")
            for sub in step.run.splitlines():
                lines.append(f"{cont}  {sub}" if sub else "")
        else:
            lines.append(f"{prefix}run: {_yaml_scalar(step.run)}")
    return lines


def _render_runs_on(runs_on: str | tuple[str, ...], indent: int) -> str:
    pad = " " * indent
    if isinstance(runs_on, tuple):
        items = ", ".join(_yaml_scalar(item) for item in runs_on)
        return f"{pad}runs-on: [{items}]"
    return f"{pad}runs-on: {_yaml_scalar(runs_on)}"


def _render_needs(needs: tuple[str, ...], indent: int) -> str:
    pad = " " * indent
    if len(needs) == 1:
        return f"{pad}needs: {needs[0]}"
    return f"{pad}needs: [{', '.join(needs)}]"


def _render_job(job: JobSpec) -> list[str]:
    lines: list[str] = []
    if job.plan_binding is not None:
        lines.append(f"  {job.plan_binding.comment()}")
    lines.append(f"  {job.job_id}:")
    if job.name is not None:
        lines.append(f"    name: {_yaml_scalar(job.name)}")
    needs = job.effective_needs()
    if needs:
        lines.append(_render_needs(needs, 4))
    eff_if = job.effective_if()
    if eff_if is not None:
        lines.append(f"    if: {_yaml_scalar(eff_if)}")
    if job.runs_on is not None:
        lines.append(_render_runs_on(job.runs_on, 4))
    if job.timeout_minutes is not None:
        lines.append(f"    timeout-minutes: {_yaml_scalar(job.timeout_minutes)}")
    if job.uses is not None:
        lines.append(f"    uses: {_yaml_scalar(job.uses)}")
    lines.extend(_render_kv_block("with", job.with_inputs, 4))
    lines.extend(_render_kv_block("permissions", job.permissions, 4))
    lines.extend(_render_kv_block("outputs", job.outputs, 4))
    lines.extend(_render_kv_block("env", job.env, 4))
    if job.steps:
        lines.append("    steps:")
        for step in job.steps:
            lines.extend(_render_step(step, 6))
    return lines


def render_workflow_yaml(spec: WorkflowSpec) -> str:
    """Render a `WorkflowSpec` deterministically into GitHub Actions YAML."""

    lines: list[str] = []
    if spec.header_comment:
        for raw in spec.header_comment.rstrip().splitlines():
            lines.append(raw if raw.startswith("#") else f"# {raw}")
        lines.append("")
    lines.append(f"name: {_yaml_scalar(spec.name)}")
    if spec.run_name is not None:
        lines.append(f"run-name: {_yaml_scalar(spec.run_name)}")
    lines.append("")
    lines.append("on:")
    for raw in spec.on_block.strip("\n").splitlines():
        lines.append(f"  {raw}" if raw else "")
    if spec.concurrency is not None:
        lines.append("")
        lines.append("concurrency:")
        lines.append(f"  group: {_yaml_scalar(spec.concurrency.group)}")
        lines.append(f"  cancel-in-progress: {_yaml_scalar(spec.concurrency.cancel_in_progress)}")
    if spec.permissions:
        lines.append("")
        lines.extend(_render_kv_block("permissions", spec.permissions, 0))
    lines.append("")
    lines.append("jobs:")
    for idx, job in enumerate(spec.jobs):
        if idx > 0:
            lines.append("")
        lines.extend(_render_job(job))
    return "\n".join(lines).rstrip() + "\n"


def check_workflow_sync(spec: WorkflowSpec, yaml_path: Path) -> SyncResult:
    """Verify `yaml_path` matches `render_workflow_yaml(spec)` byte-for-byte."""

    expected = render_workflow_yaml(spec)
    actual = yaml_path.read_text(encoding="utf-8") if yaml_path.is_file() else ""
    if actual == expected:
        return SyncResult(in_sync=True, path=str(yaml_path), diff="")
    diff = "".join(
        difflib.unified_diff(
            actual.splitlines(keepends=True),
            expected.splitlines(keepends=True),
            fromfile=f"a/{yaml_path.name}",
            tofile=f"b/{yaml_path.name}",
        )
    )
    return SyncResult(in_sync=False, path=str(yaml_path), diff=diff)
