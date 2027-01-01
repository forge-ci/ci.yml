"""The typed view of a checkout that GEN-050 reads: workflows, `ci.toml`
platforms and the `[workspace.metadata.soldr].targets` declaration. Every YAML
and TOML lookup happens here, in `parse_*` functions."""

from __future__ import annotations

import json
import tomllib
from dataclasses import dataclass
from pathlib import Path

from ci_lint import gha_ast as gha
from ci_lint.rules.product_builds import _read_workflow, local_path, parse_events
from ci_lint.rules.workflows import _matrix_platform_lane_key, pool_select_job_ids
from ci_lint.schema import CiToml, load_ci_toml
from ci_lint.workflow_scan import ParsedYamlFile, as_dict, get_on_section, jobs_of, load_workflows, steps_of
from ci_lint.yaml_io import LoadStatus, YamlValue

_MATRIX_MODIFIERS = frozenset({"include", "exclude"})


@dataclass(frozen=True)
class Value:
    """A YAML or JSON value: a string, or entries (`keys` is set for a mapping)."""

    text: str | None = None
    items: tuple[Value, ...] = ()
    keys: tuple[str, ...] = ()

    def get(self, name: str) -> Value | None:
        return next((item for key, item in zip(self.keys, self.items) if key == name), None)


@dataclass(frozen=True)
class Pair:
    name: str
    value: Value


@dataclass(frozen=True)
class Input:
    name: str
    default: Value
    options: Value


@dataclass(frozen=True)
class Dimension:
    head: str
    expression: str | None
    items: tuple[Value, ...]


@dataclass(frozen=True)
class Matrix:
    expression: str | None  # the whole matrix is one expression
    dimensions: tuple[Dimension, ...]
    include_expression: str | None
    legs: tuple[tuple[Pair, ...], ...]  # literal `include` entries


@dataclass(frozen=True)
class Job:
    job_id: str
    needs: tuple[str, ...]
    uses: str
    passed: tuple[Pair, ...]  # `with:`
    runs_on: Value | None  # the labels, whatever the spelling
    lane_key: str | None  # matrix key fed by `ci-lint plan` platform lanes
    matrix: Matrix
    outputs: tuple[Pair, ...]
    script: str  # every step's `run:` and `uses:`
    source: str  # the whole job, as text
    step_uses: tuple[str, ...]
    step_runs: tuple[str, ...]


@dataclass(frozen=True)
class Workflow:
    path: str
    ast: gha.WorkflowAst
    triggers: frozenset[str]
    change_events: tuple[str, ...]  # PR, queue and branch-push triggers
    dispatch_inputs: tuple[Input, ...]
    call_inputs: tuple[Input, ...]
    jobs: tuple[Job, ...]
    pool_jobs: frozenset[str]

    def job(self, job_id: str) -> Job | None:
        return next((job for job in self.jobs if job.job_id == job_id), None)


@dataclass(frozen=True)
class Target:
    triple: str
    runs_on: str
    where: str


@dataclass(frozen=True)
class Checkout:
    ci: CiToml | None
    workflows: tuple[Workflow, ...]
    targets: tuple[Target, ...]

    def workflow(self, path: str) -> Workflow | None:
        return next((wf for wf in self.workflows if wf.path == path), None)


def parse_value(value: object) -> Value:
    if isinstance(value, str):
        return Value(text=value)
    if isinstance(value, dict):
        return Value(items=tuple(map(parse_value, value.values())), keys=tuple(map(str, value)))
    if isinstance(value, list):
        return Value(items=tuple(map(parse_value, value)))
    return Value()


def parse_json(text: str) -> Value:
    """Raises ValueError on text that is not JSON."""
    return parse_value(json.loads(text))


def parse_pairs(value: YamlValue) -> tuple[Pair, ...]:
    return tuple(Pair(str(name), parse_value(item)) for name, item in as_dict(value).items())


def parse_inputs(trigger: YamlValue) -> tuple[Input, ...]:
    specs = as_dict(as_dict(trigger).get("inputs"))
    return tuple(
        Input(str(name), parse_value(as_dict(spec).get("default")), parse_value(as_dict(spec).get("options")))
        for name, spec in specs.items()
    )


def parse_matrix(value: YamlValue) -> Matrix:
    if isinstance(value, str):
        return Matrix(value, (), None, ())
    entries = as_dict(value)
    dimensions: list[Dimension] = []
    for head, item in entries.items():
        if head in _MATRIX_MODIFIERS:
            continue
        expression = item if isinstance(item, str) else None
        dimensions.append(
            Dimension(str(head), expression, tuple(map(parse_value, item)) if isinstance(item, list) else ())
        )
    include = entries.get("include")
    legs = tuple(parse_pairs(leg) for leg in include) if isinstance(include, list) else ()
    return Matrix(None, tuple(dimensions), include if isinstance(include, str) else None, legs)


def parse_job(job_id: str, job: dict[str, YamlValue]) -> Job:  # pyrighter: edge
    runs_on = job.get("runs-on")
    if isinstance(runs_on, dict):
        runs_on = runs_on.get("labels", runs_on.get("group"))
    needs = job.get("needs")
    names = [needs] if isinstance(needs, str) else needs if isinstance(needs, list) else []
    uses = job.get("uses")
    steps = steps_of(job)
    step_uses = tuple(str(step.get("uses", "")) for step in steps)
    step_runs = tuple(str(step.get("run", "")) for step in steps)
    return Job(
        job_id=job_id,
        needs=tuple(name for name in names if isinstance(name, str)),
        uses=local_path(uses.partition("@")[0]) if isinstance(uses, str) else "",
        passed=parse_pairs(job.get("with")),
        runs_on=None if runs_on is None else parse_value(runs_on),
        lane_key=_matrix_platform_lane_key(job),
        matrix=parse_matrix(as_dict(job.get("strategy")).get("matrix")),
        outputs=parse_pairs(job.get("outputs")),
        script="\n".join((*step_runs, *step_uses)),
        source=json.dumps(job, default=str),
        step_uses=step_uses,
        step_runs=step_runs,
    )


def parse_workflow(root: Path, source: ParsedYamlFile) -> Workflow | None:
    ast = _read_workflow(root, source.path)
    if source.status != LoadStatus.OK or ast is None:
        return None
    doc = as_dict(source.document)
    on = get_on_section(doc)
    return Workflow(
        path=source.path,
        ast=ast,
        triggers=frozenset(str(name) for name in on),
        change_events=tuple(parse_events(source)),
        dispatch_inputs=parse_inputs(on.get("workflow_dispatch")),
        call_inputs=parse_inputs(on.get("workflow_call")),
        jobs=tuple(parse_job(job_id, job) for job_id, job in jobs_of(doc).items()),
        pool_jobs=pool_select_job_ids(doc),
    )


def parse_manifest_targets(root: Path) -> tuple[Target, ...]:  # pyrighter: edge
    try:
        cargo = tomllib.loads((root / "Cargo.toml").read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError):
        return ()
    found: list[Target] = []
    for table in ("workspace", "package"):
        soldr = cargo.get(table, {}).get("metadata", {}).get("soldr", {})
        where = f"Cargo.toml [{table}.metadata.soldr].targets"
        found.extend(Target(str(triple), "", where) for triple in soldr.get("targets", []))
    return tuple(found)


def parse_checkout(root: Path) -> Checkout:
    ci = load_ci_toml(root).ci if (root / "ci.toml").is_file() else None
    declared = (
        tuple(Target(p.target, p.runs_on, f"ci.toml [platforms.{pid}]") for pid, p in sorted(ci.platforms.items()))
        if ci is not None
        else ()
    )
    parsed = (parse_workflow(root, source) for source in load_workflows(root))
    return Checkout(ci, tuple(wf for wf in parsed if wf), declared + parse_manifest_targets(root))
