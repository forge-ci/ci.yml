"""RUN-008: a private repository never uses a GitHub-hosted runner
(forge-ci/ci.yml#684, docs/policy-general.md).

Visibility comes from typed input only, never from a network call or a guess:
`[repo] visibility` in ci.toml, the Actions event payload
(`repository.private`) when it describes the checkout being linted, or the
repository payload `ci-lint fleet scan` already holds. Either source saying
`private` makes the repository private. With neither, the rule reports
nothing and `precheck` prints that it was not checked.

A hosted label is looked for wherever a value can become `runs-on`: the
literal forms (string, list, `group:`/`labels:`), string literals an
expression can evaluate to, `matrix.*` and `inputs.*` values, `needs.*`
outputs, `with:` values handed to reusable workflows, the `pool-select`
`fallback` (hosted by default) and ci.toml `[platforms.*].runs-on`.
`vars.*` values and the inside of a remote reusable workflow are not in the
checkout and are not judged.
"""

from __future__ import annotations

import json
import os
import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

from ci_lint.finding import Finding
from ci_lint.rules.forge_quick import _job_lines
from ci_lint.rules.workflows import _POOL_SELECT_ACTION_RE, is_forge_pool_label
from ci_lint.workflow_scan import (
    ParsedYamlFile,
    as_dict,
    get_on_section,
    jobs_of,
    load_composite_actions,
    load_workflows,
    steps_of,
)
from ci_lint.yaml_io import LoadStatus, YamlValue

RULE = "RUN-008"
PRIVATE = "private"
PUBLIC = "public"
VISIBILITIES: tuple[str, ...] = (PRIVATE, PUBLIC)

_HOSTED = (
    r"(?:ubuntu-(?:latest|slim|\d{2}\.\d{2})|windows-(?:latest|20\d\d|11)|macos-(?:latest|\d{2}))"
    r"(?:-(?:arm|intel|large|xlarge|vs2026|\d+-cores))*"
)
_HOSTED_RE = re.compile(_HOSTED, re.IGNORECASE)
_HOSTED_TOKEN_RE = re.compile(rf"(?<![\w.-]){_HOSTED}(?![\w-]|\.\w)", re.IGNORECASE)
_HOSTED_PREFIX_RE = re.compile(r"^(?:ubuntu|windows|macos)-(?:\{\d\}|\$\{\{)", re.IGNORECASE)
_HOSTED_GROUP = "github actions"
_LITERAL_RE = re.compile(r"'((?:[^']|'')*)'")
_COMPARED_BEFORE_RE = re.compile(r"(?:[=!]=|\b(?:contains|startsWith|endsWith)\([^()]*,)\s*$")
_COMPARED_AFTER_RE = re.compile(r"^\s*[=!]=")
_INDEX_RE = re.compile(r"\[\s*'([A-Za-z0-9_-]+)'\s*\]")
_MATRIX_RE = re.compile(r"\bmatrix\.([A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*)")
_INPUT_RE = re.compile(r"(?<![\w.])(?:github\.event\.)?inputs\.([A-Za-z0-9_-]+)")
_NEEDS_RE = re.compile(r"\bneeds\.([A-Za-z0-9_-]+)\.outputs\.([A-Za-z0-9_-]+)")
_STEP_OUTPUT_RE = re.compile(r"\bsteps\.([A-Za-z0-9_-]+)\.outputs\.")
_RUNNER_KEY_RE = re.compile(r"runs?[-_]?on|runner|(?:^|[-_])os$|labels?$|fallback", re.IGNORECASE)
_LOCAL_CALL = "./"
_MAX_DEPTH = 6

_FIX = (
    "route the job to a self-hosted runner (`[self-hosted, forge-quick]` for short jobs, a "
    "`pool-select` lease with a self-hosted `fallback:` for heavy ones); there is no self-hosted "
    "macOS, Windows or Linux arm64 runner, so cross-build those targets"
)


# ── visibility ───────────────────────────────────────────────────────────


def _event_visibility(repo_root: Path) -> str | None:
    """`repository.private` from the Actions event, when it is about this checkout."""

    path = os.environ.get("GITHUB_EVENT_PATH")
    workspace = os.environ.get("GITHUB_WORKSPACE")
    # act synthesizes its event payload, so it says nothing about the repository.
    if not path or not workspace or os.environ.get("ACT") == "true":
        return None
    try:
        if Path(workspace).resolve() != repo_root.resolve():
            return None
        payload = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    repository = payload.get("repository") if isinstance(payload, dict) else None
    if not isinstance(repository, dict):
        return None
    slug = os.environ.get("GITHUB_REPOSITORY")
    if slug and repository.get("full_name") != slug:
        return None
    private = repository.get("private")
    if not isinstance(private, bool):
        return None
    return PRIVATE if private else PUBLIC


def repo_visibility(repo_root: Path, declared: str | None) -> str | None:
    """"private", "public", or None when nothing typed says which."""

    sources = (declared, _event_visibility(repo_root))
    if PRIVATE in sources:
        return PRIVATE
    return PUBLIC if PUBLIC in sources else None


# ── value analysis ───────────────────────────────────────────────────────


@dataclass(frozen=True)
class _Scope:
    """Where a value is evaluated: its workflow document and job."""

    doc: dict[str, YamlValue] = field(default_factory=dict)
    job: dict[str, YamlValue] = field(default_factory=dict)
    seen: frozenset[str] = frozenset()

    def entering(self, ref: str, job: dict[str, YamlValue] | None = None) -> _Scope | None:
        if ref in self.seen or len(self.seen) >= _MAX_DEPTH:
            return None
        return _Scope(self.doc, self.job if job is None else job, self.seen | {ref})


def _json_value(text: str) -> YamlValue:
    if text.strip()[:1] not in ('[', '{', '"'):
        return None
    try:
        return json.loads(text)
    except ValueError:
        return None


def _is_self_hosted_set(items: list[YamlValue], alternatives: bool) -> bool:
    """A label list is one runner that must carry every label. Among matrix
    alternatives only an explicit `self-hosted` marks a list as such a set."""

    low = [item.strip().lower() for item in items if isinstance(item, str)]
    return "self-hosted" in low or (not alternatives and any(is_forge_pool_label(x) for x in low))


def _hosted(value: YamlValue, scope: _Scope, alternatives: bool = False) -> set[str]:
    """Hosted labels `value` can put on a job."""

    if isinstance(value, str):
        if "${{" in value:
            return _hosted_expr(value, scope)
        parsed = _json_value(value)
        if parsed is not None:
            return _hosted(parsed, scope, alternatives)
        text = value.strip()
        return {text} if _HOSTED_RE.fullmatch(text) else set()
    if isinstance(value, list):
        if _is_self_hosted_set(value, alternatives):
            return set()
        return set().union(*(_hosted(item, scope, alternatives) for item in value), set())
    if isinstance(value, dict):
        return set().union(*(_hosted(item, scope, alternatives) for item in value.values()), set())
    return set()


def _hosted_runs_on(runs_on: YamlValue, scope: _Scope) -> set[str]:
    if not isinstance(runs_on, dict):
        return _hosted(runs_on, scope)
    group = runs_on.get("group")
    found = _hosted(runs_on.get("labels"), scope)
    if isinstance(group, str):
        if group.strip().lower() == _HOSTED_GROUP:
            found.add(f"group: {group.strip()}")
        elif "${{" in group:
            found |= _hosted_expr(group, scope)
    return found


def _literal_labels(expr: str, scope: _Scope) -> set[str]:
    found: set[str] = set()
    for match in _LITERAL_RE.finditer(expr):
        if _COMPARED_BEFORE_RE.search(expr[: match.start()]) or _COMPARED_AFTER_RE.match(expr[match.end() :]):
            continue
        literal = match.group(1).replace("''", "'")
        if _HOSTED_PREFIX_RE.match(literal):
            found.add(literal)
        else:
            found |= _hosted(literal, scope)
    return found


def _hosted_expr(value: str, scope: _Scope) -> set[str]:
    expr = _INDEX_RE.sub(r".\1", value)
    found = _literal_labels(expr, scope)
    if _HOSTED_PREFIX_RE.match(expr.strip()):
        found.add(expr.strip())
    for match in _MATRIX_RE.finditer(expr):
        found |= _hosted_matrix(match.group(1), scope)
    for match in _INPUT_RE.finditer(expr):
        found |= _hosted_input(match.group(1), scope)
    for match in _NEEDS_RE.finditer(expr):
        found |= _hosted_needs(match.group(1), match.group(2), scope)
    return found


def _pick(value: YamlValue, fields: list[str]) -> YamlValue:
    for name in fields:
        if not isinstance(value, dict):
            return value if isinstance(value, str) else None
        value = value.get(name)
    return value


def _hosted_matrix(path: str, scope: _Scope) -> set[str]:
    inner = scope.entering(f"matrix.{path}")
    if inner is None:
        return set()
    matrix = as_dict(scope.job.get("strategy")).get("matrix")
    if isinstance(matrix, str):
        return _hosted_alternatives(matrix, inner)
    head, *fields = path.split(".")
    entries = as_dict(matrix)
    include = entries.get("include")
    found: set[str] = set()
    for source in (entries.get(head), include):
        if isinstance(source, str):
            found |= _hosted_alternatives(source, inner)
    values: list[YamlValue] = []
    top = entries.get(head)
    if isinstance(top, list):
        values.extend(top)
    if isinstance(include, list):
        values.extend(entry[head] for entry in include if isinstance(entry, dict) and head in entry)
    for value in values:
        found |= _hosted(_pick(value, fields), inner)
    return found


def _hosted_alternatives(value: str, scope: _Scope) -> set[str]:
    """A matrix (or dimension) built by one expression: every literal and
    output it reads is a list of alternatives."""

    expr = _INDEX_RE.sub(r".\1", value)
    found: set[str] = set()
    for match in _LITERAL_RE.finditer(expr):
        parsed = _json_value(match.group(1).replace("''", "'"))
        if parsed is not None:
            found |= _hosted(parsed, scope, alternatives=True)
    if not found:
        found = _literal_labels(expr, scope)
    for match in _NEEDS_RE.finditer(expr):
        found |= _hosted_needs(match.group(1), match.group(2), scope)
    for match in _INPUT_RE.finditer(expr):
        found |= _hosted_input(match.group(1), scope)
    return found


def _hosted_input(name: str, scope: _Scope) -> set[str]:
    """The callee side of an input: its default and its dispatch choices.
    Values passed by a caller are judged at the call."""

    inner = scope.entering(f"inputs.{name}")
    if inner is None:
        return set()
    on = get_on_section(scope.doc)
    found: set[str] = set()
    for trigger in ("workflow_call", "workflow_dispatch"):
        spec = as_dict(as_dict(as_dict(on.get(trigger)).get("inputs")).get(name))
        found |= _hosted(spec.get("default"), inner)
        found |= _hosted(spec.get("options"), inner, alternatives=True)
    return found


def _script_labels(step: dict[str, YamlValue]) -> set[str]:
    """Hosted labels a step's script, env or arguments name outright."""

    texts = [v for part in ("env", "with") for v in as_dict(step.get(part)).values() if isinstance(v, str)]
    run = step.get("run")
    if isinstance(run, str):
        texts.extend(line for line in run.splitlines() if not line.lstrip().startswith("#"))
    return {token for text in texts for token in _HOSTED_TOKEN_RE.findall(text)}


def _hosted_needs(job_id: str, output: str, scope: _Scope) -> set[str]:
    job = jobs_of(scope.doc).get(job_id)
    inner = None if job is None else scope.entering(f"needs.{job_id}.{output}", job)
    if job is None or inner is None:
        return set()
    value = as_dict(job.get("outputs")).get(output)
    if not isinstance(value, str):
        return set()
    found = _hosted(value, inner)
    wanted = set(_STEP_OUTPUT_RE.findall(value))
    for step in steps_of(job):
        uses = step.get("uses")
        # A pool-select step's fallback is its own finding.
        if step.get("id") in wanted and not (isinstance(uses, str) and _POOL_SELECT_ACTION_RE.search(uses)):
            found |= _script_labels(step)
    return found


# ── reusable workflows ───────────────────────────────────────────────────


def _referenced_inputs(value: YamlValue) -> set[str]:
    return set(_INPUT_RE.findall(_INDEX_RE.sub(r".\1", json.dumps(value))))


def _callee_path(job: dict[str, YamlValue]) -> str | None:
    uses = job.get("uses")
    if isinstance(uses, str) and uses.startswith(_LOCAL_CALL):
        return uses[len(_LOCAL_CALL) :].partition("@")[0]
    return None


def _runner_inputs(path: str, workflows: tuple[ParsedYamlFile, ...], seen: frozenset[str]) -> set[str]:
    """Inputs of the local reusable workflow at `path` that reach a `runs-on`."""

    if path in seen:
        return set()
    names: set[str] = set()
    doc = next((as_dict(wf.document) for wf in workflows if wf.path == path), {})
    for job in jobs_of(doc).values():
        sinks: list[YamlValue] = [job.get("runs-on")]
        if "matrix." in json.dumps(job.get("runs-on")):
            sinks.append(as_dict(job.get("strategy")).get("matrix"))
        sinks.extend(
            as_dict(step.get("with")).get("fallback")
            for step in steps_of(job)
            if isinstance(step.get("uses"), str) and _POOL_SELECT_ACTION_RE.search(str(step.get("uses")))
        )
        callee = _callee_path(job)
        if callee is not None:
            forwarded = _runner_inputs(callee, workflows, seen | {path})
            sinks.extend(v for k, v in as_dict(job.get("with")).items() if k in forwarded)
        for sink in sinks:
            names |= _referenced_inputs(sink)
    return names


# ── findings ─────────────────────────────────────────────────────────────


def _finding(path: str, line: int | None, where: str, labels: set[str]) -> Finding:
    named = ", ".join(f"'{label}'" for label in sorted(labels))
    return Finding(
        rule=RULE,
        path=path,
        line=line,
        message=f"{where} can select a GitHub-hosted runner ({named}) in a private repository",
        fix=_FIX,
    )


def _pool_select_findings(path: str, line: int | None, where: str, steps: list[dict[str, YamlValue]],
                          scope: _Scope) -> list[Finding]:
    findings: list[Finding] = []
    for step in steps:
        uses = step.get("uses")
        if not isinstance(uses, str) or not _POOL_SELECT_ACTION_RE.search(uses):
            continue
        fallback = as_dict(step.get("with")).get("fallback")
        labels = {"ubuntu-latest"} if fallback in (None, "") else _hosted(fallback, scope)
        if labels:
            findings.append(_finding(path, line, f"the pool-select `fallback` of {where}", labels))
    return findings


def _job_findings(
    wf: ParsedYamlFile, text: str, job_id: str, workflows: tuple[ParsedYamlFile, ...]
) -> list[Finding]:
    doc = as_dict(wf.document)
    job = jobs_of(doc)[job_id]
    scope = _Scope(doc, job)
    loc = _job_lines(text, job_id)
    findings: list[Finding] = []
    labels = _hosted_runs_on(job.get("runs-on"), scope)
    if labels:
        line = loc.runs_on_line or loc.header_line
        findings.append(_finding(wf.path, line, f"jobs.{job_id}.runs-on", labels))
    findings.extend(_pool_select_findings(wf.path, loc.header_line, f"jobs.{job_id}", steps_of(job), scope))
    if "uses" not in job:
        return findings
    callee = _callee_path(job)
    wanted = None if callee is None else _runner_inputs(callee, workflows, frozenset())
    for key, value in as_dict(job.get("with")).items():
        if (key in wanted) if wanted is not None else bool(_RUNNER_KEY_RE.search(key)):
            passed = _hosted(value, scope)
            if passed:
                findings.append(_finding(wf.path, loc.header_line, f"jobs.{job_id}.with.{key}", passed))
    return findings


def _platform_findings(repo_root: Path) -> list[Finding]:
    try:
        with (repo_root / "ci.toml").open("rb") as handle:
            platforms = tomllib.load(handle).get("platforms")
    except (OSError, tomllib.TOMLDecodeError):
        return []
    findings: list[Finding] = []
    for pid, table in sorted(platforms.items()) if isinstance(platforms, dict) else ():
        label = table.get("runs-on") if isinstance(table, dict) else None
        if isinstance(label, str) and _HOSTED_RE.fullmatch(label.strip()):
            findings.append(_finding("ci.toml", None, f"[platforms.{pid}].runs-on", {label.strip()}))
    return findings


def hosted_hits(repo_root: Path) -> list[Finding]:
    """Every place this checkout can select a hosted runner, whatever its visibility."""

    workflows = tuple(wf for wf in load_workflows(repo_root) if wf.status == LoadStatus.OK)
    findings: list[Finding] = []
    for wf in workflows:
        try:
            text = (repo_root / wf.path).read_text(encoding="utf-8")
        except OSError:
            text = ""
        for job_id in jobs_of(as_dict(wf.document)):
            findings.extend(_job_findings(wf, text, job_id, workflows))
    for action in load_composite_actions(repo_root):
        if action.status != LoadStatus.OK:
            continue
        steps = steps_of(as_dict(as_dict(action.document).get("runs")))
        findings.extend(_pool_select_findings(action.path, None, "this action", steps, _Scope()))
    findings.extend(_platform_findings(repo_root))
    return findings


@dataclass(frozen=True)
class Run008Result:
    findings: list[Finding]
    private: bool
    # Set when hosted labels exist but nothing says whether the repository is private.
    note: str | None = None


def check_run_008(repo_root: Path, declared: str | None) -> Run008Result:
    visibility = repo_visibility(repo_root, declared)
    if visibility == PRIVATE:
        return Run008Result(hosted_hits(repo_root), True)
    if visibility is None:
        count = len(hosted_hits(repo_root))
        if count:
            return Run008Result(
                [],
                False,
                f"RUN-008: not checked: {count} GitHub-hosted runner reference(s) and repository visibility "
                'is unknown; declare `visibility = "private"` or `"public"` under `[repo]` in ci.toml',
            )
    return Run008Result([], False)
