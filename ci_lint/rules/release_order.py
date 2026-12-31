"""REL-016: require successful GitHub publication before registry distribution."""

from __future__ import annotations

import re
from dataclasses import dataclass
from enum import Enum, auto
from graphlib import CycleError, TopologicalSorter
from pathlib import Path

from ci_lint.finding import Finding, Status
from ci_lint.gha_ast import JobAst, ScalarField, WorkflowAst, parse_workflow_ast
from ci_lint.rules.release_channels import release_scope
from ci_lint.rules.release_recompute import reachable_from_release
from ci_lint.rules.release_sdist_gate import _GH_RELEASE_PUBLISH_RE, _PYPI_PUBLISH_RE
from ci_lint.workflow_scan import load_workflows
from ci_lint.yaml_io import LoadStatus

RULE = "REL-016"


class Event(Enum):
    REVIEW = auto()
    GITHUB = auto()
    FETCH = auto()
    VERIFIED = auto()
    PYPI = auto()
    NPM = auto()


_PATTERNS = (
    (Event.GITHUB, _GH_RELEASE_PUBLISH_RE),
    (Event.FETCH, re.compile(r"\bgh\s+release\s+download\b")),
    (Event.VERIFIED, re.compile(r"\bsha256sum\s+(?:--check|-c)\b")),
    (Event.PYPI, re.compile(_PYPI_PUBLISH_RE.pattern + r"|\buv\s+publish\b", re.I)),
    (Event.NPM, re.compile(r"\bnpm\s+publish\b(?![^\n;&|]*--dry-run)")),
)
_LABELS = {
    Event.PYPI: "PyPI",
    Event.NPM: "npm",
}
_BYPASS = re.compile(r"\b(?:always|failure|cancelled)\s*\(")


def _text(field: ScalarField | None) -> str:
    return field.value if field else ""


def _events(job: JobAst) -> list[Event]:
    result: list[Event] = []
    for step in job.steps:
        if not reachable_from_release(_text(step.if_field)):
            continue
        command = _text(step.uses) or _text(step.run_field)
        for line in command.splitlines():
            if line.lstrip().startswith("#"):
                continue
            matches = [(m.start(), event) for event, pattern in _PATTERNS for m in pattern.finditer(line)]
            result.extend(event for _, event in sorted(matches, key=lambda pair: pair[0]))
    return result


def _order(jobs: dict[str, tuple[str, ...]]) -> list[str]:
    try:
        return list(TopologicalSorter(jobs).static_order())
    except CycleError:
        # Invalid graphs cannot establish a successful predecessor.
        return list(jobs)


def _record(history: set[Event], event: Event) -> None:
    if event == Event.FETCH and Event.GITHUB not in history:
        return
    if event == Event.VERIFIED and Event.FETCH not in history:
        return
    history.add(event)


@dataclass(frozen=True)
class Problem:
    status: Status
    reason: str


def _problem(event: Event, history: set[Event], channels: set[Event]) -> Problem | None:
    if event not in (Event.PYPI, Event.NPM):
        return None
    if Event.GITHUB in channels and Event.GITHUB not in history:
        return Problem(Status.VIOLATION, "missing successful GitHub Release predecessor")
    if event == Event.NPM and Event.PYPI in channels and Event.PYPI not in history:
        return Problem(Status.VIOLATION, "npm must follow successful PyPI publication")
    if Event.REVIEW in history and history.intersection({Event.GITHUB, Event.PYPI}):
        return Problem(Status.NEEDS_REVIEW, "verify conditional predecessor success checks")
    if Event.GITHUB in channels and Event.VERIFIED not in history:
        return Problem(Status.NEEDS_REVIEW, "cannot establish verified GitHub asset readback")
    return None


def _predecessors(job: JobAst, completed: dict[str, set[Event]], events: list[Event]) -> set[Event]:
    history: set[Event] = set()
    for parent in job.needs:
        history.update(completed.get(parent, set()))
    condition = _text(job.if_field)
    if _BYPASS.search(condition):
        if "needs." not in condition and (Event.PYPI in events or Event.NPM in events):
            return set()
        if history.intersection({Event.GITHUB, Event.PYPI}):
            history.add(Event.REVIEW)
    return history


def _check_workflow(workflow: WorkflowAst) -> list[Finding]:
    findings: list[Finding] = []
    jobs = {job.job_id: job for job in workflow.jobs}
    events = {name: _events(job) for name, job in jobs.items() if reachable_from_release(_text(job.if_field))}
    channels = {event for sequence in events.values() for event in sequence}
    completed: dict[str, set[Event]] = {}
    for name in _order({key: job.needs for key, job in jobs.items()}):
        if name not in events:
            continue
        history = _predecessors(jobs[name], completed, events[name])
        for event in events[name]:
            problem = _problem(event, history, channels)
            if problem:
                findings.append(
                    Finding(
                        rule=RULE,
                        path=workflow.path,
                        line=jobs[name].span.line,
                        status=problem.status,
                        message=f"{name} ({_LABELS[event]}): {problem.reason}",
                        fix="Chain needs through GitHub Release, download and check SHA256SUMS, then publish the copies to PyPI and optionally npm (docs/policy-general.md#github-first-distribution-rel-016).",
                    )
                )
            _record(history, event)
        completed[name] = history
    return findings


def check_rel_016(repo_root: Path) -> list[Finding]:
    findings: list[Finding] = []
    for wf in release_scope([item for item in load_workflows(repo_root) if item.status == LoadStatus.OK]):
        parsed = parse_workflow_ast(wf.path, (repo_root / wf.path).read_text(encoding="utf-8"))
        if parsed.workflow is None:
            findings.append(
                Finding(
                    rule=RULE,
                    path=wf.path,
                    status=Status.NEEDS_REVIEW,
                    message=f"publication order was not checked: {parsed.error}",
                    fix="Install PyYAML and run the check again.",
                )
            )
            continue
        findings.extend(_check_workflow(parsed.workflow))
    return findings
