"""REL-016: require successful GitHub publication before registry distribution."""

from __future__ import annotations

import re
from dataclasses import dataclass
from enum import Enum, auto
from graphlib import CycleError, TopologicalSorter
from pathlib import Path

from ci_lint.finding import Finding, Status
from ci_lint.rules.forge_quick import _job_lines
from ci_lint.rules.release_channels import release_scope
from ci_lint.rules.release_recompute import reachable_from_release
from ci_lint.rules.release_sdist_gate import _GH_RELEASE_PUBLISH_RE, _PYPI_PUBLISH_RE, _needs_of
from ci_lint.workflow_scan import as_dict, jobs_of, load_workflows, steps_of
from ci_lint.yaml_io import LoadStatus, YamlValue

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
_BYPASS = re.compile(r"\b(?:always|failure|cancelled)\s*\(")


def _events(job: dict[str, YamlValue]) -> list[Event]:
    result: list[Event] = []
    for step in steps_of(job):
        if not reachable_from_release(step.get("if")):
            continue
        command = str(step.get("uses") or step.get("run") or "")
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


def _predecessors(job: dict[str, YamlValue], completed: dict[str, set[Event]], events: list[Event]) -> set[Event]:
    history: set[Event] = set()
    for parent in _needs_of(job):
        history.update(completed.get(parent, set()))
    condition = str(job.get("if", ""))
    if _BYPASS.search(condition):
        if "needs." not in condition and (Event.PYPI in events or Event.NPM in events):
            return set()
        if history.intersection({Event.GITHUB, Event.PYPI}):
            history.add(Event.REVIEW)
    return history


def check_rel_016(repo_root: Path) -> list[Finding]:
    findings: list[Finding] = []
    for wf in release_scope([item for item in load_workflows(repo_root) if item.status == LoadStatus.OK]):
        jobs = jobs_of(as_dict(wf.document))
        events = {name: _events(job) for name, job in jobs.items() if reachable_from_release(job.get("if"))}
        channels = {event for sequence in events.values() for event in sequence}
        completed: dict[str, set[Event]] = {}
        for name in _order({key: _needs_of(job) for key, job in jobs.items()}):
            if name not in events:
                continue
            history = _predecessors(jobs[name], completed, events[name])
            for event in events[name]:
                problem = _problem(event, history, channels)
                if problem:
                    status, reason = problem.status, problem.reason
                    text = (repo_root / wf.path).read_text(encoding="utf-8")
                    findings.append(
                        Finding(
                            rule=RULE,
                            path=wf.path,
                            line=_job_lines(text, name).header_line,
                            status=status,
                            message=f"{name} ({event.name}): {reason}",
                            fix="Chain needs through GitHub Release, download and check SHA256SUMS, then publish the copies to PyPI and optionally npm (docs/policy-general.md#github-first-distribution-rel-016).",
                        )
                    )
                _record(history, event)
            completed[name] = history
    return findings
