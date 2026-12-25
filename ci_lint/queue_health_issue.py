"""`ci-lint queue-health --open-issue`: one issue per repository and event.

An issue is ours only when its body's FIRST line is the exact marker; nothing
else is ever read as state, edited, commented on or closed. The second line
keeps the state: flagged windows (left out of later baselines, also after the
issue closes) and the healthy streak. Three consecutive healthy windows close it.
"""

from __future__ import annotations

import json
import re
import urllib.parse
from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import StrEnum

from ci_lint.cargo_messages import JsonValue
from ci_lint.github_api import GitHubApiError
from ci_lint.queue_health import Interval, Report, Verdict
from ci_lint.queue_health_fetch import API_ROOT, Api, Unavailable
from ci_lint.queue_health_render import iso, render_markdown

HEALTHY_TO_CLOSE = 3
_STATE_RE = re.compile(r"^<!-- ci-lint-queue-health-state: (\{.*\}) -->$")
_KEEP = timedelta(days=60)


def issue_marker(repo: str, event: str) -> str:
    return f"<!-- ci-lint-queue-health: repo={repo} event={event} -->"


@dataclass(frozen=True)
class IssueState:
    flagged: tuple[Interval, ...] = ()
    healthy_streak: int = 0
    last_healthy_end: datetime | None = None


@dataclass(frozen=True)
class Tracked:
    label: str
    number: int | None = None  # the open issue, if any
    state: IssueState = IssueState()
    flagged: tuple[Interval, ...] = ()  # of every marked issue, open or closed
    error: str | None = None


class Action(StrEnum):
    NONE = "none"
    CREATE = "create"
    UPDATE = "update"
    CLOSE = "close"


@dataclass(frozen=True)
class IssueAction:
    kind: Action
    repo: str = ""
    label: str = ""
    number: int | None = None
    title: str = ""
    body: str = ""
    comment: str = ""


def _parse_time(value: JsonValue) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


def parse_state(line: str) -> IssueState:
    match = _STATE_RE.match(line)
    try:
        raw = json.loads(match.group(1)) if match else None
    except json.JSONDecodeError:
        raw = None
    if not isinstance(raw, dict):
        return IssueState()
    flagged: list[Interval] = []
    pairs = raw.get("flagged")
    for pair in pairs if isinstance(pairs, list) else []:
        if isinstance(pair, list) and len(pair) == 2:
            start, end = _parse_time(pair[0]), _parse_time(pair[1])
            if start and end:
                flagged.append(Interval(start, end))
    streak = raw.get("healthy_streak")
    return IssueState(
        tuple(flagged), streak if isinstance(streak, int) else 0, _parse_time(raw.get("last_healthy_end"))
    )


def render_state(state: IssueState) -> str:
    payload: dict[str, JsonValue] = {
        "flagged": [[iso(f.start), iso(f.end)] for f in state.flagged],
        "healthy_streak": state.healthy_streak,
        "last_healthy_end": iso(state.last_healthy_end) if state.last_healthy_end else None,
    }
    return f"<!-- ci-lint-queue-health-state: {json.dumps(payload)} -->"


def read_tracked(api: Api, repo: str, event: str, label: str) -> Tracked:
    marker = issue_marker(repo, event)
    flagged: list[Interval] = []
    open_number: int | None = None
    open_state = IssueState()
    for page in range(1, 11):
        query = urllib.parse.urlencode({"state": "all", "labels": label, "per_page": 100, "page": page})
        try:
            body = api.get(f"/repos/{repo}/issues?{query}")
        except Unavailable as exc:
            return Tracked(label, error=str(exc))
        if not isinstance(body, list):
            return Tracked(label, error="listing issues failed")
        for item in body:
            if not isinstance(item, dict) or "pull_request" in item:
                continue
            text, number = item.get("body"), item.get("number")
            lines = text.splitlines() if isinstance(text, str) else []
            if not lines or lines[0] != marker or not isinstance(number, int):
                continue
            state = parse_state(lines[1] if len(lines) > 1 else "")
            flagged += state.flagged
            if item.get("state") == "open" and (open_number is None or number < open_number):
                open_number, open_state = number, state
        if len(body) < 100:
            break
    ordered = tuple(sorted(set(flagged), key=lambda f: (f.start, f.end)))
    return Tracked(label, open_number, open_state, ordered)


def _body(report: Report, state: IssueState) -> str:
    return "\n".join([issue_marker(report.repo, report.event), render_state(state), "", render_markdown(report)])


def _recent(flagged: set[Interval], now: datetime) -> tuple[Interval, ...]:
    return tuple(sorted((f for f in flagged if f.end > now - _KEEP), key=lambda f: (f.start, f.end)))


def _on_regression(report: Report, tracked: Tracked) -> IssueAction:
    if tracked.number is None and not report.confirmed:
        return IssueAction(Action.NONE)
    flagged = set(tracked.state.flagged) | {report.interval}
    if report.previous_breached:
        flagged.add(report.previous)
    state = IssueState(_recent(flagged, report.interval.end))
    return IssueAction(
        Action.CREATE if tracked.number is None else Action.UPDATE,
        repo=report.repo,
        label=tracked.label,
        number=tracked.number,
        title=f"ci-health: {report.repo} {report.event} regressed",
        body=_body(report, state),
        comment="" if tracked.number is None else render_markdown(report),
    )


def _on_healthy(report: Report, tracked: Tracked) -> IssueAction:
    if tracked.number is None:
        return IssueAction(Action.NONE)
    last = tracked.state.last_healthy_end
    # Repeated calls over (nearly) the same window count once.
    if last is not None and report.interval.end - last < (report.interval.end - report.interval.start) * 0.75:
        return IssueAction(Action.NONE)
    streak = tracked.state.healthy_streak + 1
    state = IssueState(tracked.state.flagged, streak, report.interval.end)
    close = streak >= HEALTHY_TO_CLOSE
    return IssueAction(
        Action.CLOSE if close else Action.UPDATE,
        repo=report.repo,
        label=tracked.label,
        number=tracked.number,
        body=_body(report, state),
        comment=f"{HEALTHY_TO_CLOSE} consecutive healthy windows; closing.\n\n{render_markdown(report)}"
        if close
        else "",
    )


def plan_issue(report: Report, tracked: Tracked) -> IssueAction:
    """Incomplete or insufficient data never creates, edits or closes."""

    if tracked.error or report.problems:
        return IssueAction(Action.NONE)
    if report.verdict is Verdict.REGRESSED:
        return _on_regression(report, tracked)
    if report.verdict is Verdict.HEALTHY:
        return _on_healthy(report, tracked)
    return IssueAction(Action.NONE)


def _send(api: Api, path: str, method: str, payload: dict[str, JsonValue]) -> str | None:
    api.calls += 1
    try:
        response = api.transport(f"{API_ROOT}{path}", method, payload)
    except GitHubApiError as exc:
        return str(exc)
    return None if response.status in (200, 201) else f"{method} {path}: HTTP {response.status}"


def apply_issue(api: Api, action: IssueAction) -> str | None:
    """Perform `action`; None on success, else what failed."""

    if action.kind is Action.NONE:
        return None
    base = f"/repos/{action.repo}/issues"
    if action.kind is Action.CREATE:
        return _send(api, base, "POST", {"title": action.title, "body": action.body, "labels": [action.label]})
    if action.comment:
        error = _send(api, f"{base}/{action.number}/comments", "POST", {"body": action.comment})
        if error:
            return error
    payload: dict[str, JsonValue] = {"body": action.body}
    if action.kind is Action.CLOSE:
        payload["state"] = "closed"
    return _send(api, f"{base}/{action.number}", "PATCH", payload)
