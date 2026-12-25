"""Bounded GitHub reads for `ci-lint queue-health` (#668, GHAPI-001).

Reads go through `gh api` when `gh` is installed -- on a fleet machine that is
the ghd gateway -- and through `ci_lint.github_api` with a token otherwise.

Cost: run listings are bounded by `created=<start>..<end>` (at most 10 pages
per slice); jobs are read for at most `max_runs` runs, sampled evenly by run
id; finished runs' jobs never change and are cached on disk. A rate limit,
a failed read or a truncated listing is reported as a problem, which keeps
the verdict from ever being "healthy".
"""

from __future__ import annotations

import json
import math
import os
import re
import shutil
import subprocess
import urllib.parse
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Callable

from ci_lint.cargo_messages import JsonValue
from ci_lint.github_api import GitHubApiError, default_fetch_status, default_write
from ci_lint.proc import run_captured
from ci_lint.queue_health import Collection, Interval, JobRecord, RunJobs, RunRecord, Slice
from ci_lint.queue_health_config import HealthConfig
from ci_lint.queue_health_render import iso

API_ROOT = "https://api.github.com"
PAGE_SIZE = 100
MAX_PAGES = 10  # GitHub returns at most 1000 runs for one filtered listing
DAY_S = 86400


@dataclass(frozen=True)
class ApiResponse:
    status: int
    body: JsonValue
    remaining: int | None = None
    limit: int | None = None


# (url, method, json payload) -> response; raises GitHubApiError on transport failure.
Transport = Callable[[str, str, "dict[str, JsonValue] | None"], ApiResponse]


class Unavailable(Exception):
    """A read that could not be completed."""


def _header_int(head: str, name: str) -> int | None:
    match = re.search(rf"^{name}:\s*(\d+)", head, re.IGNORECASE | re.MULTILINE)
    return int(match.group(1)) if match else None


def parse_gh_response(text: str) -> ApiResponse:
    """Split `gh api -i` output into status, rate headers and JSON body."""

    parts = re.split(r"\r?\n\r?\n", text, maxsplit=1)
    status = re.match(r"HTTP/\S+\s+(\d{3})", parts[0])
    if status is None:
        raise GitHubApiError("gh api returned no HTTP status line")
    raw = parts[1].strip() if len(parts) > 1 else ""
    try:
        body: JsonValue = json.loads(raw) if raw else None
    except json.JSONDecodeError as exc:
        raise GitHubApiError(f"gh api returned invalid JSON: {exc}") from exc
    return ApiResponse(
        int(status.group(1)),
        body,
        _header_int(parts[0], "x-ratelimit-remaining"),
        _header_int(parts[0], "x-ratelimit-limit"),
    )


def gh_transport(url: str, method: str, payload: dict[str, JsonValue] | None) -> ApiResponse:
    argv = ["gh", "api", "-i", "-X", method, url]
    if payload is not None:
        argv += ["--input", "-"]
    try:
        done = run_captured(argv, input_text=None if payload is None else json.dumps(payload), timeout=60)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise GitHubApiError(f"gh api {method} {url} failed: {exc}") from exc
    if not done.stdout.startswith("HTTP/"):
        raise GitHubApiError(f"gh api {method} {url} failed: {done.stderr.strip()[:200]}")
    return parse_gh_response(done.stdout)


def token_transport(token: str) -> Transport:
    def send(url: str, method: str, payload: dict[str, JsonValue] | None) -> ApiResponse:
        result = (
            default_fetch_status(url, token) if method == "GET" else default_write(url, token, method, payload or {})
        )
        return ApiResponse(result.status, result.body)

    return send


def default_transport() -> Transport | None:
    if shutil.which("gh"):
        return gh_transport
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    return token_transport(token) if token else None


class Api:
    """One command's GitHub access: counts calls and stops at a rate limit."""

    def __init__(self, transport: Transport) -> None:
        self.transport = transport
        self.calls = 0
        self.stopped: str | None = None

    def get(self, path: str) -> JsonValue:
        if self.stopped:
            raise Unavailable(self.stopped)
        self.calls += 1
        try:
            response = self.transport(f"{API_ROOT}{path}", "GET", None)
        except GitHubApiError as exc:
            raise Unavailable(str(exc)) from exc
        if response.status in (403, 429):
            self.stopped = f"rate limited or refused (HTTP {response.status})"
        elif response.remaining is not None and response.limit and response.remaining < response.limit // 10:
            # GHAPI-001: leave a 10% floor for interactive use.
            self.stopped = f"rate budget low ({response.remaining}/{response.limit} left)"
        if response.status != 200:
            raise Unavailable(self.stopped or f"GET {path}: HTTP {response.status}")
        return response.body


@dataclass(frozen=True)
class CollectRequest:
    repo: str
    event: str
    end: datetime
    max_runs: int
    cache_dir: Path | None


@dataclass(frozen=True)
class Plan:
    """The time slices one evaluation reads."""

    window: Interval
    previous: Interval
    baseline: tuple[Interval, ...]


def intervals(end: datetime, config: HealthConfig) -> Plan:
    window = timedelta(seconds=config.window_s)
    step = timedelta(days=max(1, math.ceil(config.window_s / DAY_S)))
    count = max(1, int(timedelta(seconds=config.baseline_s) / step))
    baseline = tuple(Interval(end - step * k - window, end - step * k) for k in range(1, count + 1))
    return Plan(Interval(end - window, end), Interval(end - window * 2, end - window), baseline)


def _moment(value: JsonValue) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


def _text(value: JsonValue) -> str:
    return value if isinstance(value, str) else ""


def _run_record(item: JsonValue) -> RunRecord | None:
    if not isinstance(item, dict):
        return None
    run_id, attempt = item.get("id"), item.get("run_attempt")
    created, updated = _moment(item.get("created_at")), _moment(item.get("updated_at"))
    if not isinstance(run_id, int) or created is None or updated is None:
        return None
    return RunRecord(
        run_id=run_id,
        attempt=attempt if isinstance(attempt, int) else 1,
        status=_text(item.get("status")),
        conclusion=_text(item.get("conclusion")),
        created_at=created,
        updated_at=updated,
        url=_text(item.get("html_url")),
    )


def _job_record(item: JsonValue) -> JobRecord | None:
    if not isinstance(item, dict):
        return None
    return JobRecord(
        name=_text(item.get("name")),
        conclusion=_text(item.get("conclusion")),
        created_at=_moment(item.get("created_at")),
        started_at=_moment(item.get("started_at")),
        completed_at=_moment(item.get("completed_at")),
    )


@dataclass(frozen=True)
class Page:
    rows: list[JsonValue]
    total: int


def _rows(body: JsonValue, key: str) -> Page:
    if isinstance(body, dict):
        rows, total = body.get(key), body.get("total_count")
        if isinstance(rows, list) and isinstance(total, int):
            return Page(rows, total)
    raise Unavailable(f"unexpected response: no '{key}' list")


def _list_runs(api: Api, path: str, interval: Interval, problems: list[str]) -> tuple[RunRecord, ...]:
    created = urllib.parse.quote(f"{iso(interval.start)}..{iso(interval.end)}", safe=":.")
    found: list[RunRecord] = []
    seen = total = 0
    for page in range(1, MAX_PAGES + 1):
        batch = _rows(api.get(f"{path}&created={created}&per_page={PAGE_SIZE}&page={page}"), "workflow_runs")
        rows, total = batch.rows, batch.total
        seen += len(rows)
        found += [r for r in map(_run_record, rows) if r is not None]
        if not rows or seen >= total:
            break
    if seen < total:
        problems.append(f"run listing truncated at {seen} of {total} run(s) for the slice ending {iso(interval.end)}")
    # `created=` includes both ends; a slice is [start, end).
    return tuple(r for r in found if interval.start <= r.created_at < interval.end)


def _cache_file(request: CollectRequest, run: RunRecord) -> Path | None:
    if request.cache_dir is None:
        return None
    return request.cache_dir / request.repo.lower() / f"{run.run_id}-{run.attempt}.json"


def _cached_jobs(path: Path | None) -> list[JsonValue] | None:
    if path is None or not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, list) else None


def _store_jobs(path: Path | None, jobs: tuple[JobRecord, ...]) -> None:
    if path is None:
        return
    rows = [{k: iso(v) if isinstance(v, datetime) else v for k, v in asdict(job).items()} for job in jobs]
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        temporary = path.with_suffix(f".{os.getpid()}.tmp")
        temporary.write_text(json.dumps(rows), encoding="utf-8")
        os.replace(temporary, path)
    except OSError:
        return


def _read_jobs(api: Api, request: CollectRequest, run: RunRecord) -> RunJobs:
    path = _cache_file(request, run)
    rows = _cached_jobs(path)
    cached = rows is not None
    if rows is None:
        rows = []
        for page in range(1, MAX_PAGES + 1):
            url = f"/repos/{request.repo}/actions/runs/{run.run_id}/jobs?per_page={PAGE_SIZE}&page={page}"
            batch = _rows(api.get(url), "jobs")
            rows += batch.rows
            if not batch.rows or len(rows) >= batch.total:
                break
    jobs = tuple(j for j in map(_job_record, rows) if j is not None)
    if not cached:
        _store_jobs(path, jobs)
    return RunJobs(run.run_id, jobs)


def allocate(sizes: list[int], budget: int) -> list[int]:
    """Spread `budget` round-robin over groups of `sizes` items."""

    quotas = [0] * len(sizes)
    while budget > 0 and any(q < s for q, s in zip(quotas, sizes)):
        for i, size in enumerate(sizes):
            if budget > 0 and quotas[i] < size:
                quotas[i] += 1
                budget -= 1
    return quotas


def sample(runs: tuple[RunRecord, ...], count: int) -> tuple[RunRecord, ...]:
    """`count` runs spaced evenly over the run ids: same input, same sample."""

    ordered = sorted(runs, key=lambda r: r.run_id)
    return tuple(ordered[i * len(ordered) // count] for i in range(count))


def _list_slices(api: Api, request: CollectRequest, wanted: list[Interval], problems: list[str]) -> list[Slice]:
    path = f"/repos/{request.repo}/actions/runs?event={request.event}"
    try:
        if request.event == "push":
            repo = api.get(f"/repos/{request.repo}")
            branch = _text(repo.get("default_branch")) if isinstance(repo, dict) else ""
            if not branch:
                raise Unavailable("cannot resolve the default branch")
            path += f"&branch={urllib.parse.quote(branch, safe='')}"
        out: list[Slice] = []
        for interval in wanted:
            out.append(Slice(interval, _list_runs(api, path, interval, problems)))
        return out
    except Unavailable as exc:
        problems.append(str(exc))
        return []


def _with_jobs(
    api: Api, request: CollectRequest, slices: list[Slice], quotas: list[int], problems: list[str]
) -> list[Slice]:
    out: list[Slice] = []
    for part, quota in zip(slices, quotas):
        jobs: list[RunJobs] = []
        for run in sample(tuple(r for r in part.runs if r.measurable()), quota):
            try:
                jobs.append(_read_jobs(api, request, run))
            except Unavailable as exc:
                message = f"jobs not read: {exc}"
                if message not in problems:
                    problems.append(message)
        out.append(Slice(part.interval, part.runs, tuple(jobs)))
    return out


def collect(api: Api, request: CollectRequest, config: HealthConfig) -> Collection:
    plan = intervals(request.end, config)
    window, previous, baseline = plan.window, plan.previous, plan.baseline
    wanted = [window, *baseline]
    if previous not in wanted:
        wanted.append(previous)
    problems: list[str] = []
    slices = _list_slices(api, request, wanted, problems)
    if slices:
        sizes = [sum(1 for r in s.runs if r.measurable()) for s in slices]
        # Half the budget for the window, a quarter for the preceding one.
        head = min(sizes[0], request.max_runs // 2)
        second = slices.index(next(s for s in slices if s.interval == previous))
        near = min(sizes[second], request.max_runs // 4)
        rest = [0 if i in (0, second) else size for i, size in enumerate(sizes)]
        quotas = allocate(rest, request.max_runs - head - near)
        quotas[0], quotas[second] = head, near
        slices = _with_jobs(api, request, slices, quotas, problems)
    by_interval = {s.interval: s for s in slices}
    return Collection(
        repo=request.repo,
        event=request.event,
        window=by_interval.get(window, Slice(window)),
        previous=by_interval.get(previous, Slice(previous)),
        baseline=tuple(by_interval.get(i, Slice(i)) for i in baseline),
        problems=tuple(problems),
        api_calls=api.calls,
    )
