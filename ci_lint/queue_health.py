"""`ci-lint queue-health` (#668): the statistics. Pure -- records in, report
out; `queue_health_fetch` reads GitHub and `queue_health_issue` tracks it.

Runner wait is `job.started_at - job.created_at`. GitHub creates the job
record of a `needs:`-gated job when its dependencies resolve, so dependency
time is not inside that difference; the run's `created_at` is never used for
a job.
"""

from __future__ import annotations

import math
import statistics
from dataclasses import dataclass, replace
from datetime import datetime
from enum import StrEnum

from ci_lint.queue_health_config import HealthConfig

# Conclusions that measure a whole run; a cancelled one is truncated.
MEASURED = ("success", "failure", "timed_out")


class Verdict(StrEnum):
    HEALTHY = "healthy"
    REGRESSED = "regressed"
    INSUFFICIENT = "insufficient-data"
    INCOMPLETE = "incomplete"


@dataclass(frozen=True)
class Interval:
    start: datetime
    end: datetime

    def overlaps(self, other: Interval) -> bool:
        return self.start < other.end and other.start < self.end


@dataclass(frozen=True)
class RunRecord:
    run_id: int
    attempt: int
    status: str
    conclusion: str
    created_at: datetime
    updated_at: datetime
    url: str

    def measurable(self) -> bool:
        """A rerun keeps the first attempt's `created_at`, so it is excluded."""

        return self.status == "completed" and self.attempt <= 1 and self.conclusion in MEASURED

    def wall_s(self) -> float:
        return max(0.0, (self.updated_at - self.created_at).total_seconds())


@dataclass(frozen=True)
class JobRecord:
    name: str
    conclusion: str
    created_at: datetime | None
    started_at: datetime | None
    completed_at: datetime | None


@dataclass(frozen=True)
class RunJobs:
    run_id: int
    jobs: tuple[JobRecord, ...]


@dataclass(frozen=True)
class Slice:
    interval: Interval
    runs: tuple[RunRecord, ...] = ()
    jobs: tuple[RunJobs, ...] = ()


@dataclass(frozen=True)
class Collection:
    repo: str
    event: str
    window: Slice
    previous: Slice
    baseline: tuple[Slice, ...]
    problems: tuple[str, ...] = ()
    api_calls: int = 0


@dataclass(frozen=True)
class JobTime:
    name: str
    seconds: float


@dataclass(frozen=True)
class WindowStats:
    runs_listed: int
    wall_samples: int
    wall_median_s: float | None
    wall_p90_s: float | None
    reruns_excluded: int
    unfinished: int
    runs_with_jobs: int
    wait_samples: int
    wait_p90_s: float | None
    wait_over_max_pct: float | None
    jobs_missing_started: int
    jobs_skipped: int
    jobs_cancelled: int
    cancelled_pct: float | None  # share of completed runs cancelled or superseded


@dataclass(frozen=True)
class Breach:
    metric: str
    current: float
    baseline: float | None
    limit: float
    severe: bool  # more than twice over the threshold


@dataclass(frozen=True)
class JobComparison:
    name: str
    samples: int
    median_s: float
    baseline_median_s: float | None
    delta_pct: float | None
    budget_s: int | None


@dataclass(frozen=True)
class SlowRun:
    url: str
    wall_s: float


@dataclass(frozen=True)
class Report:
    repo: str
    event: str
    interval: Interval
    verdict: Verdict
    confirmed: bool  # enough to open an issue: severe, or two windows in a row
    window: WindowStats
    previous: Interval
    previous_breached: bool
    baseline: WindowStats
    baseline_slices: int
    baseline_slices_excluded: int
    breaches: tuple[Breach, ...]
    jobs: tuple[JobComparison, ...]
    slowest_runs: tuple[SlowRun, ...]
    problems: tuple[str, ...]
    runs_with_jobs: int
    runs_eligible: int
    api_calls: int


def _p90(values: list[float]) -> float | None:
    """Nearest rank."""

    return sorted(values)[math.ceil(len(values) * 0.9) - 1] if values else None


def _median(values: list[float]) -> float | None:
    return statistics.median(values) if values else None


def _share(part: int, whole: int) -> float | None:
    return 100.0 * part / whole if whole else None


def _jobs_of(slices: tuple[Slice, ...]) -> list[JobRecord]:
    return [job for part in slices for run in part.jobs for job in run.jobs]


def _waits(jobs: list[JobRecord]) -> list[float]:
    return [
        max(0.0, (j.started_at - j.created_at).total_seconds())
        for j in jobs
        if j.conclusion not in ("skipped", "cancelled") and j.started_at and j.created_at
    ]


def _durations(jobs: list[JobRecord]) -> list[JobTime]:
    return [
        JobTime(j.name, max(0.0, (j.completed_at - j.started_at).total_seconds()))
        for j in jobs
        if j.conclusion == "success" and j.started_at and j.completed_at
    ]


def window_stats(slices: tuple[Slice, ...], config: HealthConfig) -> WindowStats:
    runs = [run for part in slices for run in part.runs]
    jobs = _jobs_of(slices)
    walls = [run.wall_s() for run in runs if run.measurable()]
    waits = _waits(jobs)
    completed = [run for run in runs if run.status == "completed"]
    return WindowStats(
        runs_listed=len(runs),
        wall_samples=len(walls),
        wall_median_s=_median(walls),
        wall_p90_s=_p90(walls),
        reruns_excluded=sum(1 for run in runs if run.attempt > 1),
        unfinished=len(runs) - len(completed),
        runs_with_jobs=sum(len(part.jobs) for part in slices),
        wait_samples=len(waits),
        wait_p90_s=_p90(waits),
        wait_over_max_pct=_share(sum(1 for w in waits if w > config.wait_p90_max_s), len(waits)),
        jobs_missing_started=sum(1 for j in jobs if j.conclusion != "skipped" and j.started_at is None),
        jobs_skipped=sum(1 for j in jobs if j.conclusion == "skipped"),
        jobs_cancelled=sum(1 for j in jobs if j.conclusion == "cancelled"),
        cancelled_pct=_share(sum(1 for run in completed if run.conclusion == "cancelled"), len(completed)),
    )


def _relative(metric: str, current: float | None, base: float | None, config: HealthConfig) -> Breach | None:
    if current is None or not base:
        return None
    delta = (current - base) / base * 100.0
    if delta <= config.regress_pct:
        return None
    return Breach(metric, current, base, base * (1 + config.regress_pct / 100), delta > 2 * config.regress_pct)


def _absolute(metric: str, current: float | None, limit: float | None, base: float | None) -> Breach | None:
    if current is None or limit is None or current <= limit:
        return None
    return Breach(metric, current, base, limit, current > 2 * limit)


def _breaches(
    stats: WindowStats, base: WindowStats, jobs: tuple[JobComparison, ...], event: str, config: HealthConfig
) -> tuple[Breach, ...]:
    if stats.wall_samples < config.min_runs and not (event == "push" and stats.runs_listed >= config.min_runs):
        return ()
    found: list[Breach | None] = []
    if stats.wall_samples >= config.min_runs:
        comparable = base.wall_samples >= config.min_runs
        found += [
            _relative("wall-median", stats.wall_median_s, base.wall_median_s if comparable else None, config),
            _relative("wall-p90", stats.wall_p90_s, base.wall_p90_s if comparable else None, config),
            _absolute("wait-p90", stats.wait_p90_s, config.wait_p90_max_s, base.wait_p90_s),
        ]
        found += [_absolute(f"job-budget:{j.name}", j.median_s, j.budget_s, j.baseline_median_s) for j in jobs]
    if event == "push":
        found.append(
            _absolute("push-cancelled", stats.cancelled_pct, config.push_cancelled_max_pct, base.cancelled_pct)
        )
    return tuple(b for b in found if b is not None)


def _compare_jobs(window: Slice, baseline: tuple[Slice, ...], config: HealthConfig) -> tuple[JobComparison, ...]:
    """The `slowest_jobs` slowest job names of the window, plus every budgeted one."""

    now = _durations(_jobs_of((window,)))
    then = _durations(_jobs_of(baseline))
    rows: list[JobComparison] = []
    for name in sorted({t.name for t in now}):
        mine = [t.seconds for t in now if t.name == name]
        median = statistics.median(mine)
        before = _median([t.seconds for t in then if t.name == name])
        budget = next((b.max_median_s for b in config.job_budgets if b.name == name), None)
        delta = (median - before) / before * 100.0 if before else None
        rows.append(JobComparison(name, len(mine), median, before, delta, budget))
    rows.sort(key=lambda r: (-r.median_s, r.name))
    return tuple(r for i, r in enumerate(rows) if i < config.slowest_jobs or r.budget_s is not None)


def _verdict(
    stats: WindowStats, base: WindowStats, breaches: tuple[Breach, ...], problems: tuple[str, ...], min_runs: int
) -> Verdict:
    if breaches:
        return Verdict.REGRESSED
    if problems:
        return Verdict.INCOMPLETE
    enough = min(stats.wall_samples, base.wall_samples) >= min_runs and stats.wait_samples > 0
    return Verdict.HEALTHY if enough else Verdict.INSUFFICIENT


def evaluate(collection: Collection, config: HealthConfig, flagged: tuple[Interval, ...]) -> Report:
    """Judge the window against the baseline slices not already flagged. The
    preceding window is judged the same way: two breaches in a row confirm."""

    event = collection.event
    kept = tuple(s for s in collection.baseline if not any(s.interval.overlaps(f) for f in flagged))
    older = tuple(s for s in kept if not s.interval.overlaps(collection.previous.interval))
    previous_breached = bool(
        _breaches(
            window_stats((collection.previous,), config),
            window_stats(older, config),
            _compare_jobs(collection.previous, older, config),
            event,
            config,
        )
    )
    if previous_breached:
        kept = older
    stats = window_stats((collection.window,), config)
    base = window_stats(kept, config)
    jobs = _compare_jobs(collection.window, kept, config)
    breaches = _breaches(stats, base, jobs, event, config)
    measurable = [run for run in collection.window.runs if run.measurable()]
    slowest = sorted(measurable, key=lambda r: (-r.wall_s(), r.run_id))[:5]
    severe_or_repeated = previous_breached or any(b.severe for b in breaches)
    return Report(
        repo=collection.repo,
        event=event,
        interval=collection.window.interval,
        verdict=_verdict(stats, base, breaches, collection.problems, config.min_runs),
        confirmed=bool(breaches) and severe_or_repeated and not collection.problems,
        window=stats,
        previous=collection.previous.interval,
        previous_breached=previous_breached,
        baseline=base,
        baseline_slices=len(kept),
        baseline_slices_excluded=len(collection.baseline) - len(kept),
        breaches=breaches,
        jobs=jobs,
        slowest_runs=tuple(SlowRun(r.url, r.wall_s()) for r in slowest),
        problems=collection.problems,
        runs_with_jobs=stats.runs_with_jobs + base.runs_with_jobs,
        runs_eligible=len(measurable) + sum(1 for s in kept for r in s.runs if r.measurable()),
        api_calls=collection.api_calls,
    )
