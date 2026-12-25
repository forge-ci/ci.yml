"""`ci.toml` `[health]`: thresholds for `ci-lint queue-health` (#668)."""

from __future__ import annotations

import re
from dataclasses import dataclass

from ci_lint.finding import Finding
from ci_lint.toml_cursor import Cursor

_DURATION_RE = re.compile(r"^(\d+)([smhd])$")
_UNIT_SECONDS: dict[str, int] = {"s": 1, "m": 60, "h": 3600, "d": 86400}


def parse_duration(text: str) -> int:
    """`60s` / `5m` / `6h` / `14d` -> seconds; ValueError otherwise."""

    match = _DURATION_RE.match(text)
    if match is None or int(match.group(1)) == 0:
        raise ValueError(f"expected a positive duration such as 60s, 5m, 6h or 14d, got {text!r}")
    return int(match.group(1)) * _UNIT_SECONDS[match.group(2)]


@dataclass(frozen=True)
class JobBudget:
    name: str
    max_median_s: int


@dataclass(frozen=True)
class HealthConfig:
    window_s: int = 86400
    baseline_s: int = 14 * 86400
    regress_pct: float = 25.0
    wait_p90_max_s: int = 60
    min_runs: int = 8
    slowest_jobs: int = 5
    push_cancelled_max_pct: float | None = None  # None: report the share, never breach on it
    job_budgets: tuple[JobBudget, ...] = ()


def _duration(sub: Cursor, key: str, default: int) -> int:
    raw = sub.str_(key, required=False)
    if raw is None:
        return default
    try:
        return parse_duration(raw)
    except ValueError as exc:
        _bad(sub, key, str(exc))
        return default


def _bad(sub: Cursor, key: str, why: str) -> None:
    sub.findings.append(
        Finding(
            rule="CT-002", path=sub.source, message=f"'{sub.key_path(key)}': {why}", fix=f"fix '{sub.key_path(key)}'"
        )
    )


def parse_health(root: Cursor) -> HealthConfig:
    raw = root.table_("health", required=False)
    if raw is None:
        return HealthConfig()
    sub = Cursor(raw, "health", root.findings, root.source)
    base = HealthConfig()
    budgets: list[JobBudget] = []
    for entry in sub.dict_str_str("job-budgets", required=False).entries:
        try:
            budgets.append(JobBudget(entry.key, parse_duration(entry.value)))
        except ValueError as exc:
            _bad(sub, f"job-budgets.{entry.key}", str(exc))
    regress = sub.number_("regress-pct", required=False, default=base.regress_pct)
    min_runs = sub.int_("min-runs", required=False, default=base.min_runs)
    slowest = sub.int_("slowest-jobs", required=False, default=base.slowest_jobs)
    config = HealthConfig(
        window_s=_duration(sub, "window", base.window_s),
        baseline_s=_duration(sub, "baseline", base.baseline_s),
        regress_pct=base.regress_pct if regress is None else regress,
        wait_p90_max_s=_duration(sub, "wait-p90-max", base.wait_p90_max_s),
        min_runs=base.min_runs if min_runs is None else min_runs,
        slowest_jobs=base.slowest_jobs if slowest is None else slowest,
        push_cancelled_max_pct=sub.number_("push-cancelled-max-pct", required=False),
        job_budgets=tuple(budgets),
    )
    sub.finish()
    return config
