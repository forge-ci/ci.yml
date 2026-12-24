"""`ci-lint queue-health` output: Markdown for people, JSON for programs."""

from __future__ import annotations

from dataclasses import asdict
from datetime import datetime

from ci_lint.cargo_messages import JsonValue
from ci_lint.queue_health import Report, WindowStats

_DURATION_METRICS = ("wall-", "wait-", "job-budget:")


def iso(moment: datetime) -> str:
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def _time(seconds: float | None) -> str:
    if seconds is None:
        return "-"
    return f"{seconds:.0f}s" if seconds < 120 else f"{seconds / 60:.1f}m"


def _pct(value: float | None) -> str:
    return "-" if value is None else f"{value:.1f}%"


def _cell(text: str) -> str:
    return text.replace("|", "\\|")


def _metric(name: str, value: float | None) -> str:
    return _time(value) if name.startswith(_DURATION_METRICS) else _pct(value)


def _stat_rows(window: WindowStats, base: WindowStats, event: str) -> list[str]:
    rows = [
        f"| runs listed / measured | {window.runs_listed} / {window.wall_samples} "
        f"| {base.runs_listed} / {base.wall_samples} |",
        f"| run wall median | {_time(window.wall_median_s)} | {_time(base.wall_median_s)} |",
        f"| run wall p90 | {_time(window.wall_p90_s)} | {_time(base.wall_p90_s)} |",
        f"| runner wait p90 ({window.wait_samples} / {base.wait_samples} jobs) | {_time(window.wait_p90_s)} "
        f"| {_time(base.wait_p90_s)} |",
        f"| waits over the limit | {_pct(window.wait_over_max_pct)} | {_pct(base.wait_over_max_pct)} |",
    ]
    if event == "push":
        rows.append(f"| runs cancelled or superseded | {_pct(window.cancelled_pct)} | {_pct(base.cancelled_pct)} |")
    return rows


def render_markdown(report: Report) -> str:
    window = report.window
    lines = [
        f"## queue-health: {report.repo} `{report.event}`",
        "",
        f"Verdict: **{report.verdict.value}**" + (" (confirmed)" if report.confirmed else ""),
        f"Window {iso(report.interval.start)} .. {iso(report.interval.end)}; baseline of {report.baseline_slices} "
        f"same-time slice(s), {report.baseline_slices_excluded} left out (flagged, or the breaching preceding window).",
        f"Jobs read for {report.runs_with_jobs} of {report.runs_eligible} measurable run(s); "
        f"{report.api_calls} API call(s).",
    ]
    if not window.runs_listed:
        lines.append("The window has no runs.")
    lines += [f"Incomplete data: {problem}" for problem in report.problems]
    lines += ["", "| metric | window | baseline |", "| --- | --- | --- |"]
    lines += _stat_rows(window, report.baseline, report.event)
    lines += [
        "",
        f"Window exclusions: {window.reruns_excluded} rerun(s), {window.unfinished} unfinished run(s); jobs "
        f"{window.jobs_skipped} skipped, {window.jobs_cancelled} cancelled, "
        f"{window.jobs_missing_started} without started_at.",
    ]
    if report.breaches:
        lines += ["", "| breach | current | limit |", "| --- | --- | --- |"]
        lines += [
            f"| {_cell(b.metric)} | {_metric(b.metric, b.current)} | {_metric(b.metric, b.limit)} |"
            for b in report.breaches
        ]
    if report.jobs:
        lines += ["", "| slowest jobs | samples | median | baseline | delta |", "| --- | --- | --- | --- | --- |"]
        lines += [
            f"| {_cell(j.name)} | {j.samples} | {_time(j.median_s)} | {_time(j.baseline_median_s)} "
            f"| {'-' if j.delta_pct is None else f'{j.delta_pct:+.0f}%'} |"
            for j in report.jobs
        ]
    if report.slowest_runs:
        lines += ["", "Slowest runs:"]
        lines += [f"- {_time(r.wall_s)} {r.url}" for r in report.slowest_runs]
    return "\n".join(lines)


def to_json_dict(report: Report) -> dict[str, JsonValue]:
    out: dict[str, JsonValue] = asdict(report)
    out["verdict"] = report.verdict.value
    out["interval"] = {"start": iso(report.interval.start), "end": iso(report.interval.end)}
    out["previous"] = {"start": iso(report.previous.start), "end": iso(report.previous.end)}
    return out
