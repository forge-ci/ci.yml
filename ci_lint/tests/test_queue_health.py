"""`ci-lint queue-health` (#668): statistics, bounded collection and the
tracking issue, all against an in-memory GitHub -- no network."""

from __future__ import annotations

import io
import json
import re
import tempfile
import unittest
import urllib.parse
from contextlib import redirect_stdout
from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
from pathlib import Path

from ci_lint.cargo_messages import JsonValue
from ci_lint.queue_health import Verdict, evaluate
from ci_lint.queue_health_cli import run_queue_health
from ci_lint.queue_health_config import HealthConfig, JobBudget, parse_duration
from ci_lint.queue_health_fetch import Api, ApiResponse, CollectRequest, collect
from ci_lint.queue_health_issue import Action, apply_issue, issue_marker, plan_issue, read_tracked
from ci_lint.queue_health_render import render_markdown, to_json_dict
from ci_lint.schema import load_ci_toml

NOW = datetime(2026, 12, 20, 0, 0, tzinfo=timezone.utc)
DAY = timedelta(days=1)


def _iso(moment: datetime) -> str:
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass(frozen=True)
class FakeJob:
    name: str = "test"
    wait_s: int | None = 3
    duration_s: int = 600
    conclusion: str = "success"
    created_offset_s: int = 0


@dataclass(frozen=True)
class FakeRun:
    run_id: int
    created: datetime
    wall_min: int = 25
    conclusion: str = "success"
    status: str = "completed"
    attempt: int = 1
    jobs: tuple[FakeJob, ...] = (FakeJob(),)


@dataclass
class FakeIssue:
    number: int
    title: str
    body: str
    state: str = "open"


class FakeGitHub:
    """A transport: (url, method, payload) -> ApiResponse."""

    def __init__(self, runs: list[FakeRun], issues: list[FakeIssue] | None = None) -> None:
        self.runs = runs
        self.issues = issues or []
        self.comments: list[str] = []
        self.calls: list[str] = []
        self.writes: list[str] = []
        self.fail_jobs_status: int | None = None
        self.remaining = 5000

    def __call__(self, url: str, method: str, payload: dict[str, JsonValue] | None) -> ApiResponse:
        parts = urllib.parse.urlsplit(url)
        query = dict(urllib.parse.parse_qsl(parts.query))
        self.calls.append(url)
        if method != "GET":
            return self._write(parts.path, method, payload or {})
        if parts.path.endswith("/actions/runs"):
            return self._list_runs(query)
        match = re.search(r"/actions/runs/(\d+)/jobs$", parts.path)
        if match:
            if self.fail_jobs_status:
                return ApiResponse(self.fail_jobs_status, {"message": "API rate limit exceeded"}, 0, 5000)
            return self._jobs(int(match.group(1)))
        if parts.path.endswith("/issues"):
            page = int(query.get("page", "1"))
            found = [{"number": i.number, "title": i.title, "body": i.body, "state": i.state} for i in self.issues]
            return ApiResponse(200, found[(page - 1) * 100 : page * 100], self.remaining, 5000)
        return ApiResponse(200, {"default_branch": "main"}, self.remaining, 5000)

    def _list_runs(self, query: dict[str, str]) -> ApiResponse:
        low, high = (datetime.fromisoformat(t.replace("Z", "+00:00")) for t in query["created"].split(".."))
        found = sorted((r for r in self.runs if low <= r.created <= high), key=lambda r: r.created, reverse=True)
        page, size = int(query["page"]), int(query["per_page"])
        rows = [
            {
                "id": r.run_id,
                "run_attempt": r.attempt,
                "status": r.status,
                "conclusion": r.conclusion,
                "created_at": _iso(r.created),
                "updated_at": _iso(r.created + timedelta(minutes=r.wall_min)),
                "html_url": f"https://github.com/o/r/actions/runs/{r.run_id}",
            }
            for r in found[(page - 1) * size : page * size]
        ]
        return ApiResponse(200, {"total_count": len(found), "workflow_runs": rows}, self.remaining, 5000)

    def _jobs(self, run_id: int) -> ApiResponse:
        run = next(r for r in self.runs if r.run_id == run_id)
        rows: list[JsonValue] = []
        for job in run.jobs:
            created = run.created + timedelta(seconds=job.created_offset_s)
            started = None if job.wait_s is None else created + timedelta(seconds=job.wait_s)
            rows.append(
                {
                    "name": job.name,
                    "conclusion": job.conclusion,
                    "created_at": _iso(created),
                    "started_at": None if started is None else _iso(started),
                    "completed_at": None if started is None else _iso(started + timedelta(seconds=job.duration_s)),
                }
            )
        return ApiResponse(200, {"total_count": len(rows), "jobs": rows}, self.remaining, 5000)

    def _write(self, path: str, method: str, payload: dict[str, JsonValue]) -> ApiResponse:
        self.writes.append(f"{method} {path}")
        if path.endswith("/comments"):
            self.comments.append(str(payload["body"]))
            return ApiResponse(201, {}, None, None)
        if method == "POST":
            self.issues.append(FakeIssue(100 + len(self.issues), str(payload["title"]), str(payload["body"])))
            return ApiResponse(201, {}, None, None)
        number = int(path.rsplit("/", 1)[1])
        issue = next(i for i in self.issues if i.number == number)
        issue.body = str(payload.get("body", issue.body))
        issue.state = str(payload.get("state", issue.state))
        return ApiResponse(200, {}, None, None)


def history(*, window_runs: int = 12, window_wall: int = 38, wait_s: int = 300, end: datetime = NOW) -> list[FakeRun]:
    """14 days of healthy baseline (median 25 min) plus one window."""

    runs: list[FakeRun] = []
    for day in range(1, 15):
        for i in range(10):
            runs.append(FakeRun(day * 1000 + i, end - DAY * (day + 1) + timedelta(hours=i + 1), 20 + i))
    for i in range(window_runs):
        runs.append(
            FakeRun(
                90_000 + i,
                end - DAY + timedelta(hours=i + 1),
                window_wall,
                jobs=(FakeJob(wait_s=wait_s),),
            )
        )
    return runs


def _report(github: FakeGitHub, config: HealthConfig = HealthConfig(), *, max_runs: int = 200, end: datetime = NOW):
    api = Api(github)
    collection = collect(api, CollectRequest("o/r", "merge_group", end, max_runs, None), config)
    return evaluate(collection, config, ())


class VerdictTest(unittest.TestCase):
    def test_wall_median_and_wait_p90_regress(self) -> None:
        report = _report(FakeGitHub(history()))
        self.assertEqual(report.verdict, Verdict.REGRESSED)
        self.assertIn("wall-median", [b.metric for b in report.breaches])
        self.assertIn("wait-p90", [b.metric for b in report.breaches])
        self.assertTrue(report.confirmed)
        self.assertEqual(report.baseline.wall_median_s, 24.5 * 60)
        self.assertEqual(report.window.wall_median_s, 38 * 60)
        self.assertEqual(report.window.wait_p90_s, 300)
        self.assertEqual(report.window.wait_over_max_pct, 100.0)

    def test_healthy(self) -> None:
        report = _report(FakeGitHub(history(window_wall=25, wait_s=3)))
        self.assertEqual(report.verdict, Verdict.HEALTHY)
        self.assertEqual(report.breaches, ())

    def test_five_runs_is_insufficient_data(self) -> None:
        report = _report(FakeGitHub(history(window_runs=5)))
        self.assertEqual(report.verdict, Verdict.INSUFFICIENT)
        self.assertFalse(report.confirmed)
        self.assertIs(
            plan_issue(report, read_tracked(Api(FakeGitHub([])), "o/r", "merge_group", "ci-health")).kind, Action.NONE
        )

    def test_empty_window(self) -> None:
        report = _report(FakeGitHub([]))
        self.assertEqual(report.verdict, Verdict.INSUFFICIENT)
        self.assertIsNone(report.window.wall_median_s)
        self.assertIn("no runs", render_markdown(report))

    def test_single_mild_breach_is_unconfirmed(self) -> None:
        report = _report(FakeGitHub(history(window_wall=32, wait_s=3)))
        self.assertEqual(report.verdict, Verdict.REGRESSED)
        self.assertFalse(report.confirmed)

    def test_reruns_cancelled_skipped_and_missing_started_at(self) -> None:
        runs = history(window_wall=25, wait_s=3)
        inside = NOW - timedelta(hours=1)
        odd_jobs = (
            FakeJob("never", wait_s=None),
            FakeJob("skip", wait_s=999, conclusion="skipped"),
            FakeJob("cancel", wait_s=999, conclusion="cancelled"),
        )
        runs += [
            FakeRun(95_001, inside, 500, attempt=2, jobs=(FakeJob(wait_s=999),)),
            FakeRun(95_002, inside, 1, conclusion="cancelled"),
            FakeRun(95_003, inside, 1, status="in_progress", conclusion=""),
            FakeRun(95_004, inside, 25, jobs=odd_jobs),
        ]
        report = _report(FakeGitHub(runs))
        self.assertEqual(report.verdict, Verdict.HEALTHY)
        self.assertEqual(report.window.runs_listed, 16)
        self.assertEqual(report.window.wall_samples, 13)
        self.assertEqual(report.window.reruns_excluded, 1)
        self.assertEqual(report.window.unfinished, 1)
        self.assertEqual(report.window.jobs_missing_started, 1)
        self.assertEqual(report.window.jobs_skipped, 1)
        self.assertEqual(report.window.jobs_cancelled, 1)
        self.assertEqual(report.window.wait_p90_s, 3)

    def test_needs_time_is_not_runner_wait(self) -> None:
        # GitHub stamps a dependent job's created_at when its `needs:` resolve.
        jobs = (FakeJob("first"), FakeJob("second", wait_s=4, created_offset_s=900))
        runs = [replace(r, jobs=jobs) for r in history(window_wall=25)]
        self.assertEqual(_report(FakeGitHub(runs)).window.wait_p90_s, 4)

    def test_slowest_jobs_and_budget(self) -> None:
        config = HealthConfig(job_budgets=(JobBudget("test", 300),))
        report = _report(FakeGitHub(history(window_wall=25, wait_s=3)), config)
        self.assertEqual(report.jobs[0].name, "test")
        self.assertEqual(report.jobs[0].baseline_median_s, 600)
        self.assertIn("job-budget:test", [b.metric for b in report.breaches])


class BoundedCollectionTest(unittest.TestCase):
    def test_job_calls_are_capped_and_deterministic(self) -> None:
        first, second = FakeGitHub(history()), FakeGitHub(history())
        report = _report(first, max_runs=30)
        _report(second, max_runs=30)
        jobs = [c for c in first.calls if c.endswith("page=1") and "/jobs" in c]
        self.assertLessEqual(len(jobs), 30)
        self.assertEqual(first.calls, second.calls)
        self.assertEqual(report.runs_with_jobs, len(jobs))
        self.assertIn(f"{len(jobs)} of", render_markdown(report))

    def test_rate_limit_is_incomplete_never_healthy(self) -> None:
        github = FakeGitHub(history(window_wall=25, wait_s=3))
        github.fail_jobs_status = 403
        report = _report(github)
        self.assertEqual(report.verdict, Verdict.INCOMPLETE)
        self.assertEqual(len([c for c in github.calls if "/jobs" in c]), 1)

    def test_low_budget_stops_reading(self) -> None:
        github = FakeGitHub(history(window_wall=25, wait_s=3))
        github.remaining = 10
        report = _report(github)
        self.assertEqual(report.verdict, Verdict.INCOMPLETE)
        self.assertEqual(len(github.calls), 1)

    def test_truncated_listing_is_incomplete(self) -> None:
        runs = [FakeRun(i, NOW - timedelta(seconds=i + 1), 25) for i in range(1100)]
        self.assertEqual(_report(FakeGitHub(runs)).verdict, Verdict.INCOMPLETE)

    def test_finished_jobs_are_cached(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            request = CollectRequest("o/r", "merge_group", NOW, 200, Path(tmp))
            first, second = FakeGitHub(history()), FakeGitHub(history())
            collect(Api(first), request, HealthConfig())
            again = collect(Api(second), request, HealthConfig())
        self.assertEqual([c for c in second.calls if "/jobs" in c], [])
        self.assertEqual(evaluate(again, HealthConfig(), ()).verdict, Verdict.REGRESSED)

    def test_push_reports_cancelled_share_on_default_branch(self) -> None:
        runs = history(window_wall=25, wait_s=3)
        runs += [FakeRun(96_000 + i, NOW - timedelta(hours=2), 1, conclusion="cancelled") for i in range(4)]
        github = FakeGitHub(runs)
        config = HealthConfig(push_cancelled_max_pct=10.0)
        collection = collect(Api(github), CollectRequest("o/r", "push", NOW, 200, None), config)
        report = evaluate(collection, config, ())
        self.assertEqual(report.window.cancelled_pct, 25.0)
        self.assertIn("push-cancelled", [b.metric for b in report.breaches])
        self.assertIn("branch=main", github.calls[1])


def _run_issue(github: FakeGitHub, end: datetime = NOW) -> Action:
    api = Api(github)
    tracked = read_tracked(api, "o/r", "merge_group", "ci-health")
    config = HealthConfig()
    collection = collect(api, CollectRequest("o/r", "merge_group", end, 200, None), config)
    action = plan_issue(evaluate(collection, config, tracked.flagged), tracked)
    error = apply_issue(api, action)
    assert error is None, error
    return action.kind


class IssueTest(unittest.TestCase):
    def test_create_then_comment_then_close_after_three_healthy_windows(self) -> None:
        unrelated = FakeIssue(7, "ci-health: o/r merge_group regressed", "hand written, no marker")
        other = FakeIssue(8, "other event", issue_marker("o/r", "push") + "\nbody")
        github = FakeGitHub(history(), [unrelated, other])
        self.assertIs(_run_issue(github), Action.CREATE)
        self.assertEqual(len(github.issues), 3)
        self.assertIs(_run_issue(github), Action.UPDATE)
        self.assertEqual(len(github.issues), 3)
        self.assertEqual(len(github.comments), 1)

        ours = github.issues[2]
        kinds: list[Action] = []
        for day in (1, 2, 3):
            end = NOW + DAY * day
            github.runs += [FakeRun(200_000 * day + i, end - DAY + timedelta(hours=i + 1), 25) for i in range(12)]
            kinds.append(_run_issue(github, end))
            if day == 1:  # a repeat of the same window does not count twice
                _run_issue(github, end)
        self.assertEqual(kinds, [Action.UPDATE, Action.UPDATE, Action.CLOSE])
        self.assertEqual(ours.state, "closed")
        self.assertEqual((unrelated.state, unrelated.body), ("open", "hand written, no marker"))
        self.assertEqual(other.state, "open")
        self.assertFalse([w for w in github.writes if re.search(r"/issues/[78](/|$)", w)])

    def test_closed_issue_still_excludes_flagged_windows(self) -> None:
        github = FakeGitHub(history())
        _run_issue(github)
        github.issues[0].state = "closed"
        tracked = read_tracked(Api(github), "o/r", "merge_group", "ci-health")
        self.assertIsNone(tracked.number)
        self.assertEqual(tracked.flagged[-1].end, NOW)

    def test_no_writes_when_incomplete(self) -> None:
        github = FakeGitHub(history())
        github.fail_jobs_status = 429
        self.assertIs(_run_issue(github), Action.NONE)
        self.assertEqual(github.writes, [])


@dataclass(frozen=True)
class CliResult:
    code: int
    text: str


class CliTest(unittest.TestCase):
    def _run(self, github: FakeGitHub, *extra: str) -> CliResult:
        with tempfile.TemporaryDirectory() as tmp:
            out = io.StringIO()
            argv = ["--repo", "o/r", "--event", "merge_group", "--now", _iso(NOW), "--config-root", tmp, "--no-cache"]
            with redirect_stdout(out):
                code = run_queue_health([*argv, *extra], github)
        return CliResult(code, out.getvalue())

    def test_exit_zero_unless_strict_and_no_writes_by_default(self) -> None:
        github = FakeGitHub(history())
        result = self._run(github)
        self.assertEqual(result.code, 0)
        self.assertIn("**regressed**", result.text)
        self.assertEqual(github.writes, [])
        self.assertFalse([c for c in github.calls if "/issues" in c and "state=" not in c])
        self.assertEqual(self._run(FakeGitHub(history()), "--strict").code, 1)

    def test_json_output(self) -> None:
        result = self._run(FakeGitHub(history()), "--json")
        self.assertEqual(result.code, 0)
        self.assertEqual(json.loads(result.text)["verdict"], "regressed")
        self.assertEqual(to_json_dict(_report(FakeGitHub([])))["verdict"], "insufficient-data")


class ConfigTest(unittest.TestCase):
    def test_durations(self) -> None:
        self.assertEqual(parse_duration("60s"), 60)
        self.assertEqual(parse_duration("14d"), 14 * 86400)
        self.assertEqual(parse_duration("6h"), 6 * 3600)
        with self.assertRaises(ValueError):
            parse_duration("soon")

    def test_health_table(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "ci.toml").write_text(
                'schema = 3\n[health]\nregress-pct = 10\nwait-p90-max = "2m"\n'
                'push-cancelled-max-pct = 30\n[health.job-budgets]\n"Lint" = "15m"\nbad = "x"\n',
                encoding="utf-8",
            )
            loaded = load_ci_toml(Path(tmp))
        assert loaded.ci is not None
        health = loaded.ci.health
        self.assertEqual((health.regress_pct, health.wait_p90_max_s, health.push_cancelled_max_pct), (10, 120, 30))
        self.assertEqual(health.job_budgets, (JobBudget("Lint", 900),))
        self.assertTrue([f for f in loaded.findings if "health.job-budgets" in f.message])


if __name__ == "__main__":
    unittest.main()
