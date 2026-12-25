"""`ci-lint queue-health` (#668): arguments, I/O and exit status."""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path

from ci_lint.queue_health import Verdict, evaluate
from ci_lint.queue_health_config import HealthConfig, parse_duration
from ci_lint.queue_health_fetch import Api, CollectRequest, Transport, collect, default_transport
from ci_lint.queue_health_issue import apply_issue, plan_issue, read_tracked
from ci_lint.queue_health_render import render_markdown, to_json_dict
from ci_lint.schema import load_ci_toml

_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_EVENT_RE = re.compile(r"^[a-z_]+$")


class UsageError(Exception):
    """Bad arguments or configuration -- exit 2."""


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--repo", required=True, help="OWNER/REPO on GitHub")
    parser.add_argument("--event", default="merge_group")
    parser.add_argument("--window", help="e.g. 24h ([health].window)")
    parser.add_argument("--baseline", help="e.g. 14d ([health].baseline)")
    parser.add_argument("--regress-pct", type=float)
    parser.add_argument("--wait-p90-max", help="e.g. 60s")
    parser.add_argument("--min-runs", type=int)
    parser.add_argument("--max-runs", type=int, default=200, help="runs whose jobs are read")
    parser.add_argument("--issue-label", default="ci-health")
    parser.add_argument("--open-issue", action="store_true", help="create/update/close the tracking issue")
    parser.add_argument("--strict", action="store_true", help="exit 1 on regressed or incomplete")
    parser.add_argument("--config-root", default=".", help="directory holding ci.toml ([health])")
    parser.add_argument("--now", help="window end, ISO 8601 (default: now)")
    parser.add_argument("--cache-dir", help="finished-run job cache (default ~/.cache/ci-lint/queue-health)")
    parser.add_argument("--no-cache", action="store_true")
    parser.add_argument("--json", action="store_true")


def _config(args: argparse.Namespace) -> HealthConfig:
    config = HealthConfig()
    root = Path(args.config_root)
    if (root / "ci.toml").is_file():
        loaded = load_ci_toml(root)
        bad = [f for f in loaded.findings if "health" in f.message]
        if loaded.ci is None or bad:
            raise UsageError("; ".join(f.message for f in bad or loaded.findings))
        config = loaded.ci.health
    try:
        if args.window:
            config = replace(config, window_s=parse_duration(args.window))
        if args.baseline:
            config = replace(config, baseline_s=parse_duration(args.baseline))
        if args.wait_p90_max:
            config = replace(config, wait_p90_max_s=parse_duration(args.wait_p90_max))
    except ValueError as exc:
        raise UsageError(str(exc)) from exc
    if args.regress_pct is not None:
        config = replace(config, regress_pct=args.regress_pct)
    if args.min_runs is not None:
        config = replace(config, min_runs=args.min_runs)
    return config


def _request(args: argparse.Namespace) -> CollectRequest:
    if not _REPO_RE.match(args.repo) or not _EVENT_RE.match(args.event):
        raise UsageError("--repo must be OWNER/REPO and --event a GitHub event name")
    if args.max_runs < 1:
        raise UsageError("--max-runs must be positive")
    try:
        end = datetime.fromisoformat(args.now.replace("Z", "+00:00")) if args.now else datetime.now(timezone.utc)
    except ValueError as exc:
        raise UsageError(f"--now: {exc}") from exc
    if end.tzinfo is None:
        raise UsageError("--now needs a timezone, e.g. 2026-12-20T00:00:00Z")
    cache = None
    if not args.no_cache:
        cache = Path(args.cache_dir) if args.cache_dir else Path.home() / ".cache" / "ci-lint" / "queue-health"
    return CollectRequest(
        args.repo, args.event, end.astimezone(timezone.utc).replace(microsecond=0), args.max_runs, cache
    )


def _run(args: argparse.Namespace, transport: Transport | None) -> int:
    config, request = _config(args), _request(args)
    transport = transport or default_transport()
    if transport is None:
        raise UsageError("needs `gh`, or GITHUB_TOKEN / GH_TOKEN")
    api = Api(transport)
    tracked = read_tracked(api, request.repo, request.event, args.issue_label)
    report = evaluate(collect(api, request, config), config, tracked.flagged)
    print(json.dumps(to_json_dict(report), indent=2) if args.json else render_markdown(report))
    failed = None
    if tracked.error:
        print(f"ci-lint queue-health: tracking issue not read: {tracked.error}", file=sys.stderr)
    if args.open_issue:
        action = plan_issue(report, tracked)
        failed = tracked.error or apply_issue(api, action)
        print(
            f"ci-lint queue-health: issue action {action.kind}{f' failed: {failed}' if failed else ''}", file=sys.stderr
        )
    bad = report.verdict in (Verdict.REGRESSED, Verdict.INCOMPLETE) or failed is not None
    return 1 if args.strict and bad else 0


def _guarded(args: argparse.Namespace, transport: Transport | None) -> int:
    try:
        return _run(args, transport)
    except UsageError as exc:
        print(f"ci-lint queue-health: {exc}", file=sys.stderr)
        return 2


def run_queue_health(argv: list[str], transport: Transport) -> int:
    """The test entry point: the command against a given transport."""

    parser = argparse.ArgumentParser(prog="ci-lint queue-health")
    add_arguments(parser)
    return _guarded(parser.parse_args(argv), transport)


def register(sub: "argparse._SubParsersAction[argparse.ArgumentParser]") -> None:
    parser = sub.add_parser("queue-health", help="CI run wall time and runner wait against a rolling baseline (#668)")
    add_arguments(parser)
    parser.set_defaults(func=lambda args: _guarded(args, None))
