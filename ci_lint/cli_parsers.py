"""Subcommand argparse registrations for `ci_lint.cli`."""

from __future__ import annotations

import argparse
from collections.abc import Callable
from dataclasses import dataclass

from ci_lint import cli as _cli

_SubParsers = "argparse._SubParsersAction[argparse.ArgumentParser]"
_Registrar = Callable[["argparse._SubParsersAction[argparse.ArgumentParser]"], None]


def _register_precheck(sub: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:  # pyright: ignore[reportPrivateUsage]
    p_precheck = sub.add_parser("precheck", help="run the static precheck")
    p_precheck.add_argument("--repo", default=".")
    p_precheck.add_argument("--local", action="store_true")
    p_precheck.add_argument(
        "--workflow-only",
        action="store_true",
        help="without ci.toml, check GEN-039 and GATE-008 without requiring a contract; "
        "an existing contract still receives the full precheck",
    )
    p_precheck.add_argument("--event", default=None)
    p_precheck.add_argument("--title", default=None)
    p_precheck.add_argument("--plan-out", default=None)
    p_precheck.add_argument(
        "--github-output",
        action="store_true",
        help="also write the plan's $GITHUB_OUTPUT keys (same as 'ci_lint plan --github-output')",
    )
    p_precheck.add_argument(
        "--reuse",
        action="store_true",
        help="compute title-edit reuse (round-3A Part 2) and include it in --plan-out/--github-output",
    )
    p_precheck.add_argument("--json", action="store_true")
    p_precheck.add_argument(
        "--live",
        action="store_true",
        help="also run the live cache audit (round-4A; ci_lint.cache.audit) and fold its findings in "
        "as warnings, except CACHE-009 which fails; requires GITHUB_TOKEN + GITHUB_REPOSITORY "
        "(actions: read), else reports a single needs_review instead of silently skipping",
    )
    p_precheck.add_argument(
        "--default-branch",
        default=None,
        help="the branch a base cache layer may legitimately be written from (--live's CACHE-003 check); "
        "default: inferred from $GITHUB_EVENT_PATH, then GET /repos/<owner>/<name> (#425)",
    )
    p_precheck.set_defaults(func=_cli._cmd_precheck)


def _register_plan(sub: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:  # pyright: ignore[reportPrivateUsage]
    p_plan = sub.add_parser("plan", help="compute the flow/tag selection")
    p_plan.add_argument("--repo", default=".")
    p_plan.add_argument("--event-name", default=None)
    p_plan.add_argument("--title", default=None)
    p_plan.add_argument("--ref", default=None)
    p_plan.add_argument("--event", default=None)
    p_plan.add_argument("--out", default=None)
    p_plan.add_argument("--github-output", action="store_true")
    p_plan.add_argument("--act", default=None)
    p_plan.add_argument("--sha", default=None)
    p_plan.add_argument(
        "--reuse",
        action="store_true",
        help="look up title-edit reuse for pull_request events (round-3A Part 2); "
        "requires GITHUB_TOKEN + GITHUB_REPOSITORY and the event's PR head SHA, else reuses nothing",
    )
    p_plan.set_defaults(func=_cli._cmd_plan)


def _register_units(sub: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:  # pyright: ignore[reportPrivateUsage]
    p_units = sub.add_parser("units", help="compile-unit count + RUST-011 from a cargo --message-format=json run")
    p_units.add_argument("--repo", default=".")
    p_units.add_argument("--artifacts", required=True)
    p_units.add_argument("--json", action="store_true")
    p_units.set_defaults(func=_cli._cmd_units)


def _register_tests(sub: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:  # pyright: ignore[reportPrivateUsage]
    p_tests = sub.add_parser("tests", help="test-binary checks")
    tests_sub = p_tests.add_subparsers(dest="tests_command", required=True)
    p_tests_size = tests_sub.add_parser(
        "size", help="test-binary declaration + size budget (RUST-012) from a cargo --message-format=json run"
    )
    p_tests_size.add_argument("--repo", default=".")
    p_tests_size.add_argument("--artifacts", required=True)
    p_tests_size.add_argument("--json", action="store_true")
    p_tests_size.set_defaults(func=_cli._cmd_tests_size)


def _register_suite(sub: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:  # pyright: ignore[reportPrivateUsage]
    p_suite = sub.add_parser("suite", help="suite checks: check (TEST-001/002)")
    suite_sub = p_suite.add_subparsers(dest="suite_command", required=True)
    p_suite_check = suite_sub.add_parser(
        "check",
        help="TEST-001 (a skip in a required suite) / TEST-002 (zero executed tests in a required "
        "suite) from a libtest log and/or a pytest JUnit XML report",
    )
    p_suite_check.add_argument("--repo", default=".")
    p_suite_check.add_argument("--suite", required=True)
    p_suite_check.add_argument("--cargo-test-log", action="append", default=[])
    p_suite_check.add_argument("--pytest-junit", action="append", default=[])
    p_suite_check.add_argument("--json", action="store_true")
    p_suite_check.set_defaults(func=_cli._cmd_suite_check)


def _register_dylint(sub: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:  # pyright: ignore[reportPrivateUsage]
    p_dylint = sub.add_parser("dylint", help="dylint checks: coverage (RUST-003)")
    dylint_sub = p_dylint.add_subparsers(dest="dylint_command", required=True)
    p_dylint_coverage = dylint_sub.add_parser(
        "coverage",
        help="RUST-003: every ci.toml [platforms] target (when [lint.dylint].targets = "
        "'all-platforms') must show a completed Dylint check pass in the given evidence, from a "
        "real Dylint job log and/or ci/dylint.py's own --results-out JSON",
    )
    p_dylint_coverage.add_argument("--repo", default=".")
    p_dylint_coverage.add_argument(
        "--log",
        action="append",
        default=[],
        help="a Dylint job log (gh run view --job <id> --log) or ci/dylint.py's --results-out JSON; repeatable",
    )
    p_dylint_coverage.add_argument("--json", action="store_true")
    p_dylint_coverage.set_defaults(func=_cli._cmd_dylint_coverage)


def _register_example(sub: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:  # pyright: ignore[reportPrivateUsage]
    p_example = sub.add_parser("example", help="canonical-example checks: drift")
    example_sub = p_example.add_subparsers(dest="example_command", required=True)
    p_example_drift = example_sub.add_parser(
        "drift",
        help="key-by-key ci.toml diff against the canonical example, classified repo-specific "
        "vs schema/policy drift (issue #6's 'identical apart from repo-specific values' rule)",
    )
    p_example_drift.add_argument("--example", required=True)
    p_example_drift.add_argument("--repo", required=True)
    p_example_drift.add_argument("--json", action="store_true")
    p_example_drift.set_defaults(func=_cli._cmd_example_drift)


def _register_fbuild(sub: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:  # pyright: ignore[reportPrivateUsage]
    p_fbuild = sub.add_parser("fbuild", help="fbuild-shaped coverage-preservation checks (ci.yml#39)")
    fbuild_sub = p_fbuild.add_subparsers(dest="fbuild_command", required=True)
    p_fbuild_coverage = fbuild_sub.add_parser(
        "coverage-check",
        help="existing required coverage ⊆ declared coverage: board build cases, macOS "
        "architectures, ignored Python facade tests, full-graph gates, and standalone required "
        "checks, each from a ci.toml [coverage] table (proposal.md's fbuild-coverage-preserved "
        "acceptance fixture)",
    )
    p_fbuild_coverage.add_argument("--existing", required=True, help="the pinned/real ci.toml")
    p_fbuild_coverage.add_argument("--declared", required=True, help="the proposed/faster ci.toml")
    p_fbuild_coverage.add_argument("--json", action="store_true")
    p_fbuild_coverage.set_defaults(func=_cli._cmd_fbuild_coverage_check)


def _register_wheel(sub: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:  # pyright: ignore[reportPrivateUsage]
    p_wheel = sub.add_parser("wheel", help="wheel packaging checks (PKG-003/004/005)")
    wheel_sub = p_wheel.add_subparsers(dest="wheel_command", required=True)
    p_wheel_check = wheel_sub.add_parser("check", help="check a built wheel (+ optional sdist) by its own bytes")
    p_wheel_check.add_argument("--repo", default=".")
    p_wheel_check.add_argument("--wheel", required=True)
    p_wheel_check.add_argument("--sdist", default=None)
    p_wheel_check.add_argument("--json", action="store_true")
    p_wheel_check.set_defaults(func=_cli._cmd_wheel_check)

    p_wheel_installed = wheel_sub.add_parser("installed", help="check a wheel installed into a venv")
    p_wheel_installed.add_argument("--repo", default=".")
    p_wheel_installed.add_argument("--venv", required=True)
    p_wheel_installed.add_argument("--json", action="store_true")
    p_wheel_installed.set_defaults(func=_cli._cmd_wheel_installed)


def _register_gate(sub: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:  # pyright: ignore[reportPrivateUsage]
    p_gate = sub.add_parser("gate", help="CI OK aggregator: plan.json's required_jobs vs needs.json")
    p_gate.add_argument("--repo", default=".")
    gate_plan = p_gate.add_mutually_exclusive_group(required=True)
    gate_plan.add_argument("--plan", help="planner's JSON required-job plan")
    gate_plan.add_argument("--workflow-plan", help="derive native job selection from this workflow basename")
    p_gate.add_argument("--gate-job", default="ci-ok", help="native aggregation job whose needs define coverage")
    p_gate.add_argument("--needs", required=True)
    p_gate.add_argument(
        "--attested-workflow",
        default=None,
        help="workflow basename whose skipped jobs must be reverified from the PR base policy and head attestations",
    )
    p_gate.add_argument(
        "--reuse",
        default=None,
        help="path to the plan's reuse map JSON (round-3A Part 3; from "
        "'ci_lint plan --reuse's reuse_json/--out \"reuse\" key)",
    )
    p_gate.add_argument(
        "--event",
        default=None,
        help="pull_request event JSON, to read the PR head SHA for reuse re-verification",
    )
    p_gate.add_argument(
        "--default-branch-reuse",
        default=None,
        help="path to a 'ci-lint reuse-check --out' document (GEN-021, zackees/ci.yml#158). A "
        "required job that is skipped counts as success only when that document proves it "
        "(reuse == true, this push's sha, a push event) AND a live job re-fetch still shows "
        "conclusion == 'success' on the PR head. This is NOT the same as --reuse above, which "
        "proves a lane of the same PR from its own earlier attempt",
    )
    p_gate.add_argument("--json", action="store_true")
    p_gate.set_defaults(func=_cli._cmd_gate)


def _register_selftest(sub: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:  # pyright: ignore[reportPrivateUsage]
    p_selftest = sub.add_parser("selftest", help="run ci_lint's own unittest suite")
    p_selftest.add_argument(
        "--jobs", type=int, help="worker processes (default: available CPUs up to 48; 1 for serial)"
    )
    p_selftest.add_argument(
        "--git-backend",
        choices=("auto", "git2", "cli"),
        default="auto",
        help="read fixture commits in process when built (auto), require the Rust reader (git2), or use Git (cli)",
    )
    p_selftest.set_defaults(func=_cli._cmd_selftest)


def _register_cache(sub: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:  # pyright: ignore[reportPrivateUsage]
    p_cache = sub.add_parser(
        "cache", help="cache runtime: key, save-ok, audit, trim, janitor, budget, heal, preprune, delta"
    )
    cache_sub = p_cache.add_subparsers(dest="cache_command", required=True)

    p_cache_key = cache_sub.add_parser("key", help="build a cache key for a declared family, or a PR delta key")
    p_cache_key.add_argument("family")
    p_cache_key.add_argument("--repo", default=".")
    p_cache_key.add_argument("--platform", default=None)
    p_cache_key.add_argument("--pr", type=int, default=None)
    p_cache_key.add_argument("--base-key", default=None, help="required with --pr: the restored base's literal key")
    p_cache_key.set_defaults(func=_cli._cmd_cache_key)

    p_cache_save_ok = cache_sub.add_parser("save-ok", help="evaluate issue #6 §6's do-not-save table (CACHE-008)")
    p_cache_save_ok.add_argument("family")
    p_cache_save_ok.add_argument("--repo", default=".")
    p_cache_save_ok.add_argument("--flow", required=True)
    p_cache_save_ok.add_argument("--event", required=True)
    p_cache_save_ok.add_argument("--pr", type=int, default=None)
    p_cache_save_ok.add_argument("--fork", action="store_true")
    p_cache_save_ok.add_argument("--act", action="store_true")
    build_group = p_cache_save_ok.add_mutually_exclusive_group()
    build_group.add_argument("--build-ok", dest="build_failed", action="store_false")
    build_group.add_argument("--build-failed", dest="build_failed", action="store_true")
    p_cache_save_ok.set_defaults(build_failed=False)
    p_cache_save_ok.add_argument("--exact-hit", action="store_true")
    p_cache_save_ok.add_argument("--new-units", type=int, default=None)
    p_cache_save_ok.add_argument("--payload-bytes", type=int, default=None)
    p_cache_save_ok.add_argument("--base-key", default=None)
    p_cache_save_ok.add_argument("--current-base-key", default=None)
    p_cache_save_ok.add_argument("--lockfile-changed", action="store_true")
    p_cache_save_ok.add_argument("--tags", default=None)
    p_cache_save_ok.add_argument("--rerun-saved", action="store_true")
    p_cache_save_ok.add_argument(
        "--path",
        action="append",
        default=None,
        help="a path the save would archive (repeatable); rule 11 refuses a CMake build tree",
    )
    p_cache_save_ok.add_argument("--json", action="store_true")
    p_cache_save_ok.set_defaults(func=_cli._cmd_cache_save_ok)

    p_cache_audit = cache_sub.add_parser("audit", help="live, read-only classification of every cache entry")
    p_cache_audit.add_argument("--repo", default=".")
    p_cache_audit.add_argument(
        "--default-branch",
        default=None,
        help="default: inferred from $GITHUB_EVENT_PATH, then GET /repos/<repo>; "
        "unresolvable -> CACHE-003 skipped as needs_review, never guessed (#425)",
    )
    p_cache_audit.add_argument("--json", action="store_true")
    p_cache_audit.set_defaults(func=_cli._cmd_cache_audit)

    p_cache_hit_rate = cache_sub.add_parser(
        "hit-rate",
        help="GEN-023 (#411) from real job-log evidence: a compiling job with no compile-cache stats line, "
        "or a hit rate below the threshold (needs_review)",
    )
    p_cache_hit_rate.add_argument("--log", action="append", default=[], help="gh run view --log output; repeatable")
    p_cache_hit_rate.add_argument("--threshold", type=float, default=0.80, help="hit-rate floor (default: 0.80)")
    p_cache_hit_rate.add_argument(
        "--min-compilations", type=int, default=50, help="judge the rate only at or above this many (default: 50)"
    )
    p_cache_hit_rate.add_argument("--json", action="store_true")
    p_cache_hit_rate.set_defaults(func=_cli._cmd_cache_hit_rate)

    p_cache_save_check = cache_sub.add_parser(
        "save-check",
        help="CACHE-011/012/026 from real job-log evidence: a green default-branch run that "
        "saved nothing, a restore stuck on a poisoned/empty archive, and a guard freezing cache writes",
    )
    p_cache_save_check.add_argument(
        "--log",
        action="append",
        default=[],
        help="a job log (gh run view --job <id> --log) or captured stdout of the same; repeatable, "
        "oldest-first for CACHE-012's consecutive-run check",
    )
    p_cache_save_check.add_argument(
        "--conclusion",
        required=True,
        help="the run/job's actual GitHub conclusion (e.g. 'success'); CACHE-011 only fires when this "
        "is exactly 'success'",
    )
    p_cache_save_check.add_argument("--run-url", default=None, help="the run's html_url, for finding messages")
    p_cache_save_check.add_argument(
        "--unusable-threshold",
        type=int,
        default=2,
        help="CACHE-012: consecutive unusable-restore logs required to fire (default: 2)",
    )
    p_cache_save_check.add_argument(
        "--guard-freeze-threshold",
        type=int,
        default=3,
        help="CACHE-026: consecutive default-branch logs whose cache guard disabled writes "
        "required to fire (default: 3; pass default-branch logs only, oldest-first)",
    )
    p_cache_save_check.add_argument("--json", action="store_true")
    p_cache_save_check.set_defaults(func=_cli._cmd_cache_save_check)

    p_cache_rework = cache_sub.add_parser(
        "rework",
        help="CACHE-035 (issue #148) from real job-log evidence: rebuild after an exact cache hit, "
        "and the same crate compiled in more than one step",
    )
    p_cache_rework.add_argument(
        "--log",
        action="append",
        default=[],
        help="a job log (gh run view --job <id> --log) or captured stdout of the same; repeatable, "
        "all logs of one run/job for the cross-step check",
    )
    p_cache_rework.add_argument("--json", action="store_true")
    p_cache_rework.set_defaults(func=_cli._cmd_cache_rework)

    p_cache_trim = cache_sub.add_parser("trim", help="delete CACHE-008 entries (closed/merged + stale-base PR deltas)")
    p_cache_trim.add_argument("--repo", default=".")
    p_cache_trim.add_argument("--default-branch", default=None, help="default: inferred (#425); see cache audit")
    p_cache_trim.add_argument("--max-deletes", type=int, default=50)
    p_cache_trim.add_argument("--dry-run", action="store_true")
    p_cache_trim.add_argument("--json", action="store_true")
    p_cache_trim.set_defaults(func=_cli._cmd_cache_trim)

    p_cache_janitor = cache_sub.add_parser(
        "janitor",
        help="delete closed-PR entries, CACHE-001/003/005/006/009, LRU overflow, repo-wide LRU down to [cache].budget and stale entries (10-min grace, newest restored entry kept); prints a before/after table",
    )
    p_cache_janitor.add_argument("--repo", default=".")
    p_cache_janitor.add_argument(
        "--default-branch",
        default=None,
        help="default: inferred (#425); unresolvable skips CACHE-003 deletions (fail closed)",
    )
    p_cache_janitor.add_argument("--max-deletes", type=int, default=100)
    p_cache_janitor.add_argument("--stale-days", type=int, default=5)
    p_cache_janitor.add_argument(
        "--no-enforce-budget",
        dest="enforce_budget",
        action="store_false",
        help="skip the repo-wide LRU pass that keeps the total under [cache].budget (#405)",
    )
    p_cache_janitor.add_argument("--dry-run", action="store_true")
    p_cache_janitor.add_argument("--json", action="store_true")
    _cli._add_forge_budget_flags(p_cache_janitor)
    p_cache_janitor.set_defaults(func=_cli._cmd_cache_janitor)

    p_cache_budget = cache_sub.add_parser(
        "budget",
        help="live budget verdict: warn-only in PR context (except the PR's own pr-<N> entries), "
        "hard fail on the default branch/schedule/dispatch when over budget",
    )
    p_cache_budget.add_argument("--repo", default=".")
    p_cache_budget.add_argument(
        "--default-branch", default=None, help="default: inferred (#425); unresolvable is an error (#491)"
    )
    p_cache_budget.add_argument("--event-name", default=None, help="default: $GITHUB_EVENT_NAME")
    p_cache_budget.add_argument("--ref", default=None, help="default: $GITHUB_REF")
    p_cache_budget.add_argument("--event", default=None, help="event JSON (default: $GITHUB_EVENT_PATH)")
    p_cache_budget.add_argument("--pr", type=int, default=None, help="PR number (default: from the event)")
    p_cache_budget.add_argument("--json", action="store_true")
    _cli._add_forge_budget_flags(p_cache_budget)
    p_cache_budget.set_defaults(func=_cli._cmd_cache_budget)

    p_cache_heal = cache_sub.add_parser("heal", help="delete exactly one cache key (a writer flow's self-heal)")
    p_cache_heal.add_argument("--repo", default=".")
    p_cache_heal.add_argument("--key", required=True)
    p_cache_heal.add_argument("--ref", default=None)
    p_cache_heal.add_argument("--dry-run", action="store_true")
    p_cache_heal.add_argument("--json", action="store_true")
    p_cache_heal.set_defaults(func=_cli._cmd_cache_heal)

    p_cache_preprune = cache_sub.add_parser(
        "preprune", help="forecast the lockfile-change peak with live sizes; prune if over budget"
    )
    p_cache_preprune.add_argument("--repo", default=".")
    p_cache_preprune.add_argument("--default-branch", default=None, help="default: inferred (#425); see cache audit")
    p_cache_preprune.add_argument("--lockfile-changed", action="store_true")
    p_cache_preprune.add_argument("--max-deletes", type=int, default=50)
    p_cache_preprune.add_argument("--dry-run", action="store_true")
    p_cache_preprune.add_argument("--json", action="store_true")
    _cli._add_forge_budget_flags(p_cache_preprune)
    p_cache_preprune.set_defaults(func=_cli._cmd_cache_preprune)

    p_cache_payload_check = cache_sub.add_parser(
        "payload-check",
        help="CACHE-007 runtime: classify a save's actual path manifest against [cache].never",
    )
    p_cache_payload_check.add_argument(
        "--manifest", required=True, help="a JSON array of path strings (e.g. from 'tar -tf' on the saved archive)"
    )
    p_cache_payload_check.add_argument("--json", action="store_true")
    p_cache_payload_check.set_defaults(func=_cli._cmd_cache_payload_check)

    p_cache_delta = cache_sub.add_parser("delta", help="PR delta mechanics: manifest, pack, apply (pure filesystem)")
    delta_sub = p_cache_delta.add_subparsers(dest="cache_delta_command", required=True)

    p_delta_manifest = delta_sub.add_parser("manifest", help="sorted (relpath, size) list + sha256 digest of --dir")
    p_delta_manifest.add_argument("--dir", required=True)
    p_delta_manifest.add_argument("--out", required=True)
    p_delta_manifest.set_defaults(func=_cli._cmd_cache_delta_manifest)

    p_delta_pack = delta_sub.add_parser("pack", help="pack files absent from/changed vs --base-manifest into --out")
    p_delta_pack.add_argument("--dir", required=True)
    p_delta_pack.add_argument("--base-manifest", required=True)
    p_delta_pack.add_argument("--out", required=True)
    p_delta_pack.add_argument("--family", required=True)
    p_delta_pack.add_argument("--platform", required=True)
    p_delta_pack.add_argument("--pr", type=int, required=True)
    p_delta_pack.set_defaults(func=_cli._cmd_cache_delta_pack)

    p_delta_apply = delta_sub.add_parser("apply", help="apply --delta onto --dir; exit 3 if its base is stale")
    p_delta_apply.add_argument("--dir", required=True)
    p_delta_apply.add_argument("--delta", required=True)
    p_delta_apply.add_argument("--base-manifest", required=True)
    p_delta_apply.set_defaults(func=_cli._cmd_cache_delta_apply)


def _register_audit(sub: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:  # pyright: ignore[reportPrivateUsage]
    p_audit = sub.add_parser(
        "audit",
        help="live settings audit: SEC-005/006/007, GEN-006/011/022/034 "
        "(auto-merge policing; distinct from 'cache audit')",
    )
    p_audit.add_argument("--repo", default=".")
    p_audit.add_argument(
        "--default-branch", default=None, help="default: inferred (#425); unresolvable is an error (#491)"
    )
    p_audit.add_argument(
        "--gate-check-name",
        default=_cli._DEFAULT_GATE_CHECK_NAME,
        help=f"the required-status-check name GEN-011 expects (default: {_cli._DEFAULT_GATE_CHECK_NAME!r})",
    )
    p_audit.add_argument("--json", action="store_true")
    p_audit.set_defaults(func=_cli._cmd_audit)


def _register_merge_policy(sub: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:  # pyright: ignore[reportPrivateUsage]
    p_merge = sub.add_parser(
        "merge-policy",
        help="GEN-037 rollout: police auto-merge across owners (dry run unless --apply)",
    )
    p_merge.add_argument(
        "--owner",
        action="append",
        default=[],
        help="an organization or user whose repositories are evaluated (repeatable)",
    )
    p_merge.add_argument(
        "--repo",
        action="append",
        default=[],
        help="an explicit owner/name to evaluate in addition to --owner (repeatable)",
    )
    p_merge.add_argument(
        "--apply",
        action="store_true",
        help="PATCH allow_auto_merge=true on repositories whose default branch already requires checks "
        "(the default is a read-only dry run)",
    )
    p_merge.add_argument("--json", action="store_true")
    p_merge.set_defaults(func=_cli._cmd_merge_policy)


def _register_publish(sub: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:  # pyright: ignore[reportPrivateUsage]
    p_publish = sub.add_parser("publish", help="publish checks: oidc-check (issue #6 §7 mock publisher)")
    publish_sub = p_publish.add_subparsers(dest="publish_command", required=True)

    p_publish_oidc = publish_sub.add_parser(
        "oidc-check", help="mint the mock publisher's OIDC token, assert its claims, never print it"
    )
    p_publish_oidc.add_argument("--repo", default=".")
    p_publish_oidc.add_argument("--audience", required=True)
    p_publish_oidc.add_argument("--expect-ref", default="refs/heads/main")
    p_publish_oidc.add_argument("--expect-event", default="workflow_dispatch")
    p_publish_oidc.add_argument("--json", action="store_true")
    p_publish_oidc.set_defaults(func=_cli._cmd_publish_oidc_check)


def _register_release(sub: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:  # pyright: ignore[reportPrivateUsage]
    from ci_lint.release_resume import register as register_release_resume  # noqa: PLC0415

    p_release = sub.add_parser("release", help="release-candidate checks: verify, resume-plan, verify-frozen")
    release_sub = p_release.add_subparsers(dest="release_command", required=True)

    p_release_verify = release_sub.add_parser(
        "verify", help="verify the staged release artifact set (PKG-006) and write release-manifest.json"
    )
    p_release_verify.add_argument("--repo", default=".")
    p_release_verify.add_argument("--dist", required=True, help="directory holding the staged wheels + sdist")
    p_release_verify.add_argument("--sha", required=True, help="the candidate's exact 40-hex commit SHA")
    p_release_verify.add_argument(
        "--smoke", default=None, help="a directory of smoke-results/*.json (platform-run's own output)"
    )
    p_release_verify.add_argument(
        "--readback",
        default=None,
        help="REL-003: a directory of readback/<artifact>.json records proving the dry run read the mock "
        "publisher's staged destination back (zackees/ci.yml#8/#74)",
    )
    p_release_verify.add_argument(
        "--resume",
        default=None,
        help="REL-004: the prior (frozen) release-manifest.json a resume must reuse byte-identical "
        "artifacts from -- fails if the current --dist rebuilt them (zackees/ci.yml#8/#74)",
    )
    p_release_verify.add_argument("--json", action="store_true")
    p_release_verify.set_defaults(func=_cli._cmd_release_verify)
    register_release_resume(release_sub)


def _register_perf(sub: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:  # pyright: ignore[reportPrivateUsage]
    p_perf = sub.add_parser("perf", help="perf checks: compare, pr-timing (PERF-001)")
    perf_sub = p_perf.add_subparsers(dest="perf_command", required=True)

    p_perf_compare = perf_sub.add_parser("compare", help="compare a baseline and a current benchmark report")
    p_perf_compare.add_argument("--repo", default=".")
    p_perf_compare.add_argument("--baseline", required=True)
    p_perf_compare.add_argument("--current", required=True)
    p_perf_compare.add_argument("--threshold-pct", type=float, default=None)
    p_perf_compare.add_argument("--json", action="store_true")
    p_perf_compare.set_defaults(func=_cli._cmd_perf_compare)

    p_perf_pr_timing = perf_sub.add_parser(
        "pr-timing", help="PERF-001: PR timing breach from recorded run-history JSON (>= 2 scans -> --history twice)"
    )
    p_perf_pr_timing.add_argument(
        "--history", action="append", required=True, help="one recorded scan's history JSON; repeat in scan order"
    )
    p_perf_pr_timing.add_argument("--min-samples", type=int, default=5)
    p_perf_pr_timing.add_argument("--window-days", type=int, default=30)
    p_perf_pr_timing.add_argument("--job-threshold-minutes", type=float, default=10.0)
    p_perf_pr_timing.add_argument("--critical-path-threshold-minutes", type=float, default=15.0)
    p_perf_pr_timing.add_argument("--json", action="store_true")
    p_perf_pr_timing.set_defaults(func=_cli._cmd_perf_pr_timing)


def _register_act(sub: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:  # pyright: ignore[reportPrivateUsage]
    p_act = sub.add_parser("act", help="local act cache-store checks")
    act_sub = p_act.add_subparsers(dest="act_command", required=True)

    p_act_audit = act_sub.add_parser(
        "audit", help="ACT-001: audit a local act cache-server store against [cache].budget/[cache].retired"
    )
    p_act_audit.add_argument("--repo", default=".")
    p_act_audit.add_argument("--store-dir", required=True, help="the act --cache-server-path directory")
    p_act_audit.add_argument("--json", action="store_true")
    p_act_audit.set_defaults(func=_cli._cmd_act_audit)


def _register_rust(sub: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:  # pyright: ignore[reportPrivateUsage]
    p_rust = sub.add_parser("rust", help="rust checks: toolchain-build-check (RUST-009)")
    rust_sub = p_rust.add_subparsers(dest="rust_command", required=True)

    p_rust_toolchain_build = rust_sub.add_parser(
        "toolchain-build-check", help="RUST-009: per-run toolchain/std/driver builds from job-log evidence"
    )
    p_rust_toolchain_build.add_argument(
        "--log", action="append", help="a job log file (raw text) or gh run view --job <id> --log output"
    )
    p_rust_toolchain_build.add_argument("--json", action="store_true")
    p_rust_toolchain_build.set_defaults(func=_cli._cmd_rust_toolchain_build_check)


def _register_fleet(sub: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:  # pyright: ignore[reportPrivateUsage]
    from ci_lint.fleet_cli import register  # noqa: PLC0415

    register(sub)


def _register_gh_cache(sub: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:  # pyright: ignore[reportPrivateUsage]
    from ci_lint.gh_repo_cache import register  # noqa: PLC0415

    register(sub)


def _register_reuse(sub: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:  # pyright: ignore[reportPrivateUsage]
    from ci_lint.reuse_cli import register  # noqa: PLC0415

    register(sub)


def _register_local_gate(sub: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:  # pyright: ignore[reportPrivateUsage]
    from ci_lint.local_gate_cli import register  # noqa: PLC0415

    register(sub)


def _register_attest(sub: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:  # pyright: ignore[reportPrivateUsage]
    from ci_lint.attest_cli import register  # noqa: PLC0415

    register(sub)


def _register_py(sub: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:  # pyright: ignore[reportPrivateUsage]
    from ci_lint.py_lint import register  # noqa: PLC0415

    register(sub)


def _register_remote_only(sub: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:  # pyright: ignore[reportPrivateUsage]
    from ci_lint.remote_only import register  # noqa: PLC0415

    register(sub)


def _register_complexity(sub: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:  # pyright: ignore[reportPrivateUsage]
    from ci_lint.rules.complexity import register  # noqa: PLC0415

    register(sub)


def _register_int_groups(sub: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:  # pyright: ignore[reportPrivateUsage]
    from ci_lint.rules.int_groups import register  # noqa: PLC0415

    register(sub)


def _register_env_registry(sub: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:  # pyright: ignore[reportPrivateUsage]
    from ci_lint.rules.env_registry import register  # noqa: PLC0415

    register(sub)


def _register_lint_entrypoint(sub: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:  # pyright: ignore[reportPrivateUsage]
    from ci_lint.rules.lint_entrypoint import register  # noqa: PLC0415

    register(sub)


def _register_workflow_gates(sub: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:  # pyright: ignore[reportPrivateUsage]
    from ci_lint.rules.workflow_gates import register  # noqa: PLC0415

    register(sub)


def _register_setup_soldr_pins(sub: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:  # pyright: ignore[reportPrivateUsage]
    from ci_lint.rules.setup_soldr_pins import register  # noqa: PLC0415

    register(sub)


def _register_agent_docs(sub: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:  # pyright: ignore[reportPrivateUsage]
    from ci_lint.rules.agent_docs import register  # noqa: PLC0415

    register(sub)


def _register_queue_health(sub: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:  # pyright: ignore[reportPrivateUsage]
    from ci_lint.queue_health_cli import register  # noqa: PLC0415

    register(sub)


_ALL_REGISTRARS: tuple[_Registrar, ...] = (
    _register_precheck,
    _register_plan,
    _register_units,
    _register_tests,
    _register_suite,
    _register_dylint,
    _register_example,
    _register_fbuild,
    _register_wheel,
    _register_gate,
    _register_selftest,
    _register_cache,
    _register_audit,
    _register_merge_policy,
    _register_publish,
    _register_release,
    _register_perf,
    _register_act,
    _register_rust,
    _register_fleet,
    _register_gh_cache,
    _register_reuse,
    _register_local_gate,
    _register_attest,
    _register_py,
    _register_remote_only,
    _register_complexity,
    _register_int_groups,
    _register_env_registry,
    _register_lint_entrypoint,
    _register_workflow_gates,
    _register_setup_soldr_pins,
    _register_agent_docs,
    _register_queue_health,
)


@dataclass(frozen=True)
class _CommandBinding:
    name: str
    registrar: _Registrar


_COMMAND_BINDINGS: tuple[_CommandBinding, ...] = (
    _CommandBinding("precheck", _register_precheck),
    _CommandBinding("plan", _register_plan),
    _CommandBinding("units", _register_units),
    _CommandBinding("tests", _register_tests),
    _CommandBinding("suite", _register_suite),
    _CommandBinding("dylint", _register_dylint),
    _CommandBinding("example", _register_example),
    _CommandBinding("fbuild", _register_fbuild),
    _CommandBinding("wheel", _register_wheel),
    _CommandBinding("gate", _register_gate),
    _CommandBinding("selftest", _register_selftest),
    _CommandBinding("cache", _register_cache),
    _CommandBinding("audit", _register_audit),
    _CommandBinding("merge-policy", _register_merge_policy),
    _CommandBinding("publish", _register_publish),
    _CommandBinding("release", _register_release),
    _CommandBinding("perf", _register_perf),
    _CommandBinding("act", _register_act),
    _CommandBinding("rust", _register_rust),
    _CommandBinding("fleet", _register_fleet),
    _CommandBinding("sync-issues", _register_fleet),
    _CommandBinding("history", _register_fleet),
    _CommandBinding("gh-cache", _register_gh_cache),
    _CommandBinding("reuse-check", _register_reuse),
    _CommandBinding("reuse-report", _register_reuse),
    _CommandBinding("local-gate", _register_local_gate),
    _CommandBinding("attest", _register_attest),
    _CommandBinding("py", _register_py),
    _CommandBinding("remote-only", _register_remote_only),
    _CommandBinding("complexity", _register_complexity),
    _CommandBinding("int-groups", _register_int_groups),
    _CommandBinding("env-registry", _register_env_registry),
    _CommandBinding("lint-entrypoint", _register_lint_entrypoint),
    _CommandBinding("workflow-gates", _register_workflow_gates),
    _CommandBinding("setup-soldr-pins", _register_setup_soldr_pins),
    _CommandBinding("agent-docs", _register_agent_docs),
    _CommandBinding("queue-health", _register_queue_health),
)

_COMMAND_REGISTRAR: dict[str, _Registrar] = {binding.name: binding.registrar for binding in _COMMAND_BINDINGS}


def build_cli_parser(command: str | None = None) -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="ci_lint")
    sub = parser.add_subparsers(dest="command", required=True)
    registrar = _COMMAND_REGISTRAR.get(command) if command is not None else None
    if registrar is not None:
        registrar(sub)
    else:
        for reg in _ALL_REGISTRARS:
            reg(sub)
    return parser
