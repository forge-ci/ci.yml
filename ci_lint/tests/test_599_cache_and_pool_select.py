"""Regression tests for forge-ci/ci.yml#599 (closes #541, #520):
- setup-soldr v3/v4 cache families (`build-cache`, `cook`, `verdict`)
- retired `att1-*` side-entry reclamation (CACHE-001 / CACHE-005 / janitor)
- RUST-004 guard when no active hosted Actions Dylint cache family is declared
- CACHE-030..032 retirement from group 9
- Dell / Forge CI `pool-select` self-hosted recognition in `_self_hosted`,
  `lint_cache` (RUST-022 / CACHE-015 / CACHE-016), `workflows.check_run_001`,
  and `fleet.check_workflows`.
"""

from __future__ import annotations

import pathlib
import tempfile
import unittest
from dataclasses import replace

from ci_lint.cache.audit import (
    _same_lock_family,
    audit_classified,
    classify,
)
from ci_lint.cache.families import (
    ALLOWED_VIA_VALUES,
    EXTERNAL_SHAPES_BY_VIA,
    resolve_prefix,
    resolve_prefixes,
)
from ci_lint.cache.github_cache import CacheEntry
from ci_lint.cache.ops import janitor
from ci_lint.finding import Status
from ci_lint.fleet import check_workflows as fleet_check_workflows
from ci_lint.rules.cache_static import (
    _self_hosted,
    check_cache_024,
    check_group9,
)
from ci_lint.rules.lint_cache import check_lint_cache
from ci_lint.rules.workflows import (
    check_run_001,
    is_pool_select_runs_on,
    is_sanctioned_self_hosted_runs_on,
)
from ci_lint.schema import CacheFamily, CachePromote, CiToml, load_ci_toml
from ci_lint.tests.helpers import FIXTURES, fixture, requires_yaml_tooling
from ci_lint.workflow_scan import load_workflows

CACHE_REPO = FIXTURES / "runtime" / "cache" / "repo"
TOKEN = "t"
REPO_SLUG = "forge-ci/kernal-api"
NOW_TS = 1796212800.0  # 2026-12-02T12:00:00Z
OLD = "2026-11-20T12:00:00Z"


def _entry(cid: int, key: str, size: int = 85_926_648, ref: str = "refs/heads/main") -> CacheEntry:
    return CacheEntry(
        id=cid,
        ref=ref,
        key=key,
        version="v1",
        size_in_bytes=size,
        created_at=OLD,
        last_accessed_at=OLD,
    )


def _fetch_entries(entries: list[CacheEntry]):
    payload = {
        "actions_caches": [
            {
                "id": e.id,
                "ref": e.ref,
                "key": e.key,
                "version": e.version,
                "size_in_bytes": e.size_in_bytes,
                "created_at": e.created_at,
                "last_accessed_at": e.last_accessed_at,
            }
            for e in entries
        ]
    }

    def fetch(url: str, token: str):
        assert token
        if "actions/runs" in url:
            return {"workflow_runs": []}
        return payload

    return fetch


def _write_repo(ci_toml: str, workflow: str) -> pathlib.Path:
    root = pathlib.Path(tempfile.mkdtemp(prefix="ci-lint-599-"))
    (root / "ci.toml").write_text(ci_toml, encoding="utf-8")
    wf = root / ".github" / "workflows"
    wf.mkdir(parents=True)
    (wf / "ci.yml").write_text(workflow, encoding="utf-8")
    return root


_MINIMAL_CI_TOML = (
    'schema = 3\nprofile = "library"\n'
    '[platforms]\nlinux-x64 = { target = "x86_64-unknown-linux-gnu", runs-on = "ubuntu-24.04", group = "linux" }\n'
    '[suites]\nunit = { run = "pytest", required = true }\n'
    '[cache]\nbudget = "9GB"\nwrite-on = ["main"]\n'
    '[cache.family]\nsmall = { via = "setup-uv", max = "5MB", per = "none" }\n'
    '[allow]\nworkflows = { "ci.yml" = ["pull_request", "push:main"] }\n'
)


class SetupSoldrV3FamiliesTest(unittest.TestCase):
    """#541 / #520: setup-soldr v3/v4 caches classify as declared and survive janitor."""

    def setUp(self) -> None:
        loaded = load_ci_toml(CACHE_REPO)
        assert loaded.ci is not None, loaded.findings
        self.ci = loaded.ci

    def test_build_cache_v3_primary_and_v2_legacy(self) -> None:
        self.assertEqual("setup-soldr-buildcache-v3-", resolve_prefix("setup-soldr:build-cache", "compile"))
        self.assertEqual(
            ("setup-soldr-buildcache-v3-", "setup-soldr-buildcache-v2-"),
            resolve_prefixes("setup-soldr:build-cache", "compile"),
        )

    def test_cook_v4_v3_v2_all_classify(self) -> None:
        self.assertEqual("cook-base-v4-", resolve_prefix("setup-soldr:cook", "deps"))
        self.assertEqual(
            ("cook-base-v4-", "cook-base-v3-", "cook-base-v2-"),
            resolve_prefixes("setup-soldr:cook", "deps"),
        )

    def test_live_v3_buildcache_and_cook_never_flag_cache_001_or_get_janitored(self) -> None:
        # Exact key shapes from forge-ci/ci.yml#520 and #541.
        entries = [
            _entry(
                9923795387,
                "cook-base-v3-linux-x64-glibc-rustc1.95.0-fnone-l48ec71c195304d89-xlinux-soldrv0.9.47",
                size=123_978_877,
            ),
            _entry(
                9923794652,
                "setup-soldr-buildcache-v3-linux-x64-7ad872f0ef4a0a2a-linux-48ec71c195304d89-sdbbf770dacb4d26f",
                size=85_926_648,
            ),
            _entry(
                9923794653,
                "setup-soldr-buildcache-v2-linux-x64-5820c6969e26aa8b-a87d2454829c34f1",
                size=19_110_416,
            ),
        ]
        classified = classify(self.ci, entries)
        self.assertEqual(["deps", "compile", "compile"], [c.family_id for c in classified])
        report = audit_classified(self.ci, classified, graphql=None, token=TOKEN, repo=REPO_SLUG)
        self.assertEqual([], [f for f in report.findings if f.rule == "CACHE-001"])
        ops = janitor(
            self.ci,
            fetch=_fetch_entries(entries),
            graphql=None,
            delete=None,
            token=TOKEN,
            repo=REPO_SLUG,
            dry_run=True,
            now=NOW_TS,
        )
        self.assertEqual([], [p.id for p in ops.result.planned if p.id in {9923795387, 9923794652}])

    def test_cook_v3_with_suffix_parses_for_same_lock_family(self) -> None:
        parsed = _same_lock_family(
            "cook-base-v3-linux-x64-glibc-rustc1.95.0-fnone-l48ec71c195304d89-xlinux-soldrv0.9.47"
        )
        assert parsed is not None
        self.assertEqual("cook", parsed.kind)
        self.assertEqual((0, 9, 47, 1, 95, 0), parsed.version)

    def test_verdict_family_is_allowed_and_classifies(self) -> None:
        self.assertIn("setup-soldr:verdict", ALLOWED_VIA_VALUES)
        self.assertEqual("soldr-verdict-v1-", resolve_prefix("setup-soldr:verdict", "verdict"))
        self.assertEqual(
            ("soldr-verdict-v1-", "soldr-verdict-manifest-v1-"),
            resolve_prefixes("setup-soldr:verdict", "verdict"),
        )
        verdict_fam = CacheFamily(id="verdict", via="setup-soldr:verdict", max="1MB", min="0B", evict="lru")
        ci = replace(self.ci, cache=replace(self.ci.cache, family={**self.ci.cache.family, "verdict": verdict_fam}))
        classified = classify(
            ci,
            [
                _entry(1, "soldr-verdict-v1-clippy-ws-0123456789abcdef", size=400),
                _entry(2, "soldr-verdict-manifest-v1-ci-12345-1", size=400),
            ],
        )
        self.assertEqual(["verdict", "verdict"], [c.family_id for c in classified])
        report = audit_classified(ci, classified, graphql=None, token=TOKEN, repo=REPO_SLUG)
        self.assertEqual([], [f for f in report.findings if f.rule in {"CACHE-001", "CACHE-005"}])

    def test_family_notes_updated(self) -> None:
        self.assertNotIn("MERGED BUT UNRELEASED", EXTERNAL_SHAPES_BY_VIA["setup-soldr:ancestor-build"].note)
        self.assertIn("RETIRED", EXTERNAL_SHAPES_BY_VIA["setup-soldr:dylint-output"].note.upper())


class RetiredAtt1ReclamationAndRust004GuardTest(unittest.TestCase):
    """#599: att1-* entries are reclaimed by janitor; RUST-004 skips node-local repos."""

    def setUp(self) -> None:
        loaded = load_ci_toml(CACHE_REPO)
        assert loaded.ci is not None, loaded.findings
        self.ci = loaded.ci

    def test_retired_att1_entries_are_flagged_and_janitor_reclaimed(self) -> None:
        att = _entry(77, "att1-rust.x86_64-unknown-linux-gnu.test-m2189-c1-18204251ce", size=440)
        classified = classify(self.ci, [att])
        self.assertIsNone(classified[0].family_id)
        report = audit_classified(self.ci, classified, graphql=None, token=TOKEN, repo=REPO_SLUG)
        rules = {f.rule for f in report.findings if f.cache_id == 77}
        self.assertIn("CACHE-001", rules)
        self.assertIn("CACHE-005", rules)
        ops = janitor(
            self.ci,
            fetch=_fetch_entries([att]),
            graphql=None,
            delete=None,
            token=TOKEN,
            repo=REPO_SLUG,
            dry_run=True,
            now=NOW_TS,
        )
        self.assertIn(77, [p.id for p in ops.result.planned])

    def test_rust_004_skips_when_no_hosted_dylint_family_declared(self) -> None:
        fams = {k: v for k, v in self.ci.cache.family.items() if k not in {"dylint", "dylint-out"}}
        ci: CiToml = replace(self.ci, cache=replace(self.ci.cache, family=fams))

        def fail_fetch(url: str, token: str):
            raise AssertionError(f"RUST-004 must not query runs without hosted Dylint families: {url}")

        report = audit_classified(
            ci, (), graphql=None, token=TOKEN, repo=REPO_SLUG, default_branch="main", fetch=fail_fetch
        )
        self.assertEqual([], [f for f in report.findings if f.rule == "RUST-004"])

    def test_rust_004_skips_when_dylint_families_are_retired(self) -> None:
        retired = (*self.ci.cache.retired, "setup-soldr-dylint-v2", "setup-soldr-dylint-output-v2")
        ci = replace(self.ci, cache=replace(self.ci.cache, retired=retired))

        def fail_fetch(url: str, token: str):
            raise AssertionError(f"RUST-004 must skip retired Dylint families: {url}")

        report = audit_classified(
            ci, (), graphql=None, token=TOKEN, repo=REPO_SLUG, default_branch="main", fetch=fail_fetch
        )
        self.assertEqual([], [f for f in report.findings if f.rule == "RUST-004"])


class SelfHostedAndPoolSelectLintCacheTest(unittest.TestCase):
    """#599: _self_hosted recognizes Dell/Forge CI pool-select and exempts lint_cache + CACHE-024."""

    def test_self_hosted_recognizes_pool_select_and_forge_labels(self) -> None:
        for runs_on in (
            "self-hosted",
            ["self-hosted", "linux", "x64"],
            ["self-hosted", "forge-pool"],
            ["self-hosted", "forge-pool", "dell"],
            ["self-hosted", "forge-quick"],
            ["self-hosted", "dell-01", "linux"],
            "forge-pool",
            "dell",
            "${{ fromJSON(needs.pool.outputs.runs-on) }}",
            "${{ fromJSON(needs.pool.outputs.runs_on) }}",
            "${{ needs.pool.outputs.runs_on }}",
            "${{ fromJSON(needs.select.outputs.labels) }}",
            "${{ vars.FORGE_POOL_LABELS != '' && fromJSON(vars.FORGE_POOL_LABELS) || 'ubuntu-24.04' }}",
            {"labels": ["self-hosted", "forge-pool"]},
        ):
            with self.subTest(runs_on=runs_on):
                self.assertTrue(_self_hosted(runs_on))

        for hosted in (
            "ubuntu-24.04",
            "macos-15",
            "${{ matrix.lane.runs_on }}",
            "${{ vars.CUSTOM_RUNNER }}",
        ):
            with self.subTest(hosted=hosted):
                self.assertFalse(_self_hosted(hosted))

    @requires_yaml_tooling
    def test_lint_cache_exempts_pool_select_and_dell_self_hosted_jobs(self) -> None:
        for runs_on in (
            "${{ fromJSON(needs.pool.outputs.runs-on) }}",
            "${{ fromJSON(needs.pool.outputs.runs_on) }}",
            "[self-hosted, forge-pool, dell, linux, x64]",
        ):
            wf = (
                "on: [push]\n"
                "concurrency:\n  group: ci\n  cancel-in-progress: true\n"
                "jobs:\n"
                "  lint:\n"
                f"    runs-on: {runs_on}\n"
                "    steps:\n"
                "      - uses: zackees/setup-soldr@v0\n"
                "        with:\n"
                "          dylint: true\n"
                "          dylint-output-cache: true\n"
                "          target-cache-include-incremental: true\n"
                "          target-cache-compress: none\n"
                "      - uses: actions/cache@0400d5f644dc74513175e3cd8d07132dd4860809\n"
                "        with:\n"
                "          path: target/debug/incremental\n"
                "          key: dylint-target-v3-linux\n"
            )
            root = _write_repo(_MINIMAL_CI_TOML, wf)
            ci = load_ci_toml(root).ci
            assert ci is not None
            with self.subTest(runs_on=runs_on):
                self.assertEqual([], check_lint_cache(ci, root))

    @requires_yaml_tooling
    def test_cache_024_exempts_pool_select_runner(self) -> None:
        wf = (
            "on: [push]\n"
            "jobs:\n"
            "  build:\n"
            "    runs-on: ${{ fromJSON(needs.pool.outputs.runs-on) }}\n"
            "    steps:\n"
            "      - uses: zackees/setup-soldr@v0\n"
            "        with:\n"
            "          key: auto\n"
        )
        root = _write_repo(_MINIMAL_CI_TOML, wf)
        ci = load_ci_toml(root).ci
        assert ci is not None
        self.assertEqual([], check_cache_024(ci, root))

    @requires_yaml_tooling
    def test_group9_emits_no_retired_cache_030_031_032(self) -> None:
        root = _write_repo(_MINIMAL_CI_TOML, "on: [push]\njobs:\n  a:\n    runs-on: ubuntu-24.04\n    steps: []\n")
        ci = load_ci_toml(root).ci
        assert ci is not None
        promoted = replace(
            ci,
            cache=replace(
                ci.cache,
                promote=CachePromote(mode="ancestor"),
                family={**ci.cache.family, "big": CacheFamily(id="big", via="setup-soldr:build-cache", max="500MB")},
            ),
        )
        rules = {f.rule for f in check_group9(promoted, root).findings}
        self.assertTrue(rules.isdisjoint({"CACHE-030", "CACHE-031", "CACHE-032"}))


class Run001PoolSelectAndForgeRunnersTest(unittest.TestCase):
    """#599: RUN-001 accepts actions/pool-select and sanctioned Forge CI self-hosted labels."""

    def test_helper_predicates(self) -> None:
        self.assertTrue(is_sanctioned_self_hosted_runs_on(["self-hosted", "forge-pool"]))
        self.assertTrue(is_sanctioned_self_hosted_runs_on(["self-hosted", "forge-pool", "dell", "linux", "x64"]))
        self.assertTrue(is_sanctioned_self_hosted_runs_on(["self-hosted", "forge-pool", "clud-linux-x64"]))
        self.assertTrue(is_sanctioned_self_hosted_runs_on(["self-hosted", "forge-quick"]))
        self.assertTrue(is_sanctioned_self_hosted_runs_on(["self-hosted", "dell-01", "linux", "arm64"]))
        self.assertTrue(is_sanctioned_self_hosted_runs_on("forge-pool"))
        self.assertFalse(is_sanctioned_self_hosted_runs_on(["self-hosted", "linux", "x64"]))
        self.assertFalse(is_sanctioned_self_hosted_runs_on(["self-hosted", "forge-pool", "ubuntu-latest"]))
        self.assertFalse(is_sanctioned_self_hosted_runs_on("ubuntu-latest"))

        self.assertTrue(is_pool_select_runs_on("${{ fromJSON(needs.pool.outputs.runs-on) }}"))
        self.assertTrue(is_pool_select_runs_on("${{ fromJSON(needs.pool.outputs.runs_on) }}"))
        self.assertTrue(is_pool_select_runs_on("${{ needs.select.outputs.runs_on }}"))
        self.assertTrue(is_pool_select_runs_on("${{ fromJSON(needs.select.outputs.labels) }}"))
        self.assertTrue(
            is_pool_select_runs_on(
                "${{ vars.FORGE_QUICK_LABELS != '' && fromJSON(vars.FORGE_QUICK_LABELS) || 'ubuntu-latest' }}"
            )
        )
        self.assertTrue(
            is_pool_select_runs_on(
                "${{ fromJSON(needs.select_pool.outputs.custom_runner) }}", frozenset({"select_pool"})
            )
        )
        self.assertFalse(is_pool_select_runs_on("${{ vars.RANDOM_RUNNER }}"))
        self.assertFalse(is_pool_select_runs_on("${{ fromJSON(needs.other.outputs.custom_runner) }}"))

    @requires_yaml_tooling
    def test_check_run_001_passes_pool_select_and_forge_pool_labels(self) -> None:
        wf = (
            "on: [pull_request]\n"
            "jobs:\n"
            "  pool:\n"
            "    runs-on: ${{ vars.FORGE_QUICK_LABELS != '' && fromJSON(vars.FORGE_QUICK_LABELS) || 'ubuntu-latest' }}\n"
            "    steps:\n"
            "      - uses: forge-ci/ci.yml/actions/pool-select@82945f807590d469a2833f2a421a0a7861bc37d1\n"
            "  build:\n"
            "    needs: pool\n"
            "    runs-on: ${{ fromJSON(needs.pool.outputs.runs-on) }}\n"
            "    steps: []\n"
            "  lint:\n"
            "    needs: pool\n"
            "    runs-on: ${{ fromJSON(needs.pool.outputs.runs_on) }}\n"
            "    steps: []\n"
            "  custom:\n"
            "    needs: pool\n"
            "    runs-on: ${{ fromJSON(needs.pool.outputs.linux_lane) }}\n"
            "    steps: []\n"
            "  labels_out:\n"
            "    needs: pool\n"
            "    runs-on: ${{ fromJSON(needs.pool.outputs.labels) }}\n"
            "    steps: []\n"
            "  direct_dell:\n"
            "    runs-on: [self-hosted, forge-pool, dell, linux, x64]\n"
            "    steps: []\n"
            "  quick:\n"
            "    runs-on: [self-hosted, forge-quick]\n"
            "    steps: []\n"
        )
        root = _write_repo(_MINIMAL_CI_TOML, wf)
        ci = load_ci_toml(root).ci
        assert ci is not None
        self.assertEqual([], check_run_001(ci, load_workflows(root)))
        fleet_res = fleet_check_workflows(root)
        self.assertEqual([], [f for f in fleet_res.findings if f.rule == "RUN-001"])

    @requires_yaml_tooling
    def test_check_run_001_still_flags_bad_and_unresolvable_runners(self) -> None:
        wf = (
            "on: [pull_request]\n"
            "jobs:\n"
            "  bad_latest:\n"
            "    runs-on: ubuntu-latest\n"
            "    steps: []\n"
            "  unsanctioned_sh:\n"
            "    runs-on: [self-hosted, mystery-box]\n"
            "    steps: []\n"
            "  unknown_expr:\n"
            "    runs-on: ${{ vars.UNKNOWN_RUNNER }}\n"
            "    steps: []\n"
        )
        root = _write_repo(_MINIMAL_CI_TOML, wf)
        ci = load_ci_toml(root).ci
        assert ci is not None
        findings = check_run_001(ci, load_workflows(root))
        by_job = {f.message.split(".")[1]: f.status for f in findings}
        self.assertEqual(Status.VIOLATION, by_job["bad_latest"])
        self.assertEqual(Status.VIOLATION, by_job["unsanctioned_sh"])
        self.assertEqual(Status.NEEDS_REVIEW, by_job["unknown_expr"])

        fleet_run001 = [f for f in fleet_check_workflows(root).findings if f.rule == "RUN-001"]
        self.assertTrue(any("bad_latest" in f.message for f in fleet_run001))
        self.assertTrue(any("unsanctioned_sh" in f.message for f in fleet_run001))

    @requires_yaml_tooling
    def test_existing_run_001_green_fixture_still_clean(self) -> None:
        repo = fixture("RUN-001", "green")
        ci = load_ci_toml(repo).ci
        assert ci is not None
        self.assertEqual([], check_run_001(ci, load_workflows(repo)))


if __name__ == "__main__":
    unittest.main()
