"""`ci-lint audit` -- ci_lint/settings_audit.py (round-5 brief, deliverable
1: SEC-005/006/007, GEN-006/011). Every test injects a fake `FetchStatusFn`
mapping (url -> (status, body)) -- no network. Distinct from
ci_lint.cache.audit's own test_cache_audit.py.
"""

from __future__ import annotations

import json
import unittest

from ci_lint.finding import Status
from ci_lint.github_api import GitHubApiError
from ci_lint.schema import load_ci_toml
from ci_lint.settings_audit import (
    DEFAULT_GATE_CHECK_NAME,
    _fetch_branch_protection,
    _fetch_rulesets,
    check_gen_022_live,
    run_audit,
)
from ci_lint.tests.helpers import FIXTURES, requires_yaml_tooling

REPO = FIXTURES / "runtime" / "cache" / "repo"  # [publish.pypi].environment = "pypi"
REPO_SLUG = "zackees/template-python-rust-cmd"
TOKEN = "t"
API = "https://api.github.com"


def _fetch_status_from(table: dict[str, tuple[int, object]]):
    def fetch_status(url: str, token: str):
        assert token == TOKEN
        if url not in table:
            raise AssertionError(f"unexpected URL in test: {url}")
        return table[url]

    return fetch_status


_QUEUE_RULESET: dict[str, object] = {
    "enforcement": "active",
    "target": "branch",
    "conditions": {"ref_name": {"include": ["~DEFAULT_BRANCH"], "exclude": []}},
    "rules": [{"type": "merge_queue"}],
}


def _load_recorded(name: str):
    """A recorded GET-only replay (fixtures/GEN-022/<name>/api.json): the
    real branch-protection and rulesets responses of one fleet repository."""

    doc = json.loads((FIXTURES / "GEN-022" / name / "api.json").read_text(encoding="utf-8"))
    table = {url: (entry[0], entry[1]) for url, entry in doc["api"].items()}

    def fetch_status(url: str, token: str):
        if url not in table:
            raise AssertionError(f"unexpected URL in replay: {url}")
        return table[url]

    return doc["repo"], fetch_status


def _wrap_unknown(fetch):
    """A recorded replay answers only its own URLs; every other check run_audit
    makes gets a 404 so the GEN-022 assertion is isolated."""

    def fetch_status(url: str, token: str):
        try:
            return fetch(url, token)
        except AssertionError:
            return (404, {"message": "Not Found"})

    return fetch_status


def _clean_table(
    *, default_branch: str = "main", gate_check_name: str = DEFAULT_GATE_CHECK_NAME
) -> dict[str, tuple[int, object]]:
    """Every endpoint returning a "nothing to report" answer -- individual
    tests override one entry at a time to exercise one rule."""

    return {
        f"{API}/repos/{REPO_SLUG}/actions/secrets": (200, {"total_count": 0, "secrets": []}),
        f"{API}/repos/{REPO_SLUG}/environments/pypi/secrets": (200, {"total_count": 0, "secrets": []}),
        f"{API}/repos/{REPO_SLUG}/environments/pypi": (
            200,
            {"deployment_branch_policy": {"protected_branches": True, "custom_branch_policies": False}},
        ),
        f"{API}/repos/{REPO_SLUG}/actions/permissions/workflow": (200, {"default_workflow_permissions": "read"}),
        f"{API}/repos/{REPO_SLUG}/branches/{default_branch}/protection": (
            200,
            {"required_status_checks": {"strict": False, "contexts": [gate_check_name]}},
        ),
        f"{API}/repos/{REPO_SLUG}/rulesets": (200, []),
        f"{API}/repos/{REPO_SLUG}": (
            200,
            {
                "owner": {"login": "org", "type": "Organization"},
                "default_branch": default_branch,
                "allow_auto_merge": True,
            },
        ),
    }


def _queued_table() -> dict[str, tuple[int, object]]:
    """The clean table plus an active merge-queue ruleset (GEN-022 live)."""

    table = _clean_table()
    table[f"{API}/repos/{REPO_SLUG}/rulesets"] = (200, [{"id": 900}])
    table[f"{API}/repos/{REPO_SLUG}/rulesets/900"] = (200, _QUEUE_RULESET)
    return table


class SettingsAuditTest(unittest.TestCase):
    def setUp(self) -> None:
        _loaded = load_ci_toml(REPO)
        ci = _loaded.ci
        findings = _loaded.findings
        assert ci is not None, findings
        self.ci = ci

    def _run(self, table: dict[str, tuple[int, object]], **kwargs):
        return run_audit(self.ci, fetch_status=_fetch_status_from(table), token=TOKEN, repo=REPO_SLUG, **kwargs)

    # ── clean baseline ──────────────────────────────────────────────────

    def test_clean_repo_has_no_findings(self) -> None:
        report = self._run(_queued_table())
        self.assertEqual([], list(report.findings), [f.render() for f in report.findings])

    # ── SEC-005 ─────────────────────────────────────────────────────────

    def test_sec_005_repo_secret_exists_is_violation(self) -> None:
        table = _clean_table()
        table[f"{API}/repos/{REPO_SLUG}/actions/secrets"] = (
            200,
            {"total_count": 1, "secrets": [{"name": "PYPI_TOKEN"}]},
        )
        report = self._run(table)
        f = next(f for f in report.findings if f.rule == "SEC-005")
        self.assertEqual(Status.VIOLATION, f.status)
        self.assertIn("PYPI_TOKEN", f.message)

    def test_sec_005_environment_secret_exists_is_violation(self) -> None:
        table = _clean_table()
        table[f"{API}/repos/{REPO_SLUG}/environments/pypi/secrets"] = (200, {"total_count": 2, "secrets": []})
        report = self._run(table)
        f = next(f for f in report.findings if f.rule == "SEC-005")
        self.assertEqual(Status.VIOLATION, f.status)
        self.assertIn("environment:pypi", f.path)

    def test_sec_005_forbidden_is_needs_review_never_pass(self) -> None:
        table = _clean_table()
        table[f"{API}/repos/{REPO_SLUG}/actions/secrets"] = (403, {"message": "Forbidden"})
        report = self._run(table)
        f = next(f for f in report.findings if f.rule == "SEC-005")
        self.assertEqual(Status.NEEDS_REVIEW, f.status)
        self.assertIn("admin scope", f.fix)

    # ── SEC-006 ─────────────────────────────────────────────────────────

    def test_sec_006_environment_missing_is_violation(self) -> None:
        table = _clean_table()
        table[f"{API}/repos/{REPO_SLUG}/environments/pypi"] = (404, {"message": "Not Found"})
        report = self._run(table)
        f = next(f for f in report.findings if f.rule == "SEC-006")
        self.assertEqual(Status.VIOLATION, f.status)
        self.assertIn("does not exist", f.message)

    def test_sec_006_no_deployment_branch_policy_is_violation(self) -> None:
        table = _clean_table()
        table[f"{API}/repos/{REPO_SLUG}/environments/pypi"] = (200, {"deployment_branch_policy": None})
        report = self._run(table)
        f = next(f for f in report.findings if f.rule == "SEC-006")
        self.assertEqual(Status.VIOLATION, f.status)

    def test_sec_006_custom_policy_restricted_to_default_branch_is_clean(self) -> None:
        table = _clean_table()
        table[f"{API}/repos/{REPO_SLUG}/environments/pypi"] = (
            200,
            {"deployment_branch_policy": {"protected_branches": False, "custom_branch_policies": True}},
        )
        table[f"{API}/repos/{REPO_SLUG}/environments/pypi/deployment-branch-policies"] = (
            200,
            {"branch_policies": [{"name": "main"}]},
        )
        report = self._run(table)
        self.assertEqual([], [f for f in report.findings if f.rule == "SEC-006"])

    def test_sec_006_custom_policy_allows_extra_branch_is_violation(self) -> None:
        table = _clean_table()
        table[f"{API}/repos/{REPO_SLUG}/environments/pypi"] = (
            200,
            {"deployment_branch_policy": {"protected_branches": False, "custom_branch_policies": True}},
        )
        table[f"{API}/repos/{REPO_SLUG}/environments/pypi/deployment-branch-policies"] = (
            200,
            {"branch_policies": [{"name": "main"}, {"name": "release/*"}]},
        )
        report = self._run(table)
        f = next(f for f in report.findings if f.rule == "SEC-006")
        self.assertEqual(Status.VIOLATION, f.status)
        self.assertIn("not restricted", f.message)

    def test_sec_006_undeclared_publish_environment_is_needs_review(self) -> None:
        from dataclasses import replace

        ci_no_publish = replace(self.ci, publish=replace(self.ci.publish, pypi=None))
        report = run_audit(ci_no_publish, fetch_status=_fetch_status_from(_clean_table()), token=TOKEN, repo=REPO_SLUG)
        f = next(f for f in report.findings if f.rule == "SEC-006")
        self.assertEqual(Status.NEEDS_REVIEW, f.status)

    # ── SEC-007 ─────────────────────────────────────────────────────────

    def test_sec_007_write_permissions_is_violation(self) -> None:
        table = _clean_table()
        table[f"{API}/repos/{REPO_SLUG}/actions/permissions/workflow"] = (
            200,
            {"default_workflow_permissions": "write"},
        )
        report = self._run(table)
        f = next(f for f in report.findings if f.rule == "SEC-007")
        self.assertEqual(Status.VIOLATION, f.status)
        self.assertIn("'write'", f.message)

    def test_sec_007_read_permissions_is_clean(self) -> None:
        report = self._run(_clean_table())
        self.assertEqual([], [f for f in report.findings if f.rule == "SEC-007"])

    def test_sec_007_forbidden_is_needs_review(self) -> None:
        table = _clean_table()
        table[f"{API}/repos/{REPO_SLUG}/actions/permissions/workflow"] = (403, {"message": "Forbidden"})
        report = self._run(table)
        f = next(f for f in report.findings if f.rule == "SEC-007")
        self.assertEqual(Status.NEEDS_REVIEW, f.status)

    # ── GEN-006 ─────────────────────────────────────────────────────────

    def test_gen_006_strict_without_queue_is_violation(self) -> None:
        table = _clean_table()
        table[f"{API}/repos/{REPO_SLUG}/branches/main/protection"] = (
            200,
            {"required_status_checks": {"strict": True, "contexts": [DEFAULT_GATE_CHECK_NAME]}},
        )
        report = self._run(table)
        f = next(f for f in report.findings if f.rule == "GEN-006")
        self.assertEqual(Status.VIOLATION, f.status)
        self.assertIn("no active merge-queue", f.message)

    def test_gen_006_strict_with_active_merge_queue_is_clean(self) -> None:
        table = _clean_table()
        table[f"{API}/repos/{REPO_SLUG}/branches/main/protection"] = (
            200,
            {"required_status_checks": {"strict": True, "contexts": [DEFAULT_GATE_CHECK_NAME]}},
        )
        table[f"{API}/repos/{REPO_SLUG}/rulesets"] = (200, [{"id": 1}])
        table[f"{API}/repos/{REPO_SLUG}/rulesets/1"] = (
            200,
            {
                "enforcement": "active",
                "target": "branch",
                "conditions": {"ref_name": {"include": ["~DEFAULT_BRANCH"], "exclude": []}},
                "rules": [{"type": "merge_queue"}],
            },
        )
        report = self._run(table)
        self.assertEqual([], [f for f in report.findings if f.rule == "GEN-006"])

    def test_gen_006_disabled_ruleset_does_not_count(self) -> None:
        table = _clean_table()
        table[f"{API}/repos/{REPO_SLUG}/branches/main/protection"] = (
            200,
            {"required_status_checks": {"strict": True, "contexts": [DEFAULT_GATE_CHECK_NAME]}},
        )
        table[f"{API}/repos/{REPO_SLUG}/rulesets"] = (200, [{"id": 1}])
        table[f"{API}/repos/{REPO_SLUG}/rulesets/1"] = (
            200,
            {
                "enforcement": "disabled",
                "target": "branch",
                "conditions": {"ref_name": {"include": ["~DEFAULT_BRANCH"], "exclude": []}},
                "rules": [{"type": "merge_queue"}],
            },
        )
        report = self._run(table)
        self.assertTrue(any(f.rule == "GEN-006" for f in report.findings))

    def test_gen_006_no_branch_protection_is_none_not_a_finding(self) -> None:
        table = _clean_table()
        table[f"{API}/repos/{REPO_SLUG}/branches/main/protection"] = (404, {"message": "Not Found"})
        report = self._run(table)
        self.assertEqual([], [f for f in report.findings if f.rule == "GEN-006"])

    def test_gen_006_strict_false_is_clean_regardless_of_rulesets(self) -> None:
        report = self._run(_clean_table())  # strict: False in the clean table
        self.assertEqual([], [f for f in report.findings if f.rule == "GEN-006"])

    def test_gen_006_forbidden_branch_protection_is_needs_review(self) -> None:
        table = _clean_table()
        table[f"{API}/repos/{REPO_SLUG}/branches/main/protection"] = (403, {"message": "Forbidden"})
        report = self._run(table)
        f = next(f for f in report.findings if f.rule == "GEN-006")
        self.assertEqual(Status.NEEDS_REVIEW, f.status)

    # ── GEN-011 ─────────────────────────────────────────────────────────

    def test_gen_011_missing_gate_check_is_violation(self) -> None:
        table = _clean_table()
        table[f"{API}/repos/{REPO_SLUG}/branches/main/protection"] = (
            200,
            {"required_status_checks": {"strict": False, "contexts": ["lint", "test"]}},
        )
        report = self._run(table)
        f = next(f for f in report.findings if f.rule == "GEN-011")
        self.assertEqual(Status.VIOLATION, f.status)
        self.assertIn("CI OK", f.message)

    def test_gen_011_gate_check_present_via_checks_array_is_clean(self) -> None:
        table = _clean_table()
        table[f"{API}/repos/{REPO_SLUG}/branches/main/protection"] = (
            200,
            {
                "required_status_checks": {
                    "strict": False,
                    "checks": [{"context": DEFAULT_GATE_CHECK_NAME, "app_id": -1}],
                }
            },
        )
        report = self._run(table)
        self.assertEqual([], [f for f in report.findings if f.rule == "GEN-011"])

    def test_gen_011_no_branch_protection_is_needs_review(self) -> None:
        table = _clean_table()
        table[f"{API}/repos/{REPO_SLUG}/branches/main/protection"] = (404, {"message": "Not Found"})
        report = self._run(table)
        f = next(f for f in report.findings if f.rule == "GEN-011")
        self.assertEqual(Status.NEEDS_REVIEW, f.status)
        self.assertIn("policy decision", f.fix)

    def test_gen_011_custom_gate_check_name(self) -> None:
        table = _clean_table(gate_check_name="my-gate")
        report = self._run(table, gate_check_name="my-gate")
        self.assertEqual([], [f for f in report.findings if f.rule == "GEN-011"])
        report_default = self._run(table)  # default "CI OK" not present -> violation
        f = next(f for f in report_default.findings if f.rule == "GEN-011")
        self.assertEqual(Status.VIOLATION, f.status)

    # ── network failure never crashes ────────────────────────────────────

    def test_network_failure_is_needs_review_not_a_crash(self) -> None:
        def raising_fetch_status(url: str, token: str):
            raise GitHubApiError("boom")

        report = run_audit(self.ci, fetch_status=raising_fetch_status, token=TOKEN, repo=REPO_SLUG)
        self.assertTrue(report.findings)
        self.assertTrue(all(f.status == Status.NEEDS_REVIEW for f in report.findings))

    def test_exit_code_convention_violation_present(self) -> None:
        table = _clean_table()
        table[f"{API}/repos/{REPO_SLUG}/actions/permissions/workflow"] = (
            200,
            {"default_workflow_permissions": "write"},
        )
        report = self._run(table)
        self.assertTrue(any(f.status == Status.VIOLATION for f in report.findings))

    # ── GEN-010 (live half, M2-23, issue #5) ───────────────────────────────

    def test_gen_010_merge_queue_claim_with_no_ruleset_is_violation(self) -> None:
        import tempfile
        from pathlib import Path

        table = _clean_table()  # rulesets: 200, [] -- no merge queue configured
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "AGENTS.md").write_text(
                "This repository enforces merge queue protection on main.\n", encoding="utf-8"
            )
            report = self._run(table, repo_root=root)
        f = next(f for f in report.findings if f.rule == "GEN-010")
        self.assertEqual(Status.VIOLATION, f.status)
        self.assertIn("no active merge-queue ruleset", f.message)

    def test_gen_010_merge_queue_claim_with_active_ruleset_is_clean(self) -> None:
        import tempfile
        from pathlib import Path

        table = _clean_table()
        table[f"{API}/repos/{REPO_SLUG}/rulesets"] = (200, [{"id": 1}])
        # detailed ruleset fetch:
        table[f"{API}/repos/{REPO_SLUG}/rulesets/1"] = (
            200,
            {
                "enforcement": "active",
                "target": "branch",
                "conditions": {"ref_name": {"include": ["~DEFAULT_BRANCH"]}},
                "rules": [{"type": "merge_queue"}],
            },
        )
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "AGENTS.md").write_text(
                "This repository enforces merge queue protection on main.\n", encoding="utf-8"
            )
            report = self._run(table, repo_root=root)
        self.assertEqual([], [f for f in report.findings if f.rule == "GEN-010"])

    def test_gen_010_branch_protection_claim_with_no_protection_is_violation(self) -> None:
        import tempfile
        from pathlib import Path

        table = _clean_table()
        table[f"{API}/repos/{REPO_SLUG}/branches/main/protection"] = (404, {})
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "AGENTS.md").write_text(
                "Branch protection is enabled and required status checks are enforced.\n", encoding="utf-8"
            )
            report = self._run(table, repo_root=root)
        f = next(f for f in report.findings if f.rule == "GEN-010")
        self.assertEqual(Status.VIOLATION, f.status)
        self.assertIn("no branch protection configured", f.message)

    def test_gen_010_no_claims_no_findings(self) -> None:
        import tempfile
        from pathlib import Path

        table = _clean_table()
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "AGENTS.md").write_text("Nothing to see here.\n", encoding="utf-8")
            report = self._run(table, repo_root=root)
        self.assertEqual([], [f for f in report.findings if f.rule == "GEN-010"])

    # ── RUST-014 (live, M2-29, issue #33) ──────────────────────────────────

    SOLDR_SHA = "a07bab9" + "0" * 33  # 40 hex chars
    SOLDR_REPO = "forge-ci/setup-soldr"

    def _repo_with_pin(self, root) -> None:
        from pathlib import Path

        wf_dir = Path(root) / ".github" / "workflows"
        wf_dir.mkdir(parents=True)
        (wf_dir / "ci.yml").write_text(
            "name: CI\n"
            "on: push\n"
            "jobs:\n"
            "  build:\n"
            "    runs-on: ubuntu-24.04\n"
            "    steps:\n"
            f"      - uses: {self.SOLDR_REPO}@{self.SOLDR_SHA}\n",
            encoding="utf-8",
        )

    @requires_yaml_tooling
    def test_rust_014_missing_critical_release_is_violation(self) -> None:
        import tempfile
        from pathlib import Path

        table = _clean_table()
        table[f"{API}/repos/{self.SOLDR_REPO}/commits/{self.SOLDR_SHA}"] = (
            200,
            {"commit": {"committer": {"date": "2026-01-01T00:00:00Z"}}},
        )
        table[f"{API}/repos/{self.SOLDR_REPO}/releases"] = (
            200,
            [
                {
                    "tag_name": "v0.9.82",
                    "name": "v0.9.82",
                    "body": "CRITICAL: fixes dylint-output-cache keying",
                    "draft": False,
                    "prerelease": False,
                    "published_at": "2026-06-01T00:00:00Z",
                }
            ],
        )
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            self._repo_with_pin(root)
            report = self._run(table, repo_root=root)
        f = next(f for f in report.findings if f.rule == "RUST-014")
        self.assertEqual(Status.VIOLATION, f.status)
        self.assertIn("critical", f.message.lower())
        self.assertIn("v0.9.82", f.message)

    @requires_yaml_tooling
    def test_rust_014_up_to_date_pin_is_clean(self) -> None:
        import tempfile
        from pathlib import Path

        table = _clean_table()
        table[f"{API}/repos/{self.SOLDR_REPO}/commits/{self.SOLDR_SHA}"] = (
            200,
            {"commit": {"committer": {"date": "2026-09-01T00:00:00Z"}}},
        )
        table[f"{API}/repos/{self.SOLDR_REPO}/releases"] = (
            200,
            [
                {
                    "tag_name": "v0.9.80",
                    "name": "v0.9.80",
                    "body": "routine fixes",
                    "draft": False,
                    "prerelease": False,
                    "published_at": "2026-01-01T00:00:00Z",
                }
            ],
        )
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            self._repo_with_pin(root)
            report = self._run(table, repo_root=root)
        self.assertEqual([], [f for f in report.findings if f.rule == "RUST-014"])

    @requires_yaml_tooling
    def test_rust_014_many_noncritical_releases_behind_is_violation(self) -> None:
        import tempfile
        from pathlib import Path

        table = _clean_table()
        table[f"{API}/repos/{self.SOLDR_REPO}/commits/{self.SOLDR_SHA}"] = (
            200,
            {"commit": {"committer": {"date": "2025-12-01T00:00:00Z"}}},
        )
        releases = [
            {
                "tag_name": f"v0.9.{80 + i}",
                "name": f"v0.9.{80 + i}",
                "body": "routine fixes",
                "draft": False,
                "prerelease": False,
                "published_at": f"2026-0{i + 1}-01T00:00:00Z",
            }
            for i in range(6)
        ]
        table[f"{API}/repos/{self.SOLDR_REPO}/releases"] = (200, releases)
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            self._repo_with_pin(root)
            report = self._run(table, repo_root=root)
        f = next(f for f in report.findings if f.rule == "RUST-014")
        self.assertEqual(Status.VIOLATION, f.status)
        self.assertIn("release(s) behind", f.message)

    @requires_yaml_tooling
    def test_rust_014_few_noncritical_releases_behind_is_clean(self) -> None:
        import tempfile
        from pathlib import Path

        table = _clean_table()
        table[f"{API}/repos/{self.SOLDR_REPO}/commits/{self.SOLDR_SHA}"] = (
            200,
            {"commit": {"committer": {"date": "2026-01-01T00:00:00Z"}}},
        )
        releases = [
            {
                "tag_name": f"v0.9.{80 + i}",
                "name": f"v0.9.{80 + i}",
                "body": "routine fixes",
                "draft": False,
                "prerelease": False,
                "published_at": "2026-02-01T00:00:00Z",
            }
            for i in range(2)
        ]
        table[f"{API}/repos/{self.SOLDR_REPO}/releases"] = (200, releases)
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            self._repo_with_pin(root)
            report = self._run(table, repo_root=root)
        self.assertEqual([], [f for f in report.findings if f.rule == "RUST-014"])

    @requires_yaml_tooling
    def test_rust_014_forbidden_commits_lookup_is_needs_review(self) -> None:
        import tempfile
        from pathlib import Path

        table = _clean_table()
        table[f"{API}/repos/{self.SOLDR_REPO}/commits/{self.SOLDR_SHA}"] = (403, {"message": "Forbidden"})
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            self._repo_with_pin(root)
            report = self._run(table, repo_root=root)
        f = next(f for f in report.findings if f.rule == "RUST-014")
        self.assertEqual(Status.NEEDS_REVIEW, f.status)

    @requires_yaml_tooling
    def test_rust_014_unresolvable_sha_is_needs_review(self) -> None:
        import tempfile
        from pathlib import Path

        table = _clean_table()
        table[f"{API}/repos/{self.SOLDR_REPO}/commits/{self.SOLDR_SHA}"] = (404, {"message": "Not Found"})
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            self._repo_with_pin(root)
            report = self._run(table, repo_root=root)
        f = next(f for f in report.findings if f.rule == "RUST-014")
        self.assertEqual(Status.NEEDS_REVIEW, f.status)
        self.assertIn("404", f.message)

    @requires_yaml_tooling
    def test_rust_014_no_pin_no_findings(self) -> None:
        import tempfile
        from pathlib import Path

        table = _clean_table()
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / ".github" / "workflows").mkdir(parents=True)
            (root / ".github" / "workflows" / "ci.yml").write_text(
                "name: CI\non: push\njobs:\n  build:\n    runs-on: ubuntu-24.04\n"
                "    steps:\n      - uses: zackees/setup-soldr@v0\n",
                encoding="utf-8",
            )
            report = self._run(table, repo_root=root)
        self.assertEqual([], [f for f in report.findings if f.rule == "RUST-014"])


class Gen022LiveTest(unittest.TestCase):
    """GEN-022 live half (#432): queue ruleset on the default branch."""

    def _replay(self, name: str):
        repo, fetch = _load_recorded(name)
        bp = _fetch_branch_protection(fetch, TOKEN, repo, "main")
        rs = _fetch_rulesets(fetch, TOKEN, repo)
        return check_gen_022_live(bp, rs, "main")

    def test_recorded_queue_with_ruleset_required_checks_is_clean(self) -> None:
        # forge-ci/kernal-api: no classic protection (404), queue + checks in one ruleset.
        self.assertEqual([], self._replay("live-green"))

    def test_recorded_queue_with_classic_protection_checks_is_clean(self) -> None:
        # forge-ci/bosn: queue-only ruleset, required contexts in branch protection.
        self.assertEqual([], self._replay("live-green-classic"))

    def test_recorded_repo_without_queue_ruleset_is_violation(self) -> None:
        # zackees/template-python-rust-cmd: merge_group trigger, no ruleset at all.
        findings = self._replay("live-red")
        self.assertEqual(["GEN-022"], [f.rule for f in findings])
        self.assertEqual(Status.VIOLATION, findings[0].status)

    def test_recorded_user_owned_repo_without_queue_is_needs_review(self) -> None:
        # zackees/template-python-rust-cmd is user-owned: GitHub rejects a
        # merge_queue ruleset rule there (422), so the gap needs an org transfer.
        repo, fetch = _load_recorded("live-user")
        report = run_audit(load_ci_toml(REPO).ci, fetch_status=_wrap_unknown(fetch), token=TOKEN, repo=repo)
        f = next(f for f in report.findings if f.rule == "GEN-022")
        self.assertEqual(Status.NEEDS_REVIEW, f.status)
        self.assertIn("organization", f.message)

    def test_user_owner_type_softens_only_the_missing_queue(self) -> None:
        repo, fetch = _load_recorded("live-user")
        bp = _fetch_branch_protection(fetch, TOKEN, repo, "main")
        rs = _fetch_rulesets(fetch, TOKEN, repo)
        self.assertEqual(Status.VIOLATION, check_gen_022_live(bp, rs, "main", "Organization")[0].status)
        self.assertEqual(Status.VIOLATION, check_gen_022_live(bp, rs, "main")[0].status)
        self.assertEqual(Status.NEEDS_REVIEW, check_gen_022_live(bp, rs, "main", "User")[0].status)

    def test_unreadable_owner_type_keeps_violation(self) -> None:
        table = _clean_table()
        table[f"{API}/repos/{REPO_SLUG}"] = (403, {"message": "Forbidden"})
        report = run_audit(load_ci_toml(REPO).ci, fetch_status=_fetch_status_from(table), token=TOKEN, repo=REPO_SLUG)
        f = next(f for f in report.findings if f.rule == "GEN-022")
        self.assertEqual(Status.VIOLATION, f.status)

    def test_queue_without_any_required_check_is_needs_review(self) -> None:
        table = _queued_table()
        table[f"{API}/repos/{REPO_SLUG}/branches/main/protection"] = (404, {"message": "Branch not protected"})
        report = run_audit(load_ci_toml(REPO).ci, fetch_status=_fetch_status_from(table), token=TOKEN, repo=REPO_SLUG)
        f = next(f for f in report.findings if f.rule == "GEN-022")
        self.assertEqual(Status.NEEDS_REVIEW, f.status)

    def test_disabled_queue_ruleset_is_violation(self) -> None:
        table = _queued_table()
        table[f"{API}/repos/{REPO_SLUG}/rulesets/900"] = (200, {**_QUEUE_RULESET, "enforcement": "disabled"})
        report = run_audit(load_ci_toml(REPO).ci, fetch_status=_fetch_status_from(table), token=TOKEN, repo=REPO_SLUG)
        f = next(f for f in report.findings if f.rule == "GEN-022")
        self.assertEqual(Status.VIOLATION, f.status)

    def test_forbidden_rulesets_is_needs_review_never_pass(self) -> None:
        table = _clean_table()
        table[f"{API}/repos/{REPO_SLUG}/rulesets"] = (403, {"message": "Forbidden"})
        report = run_audit(load_ci_toml(REPO).ci, fetch_status=_fetch_status_from(table), token=TOKEN, repo=REPO_SLUG)
        f = next(f for f in report.findings if f.rule == "GEN-022")
        self.assertEqual(Status.NEEDS_REVIEW, f.status)

    def _queue_with_build_depth(self, max_entries_to_build: int, max_entries_to_merge: int = 2):
        table = _queued_table()
        table[f"{API}/repos/{REPO_SLUG}/rulesets/900"] = (
            200,
            {
                **_QUEUE_RULESET,
                "name": "main merge queue",
                "rules": [
                    {
                        "type": "merge_queue",
                        "parameters": {
                            "max_entries_to_build": max_entries_to_build,
                            "max_entries_to_merge": max_entries_to_merge,
                        },
                    }
                ],
            },
        )
        return table

    def test_max_entries_to_build_within_cap_is_clean(self) -> None:
        for depth in (1, 2):
            with self.subTest(depth=depth):
                report = run_audit(
                    load_ci_toml(REPO).ci,
                    fetch_status=_fetch_status_from(self._queue_with_build_depth(depth, depth)),
                    token=TOKEN,
                    repo=REPO_SLUG,
                )
                gen_022 = [f for f in report.findings if f.rule == "GEN-022"]
                self.assertEqual([], gen_022, [f.render() for f in gen_022])

    def test_max_entries_to_build_above_two_is_violation(self) -> None:
        for depth in (3, 5):
            with self.subTest(depth=depth):
                report = run_audit(
                    load_ci_toml(REPO).ci,
                    fetch_status=_fetch_status_from(self._queue_with_build_depth(depth, depth)),
                    token=TOKEN,
                    repo=REPO_SLUG,
                )
                gen_022 = [f for f in report.findings if f.rule == "GEN-022"]
                self.assertEqual(1, len(gen_022), [f.render() for f in gen_022])
                self.assertEqual(Status.VIOLATION, gen_022[0].status)
                self.assertIn(f"max_entries_to_build = {depth}", gen_022[0].message)
                self.assertIn("main merge queue", gen_022[0].message)
                self.assertIn("max_entries_to_build <= 2", gen_022[0].fix)

    def test_excessive_build_depth_reported_alongside_missing_required_checks(self) -> None:
        table = self._queue_with_build_depth(5, 5)
        table[f"{API}/repos/{REPO_SLUG}/branches/main/protection"] = (404, {"message": "Branch not protected"})
        report = run_audit(load_ci_toml(REPO).ci, fetch_status=_fetch_status_from(table), token=TOKEN, repo=REPO_SLUG)
        gen_022 = [f for f in report.findings if f.rule == "GEN-022"]
        self.assertEqual(
            {Status.NEEDS_REVIEW, Status.VIOLATION},
            {f.status for f in gen_022},
            [f.render() for f in gen_022],
        )
