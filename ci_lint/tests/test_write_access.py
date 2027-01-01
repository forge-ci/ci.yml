"""GATE-008: write access proves a trusted author when the event's
`author_association` does not (a private org member arrives as CONTRIBUTOR),
and a rejected or missing proof says so in the run.
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import unittest
from pathlib import Path
from unittest.mock import patch

from ci_lint.cargo_messages import JsonValue
from ci_lint.cli import main
from ci_lint.github_api import GitHubApiError, HttpResult
from ci_lint.hosted_attestations import verified_jobs
from ci_lint.tests.helpers import requires_yaml_tooling
from ci_lint.tests.test_standalone_ci_attestations import (
    STANDALONE_DEFINITION,
    _git,
    _parse_github_output,
    _StandaloneRepoMixin,
)

OWNER_ID = 6856673
OWNER: dict[str, JsonValue] = {"login": "the-owner", "id": OWNER_ID, "type": "User"}
TWO_GATES = STANDALONE_DEFINITION.replace(
    "  rust/all/lint: {lane: rust}\n", "  rust/all/lint: {lane: rust}\n  rust/all/fmt: {lane: rust}\n"
).replace("[rust/all/lint]", "[rust/all/lint, rust/all/fmt]")


def _permission(level: str, user_id: int = OWNER_ID) -> HttpResult:
    return HttpResult(200, {"permission": level, "user": {"id": user_id}})


class _Fake:
    def __init__(self, answer: HttpResult | Exception) -> None:
        self.answer = answer
        self.urls: list[str] = []

    def __call__(self, url: str, token: str) -> HttpResult:
        self.urls.append(url)
        if isinstance(self.answer, Exception):
            raise self.answer
        return self.answer


class _Run:
    def __init__(self, code: int, out: str, outputs: dict[str, str], summary: str) -> None:
        self.code, self.out, self.outputs, self.summary = code, out, outputs, summary

    @property
    def warnings(self) -> list[str]:
        return [line for line in self.out.splitlines() if line.startswith("::warning")]


class WriteAccessTest(_StandaloneRepoMixin):
    def feature(self, *, stamp: bool = True, sampled: bool = False) -> str:
        head = self._commit("feature", {"src/lib.rs": "pub fn f() -> u32 { 2 }\n"})
        return self._stamp_ci_attestation(want_audit_sample=sampled) if stamp else head

    def verify(
        self,
        head: str,
        fake: _Fake,
        *,
        user: dict[str, JsonValue] = OWNER,
        association: str = "CONTRIBUTOR",
        head_repo: str = "forge-ci/demo",
        event: str = "pull_request",
        token: str = "t",
    ) -> _Run:
        payload: dict[str, JsonValue] = {
            "pull_request": {
                "title": "feat: change",
                "head": {"sha": head, "repo": {"full_name": head_repo}},
                "base": {"sha": self.base, "repo": {"full_name": "forge-ci/demo"}},
                "author_association": association,
                "user": user,
                "labels": [],
            }
        }
        git_dir = self.repo / ".git"
        _ = (git_dir / "event.json").write_text(json.dumps(payload), encoding="utf-8")
        _ = (git_dir / "out.txt").write_text("", encoding="utf-8")
        _ = (git_dir / "summary.md").write_text("", encoding="utf-8")
        env = {
            "GITHUB_EVENT_NAME": event,
            "GITHUB_EVENT_PATH": str(git_dir / "event.json"),
            "GITHUB_OUTPUT": str(git_dir / "out.txt"),
            "GITHUB_STEP_SUMMARY": str(git_dir / "summary.md"),
            "GITHUB_ACTIONS": "true",
            "GITHUB_TOKEN": token,
            "GH_TOKEN": "",
            "ACT": "false",
        }
        out, err = io.StringIO(), io.StringIO()
        with patch.dict(os.environ, env), patch("ci_lint.author_access.default_fetch_status", fake):
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = main(["local-gate", "verify", "--repo", str(self.repo), "--trust", "--github-output"])
        return _Run(
            code,
            out.getvalue(),
            _parse_github_output(git_dir / "out.txt"),
            (git_dir / "summary.md").read_text(encoding="utf-8"),
        )

    def assertLints(self, run: _Run, reason: str | None = None) -> None:
        self.assertEqual(run.outputs["trusted"], "false", run.out)
        self.assertEqual(run.outputs["skip_lint"], "false", run.out)
        if reason is not None:
            self.assertEqual(run.outputs["trust_reason"], reason, run.out)

    @requires_yaml_tooling
    def test_contributor_with_admin_or_write_on_the_base_skips(self) -> None:
        head = self.feature()
        for level in ("admin", "write"):
            with self.subTest(level=level):
                fake = _Fake(_permission(level))
                run = self.verify(head, fake)
                self.assertEqual(run.outputs["skip_lint"], "true", run.out)
                self.assertEqual(run.warnings, [])
                self.assertEqual(
                    fake.urls, ["https://api.github.com/repos/forge-ci/demo/collaborators/the-owner/permission"]
                )

    def test_rejected_valid_proof_warns_with_reason_association_permission_and_action(self) -> None:
        head = self.feature()
        for level in ("read", "none"):
            with self.subTest(level=level):
                run = self.verify(head, _Fake(_permission(level)))
                self.assertLints(run, "author-not-trusted")
                self.assertEqual(run.code, 0)
                self.assertEqual(len(run.warnings), 1, run.out)
                for part in ("author-not-trusted", "association=CONTRIBUTOR", f"permission={level}", "write access"):
                    self.assertIn(part, run.warnings[0])
                    self.assertIn(part, run.summary)

    def test_any_failed_or_odd_lookup_lints_and_warns(self) -> None:
        head = self.feature()
        cases: dict[str, HttpResult | Exception] = {
            "forbidden": HttpResult(403, {"message": "Resource not accessible by integration"}),
            "rate-limit": HttpResult(429, None),
            "missing": HttpResult(404, None),
            "transport": GitHubApiError("timed out"),
            "no-body": HttpResult(200, None),
            "unknown-level": _permission("owner-ish"),
            "other-user": _permission("admin", user_id=1),
        }
        for name, answer in cases.items():
            with self.subTest(case=name):
                run = self.verify(head, _Fake(answer))
                self.assertLints(run, "author-not-trusted")
                self.assertEqual(len(run.warnings), 1, run.out)
                self.assertIn("lookup", run.warnings[0])

    def test_missing_token_lints_and_names_the_fix(self) -> None:
        head = self.feature()
        fake = _Fake(_permission("admin"))
        run = self.verify(head, fake, token="")
        self.assertLints(run, "author-not-trusted")
        self.assertEqual(fake.urls, [])
        self.assertIn("GITHUB_TOKEN", run.warnings[0])

    def test_bots_are_not_looked_up(self) -> None:
        head = self.feature()
        fake = _Fake(_permission("admin"))
        run = self.verify(head, fake, user={"login": "robot[bot]", "id": OWNER_ID, "type": "Bot"})
        self.assertLints(run, "author-not-trusted")
        self.assertEqual(fake.urls, [])

    def test_fork_is_not_looked_up_and_gets_a_plain_line(self) -> None:
        head = self.feature()
        fake = _Fake(_permission("admin"))
        run = self.verify(head, fake, head_repo="stranger/demo")
        self.assertLints(run, "fork")
        self.assertEqual(fake.urls, [])
        self.assertEqual(run.warnings, [])
        self.assertIn("fork", run.summary)

    def test_commit_author_is_never_identity(self) -> None:
        _ = _git(self.repo, "config", "user.name", "the-owner")
        _ = _git(self.repo, "config", "user.email", f"{OWNER_ID}+the-owner@users.noreply.github.com")
        head = self.feature()
        fake = _Fake(_permission("read", user_id=7))
        run = self.verify(head, fake, user={"login": "stranger", "id": 7, "type": "User"})
        self.assertLints(run, "author-not-trusted")
        self.assertTrue(fake.urls[0].endswith("/collaborators/stranger/permission"))

    def test_stale_proof_from_an_admin_lints_without_a_warning(self) -> None:
        _ = self.feature()
        head = self._commit("later", {"src/lib.rs": "pub fn f() -> u32 { 3 }\n"})
        run = self.verify(head, _Fake(_permission("admin")))
        self.assertLints(run, "head-not-attested")
        self.assertEqual(run.warnings, [])
        self.assertIn("no proof is attached", run.summary)

    def test_wrong_proof_from_an_admin_still_lints(self) -> None:
        head = self.feature()
        message = _git(self.repo, "log", "-1", "--format=%B", head).replace('"secs":3', '"secs":9')
        _ = _git(self.repo, "commit", "-q", "--amend", "-m", message)
        run = self.verify(_git(self.repo, "rev-parse", "HEAD"), _Fake(_permission("admin")))
        self.assertLints(run)

    def test_push_is_never_looked_up_and_lints(self) -> None:
        head = self.feature()
        fake = _Fake(_permission("admin"))
        run = self.verify(head, fake, event="push")
        self.assertLints(run, "not-pull-request")
        self.assertEqual(fake.urls, [])

    def test_surface_edit_by_an_admin_still_lints_with_a_plain_line(self) -> None:
        _ = self._commit("feature", {".github/workflows/ci.yml": "on: push\njobs: {}\n"})
        head = self._stamp_ci_attestation()
        run = self.verify(head, _Fake(_permission("admin")))
        self.assertLints(run, "surface-changed")
        self.assertEqual(run.warnings, [])
        self.assertIn("surface-changed", run.summary)

    def test_audit_sample_is_a_plain_line(self) -> None:
        head = self.feature(sampled=True)
        run = self.verify(head, _Fake(_permission("admin")))
        self.assertLints(run, "audit-sample")
        self.assertEqual(run.warnings, [])
        self.assertIn("audit-sample", run.summary)

    def test_partial_lanes_warn(self) -> None:
        self.base = self._commit("two gates", {"ci-attestations.yml": TWO_GATES})
        head = self.feature()
        run = self.verify(head, _Fake(_permission("admin")))
        self.assertEqual(run.outputs["skip_lint"], "false", run.out)
        self.assertEqual(len(run.warnings), 1, run.out)
        self.assertIn("./push", run.warnings[0])

    def test_no_proof_by_a_writer_says_how_to_attach_one(self) -> None:
        head = self.feature(stamp=False)
        run = self.verify(head, _Fake(_permission("admin")))
        self.assertLints(run, "head-not-attested")
        self.assertEqual(run.code, 0)
        self.assertEqual(run.warnings, [])
        self.assertIn("no proof is attached", run.summary)
        self.assertIn("./push", run.summary)

    def test_no_proof_by_a_stranger_says_nothing_about_attaching(self) -> None:
        head = self.feature(stamp=False)
        run = self.verify(head, _Fake(_permission("read")))
        self.assertLints(run)
        self.assertNotIn("./push", run.summary)
        self.assertEqual(run.warnings, [])

    @requires_yaml_tooling
    def test_ci_summary_re_decision_uses_the_same_access(self) -> None:
        head = self.feature()
        payload: dict[str, JsonValue] = {
            "pull_request": {
                "title": "t",
                "head": {"sha": head, "repo": {"full_name": "forge-ci/demo"}},
                "base": {"sha": self.base, "repo": {"full_name": "forge-ci/demo"}},
                "author_association": "CONTRIBUTOR",
                "user": OWNER,
                "labels": [],
            }
        }
        needs: dict[str, JsonValue] = {
            "verify": {"result": "success", "outputs": {"skip_lint": "true", "trusted": "true"}}
        }
        with patch.dict(os.environ, {"GITHUB_TOKEN": "t"}):
            with patch("ci_lint.author_access.default_fetch_status", _Fake(_permission("admin"))):
                skipped = verified_jobs(Path(self.repo), "ci.yml", payload, event="pull_request", needs=needs)
        self.assertEqual([(d.job, d.skip) for d in skipped], [("lint", True)])


if __name__ == "__main__":
    unittest.main()
