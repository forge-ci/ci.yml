"""REL-014 (forge-ci/ci.yml#632): every version on `main` is published or pending."""

from __future__ import annotations

import tempfile
import unittest
from datetime import date
from pathlib import Path

from ci_lint.finding import Finding, Status
from ci_lint.github_api import GitHubApiError, HttpResult
from ci_lint.rules.version_published import Sources, check_rel_014, check_rel_014_published, read_versions
from ci_lint.schema import ReleaseDecl

TODAY = date(2026, 12, 24)
CARGO = '[package]\nname = "demo"\nversion = "1.2.3"\n'
GH = "https://api.github.com/repos/o/r"
ENFORCE = ReleaseDecl(("github-release",), mode="enforce")


def marker(version: str = "1.2.3", owner: str = "someone", day: str = "2026-12-23") -> str:
    return f'version = "{version}"\nowner = "{owner}"\ndate = {day}\n'


class FakeFetch:
    """URL -> (status, body); anything unlisted is 404."""

    def __init__(self, replies: dict[str, HttpResult] | None = None, *, down: bool = False) -> None:
        self.replies = replies or {}
        self.down = down
        self.tokens: list[str] = []

    def __call__(self, url: str, token: str) -> HttpResult:
        self.tokens.append(token)
        if self.down:
            raise GitHubApiError(f"GET {url} failed: timeout")
        return self.replies.get(url, HttpResult(404, None))


def published_replies() -> dict[str, HttpResult]:
    return {
        GH: HttpResult(200, {}),
        f"{GH}/releases/tags/v1.2.3": HttpResult(200, {"draft": False}),
        f"{GH}/git/ref/tags/v1.2.3": HttpResult(200, {}),
    }


def drifted_replies() -> dict[str, HttpResult]:
    return {GH: HttpResult(200, {}), f"{GH}/releases/latest": HttpResult(200, {"tag_name": "v1.2.2"})}


class RepoCase(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.repo = Path(tmp.name)
        self.write("Cargo.toml", CARGO)

    def write(self, name: str, text: str) -> None:
        (self.repo / name).write_text(text, encoding="utf-8")

    def static(self, release: ReleaseDecl | None = ENFORCE) -> list[Finding]:
        return check_rel_014(self.repo, release, today=TODAY)

    def live(
        self, github: FakeFetch, release: ReleaseDecl = ENFORCE, public: FakeFetch | None = None
    ) -> list[Finding]:
        sources = Sources(github=github, public=public or FakeFetch(), repo_slug="o/r", token="secret")
        return check_rel_014_published(self.repo, release, sources, today=TODAY)


class PublicationTests(RepoCase):
    def test_published_passes(self) -> None:
        self.assertEqual(self.static(), [])
        self.assertEqual(self.live(FakeFetch(published_replies())), [])

    def test_drift_names_both_versions(self) -> None:
        (finding,) = self.live(FakeFetch(drifted_replies()))
        self.assertEqual(finding.status, Status.VIOLATION)
        self.assertIn("1.2.3", finding.message)
        self.assertIn("v1.2.2", finding.message)

    def test_default_mode_is_report_only(self) -> None:
        (finding,) = self.live(FakeFetch(drifted_replies()), ReleaseDecl(("github-release",)))
        self.assertEqual(finding.status, Status.NEEDS_REVIEW)

    def test_draft_release_is_not_published(self) -> None:
        replies = published_replies()
        replies[f"{GH}/releases/tags/v1.2.3"] = HttpResult(200, {"draft": True})
        self.assertEqual([f.status for f in self.live(FakeFetch(replies))], [Status.VIOLATION])

    def test_release_without_tag_is_not_published(self) -> None:
        replies = published_replies()
        del replies[f"{GH}/git/ref/tags/v1.2.3"]
        (finding,) = self.live(FakeFetch(replies))
        self.assertIn("has no tag", finding.message)

    def test_pending_marker_passes(self) -> None:
        self.write("version-pending.toml", marker())
        self.assertEqual(self.static(), [])
        self.assertEqual(self.live(FakeFetch(drifted_replies())), [])

    def test_marker_for_a_published_version_is_stale(self) -> None:
        self.write("version-pending.toml", marker())
        (finding,) = self.live(FakeFetch(published_replies()))
        self.assertIn("stale", finding.message)

    def test_expired_marker_is_a_finding_and_no_longer_covers(self) -> None:
        self.write("version-pending.toml", marker(day="2026-12-01"))
        (finding,) = self.static()
        self.assertEqual(finding.status, Status.VIOLATION)
        self.assertIn("expired", finding.message)
        self.assertEqual([f.status for f in self.live(FakeFetch(drifted_replies()))], [Status.VIOLATION])

    def test_wrong_version_marker_is_rejected(self) -> None:
        self.write("version-pending.toml", marker(version="1.2.2"))
        (finding,) = self.static()
        self.assertIn("marks version 1.2.2", finding.message)
        self.assertEqual([f.status for f in self.live(FakeFetch(drifted_replies()))], [Status.VIOLATION])

    def test_future_date_and_missing_owner_are_rejected(self) -> None:
        for text in (marker(day="2027-06-01"), marker(owner=" "), "version = [", marker() + "extra = 1\n"):
            self.write("version-pending.toml", text)
            self.assertEqual(len(self.static()), 1, text)


class UnknownTests(RepoCase):
    def assert_unknown(self, findings: list[Finding]) -> None:
        self.assertEqual([f.status for f in findings], [Status.NEEDS_REVIEW])
        self.assertTrue(findings[0].message.startswith("unknown:"), findings[0].message)

    def test_network_failure(self) -> None:
        self.assert_unknown(self.live(FakeFetch(down=True)))

    def test_http_error_status(self) -> None:
        for status in (401, 403, 429, 500):
            replies = published_replies()
            replies[f"{GH}/releases/tags/v1.2.3"] = HttpResult(status, None)
            self.assert_unknown(self.live(FakeFetch(replies)))

    def test_invisible_repository_is_not_drift(self) -> None:
        self.assert_unknown(self.live(FakeFetch({})))

    def test_missing_credentials(self) -> None:
        sources = Sources(github=FakeFetch(), public=FakeFetch(), repo_slug=None, token=None)
        self.assert_unknown(check_rel_014_published(self.repo, ENFORCE, sources, today=TODAY))


class DeclarationTests(RepoCase):
    def test_non_publishing_repo_is_exempt(self) -> None:
        release = ReleaseDecl((), mode="enforce")
        self.assertEqual(self.static(release), [])
        self.assertEqual(self.live(FakeFetch(down=True), release), [])

    def test_non_publishing_repo_with_marker(self) -> None:
        self.write("version-pending.toml", marker())
        self.assertEqual(len(self.static(ReleaseDecl((), mode="enforce"))), 1)

    def test_undeclared_repo_is_asked_not_failed(self) -> None:
        (finding,) = self.static(None)
        self.assertEqual(finding.status, Status.NEEDS_REVIEW)
        self.assertEqual(self.live(FakeFetch(down=True), None), [])  # type: ignore[arg-type]

    def test_no_version_anywhere_is_silent(self) -> None:
        (self.repo / "Cargo.toml").unlink()
        self.assertEqual(self.static(None), [])

    def test_channel_without_a_version(self) -> None:
        (finding,) = self.static(ReleaseDecl(("npm",), mode="enforce"))
        self.assertIn("npm", finding.message)


class ManifestAndRegistryTests(RepoCase):
    def test_workspace_version_and_maturin_dynamic(self) -> None:
        self.write("Cargo.toml", '[workspace]\nmembers = []\n[workspace.package]\nversion = "2.0.0"\n')
        self.write(
            "pyproject.toml",
            '[build-system]\nbuild-backend = "maturin"\n[project]\nname = "demo"\ndynamic = ["version"]\n',
        )
        self.write("package.json", '{"name": "@o/demo", "version": "3.0.0"}')
        versions = read_versions(self.repo)
        self.assertEqual([n.version for n in versions.all()], ["2.0.0", "2.0.0", "3.0.0"])

    def test_registries_are_asked_without_the_token(self) -> None:
        self.write("pyproject.toml", '[project]\nname = "demo-py"\nversion = "1.2.3"\n')
        self.write("package.json", '{"name": "@o/demo", "version": "1.2.3"}')
        public = FakeFetch(
            {
                "https://crates.io/api/v1/crates/demo/1.2.3": HttpResult(200, {}),
                "https://pypi.org/pypi/demo-py/1.2.3/json": HttpResult(200, {"urls": [{}]}),
            }
        )
        release = ReleaseDecl(("crates-io", "pypi", "npm"), mode="enforce")
        (finding,) = self.live(FakeFetch(), release, public)
        self.assertEqual(finding.path, "package.json")
        self.assertEqual(public.tokens, ["", "", ""])

    def test_pypi_release_without_files_is_absent(self) -> None:
        self.write("pyproject.toml", '[project]\nname = "demo"\nversion = "1.2.3"\n')
        public = FakeFetch({"https://pypi.org/pypi/demo/1.2.3/json": HttpResult(200, {"urls": []})})
        (finding,) = self.live(FakeFetch(), ReleaseDecl(("pypi",), mode="enforce"), public)
        self.assertEqual(finding.status, Status.VIOLATION)


if __name__ == "__main__":
    unittest.main()
