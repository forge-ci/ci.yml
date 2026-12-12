"""Tests for RUST-039: nightly-first toolchain and the app/library stable-check switch."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from ci_lint.finding import Status
from ci_lint.rules.rust_nightly_first import RUST039_RULE, check_rust_039

NIGHTLY = '[toolchain]\nchannel = "nightly-2026-08-15"\n'

STABLE_JOB = """\
name: stable-check
on:
{triggers}
jobs:
  stable:
    runs-on: ubuntu-latest
    steps:
      - uses: forge-ci/setup-soldr@v0
      - run: soldr cargo +stable check --workspace
"""

SCHEDULED = "  schedule:\n    - cron: '0 6 * * *'\n  release:\n    types: [published]"
ON_PR = "  pull_request:\n  schedule:\n    - cron: '0 6 * * *'"


def _write(root: Path, rel: str, content: str) -> None:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def _repo(root: Path, kind: str | None, *, toolchain: str = NIGHTLY, allow: str = "[]") -> None:
    meta = "" if kind is None else f'project_kind = "{kind}"\nallow_features = {allow}\n'
    _write(
        root,
        "Cargo.toml",
        f'[workspace]\nmembers = ["crates/a"]\n\n[workspace.metadata.soldr]\n{meta}',
    )
    _write(root, "crates/a/Cargo.toml", '[package]\nname = "a"\nversion = "0.1.0"\n')
    _write(root, "crates/a/src/lib.rs", "pub fn f() {}\n")
    _write(root, "rust-toolchain.toml", toolchain)


class Rust039Tests(unittest.TestCase):
    def _findings(self, root: Path):
        return [f for f in check_rust_039(root) if f.rule == RUST039_RULE]

    def test_non_rust_repo_is_ignored(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual([], check_rust_039(Path(tmp)))

    def test_missing_project_kind_needs_review(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _repo(root, None)
            findings = self._findings(root)
            self.assertEqual(1, len(findings))
            self.assertEqual(Status.NEEDS_REVIEW, findings[0].status)

    def test_unknown_project_kind_is_a_violation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _repo(root, "service")
            findings = self._findings(root)
            self.assertEqual([Status.VIOLATION], [f.status for f in findings])

    def test_app_with_no_stable_check_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _repo(root, "app")
            self.assertEqual([], self._findings(root))

    def test_app_with_a_stable_check_job_is_a_violation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _repo(root, "app")
            _write(root, ".github/workflows/stable.yml", STABLE_JOB.format(triggers=SCHEDULED))
            findings = self._findings(root)
            self.assertEqual(1, len(findings))
            self.assertIn("app", findings[0].message)

    def test_library_with_scheduled_release_only_stable_check_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _repo(root, "library")
            _write(root, ".github/workflows/stable.yml", STABLE_JOB.format(triggers=SCHEDULED))
            self.assertEqual([], self._findings(root))

    def test_library_tag_only_push_counts_as_release(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _repo(root, "library")
            triggers = "  push:\n    tags: ['v*']\n  schedule:\n    - cron: '0 6 * * *'"
            _write(root, ".github/workflows/stable.yml", STABLE_JOB.format(triggers=triggers))
            self.assertEqual([], self._findings(root))

    def test_library_without_stable_check_is_a_violation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _repo(root, "library")
            findings = self._findings(root)
            self.assertEqual(1, len(findings))
            self.assertEqual(Status.VIOLATION, findings[0].status)
            self.assertIn("no scheduled/release stable", findings[0].message)

    def test_library_stable_check_on_pull_requests_is_a_violation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _repo(root, "library")
            _write(root, ".github/workflows/stable.yml", STABLE_JOB.format(triggers=ON_PR))
            findings = self._findings(root)
            self.assertEqual(1, len(findings))
            self.assertIn("pull_request", findings[0].message)

    def test_nightly_check_job_is_not_mistaken_for_a_stable_check(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _repo(root, "app")
            nightly = STABLE_JOB.format(triggers="  pull_request:").replace(" +stable", "")
            _write(root, ".github/workflows/pr.yml", nightly)
            self.assertEqual([], self._findings(root))

    def test_stable_toolchain_pin_is_a_violation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _repo(root, "app", toolchain='[toolchain]\nchannel = "1.98.1"\n')
            findings = self._findings(root)
            self.assertEqual(1, len(findings))
            self.assertIn("dated nightly", findings[0].message)

    def test_undated_nightly_is_a_violation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _repo(root, "app", toolchain='[toolchain]\nchannel = "nightly"\n')
            self.assertEqual(1, len(self._findings(root)))

    def test_library_feature_outside_allow_list_is_a_violation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _repo(root, "library")
            _write(root, ".github/workflows/stable.yml", STABLE_JOB.format(triggers=SCHEDULED))
            _write(root, "crates/a/src/lib.rs", "#![feature(box_patterns)]\npub fn f() {}\n")
            findings = self._findings(root)
            self.assertEqual(1, len(findings))
            self.assertEqual(Status.VIOLATION, findings[0].status)
            self.assertEqual(1, findings[0].line)

    def test_allow_listed_feature_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _repo(root, "library", allow='["box_patterns"]')
            _write(root, ".github/workflows/stable.yml", STABLE_JOB.format(triggers=SCHEDULED))
            _write(root, "crates/a/src/lib.rs", "#![feature(box_patterns)]\npub fn f() {}\n")
            self.assertEqual([], self._findings(root))

    def test_app_feature_outside_allow_list_needs_review(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _repo(root, "app")
            _write(root, "crates/a/src/lib.rs", "#![feature(box_patterns)]\npub fn f() {}\n")
            findings = self._findings(root)
            self.assertEqual([Status.NEEDS_REVIEW], [f.status for f in findings])

    def test_local_lint_concurrency_copy_needs_review(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _repo(root, "app")
            _write(root, "_vender/zccache/ci/lint.py", 'J = os.environ.get("SOLDR_LINT_PARALLELISM")\n')
            _write(root, "ci/tests/test_x.py", "SOLDR_LINT_PARALLELISM\n")
            findings = self._findings(root)
            self.assertEqual(["_vender/zccache/ci/lint.py"], [f.path for f in findings])
            self.assertEqual(Status.NEEDS_REVIEW, findings[0].status)


if __name__ == "__main__":
    unittest.main()
