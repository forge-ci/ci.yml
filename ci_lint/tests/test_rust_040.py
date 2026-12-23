"""Tests for RUST-040: fleet-wide redb dependency ban (forge-ci/ci.yml#657)."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from ci_lint.finding import Status
from ci_lint.precheck import run_precheck
from ci_lint.rules.rust_ban_redb import RUST040_RULE, check_rust_040

EXAMPLE_CI_TOML = Path(__file__).parents[2] / "examples" / "rust-pypi-app" / "ci.toml"


def _write(root: Path, rel: str, content: str) -> None:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


class Rust040Tests(unittest.TestCase):
    def test_non_rust_or_clean_workspace_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.assertEqual([], check_rust_040(root))
            _write(
                root,
                "Cargo.toml",
                '[workspace]\nmembers = ["crates/a"]\n\n[workspace.dependencies]\nrusqlite = "0.32"\n',
            )
            _write(
                root,
                "crates/a/Cargo.toml",
                '[package]\nname = "a"\nversion = "0.1.0"\n\n[dependencies]\nrusqlite.workspace = true\n',
            )
            _write(
                root,
                "Cargo.lock",
                'version = 3\n\n[[package]]\nname = "rusqlite"\nversion = "0.32.0"\n',
            )
            self.assertEqual([], check_rust_040(root))

    def test_direct_redb_in_all_cargo_toml_sections_is_violation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write(
                root,
                "Cargo.toml",
                '[workspace]\nmembers = ["crates/*"]\n\n[workspace.dependencies]\nredb = "2.1"\n',
            )
            _write(
                root,
                "crates/a/Cargo.toml",
                '[package]\nname = "a"\nversion = "0.1.0"\n\n'
                "[dependencies]\n"
                "redb = { workspace = true }\n\n"
                "[dev-dependencies]\n"
                'dev_store = { package = "redb", version = "2" }\n\n'
                "[build-dependencies]\n"
                'redb = "2.0"\n\n'
                "[target.'cfg(unix)'.dependencies]\n"
                'redb = "2.1"\n',
            )
            _write(
                root,
                "crates/b/Cargo.toml",
                '[package]\nname = "b"\nversion = "0.1.0"\n\n[dependencies.my_kv]\npackage = "redb"\nversion = "2.1"\n',
            )
            findings = check_rust_040(root)
            self.assertEqual(6, len(findings), msg=findings)
            self.assertTrue(all(f.rule == RUST040_RULE for f in findings))
            self.assertTrue(all(f.status == Status.VIOLATION for f in findings))
            paths = [f.path for f in findings]
            self.assertIn("Cargo.toml", paths)
            self.assertIn("crates/a/Cargo.toml", paths)
            self.assertIn("crates/b/Cargo.toml", paths)
            self.assertTrue(all(f.line is not None and f.line > 0 for f in findings))

    def test_vendor_cargo_toml_is_ignored(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write(
                root,
                "vendor/third_party/Cargo.toml",
                '[package]\nname = "third_party"\nversion = "0.1.0"\n\n[dependencies]\nredb = "2.1"\n',
            )
            self.assertEqual([], check_rust_040(root))

    def test_same_line_allow_with_reason_suppresses_violation_and_lock_duplicate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write(
                root,
                "Cargo.toml",
                '[workspace]\nmembers = ["crates/a"]\n\n'
                "[workspace.dependencies]\n"
                'redb = "2.1" # ci-lint: allow RUST-040 talos-hq/clud#3206\n',
            )
            _write(
                root,
                "crates/a/Cargo.toml",
                '[package]\nname = "a"\nversion = "0.1.0"\n\n'
                "[dependencies]\n"
                'store = { package = "redb", version = "2" } # ci-lint: allow RUST-040 talos-hq/clud#3206\n',
            )
            _write(
                root,
                "Cargo.lock",
                'version = 3\n\n[[package]]\nname = "redb"\nversion = "2.1.4"\n',
            )
            self.assertEqual([], check_rust_040(root))

    def test_bare_allow_without_reason_wrong_rule_or_wrong_line_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write(
                root,
                "Cargo.toml",
                '[workspace]\nmembers = ["crates/*"]\n\n'
                "[workspace.dependencies]\n"
                'redb = "2.1" # ci-lint: allow RUST-040\n',
            )
            _write(
                root,
                "crates/a/Cargo.toml",
                '[package]\nname = "a"\nversion = "0.1.0"\n\n'
                "[dependencies]\n"
                'redb = "2.1" # ci-lint: allow RUST-039 wrong-rule\n',
            )
            _write(
                root,
                "crates/b/Cargo.toml",
                '[package]\nname = "b"\nversion = "0.1.0"\n\n'
                "[dependencies]\n"
                "# ci-lint: allow RUST-040 previous-line-does-not-count\n"
                'redb = "2.1"\n',
            )
            findings = check_rust_040(root)
            self.assertEqual(3, len(findings), msg=findings)
            self.assertTrue(all(f.rule == RUST040_RULE and f.status == Status.VIOLATION for f in findings))

    def test_transitive_redb_in_cargo_lock_emits_needs_review(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write(
                root,
                "Cargo.toml",
                '[package]\nname = "app"\nversion = "0.1.0"\n\n[dependencies]\nsome_dep = "1.0"\n',
            )
            _write(
                root,
                "Cargo.lock",
                "version = 3\n\n"
                "[[package]]\n"
                'name = "some_dep"\n'
                'version = "1.0.0"\n\n'
                "[[package]]\n"
                'name = "redb"\n'
                'version = "2.1.4"\n',
            )
            findings = check_rust_040(root)
            self.assertEqual(1, len(findings), msg=findings)
            self.assertEqual(RUST040_RULE, findings[0].rule)
            self.assertEqual(Status.NEEDS_REVIEW, findings[0].status)
            self.assertEqual("Cargo.lock", findings[0].path)
            self.assertEqual(8, findings[0].line)

    def test_cargo_lock_not_duplicated_when_cargo_toml_already_reports_redb(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write(
                root,
                "Cargo.toml",
                '[package]\nname = "app"\nversion = "0.1.0"\n\n[dependencies]\nredb = "2.1"\n',
            )
            _write(
                root,
                "Cargo.lock",
                'version = 3\n\n[[package]]\nname = "redb"\nversion = "2.1.4"\n',
            )
            findings = check_rust_040(root)
            self.assertEqual(1, len(findings), msg=findings)
            self.assertEqual("Cargo.toml", findings[0].path)
            self.assertEqual(Status.VIOLATION, findings[0].status)

    def test_precheck_wires_rust_040(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write(root, "ci.toml", EXAMPLE_CI_TOML.read_text(encoding="utf-8"))
            _write(
                root,
                "Cargo.toml",
                '[package]\nname = "app"\nversion = "0.1.0"\n\n[dependencies]\nredb = "2.1"\n',
            )
            result = run_precheck(root, local=True)
            rust_040 = [f for f in result.findings if f.rule == RUST040_RULE]
            self.assertEqual(1, len(rust_040), msg=result.findings)
            self.assertEqual(Status.VIOLATION, rust_040[0].status)


if __name__ == "__main__":
    unittest.main()
