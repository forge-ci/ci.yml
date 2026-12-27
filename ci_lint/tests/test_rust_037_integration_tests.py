# pyright: strict
"""RED -> GREEN unit and filesystem tests for RUST-037 (`integration-test-binary-budget`).

Derived from forge-ci/soldr#5473 / #5498 / #5504.
"""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from ci_lint.finding import Status
from ci_lint.rules.rust_integration_tests import (
    MAX_INTEGRATION_TEST_BINARIES,
    POLICY_NAME,
    RULE,
    AllowCommentState,
    CrateIntegrationTestInventory,
    IntegrationTestDiscoveryKind,
    IntegrationTestTarget,
    check_rust_037_integration_tests,
    evaluate_crate_integration_tests,
    scan_repo_integration_tests,
)


def _target(
    name: str,
    path: str,
    kind: IntegrationTestDiscoveryKind = IntegrationTestDiscoveryKind.AUTO_FILE,
) -> IntegrationTestTarget:
    return IntegrationTestTarget(name=name, path=path, kind=kind)


class PureEvaluateIntegrationTestsTests(unittest.TestCase):
    def test_zero_one_two_targets_pass(self) -> None:
        cases = (
            (),
            (_target("integration", "tests/integration/main.rs", IntegrationTestDiscoveryKind.AUTO_DIR_MAIN),),
            (
                _target("guards", "tests/guards/main.rs", IntegrationTestDiscoveryKind.AUTO_DIR_MAIN),
                _target("integration", "tests/integration/main.rs", IntegrationTestDiscoveryKind.AUTO_DIR_MAIN),
            ),
        )
        for targets in cases:
            with self.subTest(count=len(targets)):
                inv = CrateIntegrationTestInventory(
                    crate_name="soldr-cli",
                    manifest_path="crates/soldr-cli/Cargo.toml",
                    autotests=True,
                    targets=targets,
                    package_line=1,
                )
                self.assertEqual((), evaluate_crate_integration_tests(inv))

    def test_three_or_more_targets_fail_with_actionable_finding(self) -> None:
        targets = (
            _target("broker", "tests/broker/main.rs", IntegrationTestDiscoveryKind.AUTO_DIR_MAIN),
            _target("daemon", "tests/daemon/main.rs", IntegrationTestDiscoveryKind.AUTO_DIR_MAIN),
            _target("guards", "tests/guards/main.rs", IntegrationTestDiscoveryKind.AUTO_DIR_MAIN),
        )
        inv = CrateIntegrationTestInventory(
            crate_name="big-cli",
            manifest_path="crates/big-cli/Cargo.toml",
            autotests=True,
            targets=targets,
            package_line=3,
        )
        findings = evaluate_crate_integration_tests(inv)
        self.assertEqual(1, len(findings))
        finding = findings[0]
        self.assertEqual(RULE, finding.rule)
        self.assertEqual(Status.VIOLATION, finding.status)
        self.assertEqual("crates/big-cli/Cargo.toml", finding.path)
        self.assertEqual(3, finding.line)
        self.assertIn(POLICY_NAME, finding.message)
        self.assertIn("big-cli", finding.message)
        self.assertIn(f"3 > {MAX_INTEGRATION_TEST_BINARIES}", finding.message)
        self.assertIn("tests/broker/main.rs", finding.message)
        self.assertIn("tests/daemon/main.rs", finding.message)
        self.assertIn("tests/guards/main.rs", finding.message)
        self.assertIn("tests/integration/main.rs", finding.fix)
        self.assertIn("#[path = ...]", finding.fix)
        self.assertIn("tests/guards/main.rs", finding.fix)
        self.assertIn("rlib", finding.fix)

    def test_valid_allow_comment_passes(self) -> None:
        inv = CrateIntegrationTestInventory(
            crate_name="legacy-cli",
            manifest_path="crates/legacy-cli/Cargo.toml",
            autotests=True,
            targets=(
                _target("a", "tests/a.rs"),
                _target("b", "tests/b.rs"),
                _target("c", "tests/c.rs"),
            ),
            allow_state=AllowCommentState.VALID,
            allow_reason="consolidation tracked in #999",
            allow_line=2,
            package_line=1,
        )
        self.assertEqual((), evaluate_crate_integration_tests(inv))

    def test_bare_allow_without_reason_fails(self) -> None:
        inv = CrateIntegrationTestInventory(
            crate_name="legacy-cli",
            manifest_path="crates/legacy-cli/Cargo.toml",
            autotests=True,
            targets=(
                _target("a", "tests/a.rs"),
                _target("b", "tests/b.rs"),
                _target("c", "tests/c.rs"),
            ),
            allow_state=AllowCommentState.MISSING_REASON,
            allow_reason=None,
            allow_line=7,
            package_line=1,
        )
        findings = evaluate_crate_integration_tests(inv)
        self.assertEqual(1, len(findings))
        self.assertEqual(Status.VIOLATION, findings[0].status)
        self.assertEqual(7, findings[0].line)
        self.assertIn("missing a required non-empty reason", findings[0].message)

    def test_custom_max_binaries_budget(self) -> None:
        inv = CrateIntegrationTestInventory(
            crate_name="demo",
            manifest_path="Cargo.toml",
            autotests=True,
            targets=(
                _target("a", "tests/a.rs"),
                _target("b", "tests/b.rs"),
            ),
            package_line=1,
        )
        self.assertEqual(1, len(evaluate_crate_integration_tests(inv, max_binaries=1)))
        self.assertEqual((), evaluate_crate_integration_tests(inv, max_binaries=2))


class Rust037FilesystemTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def write(self, rel: str, content: str) -> None:
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")

    def test_red_flat_tests_rs_exceeding_budget(self) -> None:
        self.write(
            "Cargo.toml",
            '[workspace]\nmembers = ["crates/app"]\n',
        )
        self.write(
            "crates/app/Cargo.toml",
            '[package]\nname = "app"\nversion = "0.1.0"\n',
        )
        self.write("crates/app/tests/alpha.rs", "#[test] fn a() {}\n")
        self.write("crates/app/tests/beta.rs", "#[test] fn b() {}\n")
        self.write("crates/app/tests/gamma.rs", "#[test] fn c() {}\n")
        # Helper modules inside subdirectories without main.rs must NOT count.
        self.write("crates/app/tests/common/mod.rs", "pub fn helper() {}\n")

        findings = check_rust_037_integration_tests(self.root)
        self.assertEqual(1, len(findings), findings)
        self.assertEqual(RULE, findings[0].rule)
        self.assertEqual(Status.VIOLATION, findings[0].status)
        self.assertEqual("crates/app/Cargo.toml", findings[0].path)
        self.assertIn("3 > 2", findings[0].message)
        self.assertNotIn("common", findings[0].message)

    def test_green_consolidated_nested_main_rs_with_submodules(self) -> None:
        self.write(
            "crates/soldr-cli/Cargo.toml",
            '[package]\nname = "soldr-cli"\nversion = "0.1.0"\n',
        )
        self.write("crates/soldr-cli/tests/integration/main.rs", "mod broker;\n")
        self.write("crates/soldr-cli/tests/guards/main.rs", "mod hygiene;\n")
        self.write("crates/soldr-cli/tests/broker/cli_status.rs", "#[test] fn ok() {}\n")
        self.write("crates/soldr-cli/tests/daemon/boot.rs", "#[test] fn ok() {}\n")

        inventories = scan_repo_integration_tests(self.root)
        self.assertEqual(1, len(inventories))
        self.assertEqual(["guards", "integration"], [t.name for t in inventories[0].targets])
        self.assertEqual([], check_rust_037_integration_tests(self.root))

    def test_autotests_false_honors_only_explicit_test_entries(self) -> None:
        self.write(
            "crates/app/Cargo.toml",
            '[package]\nname = "app"\nversion = "0.1.0"\nautotests = false\n\n'
            '[[test]]\nname = "integration"\npath = "tests/integration/main.rs"\n',
        )
        self.write("crates/app/tests/integration/main.rs", "fn main() {}\n")
        self.write("crates/app/tests/one.rs", "#[test] fn a() {}\n")
        self.write("crates/app/tests/two.rs", "#[test] fn b() {}\n")
        self.write("crates/app/tests/three.rs", "#[test] fn c() {}\n")

        inventories = scan_repo_integration_tests(self.root)
        self.assertEqual(1, len(inventories))
        self.assertFalse(inventories[0].autotests)
        self.assertEqual(1, len(inventories[0].targets))
        self.assertEqual("integration", inventories[0].targets[0].name)
        self.assertEqual([], check_rust_037_integration_tests(self.root))

    def test_explicit_test_entries_deduplicate_auto_discovered_targets(self) -> None:
        self.write(
            "crates/app/Cargo.toml",
            '[package]\nname = "app"\nversion = "0.1.0"\n\n'
            '[[test]]\nname = "renamed_alpha"\npath = "./tests/alpha.rs"\n\n'
            '[[test]]\nname = "integration"\n',
        )
        self.write("crates/app/tests/alpha.rs", "#[test] fn a() {}\n")
        self.write("crates/app/tests/integration/main.rs", "fn main() {}\n")

        inventories = scan_repo_integration_tests(self.root)
        self.assertEqual(1, len(inventories))
        self.assertEqual(2, len(inventories[0].targets))
        self.assertEqual(
            [("renamed_alpha", "tests/alpha.rs"), ("integration", "tests/integration/main.rs")],
            [(t.name, t.path) for t in inventories[0].targets],
        )
        self.assertEqual([], check_rust_037_integration_tests(self.root))

    def test_mixed_auto_and_explicit_targets_over_budget_fail(self) -> None:
        self.write(
            "Cargo.toml",
            '[package]\nname = "root-app"\nversion = "0.1.0"\n\n'
            '[[test]]\nname = "extra"\npath = "custom_tests/extra.rs"\n',
        )
        self.write("tests/alpha.rs", "#[test] fn a() {}\n")
        self.write("tests/guards/main.rs", "fn main() {}\n")
        self.write("custom_tests/extra.rs", "#[test] fn e() {}\n")

        findings = check_rust_037_integration_tests(self.root)
        self.assertEqual(1, len(findings), findings)
        self.assertIn("3 > 2", findings[0].message)
        self.assertIn("custom_tests/extra.rs", findings[0].message)

    def test_inline_allow_with_reason_passes_and_bare_allow_fails(self) -> None:
        self.write(
            "crates/allowed/Cargo.toml",
            "[package]  # ci-lint: allow RUST-037 migration tracked in forge-ci/soldr#5504\n"
            'name = "allowed"\nversion = "0.1.0"\n',
        )
        for name in ("a", "b", "c"):
            self.write(f"crates/allowed/tests/{name}.rs", "#[test] fn t() {}\n")

        self.write(
            "crates/bare/Cargo.toml",
            '[package]  # ci-lint: allow RUST-037\nname = "bare"\nversion = "0.1.0"\n',
        )
        for name in ("a", "b", "c"):
            self.write(f"crates/bare/tests/{name}.rs", "#[test] fn t() {}\n")

        findings = check_rust_037_integration_tests(self.root)
        self.assertEqual(1, len(findings), findings)
        self.assertEqual("crates/bare/Cargo.toml", findings[0].path)
        self.assertIn("missing a required non-empty reason", findings[0].message)

    def test_excluded_trees_are_ignored(self) -> None:
        excluded_crates = (
            "_vender/third_party",
            "vendor/third_party",
            "target/generated",
            "tests/fixtures/sample",
            "crates/app/tests/fixtures/nested",
            "dylints/custom_lint",
        )
        for crate_dir in excluded_crates:
            self.write(
                f"{crate_dir}/Cargo.toml",
                '[package]\nname = "ignored"\nversion = "0.1.0"\n',
            )
            for name in ("one", "two", "three", "four"):
                self.write(f"{crate_dir}/tests/{name}.rs", "#[test] fn t() {}\n")

        self.assertEqual((), scan_repo_integration_tests(self.root))
        self.assertEqual([], check_rust_037_integration_tests(self.root))


if __name__ == "__main__":
    unittest.main()
