# pyright: strict
"""RUST-036 time-boxed strict toolchain conformance (`POL-TOOLCHAIN-STRICT-Q1-2027`, expires `2027-03-31`)
RED -> GREEN tests (forge-ci/soldr#5468, #5469)."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from ci_lint.finding import Status
from ci_lint.rules.rust_toolchain import (
    CONFORMANCE_POLICY_EXPIRES,
    CONFORMANCE_POLICY_ID,
    CONFORMANCE_POLICY_TAG,
    RULE_CONFORMANCE,
    ConformanceDeviationKind,
    ToolchainConformanceSite,
    check_rust_036_toolchain_conformance,
    evaluate_toolchain_conformance,
)


class PureToolchainConformanceTests(unittest.TestCase):
    def test_policy_metadata_constants(self) -> None:
        self.assertEqual("POL-TOOLCHAIN-STRICT-Q1-2027", CONFORMANCE_POLICY_ID)
        self.assertEqual("2027-03-31", CONFORMANCE_POLICY_EXPIRES)
        self.assertEqual("POL-TOOLCHAIN-STRICT-Q1-2027 (expires 2027-03-31)", CONFORMANCE_POLICY_TAG)

    def test_pure_decision_requires_both_tracking_issue_and_expiry(self) -> None:
        red_no_meta = ToolchainConformanceSite(
            path="Cargo.toml",
            section="workspace.metadata.soldr.toolchain",
            key="conformance",
            value="allow-unblessed",
            kind=ConformanceDeviationKind.ALLOW_UNBLESSED,
            line=10,
            has_tracking_issue=False,
            has_expiry=False,
        )
        red_no_expiry = ToolchainConformanceSite(
            path="soldr.toml",
            section="toolchain",
            key="conformance",
            value="allow-unblessed",
            kind=ConformanceDeviationKind.ALLOW_UNBLESSED,
            line=3,
            has_tracking_issue=True,
            has_expiry=False,
        )
        green_both = ToolchainConformanceSite(
            path="Cargo.toml",
            section="workspace.metadata.soldr.toolchain",
            key="conformance",
            value="allow-unblessed",
            kind=ConformanceDeviationKind.ALLOW_UNBLESSED,
            line=10,
            has_tracking_issue=True,
            has_expiry=True,
        )
        findings = evaluate_toolchain_conformance((red_no_meta, red_no_expiry, green_both))
        self.assertEqual(2, len(findings))
        self.assertTrue(all(f.rule == RULE_CONFORMANCE and f.status == Status.VIOLATION for f in findings))
        self.assertTrue(all(CONFORMANCE_POLICY_TAG in f.message for f in findings))


class Rust036ToolchainConformanceRepoTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def write(self, rel: str, content: str) -> None:
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")

    def test_red_unlinked_allow_unblessed_in_cargo_toml_and_soldr_toml(self) -> None:
        self.write(
            "Cargo.toml",
            "[workspace]\nmembers = []\n\n"
            "[workspace.metadata.soldr.toolchain]\n"
            'channel = "floating"\n'
            'conformance = "allow-unblessed"\n',
        )
        self.write(
            "soldr.toml",
            "[toolchain]\nauto_cache = true\n",
        )
        findings = check_rust_036_toolchain_conformance(self.root)
        self.assertEqual(2, len(findings), findings)
        self.assertEqual([RULE_CONFORMANCE, RULE_CONFORMANCE], [f.rule for f in findings])
        self.assertEqual([Status.VIOLATION, Status.VIOLATION], [f.status for f in findings])
        self.assertTrue(all("POL-TOOLCHAIN-STRICT-Q1-2027 (expires 2027-03-31)" in f.message for f in findings))

    def test_green_allow_unblessed_with_tracking_issue_and_expiry_passes(self) -> None:
        self.write(
            "Cargo.toml",
            '[package]\nname = "demo"\nversion = "0.1.0"\n\n'
            "[package.metadata.soldr.toolchain]\n"
            'channel = "floating"\n'
            'conformance = "allow-unblessed"  # tracking: forge-ci/soldr#5469 expires: 2027-03-31\n',
        )
        self.assertEqual([], check_rust_036_toolchain_conformance(self.root))

    def test_green_strict_or_default_conformance_passes(self) -> None:
        self.write(
            "Cargo.toml",
            "[workspace]\nmembers = []\n\n"
            "[workspace.metadata.soldr.toolchain]\n"
            'channel = "floating"\n'
            'conformance = "strict"\n',
        )
        self.assertEqual([], check_rust_036_toolchain_conformance(self.root))


if __name__ == "__main__":
    unittest.main()
