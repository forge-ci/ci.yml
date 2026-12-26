"""Tests for RUST-035 floating toolchain policy (`[workspace.metadata.soldr.toolchain]`),
`ci_lint.plan` lane fingerprinting, and `RUST-023` MSRV interaction (forge-ci/soldr#5423)."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from ci_lint.finding import Status
from ci_lint.plan import compute_plan
from ci_lint.rules.rust_double_check import check_rust_023
from ci_lint.rules.rust_toolchain import check_rust_035, parse_soldr_toolchain_policy
from ci_lint.schema import load_ci_toml
from ci_lint.tests.helpers import requires_yaml_tooling

_CI_TOML = """
schema = 3
profile = "rust"
linter = "forge-ci/ci.yml@v0.1.0"

[platforms.linux-x64]
target = "x86_64-unknown-linux-gnu"
runs_on = "ubuntu-latest"

[suites.unit]
run = "soldr test"

[flow.pr]
platforms = ["linux-x64"]
suites = ["unit"]
"""


class _RepoTest(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def write(self, rel: str, content: str) -> None:
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")


class Rust035FloatingToolchainTests(_RepoTest):
    def test_green_floating_channel_with_concrete_msrv_floor_passes(self) -> None:
        for channel in ("floating", "latest", "canary", "1.101"):
            with self.subTest(channel=channel):
                self.write(
                    "Cargo.toml",
                    f'[workspace]\nmembers = []\n\n[workspace.metadata.soldr.toolchain]\nchannel = "{channel}"\n',
                )
                self.write("rust-toolchain.toml", '[toolchain]\nchannel = "1.100.1"\n')
                policy = parse_soldr_toolchain_policy(self.root)
                assert policy is not None
                self.assertTrue(policy.is_floating)
                self.assertIsNone(policy.effective_pin)
                self.assertEqual([], check_rust_035(self.root))

    def test_green_package_metadata_floating_passes(self) -> None:
        self.write(
            "Cargo.toml",
            '[package]\nname = "demo"\nversion = "0.1.0"\n\n[package.metadata.soldr.toolchain]\nchannel = "floating"\n',
        )
        self.write("rust-toolchain.toml", '[toolchain]\nchannel = "1.100.1"\n')
        policy = parse_soldr_toolchain_policy(self.root)
        assert policy is not None
        self.assertEqual("package.metadata.soldr.toolchain", policy.source)
        self.assertTrue(policy.is_floating)
        self.assertEqual([], check_rust_035(self.root))

    def test_red_stale_unexempted_rust_toolchain_pin_is_flagged(self) -> None:
        self.write("Cargo.toml", "[workspace]\nmembers = []\n")
        self.write("rust-toolchain.toml", '[toolchain]\nchannel = "1.98.1"\n')
        findings = check_rust_035(self.root)
        self.assertEqual(1, len(findings))
        self.assertEqual("RUST-035", findings[0].rule)
        self.assertEqual(Status.NEEDS_REVIEW, findings[0].status)
        self.assertEqual("rust-toolchain.toml", findings[0].path)
        self.assertIn("1.98.1", findings[0].message)

    def test_red_explicit_unexempted_pin_in_soldr_metadata_is_flagged(self) -> None:
        cases = (
            'pin = "1.98.1"',
            'channel = "1.98.1"',
            'channel = "floating"\nstable = "1.98.1"',
        )
        for body in cases:
            with self.subTest(body=body):
                self.write(
                    "Cargo.toml",
                    f"[workspace]\nmembers = []\n\n[workspace.metadata.soldr.toolchain]\n{body}\n",
                )
                self.write("rust-toolchain.toml", '[toolchain]\nchannel = "1.98.1"\n')
                findings = check_rust_035(self.root)
                self.assertEqual(1, len(findings), findings)
                self.assertEqual("RUST-035", findings[0].rule)
                self.assertEqual(Status.NEEDS_REVIEW, findings[0].status)
                self.assertEqual("Cargo.toml", findings[0].path)
                self.assertIn("1.98.1", findings[0].message)

    def test_green_explicit_pin_with_allow_reason_passes(self) -> None:
        self.write(
            "Cargo.toml",
            "[workspace]\nmembers = []\n\n"
            "[workspace.metadata.soldr.toolchain]\n"
            'pin = "1.98.1"  # ci-lint: allow RUST-035 upstream ABI pin\n',
        )
        self.write("rust-toolchain.toml", '[toolchain]\nchannel = "1.98.1"\n')
        self.assertEqual([], check_rust_035(self.root))

    def test_green_rust_toolchain_pin_with_allow_reason_passes(self) -> None:
        self.write("Cargo.toml", "[workspace]\nmembers = []\n")
        self.write(
            "rust-toolchain.toml",
            '[toolchain]\nchannel = "1.98.1"  # ci-lint: allow RUST-035 pinned until ABI migration\n',
        )
        self.assertEqual([], check_rust_035(self.root))

    def test_red_bare_allow_without_reason_still_flags(self) -> None:
        self.write("Cargo.toml", "[workspace]\nmembers = []\n")
        self.write("rust-toolchain.toml", '[toolchain]\nchannel = "1.98.1"  # ci-lint: allow RUST-035\n')
        findings = check_rust_035(self.root)
        self.assertEqual(1, len(findings))

    def test_red_non_concrete_rust_toolchain_file_is_violation(self) -> None:
        self.write(
            "Cargo.toml",
            '[workspace]\nmembers = []\n\n[workspace.metadata.soldr.toolchain]\nchannel = "floating"\n',
        )
        self.write("rust-toolchain.toml", '[toolchain]\nchannel = "floating"\n')
        findings = check_rust_035(self.root)
        self.assertEqual(1, len(findings))
        self.assertEqual(Status.VIOLATION, findings[0].status)
        self.assertEqual("rust-toolchain.toml", findings[0].path)

    def test_red_invalid_channel_in_soldr_metadata_is_violation(self) -> None:
        self.write(
            "Cargo.toml",
            '[workspace]\nmembers = []\n\n[workspace.metadata.soldr.toolchain]\nchannel = "invalid-channel!"\n',
        )
        findings = check_rust_035(self.root)
        self.assertEqual(1, len(findings))
        self.assertEqual(Status.VIOLATION, findings[0].status)
        self.assertEqual("Cargo.toml", findings[0].path)

    def test_non_rust_repo_is_ignored(self) -> None:
        self.assertEqual([], check_rust_035(self.root))


class PlanFingerprintToolchainTests(_RepoTest):
    def test_changing_soldr_toolchain_channel_changes_lane_digest(self) -> None:
        self.write("ci.toml", _CI_TOML)
        loaded = load_ci_toml(self.root)
        assert loaded.ci is not None
        self.write("rust-toolchain.toml", '[toolchain]\nchannel = "1.100.1"\n')
        self.write(
            "Cargo.toml",
            '[workspace]\nmembers = []\n\n[workspace.metadata.soldr.toolchain]\nchannel = "floating"\n',
        )
        plan_floating = compute_plan(loaded.ci, event_name="pull_request", title="", repo_root=self.root)

        self.write(
            "Cargo.toml",
            '[workspace]\nmembers = []\n\n[workspace.metadata.soldr.toolchain]\nchannel = "canary"\n',
        )
        plan_canary = compute_plan(loaded.ci, event_name="pull_request", title="", repo_root=self.root)

        self.assertNotEqual(plan_floating.lane_digests["fast"], plan_canary.lane_digests["fast"])


@requires_yaml_tooling
class Rust023FloatingInteractionTests(_RepoTest):
    def _write_msrv_workflow(self) -> None:
        self.write(
            ".github/workflows/ci.yml",
            "on: pull_request\n"
            "jobs:\n"
            "  msrv:\n"
            "    runs-on: ubuntu-latest\n"
            "    steps:\n"
            "      - uses: dtolnay/rust-toolchain@1.100.1\n"
            "      - run: cargo check --workspace\n",
        )

    def test_floating_soldr_toolchain_allows_msrv_lane_on_floor(self) -> None:
        self._write_msrv_workflow()
        self.write("rust-toolchain.toml", '[toolchain]\nchannel = "1.100.1"\n')
        self.write(
            "Cargo.toml",
            '[package]\nname = "x"\nrust-version = "1.100.1"\n\n'
            '[package.metadata.soldr.toolchain]\nchannel = "floating"\n',
        )
        self.assertEqual([], check_rust_023(self.root))

    def test_pinned_soldr_toolchain_matching_msrv_is_still_violation(self) -> None:
        self._write_msrv_workflow()
        self.write("rust-toolchain.toml", '[toolchain]\nchannel = "1.100.1"\n')
        self.write(
            "Cargo.toml",
            '[package]\nname = "x"\nrust-version = "1.100.1"\n\n[package.metadata.soldr.toolchain]\npin = "1.100.1"\n',
        )
        findings = check_rust_023(self.root)
        self.assertEqual([Status.VIOLATION], [f.status for f in findings])


if __name__ == "__main__":
    unittest.main()
