"""Tests for RUST-035 fleet toolchain policy (`[workspace.metadata.soldr.toolchain]`),
`ci_lint.plan` lane fingerprinting, and `RUST-023` MSRV interaction (forge-ci/soldr#5423)."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from ci_lint.finding import Status
from ci_lint.plan import compute_plan
from ci_lint.rules.rust_double_check import check_rust_023
from ci_lint.rules.rust_toolchain import (
    FLEET_DYLINT_VERSION,
    FLEET_RUST_TOOLCHAIN,
    FLEET_RUSTC_VERSION,
    check_rust_035,
    parse_soldr_toolchain_policy,
)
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


_FLEET_FILE = f'[toolchain]\nchannel = "{FLEET_RUST_TOOLCHAIN}"\n'


def _soldr_table(body: str) -> str:
    return f"[workspace]\nmembers = []\n\n[workspace.metadata.soldr.toolchain]\n{body}\n"


class Rust035FleetToolchainTests(_RepoTest):
    def test_fleet_pair_is_the_owner_decision(self) -> None:
        self.assertEqual("nightly-2026-11-13", FLEET_RUST_TOOLCHAIN)
        self.assertEqual("1.102.0-nightly", FLEET_RUSTC_VERSION)
        self.assertEqual("6.8.0", FLEET_DYLINT_VERSION)

    def test_green_the_previous_dylint_is_accepted_during_the_transition(self) -> None:
        self.write("rust-toolchain.toml", _FLEET_FILE)
        for version, statuses in (("6.6.0", []), ("6.8.0", []), ("6.7.0", [Status.NEEDS_REVIEW])):
            with self.subTest(version=version):
                self.write("Cargo.toml", _soldr_table(f'channel = "{FLEET_RUST_TOOLCHAIN}"\ndylint = "{version}"'))
                self.assertEqual(statuses, [f.status for f in check_rust_035(self.root)])

    def test_green_fleet_nightly_in_rust_toolchain_passes_without_a_comment(self) -> None:
        self.write("Cargo.toml", "[workspace]\nmembers = []\n")
        self.write("rust-toolchain.toml", _FLEET_FILE)
        self.assertEqual([], check_rust_035(self.root))

    def test_green_soldr_table_naming_the_fleet_pair_passes(self) -> None:
        pair = f'nightly = "{FLEET_RUST_TOOLCHAIN}"\ndylint = "{FLEET_DYLINT_VERSION}"'
        for body in (f'channel = "{FLEET_RUST_TOOLCHAIN}"', f'channel = "{FLEET_RUST_TOOLCHAIN}"\n{pair}'):
            with self.subTest(body=body):
                self.write("Cargo.toml", _soldr_table(body))
                self.write("rust-toolchain.toml", _FLEET_FILE)
                self.assertEqual([], check_rust_035(self.root))

    def test_warn_floating_soldr_table_overrides_the_fleet_compiler(self) -> None:
        for body in ('channel = "floating"', 'channel = "latest"', 'channel = "canary"', 'channel = "1.101"'):
            with self.subTest(body=body):
                self.write("Cargo.toml", _soldr_table(body))
                self.write("rust-toolchain.toml", _FLEET_FILE)
                findings = check_rust_035(self.root)
                self.assertEqual([("Cargo.toml", Status.NEEDS_REVIEW)], [(f.path, f.status) for f in findings])
                self.assertIn(FLEET_RUST_TOOLCHAIN, findings[0].message + findings[0].fix)
                self.assertNotIn('`channel = "floating"`', findings[0].fix)

    def test_warn_fleet_table_with_another_rust_toolchain_file(self) -> None:
        self.write("Cargo.toml", _soldr_table(f'channel = "{FLEET_RUST_TOOLCHAIN}"'))
        self.write("rust-toolchain.toml", '[toolchain]\nchannel = "1.98.1"\n')
        findings = check_rust_035(self.root)
        self.assertEqual([("rust-toolchain.toml", Status.NEEDS_REVIEW)], [(f.path, f.status) for f in findings])

    def test_warn_stable_or_other_nightly_channel(self) -> None:
        for channel in ("stable", "nightly", "1.100.1", "nightly-2026-08-15"):
            with self.subTest(channel=channel):
                self.write("Cargo.toml", "[workspace]\nmembers = []\n")
                self.write("rust-toolchain.toml", f'[toolchain]\nchannel = "{channel}"\n')
                findings = check_rust_035(self.root)
                self.assertEqual([Status.NEEDS_REVIEW], [f.status for f in findings])
                self.assertIn("Clippy and Dylint share compiled dependencies", findings[0].message)

    def test_warn_table_with_another_dylint_pair(self) -> None:
        for extra in ('nightly = "nightly-2026-08-15"', 'dylint = "6.2.0"'):
            with self.subTest(extra=extra):
                self.write("Cargo.toml", _soldr_table(f'channel = "{FLEET_RUST_TOOLCHAIN}"\n{extra}'))
                self.write("rust-toolchain.toml", _FLEET_FILE)
                self.assertEqual([Status.NEEDS_REVIEW], [f.status for f in check_rust_035(self.root)])

    def test_floating_policy_is_still_parsed(self) -> None:
        self.write("Cargo.toml", _soldr_table('channel = "floating"'))
        policy = parse_soldr_toolchain_policy(self.root)
        assert policy is not None
        self.assertTrue(policy.is_floating)
        self.assertIsNone(policy.effective_pin)

    def test_package_metadata_table_is_read(self) -> None:
        self.write(
            "Cargo.toml",
            '[package]\nname = "demo"\nversion = "0.1.0"\n\n[package.metadata.soldr.toolchain]\nchannel = "floating"\n',
        )
        policy = parse_soldr_toolchain_policy(self.root)
        assert policy is not None
        self.assertEqual("package.metadata.soldr.toolchain", policy.source)
        self.assertEqual([Status.NEEDS_REVIEW], [f.status for f in check_rust_035(self.root)])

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
        self.write("Cargo.toml", _soldr_table(f'channel = "{FLEET_RUST_TOOLCHAIN}"'))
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
