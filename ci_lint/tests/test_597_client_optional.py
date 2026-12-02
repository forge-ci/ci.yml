"""Issue #597: client-optional attestation and OIDC Sigstore CI attestations.

Covers:
- GATE-003 / GATE-020: unattested PRs and pushes never fail `local-gate verify`,
  `local-gate check-push`, or `attest verify`; malformed/tampered `Ci-Attestation:`
  trailers stay strictly fail-closed.
- GATE-014 / GATE-019: optional `./push`, `rust/all/lint` backed by `run: soldr`,
  and `Cargo.toml [workspace.metadata.soldr].targets` recognition.
- SEC-002 / GATE-012: OIDC Sigstore CI attestation jobs (`id-token: write` +
  `prooft` / `actions/attest*`) allowed on PR/`merge_group` with `[allow].permissions`
  opt-in, while top-level `id-token: write`, CodeRabbit, and third-party apps stay banned.
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from ci_lint.attestations import make
from ci_lint.cli import main
from ci_lint.finding import Status
from ci_lint.gate_push_prooft import check_gate_014, check_gate_019
from ci_lint.local_gate import Attestation, check_push, load_gate_config, stamp_head, verify
from ci_lint.python_attestation import check_gate_020
from ci_lint.remote_only import check_gate_012, check_pr_workflows
from ci_lint.rules.secrets_rules import check_sec_002
from ci_lint.schema import load_ci_toml
from ci_lint.tests.helpers import fixture, requires_yaml_tooling
from ci_lint.tests.test_local_gate import TempRepoCase, _git, _repo

PYTHON_GATES = ("python/all/basedpyright", "python/all/ruff-check", "python/all/ruff-format")
SUPPRESSED_CODERABBIT = (
    "reviews:\n  auto_review:\n    enabled: false\n  commit_status: false\n"
    "  fail_commit_status: false\n  request_changes_workflow: false\n"
)


def _pr_event(repo: Path, base: str, head: str) -> Path:
    payload = {
        "pull_request": {
            "head": {"sha": head, "repo": {"full_name": "forge-ci/demo"}},
            "base": {"sha": base, "repo": {"full_name": "forge-ci/demo"}},
            "author_association": "OWNER",
            "user": {"login": "dev"},
            "labels": [],
        }
    }
    path = repo / ".git" / "event.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


def _parse_github_output(path: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            out[k] = v
    return out


class ClientOptionalVerifyTest(TempRepoCase):
    def _setup_python_pr_repo(self, *, with_attestations_yml: bool = True) -> tuple[Path, str]:
        repo = _repo(self.tmp, "print('ok')\n", mode="enforce")
        (repo / "local-gate.toml").write_text(
            '[gate]\nmode = "enforce"\n'
            f'run = ["{sys.executable}", "gate.py"]\n'
            'mirrors = ["ci.yml:python_lint"]\n'
            'verify = "ci.yml:verify"\n'
            "[gate.lanes.py-static]\n"
            f'run = ["{sys.executable}", "gate.py"]\n'
            'tools = ["git"]\n'
            "[gate.trust]\n"
            'mode = "enforce"\n'
            'skip = ["ci.yml:python_lint"]\n'
            "audit-rate = 0\n",
            encoding="utf-8",
        )
        if with_attestations_yml:
            (repo / "ci-attestations.yml").write_text(
                "version: 1\ngates:\n"
                "  python/all/basedpyright: {lane: py-static}\n"
                "  python/all/ruff-check: {lane: py-static}\n"
                "  python/all/ruff-format: {lane: py-static}\n"
                "jobs:\n"
                "  ci.yml:python_lint: [python/all/basedpyright, python/all/ruff-check, python/all/ruff-format]\n",
                encoding="utf-8",
            )
        (repo / "app.py").write_text("x = 1\n", encoding="utf-8")
        _git(repo, "add", "-A")
        _git(repo, "commit", "-q", "-m", "base")
        return repo, _git(repo, "rev-parse", "HEAD")

    def _run_verify(self, repo: Path, base: str, head: str) -> tuple[int, str, str, dict[str, str]]:
        event_path = _pr_event(repo, base, head)
        output_path = repo / ".git" / "github-output.txt"
        output_path.write_text("", encoding="utf-8")
        env = {
            "GITHUB_EVENT_NAME": "pull_request",
            "GITHUB_EVENT_PATH": str(event_path),
            "GITHUB_OUTPUT": str(output_path),
            "ACT": "false",
        }
        out, err = io.StringIO(), io.StringIO()
        with patch.dict(os.environ, env), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(["local-gate", "verify", "--repo", str(repo), "--trust", "--github-output"])
        return code, out.getvalue(), err.getvalue(), _parse_github_output(output_path)

    def test_unattested_python_pr_exits_zero_and_dispatches_to_ci(self) -> None:
        repo, base = self._setup_python_pr_repo()
        (repo / "app.py").write_text("x = 2\n", encoding="utf-8")
        _git(repo, "commit", "-qam", "python edit without client attestation")
        head = _git(repo, "rev-parse", "HEAD")

        code, _out, err, outputs = self._run_verify(repo, base, head)
        self.assertEqual(code, 0)
        self.assertEqual(outputs["attested"], "false")
        self.assertEqual(outputs["skip_python_lint"], "false")
        self.assertIn("deprecation", err.lower())

    def test_local_gate_stamped_without_python_proof_exits_zero_and_does_not_skip(self) -> None:
        for with_yml in (True, False):
            with self.subTest(with_attestations_yml=with_yml):
                tmp = Path(tempfile.mkdtemp())
                self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
                self.tmp = tmp
                repo, base = self._setup_python_pr_repo(with_attestations_yml=with_yml)
                (repo / "app.py").write_text("x = 2\n", encoding="utf-8")
                _git(repo, "commit", "-qam", "python edit")
                tree = _git(repo, "rev-parse", "HEAD^{tree}")
                head = stamp_head(repo, Attestation(tree=tree, secs=1, lanes="py-static:run"))

                code, _out, _err, outputs = self._run_verify(repo, base, head)
                self.assertEqual(code, 0)
                self.assertEqual(outputs["attested"], "false")
                self.assertEqual(outputs["state"], "python-lint-unattested")
                self.assertEqual(outputs["skip_python_lint"], "false")

    def test_fully_attested_python_pr_skips_python_lint(self) -> None:
        repo, base = self._setup_python_pr_repo()
        (repo / "app.py").write_text("x = 2\n", encoding="utf-8")
        _git(repo, "commit", "-qam", "python edit")
        tree = _git(repo, "rev-parse", "HEAD^{tree}")
        trailers = tuple(
            make(g, tree=tree, parents=(base,), lane="py-static", key="k", via="run", secs=1).trailer()
            for g in PYTHON_GATES
        )
        head = stamp_head(repo, Attestation(tree=tree, secs=1, lanes="py-static:run"), trailers)

        code, _out, _err, outputs = self._run_verify(repo, base, head)
        self.assertEqual(code, 0)
        self.assertEqual(outputs["attested"], "true")
        self.assertEqual(outputs["skip_python_lint"], "true")

    def test_tampered_and_malformed_trailers_are_strictly_rejected(self) -> None:
        repo, base = self._setup_python_pr_repo()
        (repo / "app.py").write_text("x = 2\n", encoding="utf-8")
        _git(repo, "commit", "-qam", "python edit")
        tree = _git(repo, "rev-parse", "HEAD^{tree}")
        good = make(PYTHON_GATES[0], tree=tree, parents=(base,), lane="py-static", key="k", via="run", secs=1).trailer()
        tampered = good.replace('"secs":1', '"secs":99')

        for label, bad_trailer in (
            ("bad-stamp", tampered),
            ("broken-json", "Ci-Attestation: {broken}"),
            ("non-json", "Ci-Attestation: not-even-json"),
        ):
            with self.subTest(case=label):
                _git(repo, "commit", "-q", "--amend", "-m", f"bad\n\n{bad_trailer}")
                head = _git(repo, "rev-parse", "HEAD")

                code, _out, _err, outputs = self._run_verify(repo, base, head)
                self.assertEqual(code, 1)
                self.assertEqual(outputs["attested"], "false")
                self.assertEqual(outputs["state"], "tampered")

                # check_push must also reject tampered trailers even with wip_reason.
                push = check_push(repo, f"refs/heads/main {head} refs/heads/main {'0' * 40}\n", wip_reason="wip")
                self.assertEqual(push.exit_code, 1)
                self.assertTrue(push.problems)

                # Direct verify() must also reject tampered trailers.
                cfg = load_gate_config(repo).config
                assert cfg is not None
                outcome = verify(repo, cfg, sha=head, event="pull_request", author="dev")
                self.assertEqual(outcome.exit_code, 1)
                self.assertEqual(outcome.state, "tampered")


class GatePushProoft597Test(unittest.TestCase):
    def setUp(self) -> None:
        self.root = Path(tempfile.mkdtemp(prefix="gate597-"))
        self.addCleanup(shutil.rmtree, self.root, ignore_errors=True)

    def write(self, name: str, text: str) -> None:
        (self.root / name).write_text(text, encoding="utf-8")

    def test_optional_push_and_hygiene_when_present(self) -> None:
        self.write(
            "ci-attestations.yml",
            "version: 1\nlanes:\n  rust: {run: soldr}\ngates:\n  rust/all/lint: {lane: rust}\n",
        )
        self.assertEqual(check_gate_014(self.root), [])
        self.write("push", "#!/bin/sh\ngit push origin HEAD\n")
        findings = check_gate_014(self.root)
        self.assertTrue(findings and all(f.rule == "GATE-014" for f in findings))

    def test_rust_all_lint_backed_by_soldr_covers_ci_toml_and_cargo_targets(self) -> None:
        self.write(
            "ci.toml",
            '[platforms]\nlinux = { target = "x86_64-unknown-linux-gnu" }\n'
            'win = { target = "x86_64-pc-windows-msvc" }\n',
        )
        self.write(
            "Cargo.toml",
            '[workspace]\nmembers = []\n[workspace.metadata.soldr]\n'
            'targets = ["x86_64-unknown-linux-gnu", "x86_64-pc-windows-msvc"]\n',
        )
        for lane_yaml in ("  rust: {run: soldr}\n", "  rust:\n    run: [soldr, lint]\n"):
            with self.subTest(lane=lane_yaml.strip()):
                self.write(
                    "ci-attestations.yml",
                    f"version: 1\nlanes:\n{lane_yaml}"
                    "gates:\n  rust/all/lint: {lane: rust}\n",
                )
                self.assertEqual(check_gate_019(self.root), [])

    def test_rust_all_lint_without_soldr_is_not_assumed_to_cover_all_targets(self) -> None:
        self.write("ci.toml", '[platforms]\nwin = { target = "x86_64-pc-windows-msvc" }\n')
        self.write(
            "ci-attestations.yml",
            "version: 1\nlanes:\n  rust:\n    run: [./custom_lint.py]\n"
            "gates:\n  rust/all/lint: {lane: rust}\n",
        )
        findings = check_gate_019(self.root)
        self.assertEqual([(f.rule, f.status) for f in findings], [("GATE-019", Status.NEEDS_REVIEW)])

    def test_cargo_metadata_soldr_targets_checked_without_ci_toml(self) -> None:
        self.write(
            "Cargo.toml",
            '[workspace]\nmembers = []\n[workspace.metadata.soldr]\n'
            'targets = ["x86_64-unknown-linux-gnu", "aarch64-apple-darwin"]\n',
        )
        self.write(
            "ci-attestations.yml",
            "version: 1\nlanes:\n  rust: {run: soldr}\n"
            "gates:\n  rust/x86_64-unknown-linux-gnu/clippy: {lane: rust}\n"
            "  rust/x86_64-unknown-linux-gnu/dylint: {lane: rust}\n",
        )
        findings = check_gate_019(self.root)
        self.assertEqual([(f.rule, f.status) for f in findings], [("GATE-019", Status.NEEDS_REVIEW)])
        self.assertIn("aarch64-apple-darwin", findings[0].message)

    def test_ci_toml_target_omitted_from_cargo_soldr_targets_is_flagged(self) -> None:
        self.write(
            "ci.toml",
            '[platforms]\nlinux = { target = "x86_64-unknown-linux-gnu" }\n'
            'win = { target = "x86_64-pc-windows-msvc" }\n',
        )
        self.write(
            "Cargo.toml",
            '[workspace]\nmembers = []\n[workspace.metadata.soldr]\n'
            'targets = ["x86_64-unknown-linux-gnu"]\n',
        )
        self.write(
            "ci-attestations.yml",
            "version: 1\nlanes:\n  rust: {run: soldr}\n"
            "gates:\n  rust/all/lint: {lane: rust}\n",
        )
        findings = check_gate_019(self.root)
        self.assertEqual([(f.rule, f.status) for f in findings], [("GATE-019", Status.NEEDS_REVIEW)])
        self.assertIn("x86_64-pc-windows-msvc", findings[0].message)


class Gate020OptionalDefinitionTest(TempRepoCase):
    def test_python_repo_without_ci_attestations_checks_toolchain_only(self) -> None:
        _git(self.tmp, "init", "-q")
        _git(self.tmp, "config", "user.name", "Test")
        _git(self.tmp, "config", "user.email", "t@example.test")
        (self.tmp / "app.py").write_text("x = 1\n", encoding="utf-8")
        (self.tmp / "pyproject.toml").write_text(
            "[tool.basedpyright]\n[tool.ruff.lint]\nselect = ['I']\n", encoding="utf-8"
        )
        (self.tmp / "lint").write_text(
            "basedpyright\nruff check .\nruff format --check .\n", encoding="utf-8"
        )
        _git(self.tmp, "add", "-A")
        _git(self.tmp, "commit", "-qm", "init")
        self.assertEqual(check_gate_020(self.tmp), [])


@requires_yaml_tooling
class OidcCiAttestationRulesTest(unittest.TestCase):
    def setUp(self) -> None:
        self.root = Path(tempfile.mkdtemp(prefix="oidc597-"))
        self.addCleanup(shutil.rmtree, self.root, ignore_errors=True)
        shutil.copy(fixture("SEC-002", "green") / "ci.toml", self.root / "ci.toml")

    def _allow_id_token(self, *jobs: str) -> None:
        ci_toml = self.root / "ci.toml"
        text = ci_toml.read_text(encoding="utf-8")
        arr = ", ".join(f'"{j}"' for j in jobs)
        text = text.replace(
            'secrets           = []\n',
            f'secrets           = []\npermissions       = {{ "id-token: write" = [{arr}] }}\n',
        )
        ci_toml.write_text(text, encoding="utf-8")

    def _write_workflow(self, name: str, text: str) -> None:
        wf = self.root / ".github" / "workflows" / name
        wf.parent.mkdir(parents=True, exist_ok=True)
        wf.write_text(text, encoding="utf-8")

    def test_pr_and_merge_group_prooft_oidc_job_passes_sec_002_and_gate_012(self) -> None:
        self._allow_id_token("attest")
        (self.root / ".coderabbit.yaml").write_text(SUPPRESSED_CODERABBIT, encoding="utf-8")
        self._write_workflow(
            "ci.yml",
            "name: CI\non:\n  pull_request:\n  merge_group:\npermissions:\n  contents: read\njobs:\n"
            "  attest:\n    runs-on: ubuntu-24.04\n    permissions:\n      contents: read\n"
            "      id-token: write\n    steps:\n      - uses: actions/checkout@v4\n"
            "      - run: prooft attest --ci\n",
        )
        ci = load_ci_toml(self.root).ci
        assert ci is not None
        self.assertEqual(check_sec_002(ci, self.root), [])
        self.assertEqual(check_gate_012(self.root), [])

    def test_actions_attest_job_with_allow_optin_passes_sec_002_and_gate_012(self) -> None:
        self._allow_id_token("provenance")
        (self.root / ".coderabbit.yaml").write_text(SUPPRESSED_CODERABBIT, encoding="utf-8")
        self._write_workflow(
            "ci.yml",
            "name: CI\non:\n  pull_request:\npermissions:\n  contents: read\njobs:\n"
            "  provenance:\n    runs-on: ubuntu-24.04\n    permissions:\n      contents: read\n"
            "      id-token: write\n    steps:\n      - uses: actions/attest-build-provenance@v2\n",
        )
        ci = load_ci_toml(self.root).ci
        assert ci is not None
        self.assertEqual(check_sec_002(ci, self.root), [])
        self.assertEqual(check_pr_workflows(self.root), [])

    def test_prooft_oidc_job_without_allow_permissions_still_fails_sec_002(self) -> None:
        self._write_workflow(
            "ci.yml",
            "name: CI\non:\n  pull_request:\npermissions:\n  contents: read\njobs:\n"
            "  attest:\n    runs-on: ubuntu-24.04\n    permissions:\n      contents: read\n"
            "      id-token: write\n    steps:\n      - run: prooft attest --ci\n",
        )
        ci = load_ci_toml(self.root).ci
        assert ci is not None
        findings = check_sec_002(ci, self.root)
        self.assertEqual(len(findings), 1)
        self.assertIn("[allow].permissions", findings[0].message)

    def test_top_level_id_token_write_remains_banned_by_sec_002(self) -> None:
        self._allow_id_token("attest")
        self._write_workflow(
            "ci.yml",
            "name: CI\non:\n  pull_request:\npermissions:\n  contents: read\n  id-token: write\njobs:\n"
            "  attest:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: prooft attest --ci\n",
        )
        ci = load_ci_toml(self.root).ci
        assert ci is not None
        findings = check_sec_002(ci, self.root)
        self.assertTrue(any("permissions.id-token" in f.message for f in findings), findings)

    def test_gate_012_still_blocks_coderabbit_and_third_party_apps(self) -> None:
        self._write_workflow(
            "ci.yml",
            "name: CI\non:\n  pull_request:\npermissions:\n  contents: read\njobs:\n"
            "  cov:\n    runs-on: ubuntu-24.04\n    steps:\n      - uses: codecov/codecov-action@v5\n",
        )
        findings = check_gate_012(self.root)
        messages = [f.message for f in findings]
        self.assertTrue(any("CodeRabbit" in m for m in messages), messages)
        self.assertTrue(any("codecov" in m for m in messages), messages)


if __name__ == "__main__":
    unittest.main()
