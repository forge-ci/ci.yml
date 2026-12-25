"""Issue #613: standalone ci-attestations.yml and pure Ci-Attestation trailers.

Covers:
- Standalone repositories with ONLY `ci-attestations.yml` (zero `local-gate.toml`,
  zero `ci.toml`) and pure `Ci-Attestation:` trailers (zero `Local-Gate: v1`):
  - valid pure `Ci-Attestation:` -> `local-gate verify --trust --github-output`
    exits 0, emits `attested=true`, `trusted=true`, `skip_lint=true`
  - unattested plain `git push` -> exits 0, `attested=false`, `trusted=false`,
    `skip_lint=false`
  - tampered / bad-stamp / malformed `Ci-Attestation:` -> exits 1,
    `attested=false`, `state=tampered`, `trusted=false`, `skip_lint=false`
  - stale / wrong-tree / wrong-parents / expired per-lane `max-age-hours` ->
    exits 0, `attested=false`, `trusted=false`, `skip_lint=false`
  - fork PR, untrusted author, `ci-full` / `full-ci` label or title tag,
    `surface-changed` (`ci-attestations.yml`, `.github/workflows/ci.yml`,
    `Cargo.toml`, `ci.toml`, `local-gate.toml`), `audit-sample` (1-in-20),
    `push` event, `ACT=true` local replay -> exits 0, `trusted=false`,
    `skip_lint=false`
  - multi-job partial attestation -> attested job skips, unattested job runs
  - aggregator `verified_jobs()` works cleanly on standalone repos
- Backward compatibility & hybrid repos:
  - repo WITH `local-gate.toml` `[gate.trust]` + pure `Ci-Attestation:` commit
    (no `Local-Gate: v1`) -> `attested=true`, `trusted=true`, `skip_lint=true`
  - repo WITH `local-gate.toml` `[gate.trust]` (`mode = "never"`) +
    `ci-attestations.yml` -> stays `not-opted-in`
  - repo WITH `local-gate.toml` `[gate.lanes]` + ONLY `Local-Gate: v1` missing
    a base lane -> still fails closed with `lanes-missing`
  - PR head deleting `local-gate.toml` when base declares it -> base governs
  - initial enrollment PR adding `ci-attestations.yml` -> exits 0, `not-opted-in`
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from ci_lint.attestations import make, strip_trailers
from ci_lint.cli import main
from ci_lint.gate_trust import STANDALONE_AUDIT_RATE, TrustInput, audit_sampled, decide
from ci_lint.hosted_attestations import job_decisions, verified_jobs
from ci_lint.proc import run_captured
from ci_lint.runtime.gate import compute_gate
from ci_lint.tests.helpers import requires_yaml_tooling

STANDALONE_DEFINITION = """version: 1
lanes:
  rust:
    run: soldr
    stage: lint
    max-age-hours: 12
gates:
  rust/all/lint: {lane: rust}
jobs:
  ci.yml:lint: [rust/all/lint]
"""

STANDALONE_WORKFLOW = """name: CI
on:
  push:
    branches: [main]
  pull_request:
jobs:
  verify:
    runs-on: ubuntu-24.04
    outputs:
      attested: ${{ steps.v.outputs.attested }}
      trusted: ${{ steps.v.outputs.trusted }}
      skip_lint: ${{ steps.v.outputs.skip_lint }}
    steps:
      - id: v
        run: python3 -m ci_lint local-gate verify --repo . --trust --github-output
  lint:
    needs: [verify]
    if: ${{ needs.verify.outputs.skip_lint != 'true' }}
    runs-on: ubuntu-24.04
    steps:
      - run: soldr lint
"""


def _git(repo: Path, *args: str, env_extra: dict[str, str] | None = None) -> str:
    env = None
    if env_extra:
        env = {**os.environ, **env_extra}
    proc = run_captured(["git", "-C", str(repo), *args], env=env)
    if not proc.ok:
        raise subprocess.CalledProcessError(proc.returncode, ["git", *args], proc.stdout, proc.stderr)
    return proc.stdout.strip()


def _parse_github_output(path: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            out[k] = v
    return out


class _StandaloneRepoMixin(unittest.TestCase):
    def setUp(self) -> None:
        if shutil.which("git") is None:
            self.skipTest("git not on PATH")
        self.repo = Path(tempfile.mkdtemp(prefix="standalone-att-"))
        self.addCleanup(shutil.rmtree, self.repo, ignore_errors=True)
        _git(self.repo, "init", "-q", "-b", "main")
        _git(self.repo, "config", "user.email", "dev@example.test")
        _git(self.repo, "config", "user.name", "Dev")
        self._commit_counter = 0
        self.base = self._commit(
            "base",
            {
                "ci-attestations.yml": STANDALONE_DEFINITION,
                "Cargo.toml": '[package]\nname = "demo"\nversion = "0.1.0"\n',
                "src/lib.rs": "pub fn f() -> u32 { 1 }\n",
                ".github/workflows/ci.yml": STANDALONE_WORKFLOW,
            },
        )

    def _next_date(self) -> dict[str, str]:
        self._commit_counter += 1
        stamp = f"2026-12-01T00:00:{self._commit_counter:02d}Z"
        return {"GIT_AUTHOR_DATE": stamp, "GIT_COMMITTER_DATE": stamp}

    def _commit(self, message: str, files: dict[str, str]) -> str:
        for rel, body in files.items():
            path = self.repo / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(body, encoding="utf-8")
        _git(self.repo, "add", "-A")
        _git(self.repo, "commit", "-q", "-m", message, env_extra=self._next_date())
        return _git(self.repo, "rev-parse", "HEAD")

    def _stamp_ci_attestation(
        self,
        *,
        gates: tuple[tuple[str, str], ...] = (("rust/all/lint", "rust"),),
        at: int | None = None,
        want_audit_sample: bool | None = False,
    ) -> str:
        """Amend HEAD with pure Ci-Attestation trailer(s) (zero Local-Gate: v1)."""
        tree = _git(self.repo, "rev-parse", "HEAD^{tree}")
        parents = tuple(_git(self.repo, "log", "-1", "--format=%P", "HEAD").split())
        base_msg = strip_trailers(_git(self.repo, "log", "-1", "--format=%B", "HEAD")).strip()
        trailers = [
            make(gate, tree=tree, parents=parents, lane=lane, key="k", via="run", secs=3, at=at).trailer()
            for gate, lane in gates
        ]
        for nonce in range(200):
            note = f"\n\nnonce-{nonce}" if nonce else ""
            msg = base_msg + note + "\n\n" + "\n".join(trailers)
            _git(self.repo, "commit", "-q", "--amend", "-m", msg, env_extra=self._next_date())
            sha = _git(self.repo, "rev-parse", "HEAD")
            if want_audit_sample is None or audit_sampled(sha, STANDALONE_AUDIT_RATE) == want_audit_sample:
                return sha
        self.fail(f"could not find commit SHA with audit_sampled={want_audit_sample}")

    def _run_verify(
        self,
        base: str,
        head: str,
        *,
        event: str = "pull_request",
        author_association: str | None = "OWNER",
        head_repo: str = "forge-ci/demo",
        base_repo: str = "forge-ci/demo",
        labels: tuple[str, ...] = (),
        title: str = "feat: change",
        act: str = "false",
    ) -> tuple[int, str, str, dict[str, str]]:
        payload = {
            "pull_request": {
                "title": title,
                "head": {"sha": head, "repo": {"full_name": head_repo}},
                "base": {"sha": base, "repo": {"full_name": base_repo}},
                "author_association": author_association,
                "user": {"login": "dev"},
                "labels": [{"name": name} for name in labels],
            }
        }
        event_path = self.repo / ".git" / "event.json"
        event_path.write_text(json.dumps(payload), encoding="utf-8")
        output_path = self.repo / ".git" / "github-output.txt"
        output_path.write_text("", encoding="utf-8")
        env = {
            "GITHUB_EVENT_NAME": event,
            "GITHUB_EVENT_PATH": str(event_path),
            "GITHUB_OUTPUT": str(output_path),
            "ACT": act,
        }
        out, err = io.StringIO(), io.StringIO()
        with patch.dict(os.environ, env), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(["local-gate", "verify", "--repo", str(self.repo), "--trust", "--github-output"])
        return code, out.getvalue(), err.getvalue(), _parse_github_output(output_path)


class StandaloneAttestationTest(_StandaloneRepoMixin):
    @requires_yaml_tooling
    def test_standalone_pure_ci_attestation_skips_lint_without_local_gate_toml(self) -> None:
        self.assertFalse((self.repo / "local-gate.toml").exists())
        self.assertFalse((self.repo / "ci.toml").exists())
        self._commit("feature", {"src/lib.rs": "pub fn f() -> u32 { 2 }\n"})
        head = self._stamp_ci_attestation()

        code, _out, err, outputs = self._run_verify(self.base, head)
        self.assertEqual(code, 0, err)
        self.assertEqual(outputs["attested"], "true")
        self.assertEqual(outputs["state"], "attested")
        self.assertEqual(outputs["trusted"], "true")
        self.assertEqual(outputs["trust_reason"], "trusted")
        self.assertEqual(outputs["skip_lint"], "true")

    def test_standalone_unattested_plain_git_push_exits_zero_and_runs_lint(self) -> None:
        head = self._commit("plain push", {"src/lib.rs": "pub fn f() -> u32 { 2 }\n"})

        code, _out, err, outputs = self._run_verify(self.base, head)
        self.assertEqual(code, 0, err)
        self.assertEqual(outputs["attested"], "false")
        self.assertEqual(outputs["state"], "missing")
        self.assertEqual(outputs["trusted"], "false")
        self.assertEqual(outputs["trust_reason"], "head-not-attested")
        self.assertEqual(outputs["skip_lint"], "false")

    def test_standalone_tampered_and_malformed_trailers_exit_one_and_never_skip(self) -> None:
        self._commit("feature", {"src/lib.rs": "pub fn f() -> u32 { 2 }\n"})
        tree = _git(self.repo, "rev-parse", "HEAD^{tree}")
        good = make(
            "rust/all/lint", tree=tree, parents=(self.base,), lane="rust", key="k", via="run", secs=3
        ).trailer()
        tampered = good.replace('"secs":3', '"secs":99')

        for label, bad_trailer in (
            ("bad-stamp", tampered),
            ("broken-json", "Ci-Attestation: {broken}"),
            ("non-json", "Ci-Attestation: not-even-json"),
        ):
            with self.subTest(case=label):
                _git(self.repo, "commit", "-q", "--amend", "-m", f"bad\n\n{bad_trailer}", env_extra=self._next_date())
                head = _git(self.repo, "rev-parse", "HEAD")

                code, _out, _err, outputs = self._run_verify(self.base, head)
                self.assertEqual(code, 1)
                self.assertEqual(outputs["attested"], "false")
                self.assertEqual(outputs["state"], "tampered")
                self.assertEqual(outputs["trusted"], "false")
                self.assertEqual(outputs["skip_lint"], "false")

    def test_standalone_wrong_tree_and_expired_max_age_exit_zero_and_run_lint(self) -> None:
        self._commit("feature", {"src/lib.rs": "pub fn f() -> u32 { 2 }\n"})
        # Wrong tree (e.g. amended file after stamping) -> unattested, exit 0.
        stale_tree = make(
            "rust/all/lint", tree="0" * 40, parents=(self.base,), lane="rust", key="k", via="run", secs=3
        ).trailer()
        _git(self.repo, "commit", "-q", "--amend", "-m", f"wrong tree\n\n{stale_tree}", env_extra=self._next_date())
        head = _git(self.repo, "rev-parse", "HEAD")
        code, _out, _err, outputs = self._run_verify(self.base, head)
        self.assertEqual(code, 0)
        self.assertEqual(outputs["attested"], "false")
        self.assertEqual(outputs["trusted"], "false")
        self.assertEqual(outputs["skip_lint"], "false")

        # Expired beyond ci-attestations.yml lane max-age-hours (12h) -> unattested, exit 0.
        now = 1800000000
        head_expired = self._stamp_ci_attestation(at=now - (12 * 3600 + 1))
        with patch("ci_lint.attestations.time.time", return_value=now):
            code, _out, _err, outputs = self._run_verify(self.base, head_expired)
        self.assertEqual(code, 0)
        self.assertEqual(outputs["attested"], "false")
        self.assertEqual(outputs["trusted"], "false")
        self.assertEqual(outputs["skip_lint"], "false")

        # Fresh within 12h -> attested and skipped!
        head_fresh = self._stamp_ci_attestation(at=now - (12 * 3600 - 1))
        with patch("ci_lint.attestations.time.time", return_value=now):
            code, _out, _err, outputs = self._run_verify(self.base, head_fresh)
        self.assertEqual(code, 0)
        self.assertEqual(outputs["attested"], "true")
        self.assertEqual(outputs["trusted"], "true")
        self.assertEqual(outputs["skip_lint"], "true")

    def test_standalone_fork_author_labels_push_and_act_fail_closed(self) -> None:
        self._commit("feature", {"src/lib.rs": "pub fn f() -> u32 { 2 }\n"})
        head = self._stamp_ci_attestation()

        cases = (
            ("fork", {"head_repo": "external/demo"}, "fork"),
            ("untrusted-author", {"author_association": "CONTRIBUTOR"}, "author-not-trusted"),
            ("missing-author", {"author_association": None}, "author-not-trusted"),
            ("ci-full-label", {"labels": ("ci-full",)}, "full-label"),
            ("full-ci-label", {"labels": ("full-ci",)}, "full-label"),
            ("full-ci-title", {"title": "[full-ci] force remote"}, "full-label"),
            ("push-event", {"event": "push"}, "not-pull-request"),
            ("local-replay", {"act": "true"}, "local-replay"),
        )
        for name, kwargs, expected_reason in cases:
            with self.subTest(case=name):
                code, _out, err, outputs = self._run_verify(self.base, head, **kwargs)  # type: ignore[arg-type]
                self.assertEqual(code, 0, err)
                self.assertEqual(outputs["trusted"], "false")
                self.assertEqual(outputs["trust_reason"], expected_reason)
                self.assertEqual(outputs["skip_lint"], "false")

    def test_standalone_surface_changes_force_remote_run(self) -> None:
        surface_edits = (
            ("ci-attestations.yml", STANDALONE_DEFINITION + "# edit\n"),
            (".github/workflows/ci.yml", STANDALONE_WORKFLOW + "# edit\n"),
            (".github/workflows/new.yml", "name: New\non: pull_request\njobs: {}\n"),
            ("Cargo.toml", '[package]\nname = "demo"\nversion = "0.2.0"\n'),
            ("ci.toml", "schema = 3\n"),
            ("local-gate.toml", '[gate]\nrun = ["echo", "hi"]\n'),
        )
        for rel, body in surface_edits:
            with self.subTest(path=rel):
                _git(self.repo, "checkout", "-q", "-B", "pr", self.base)
                self._commit(f"edit {rel}", {rel: body})
                head = self._stamp_ci_attestation()
                code, _out, err, outputs = self._run_verify(self.base, head)
                self.assertEqual(code, 0, err)
                self.assertEqual(outputs["attested"], "true")
                self.assertEqual(outputs["trusted"], "false")
                self.assertEqual(outputs["trust_reason"], "surface-changed")
                self.assertEqual(outputs["skip_lint"], "false")

    def _owner_base(self, owners: str = '["Dev"]') -> str:
        _git(self.repo, "checkout", "-q", "main")
        return self._commit("name owners", {"ci.toml": f"schema = 3\n[lint]\ntrusted-owners = {owners}\n"})

    def _workflow_edit(self, base: str, rel: str = ".github/workflows/ci.yml", *, audit: bool = False) -> str:
        _git(self.repo, "checkout", "-q", "-B", "pr", base)
        body = (self.repo / rel).read_text(encoding="utf-8") if (self.repo / rel).exists() else ""
        gate = '[gate]\nrun = ["echo", "hi"]\n' if rel == "local-gate.toml" else "# edit\n"
        self._commit(f"edit {rel}", {rel: body + gate})
        return self._stamp_ci_attestation(want_audit_sample=audit)

    @requires_yaml_tooling
    def test_trusted_owner_keeps_the_skip_on_a_workflow_edit(self) -> None:
        base = self._owner_base()
        head = self._workflow_edit(base)
        code, out, err, outputs = self._run_verify(base, head)
        self.assertEqual(code, 0, err)
        self.assertEqual(outputs["trust_reason"], "trusted")
        self.assertEqual(outputs["skip_lint"], "true")
        self.assertIn("trusted owner dev", out)
        payload: dict[str, object] = {"pull_request": {
            "head": {"sha": head, "repo": {"full_name": "o/r"}}, "base": {"sha": base, "repo": {"full_name": "o/r"}},
            "author_association": "OWNER", "user": {"login": "dev"}, "labels": []}}
        needs = {"verify": {"result": "success", "outputs": {"skip_lint": "true"}}, "lint": {"result": "skipped"}}
        jobs = verified_jobs(self.repo, "ci.yml", payload, event="pull_request", needs=needs)  # type: ignore[arg-type]
        self.assertEqual([job.job for job in jobs], ["lint"])

    @requires_yaml_tooling
    def test_trusted_owner_does_not_widen_anything_else(self) -> None:
        base = self._owner_base()
        head = self._workflow_edit(base)
        for name, kwargs, reason in (
            ("fork", {"head_repo": "external/demo"}, "fork"),
            ("no-write-access", {"author_association": "CONTRIBUTOR"}, "author-not-trusted"),
            ("ci-full", {"labels": ("ci-full",)}, "full-label"),
        ):
            with self.subTest(case=name):
                *_rest, outputs = self._run_verify(base, head, **kwargs)  # type: ignore[arg-type]
                self.assertEqual((outputs["trust_reason"], outputs["skip_lint"]), (reason, "false"))
        workflow = ".github/workflows/ci.yml"
        for name, rel, audit, reason in (
            ("audit-sample", workflow, True, "audit-sample"),
            ("definition-edit", "ci-attestations.yml", False, "surface-changed"),
            ("local-gate-edit", "local-gate.toml", False, "surface-changed"),
        ):
            with self.subTest(case=name):
                *_rest, outputs = self._run_verify(base, self._workflow_edit(base, rel, audit=audit))
                self.assertEqual((outputs["trust_reason"], outputs["skip_lint"]), (reason, "false"))
        for owners in ('["someone-else"]', "[]", '"Dev"', "[1]"):
            with self.subTest(owners=owners):
                other = self._owner_base(owners)
                *_rest, outputs = self._run_verify(other, self._workflow_edit(other))
                self.assertEqual((outputs["trust_reason"], outputs["skip_lint"]), ("surface-changed", "false"))

    def test_owner_named_only_by_the_head_is_not_trusted(self) -> None:
        self._commit("self-enrol", {"ci.toml": 'schema = 3\n[lint]\ntrusted-owners = ["dev"]\n'})
        *_rest, outputs = self._run_verify(self.base, self._stamp_ci_attestation())
        self.assertEqual((outputs["trust_reason"], outputs["skip_lint"]), ("surface-changed", "false"))

    def test_standalone_audit_sample_forces_remote_run(self) -> None:
        self._commit("feature", {"src/lib.rs": "pub fn f() -> u32 { 2 }\n"})
        head = self._stamp_ci_attestation(want_audit_sample=True)
        self.assertTrue(audit_sampled(head, STANDALONE_AUDIT_RATE))

        code, _out, err, outputs = self._run_verify(self.base, head)
        self.assertEqual(code, 0, err)
        self.assertEqual(outputs["attested"], "true")
        self.assertEqual(outputs["trusted"], "false")
        self.assertEqual(outputs["trust_reason"], "audit-sample")
        self.assertEqual(outputs["skip_lint"], "false")

    @requires_yaml_tooling
    def test_standalone_partial_multi_job_skips_only_fully_attested_job(self) -> None:
        multi_def = (
            "version: 1\n"
            "lanes:\n"
            "  rust:\n"
            "    run: soldr\n"
            "    stage: lint\n"
            "  docs:\n"
            "    run: [./doc-lint]\n"
            "    stage: lint\n"
            "gates:\n"
            "  rust/all/lint: {lane: rust}\n"
            "  general/all/lint: {lane: docs}\n"
            "jobs:\n"
            "  ci.yml:lint: [rust/all/lint]\n"
            "  ci.yml:docs_lint: [general/all/lint]\n"
        )
        base = self._commit("multi job base", {"ci-attestations.yml": multi_def})
        self._commit("feature", {"src/lib.rs": "pub fn f() -> u32 { 3 }\n"})
        head = self._stamp_ci_attestation(gates=(("rust/all/lint", "rust"),))

        code, _out, err, outputs = self._run_verify(base, head)
        self.assertEqual(code, 0, err)
        self.assertEqual(outputs["trusted"], "true")
        self.assertEqual(outputs["skip_lint"], "true")
        self.assertEqual(outputs["skip_docs_lint"], "false")

    @requires_yaml_tooling
    def test_standalone_verified_jobs_reaches_aggregator_and_fails_closed(self) -> None:
        self._commit("feature", {"src/lib.rs": "pub fn f() -> u32 { 2 }\n"})
        head = self._stamp_ci_attestation()
        payload = {
            "pull_request": {
                "head": {"sha": head, "repo": {"full_name": "forge-ci/demo"}},
                "base": {"sha": self.base, "repo": {"full_name": "forge-ci/demo"}},
                "author_association": "OWNER",
                "labels": [],
            }
        }
        needs = {
            "verify": {"result": "success", "outputs": {"skip_lint": "true"}},
            "lint": {"result": "skipped"},
        }
        jobs = verified_jobs(self.repo, "ci.yml", payload, event="pull_request", needs=needs)
        self.assertTrue(compute_gate({"required_jobs": ["lint"]}, needs, attested_jobs=jobs).ok)
        # Non-PR event or missing verifier output fails closed.
        self.assertEqual(verified_jobs(self.repo, "ci.yml", payload, event="push", needs=needs), ())
        bad_needs = {"verify": {"result": "success", "outputs": {"skip_lint": "false"}}, "lint": {"result": "skipped"}}
        self.assertEqual(verified_jobs(self.repo, "ci.yml", payload, event="pull_request", needs=bad_needs), ())

    def test_initial_enrollment_adding_ci_attestations_is_not_opted_in(self) -> None:
        _git(self.repo, "rm", "-q", "ci-attestations.yml")
        base = self._commit("before standalone enrollment", {})
        head = self._commit("add ci-attestations.yml", {"ci-attestations.yml": STANDALONE_DEFINITION})

        code, _out, err, outputs = self._run_verify(base, head)
        self.assertEqual(code, 0, err)
        self.assertEqual(outputs["attested"], "false")
        self.assertEqual(outputs["trusted"], "false")
        self.assertEqual(outputs["trust_reason"], "not-opted-in")


class HybridLocalGatePureCiAttestationTest(_StandaloneRepoMixin):
    def _gate_toml(self, trust_block: str) -> str:
        py = sys.executable
        return (
            "[gate]\n"
            f'run = ["{py}", "gate.py"]\n'
            'mirrors = ["ci.yml:lint"]\n'
            'verify = "ci.yml:verify"\n'
            "[gate.lanes.rust]\n"
            f'run = ["{py}", "gate.py", "--lane", "rust"]\n'
            'tools = ["git"]\n'
            "[gate.lanes.extra]\n"
            f'run = ["{py}", "gate.py", "--lane", "extra"]\n'
            'tools = ["git"]\n'
            + trust_block
        )

    @requires_yaml_tooling
    def test_local_gate_trust_accepts_pure_ci_attestation_without_local_gate_trailer(self) -> None:
        trust = (
            "[gate.trust]\n"
            'mode = "enforce"\n'
            'skip = ["ci.yml:lint"]\n'
            "audit-rate = 0\n"
        )
        base = self._commit("hybrid base", {"local-gate.toml": self._gate_toml(trust), "gate.py": "print('ok')\n"})
        self._commit("feature", {"src/lib.rs": "pub fn f() -> u32 { 4 }\n"})
        head = self._stamp_ci_attestation(want_audit_sample=None)

        # Confirm zero Local-Gate: v1 trailer on HEAD.
        self.assertNotIn("Local-Gate:", _git(self.repo, "log", "-1", "--format=%B", head))

        code, _out, err, outputs = self._run_verify(base, head)
        self.assertEqual(code, 0, err)
        self.assertEqual(outputs["attested"], "true")
        self.assertEqual(outputs["state"], "attested")
        self.assertEqual(outputs["trusted"], "true")
        self.assertEqual(outputs["trust_reason"], "trusted")
        self.assertEqual(outputs["skip_lint"], "true")

    def test_local_gate_trust_mode_never_stays_not_opted_in_even_with_ci_attestations(self) -> None:
        trust = '[gate.trust]\nmode = "never"\n'
        base = self._commit("opt-out base", {"local-gate.toml": self._gate_toml(trust), "gate.py": "print('ok')\n"})
        self._commit("feature", {"src/lib.rs": "pub fn f() -> u32 { 5 }\n"})
        head = self._stamp_ci_attestation(want_audit_sample=None)

        inp = TrustInput("pull_request", head, base, "OWNER", "forge-ci/demo", "forge-ci/demo", ())
        decision = decide(self.repo, inp)
        self.assertFalse(decision.trusted)
        self.assertEqual(decision.reason, "not-opted-in")

    def test_local_gate_only_trailer_missing_base_lane_still_fails_with_lanes_missing(self) -> None:
        trust = (
            "[gate.trust]\n"
            'mode = "enforce"\n'
            'skip = ["ci.yml:lint"]\n'
            "audit-rate = 0\n"
        )
        base = self._commit("hybrid base", {"local-gate.toml": self._gate_toml(trust), "gate.py": "print('ok')\n"})
        self._commit("feature", {"src/lib.rs": "pub fn f() -> u32 { 6 }\n"})
        tree = _git(self.repo, "rev-parse", "HEAD^{tree}")
        _git(
            self.repo,
            "commit",
            "-q",
            "--amend",
            "-m",
            f"feature\n\nLocal-Gate: v1 tree={tree} secs=1 lanes=rust:run",
            env_extra=self._next_date(),
        )
        head = _git(self.repo, "rev-parse", "HEAD")

        inp = TrustInput("pull_request", head, base, "OWNER", "forge-ci/demo", "forge-ci/demo", ())
        decision = decide(self.repo, inp)
        self.assertFalse(decision.trusted)
        self.assertEqual(decision.reason, "lanes-missing")

    @requires_yaml_tooling
    def test_local_gate_without_trust_table_falls_back_to_standalone_ci_attestations(self) -> None:
        base = self._commit("no trust table", {"local-gate.toml": self._gate_toml(""), "gate.py": "print('ok')\n"})
        self._commit("feature", {"src/lib.rs": "pub fn f() -> u32 { 7 }\n"})
        head = self._stamp_ci_attestation()

        inp = TrustInput("pull_request", head, base, "OWNER", "forge-ci/demo", "forge-ci/demo", ())
        decision = decide(self.repo, inp)
        self.assertTrue(decision.trusted, decision.detail)
        decisions = job_decisions(self.repo, inp, decision.trusted)
        self.assertEqual([(d.job, d.skip) for d in decisions], [("ci.yml:lint", True)])

    def test_pr_head_deleting_local_gate_toml_still_obeys_base_policy(self) -> None:
        trust = (
            "[gate.trust]\n"
            'mode = "enforce"\n'
            'skip = ["ci.yml:lint"]\n'
            "audit-rate = 0\n"
        )
        base = self._commit("base with local-gate", {"local-gate.toml": self._gate_toml(trust), "gate.py": "print('ok')\n"})
        _git(self.repo, "rm", "-q", "local-gate.toml")
        self._commit("delete local-gate.toml", {})
        head = self._stamp_ci_attestation(want_audit_sample=None)

        # Editing/deleting local-gate.toml is a trust surface on base -> surface-changed, skip_lint=false.
        code, _out, err, outputs = self._run_verify(base, head)
        self.assertEqual(code, 0, err)
        self.assertEqual(outputs["trusted"], "false")
        self.assertEqual(outputs["trust_reason"], "surface-changed")
        self.assertEqual(outputs["skip_lint"], "false")


del _StandaloneRepoMixin


if __name__ == "__main__":
    unittest.main()
