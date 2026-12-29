"""Evolved Attestation v3 tests — ci_lint/proof_v3.py + dual verifier integration (forge-ci/soldr#5579).

Offline RED -> GREEN tests covering:
1. Compact command-surface `Ci-Proof:` v3 trailer schema, size (<512 B), discriminated
   `AuthKind` (`stamp` | `ed25519` | `oidc`), and zero collision with legacy `Ci-Attestation:`.
2. 100% dual v1/v2 + v3 backward compatibility and fail-closed tamper/malformed rejection.
3. Bounded Git-DAG compositional walking across stacked commits, domain invalidation
   (`build.rs`, `Cargo.toml`, `GATE-022` `include_str!`), evil-merge rejection, and depth bounds.
4. Protected-branch squash-merged base anchors (`OIDC_SIGNED_LINT` / `GREEN_MAIN_CI`, #5557).
5. External-contributor 2-stage PR OIDC receipt verification (`pr-attest` + base `workflow_run`
   deriving `head_tree` strictly from GitHub API, rejecting forged fork stamps and tampered JSON).
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import time
import unittest
from collections.abc import Sequence
from dataclasses import replace
from pathlib import Path
from unittest import mock

from ci_lint.attestations import (
    decide_jobs,
    load_definition,
    make,
    parse_definition,
    parse_trailers,
    unreadable_records,
    verify_commit,
)
from ci_lint.cargo_messages import JsonValue
from ci_lint.gate_trust import TrustInput, audit_sampled, decide
from ci_lint.hosted_attestations import job_decisions, verified_jobs, verified_merge_group_jobs
from ci_lint.local_gate import tampered_attestation_problems
from ci_lint.merge_queue_trust import MergeGroupEvent, decide_merge_group
from ci_lint.proc import run_captured
from ci_lint.proof_v3 import (
    AnchorKind,
    AuthKind,
    BaseAnchor,
    DomainClassifier,
    DomainDef,
    DomainDigest,
    EvidenceSource,
    OidcBundleCheck,
    ProofAuth,
    ProofState,
    _embedded_rust_paths_at,
    _ls_tree,
    _parse_cat_file_batch,
    _promisor_remote,
    _run_captured_bytes,
    clear_proof_v3_caches,
    compute_domain_digest,
    compute_policy_digests,
    domain_changed,
    make_proof,
    parse_proof_trailers,
    resolve_proofs,
    verify_base_anchor_from_api,
    verify_external_pr_receipt_from_api,
    verify_proof_on_commit,
)
from ci_lint.tests.helpers import requires_yaml_tooling

API = "https://api.github.com/repos/forge-ci/demo"
WORKER_KEY = "0123456789abcdef" * 4
BUNDLE_SHA = "ab" * 32
B64_SIG = "A" * 86

DUAL_DEFINITION = f"""\
version: 1
remote:
  repository: forge-ci/demo
  worker-keys: [{WORKER_KEY}]
lanes:
  rust:
    run: soldr
    stage: lint
    max-age-hours: 24
gates:
  rust/all/lint: {{lane: rust}}
jobs:
  ci.yml:lint: [rust/all/lint]
domains:
  rust:
    include-mandatory: rust-workspace
  python:
    include-mandatory: python-static
  guards:
    include-mandatory: repo-all
surfaces:
  soldr-lint:
    cmd: [soldr, lint]
    stage: lint
    proves-domains: [rust, python, guards]
    proves-jobs: [ci.yml:lint]
  py-static:
    cmd: [soldr, lint, --only, python]
    stage: lint
    proves-domains: [python]
  guards:
    cmd: [soldr, lint, --only, guards]
    stage: lint
    proves-domains: [guards]
"""

V2_ONLY_DEFINITION = """\
version: 2
domains:
  rust:
    include-mandatory: rust-workspace
  python:
    include-mandatory: python-static
  guards:
    include-mandatory: repo-all
surfaces:
  soldr-lint:
    cmd: [soldr, lint]
    stage: lint
    proves-domains: [rust, python, guards]
    proves-jobs: [ci.yml:lint]
  py-static:
    cmd: [soldr, lint, --only, python]
    stage: lint
    proves-domains: [python]
  guards:
    cmd: [soldr, lint, --only, guards]
    stage: lint
    proves-domains: [guards]
  soldr-test:
    cmd: [soldr, test]
    stage: test
    proves-domains: [rust]
"""

WORKFLOW = """\
name: CI
on:
  push:
    branches: [main]
  pull_request:
  merge_group:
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
    if: ${{ !cancelled() && needs.verify.outputs.skip_lint != 'true' }}
    runs-on: ubuntu-24.04
    steps:
      - run: soldr lint
"""


def _git(repo: Path, *args: str, env_extra: dict[str, str] | None = None) -> str:
    env = {**os.environ, **env_extra} if env_extra else None
    proc = run_captured(["git", "-C", str(repo), *args], env=env)
    if not proc.ok:
        raise subprocess.CalledProcessError(proc.returncode, ["git", *args], proc.stdout, proc.stderr)
    return proc.stdout.strip()


class _ReplayFetch:
    def __init__(self, responses: dict[str, tuple[int, JsonValue]]) -> None:
        self.responses = responses
        self.urls: list[str] = []

    def __call__(self, url: str, token: str) -> tuple[int, JsonValue]:
        self.urls.append(url)
        return self.responses.get(url, (404, {"message": "Not Found"}))


class _ProofRepoCase(unittest.TestCase):
    def setUp(self) -> None:
        if shutil.which("git") is None:
            self.skipTest("git not on PATH")
        self.repo = Path(tempfile.mkdtemp(prefix="proof-v3-"))
        self.addCleanup(shutil.rmtree, self.repo, ignore_errors=True)
        _git(self.repo, "init", "-q", "-b", "main")
        _git(self.repo, "config", "user.email", "dev@example.test")
        _git(self.repo, "config", "user.name", "Dev")
        self._counter = 0
        self.now = int(time.time())
        self.base = self._commit(
            "base",
            {
                "ci-attestations.yml": DUAL_DEFINITION,
                ".github/workflows/ci.yml": WORKFLOW,
                "Cargo.toml": '[workspace]\nmembers = ["crates/app"]\n',
                "build.rs": "fn main() {}\n",
                "crates/app/Cargo.toml": '[package]\nname = "app"\nversion = "0.1.0"\n',
                "crates/app/src/lib.rs": (
                    'pub const ENV_PY: &str = include_str!("../../../src/soldr/_env.py");\n'
                    "pub fn answer() -> u32 { 42 }\n"
                ),
                "src/soldr/_env.py": "ENV_VERSION = 1\n",
                "src/soldr/cli.py": "def main() -> int:\n    return 0\n",
                "docs/guide.md": "# Guide\n",
            },
        )

    def _next_env(self) -> dict[str, str]:
        self._counter += 1
        stamp = f"2026-12-27T00:00:{self._counter:02d}Z"
        return {"GIT_AUTHOR_DATE": stamp, "GIT_COMMITTER_DATE": stamp}

    def _commit(self, message: str, files: dict[str, str]) -> str:
        for rel, body in files.items():
            path = self.repo / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(body, encoding="utf-8")
        _git(self.repo, "add", "-A")
        _git(self.repo, "commit", "-q", "-m", message, env_extra=self._next_env())
        return _git(self.repo, "rev-parse", "HEAD")

    def _policy(self, rev: str | None = None):
        loaded = load_definition(self.repo, rev=rev or self.base)
        assert loaded is not None and loaded.definition is not None
        assert loaded.definition.proof_policy is not None
        return loaded.definition, loaded.definition.proof_policy

    def _make_v3_trailer(
        self,
        sha: str,
        surface: str,
        *,
        scope: str = "forge-ci/demo",
        at: int | None = None,
        auth: ProofAuth | None = None,
        override_domains: tuple[DomainDigest, ...] | None = None,
    ) -> str:
        _defn, policy = self._policy()
        surf = policy.surface(surface)
        assert surf is not None
        tree = _git(self.repo, "rev-parse", f"{sha}^{{tree}}")
        parents = tuple(_git(self.repo, "log", "-1", "--format=%P", sha).split())
        all_digests = {d.domain: d for d in compute_policy_digests(self.repo, sha, policy)}
        doms = (
            override_domains
            if override_domains is not None
            else tuple(all_digests[name] for name in surf.proves_domains)
        )
        proof = make_proof(
            surface,
            cmd=surf.canonical_cmd,
            domains=doms,
            tree=tree,
            parents=parents,
            scope=scope,
            secs=12,
            host="linux-x86_64",
            at=self.now if at is None else at,
            auth=auth,
        )
        return proof.trailer()

    def _amend_trailers(self, title: str, trailers: tuple[str, ...], *, avoid_audit: bool = True) -> str:
        msg = title + "\n\n" + "\n".join(trailers)
        _git(self.repo, "commit", "-q", "--amend", "-m", msg, env_extra=self._next_env())
        sha = _git(self.repo, "rev-parse", "HEAD")
        if avoid_audit:
            tries = 0
            while audit_sampled(sha, 20) and tries < 100:
                tries += 1
                _git(self.repo, "commit", "-q", "--amend", "-m", msg, env_extra=self._next_env())
                sha = _git(self.repo, "rev-parse", "HEAD")
        return sha

    def _stamp_v3(self, title: str, surfaces: tuple[str, ...] = ("soldr-lint",), *, avoid_audit: bool = True) -> str:
        sha = _git(self.repo, "rev-parse", "HEAD")
        trailers = tuple(self._make_v3_trailer(sha, surf) for surf in surfaces)
        return self._amend_trailers(title, trailers, avoid_audit=avoid_audit)

    def _stamp_legacy(self, title: str) -> str:
        sha = _git(self.repo, "rev-parse", "HEAD")
        tree = _git(self.repo, "rev-parse", f"{sha}^{{tree}}")
        parents = tuple(_git(self.repo, "log", "-1", "--format=%P", sha).split())
        rec = make("rust/all/lint", tree=tree, parents=parents, lane="rust", key="k", via="run", secs=14, at=self.now)
        return self._amend_trailers(title, (rec.trailer(),))


class TestProofV3Schema(_ProofRepoCase):
    def test_compact_trailer_size_and_canonical_roundtrip(self) -> None:
        head = self._commit("feat", {"crates/app/src/lib.rs": "pub fn answer() -> u32 { 43 }\n"})
        trailer = self._make_v3_trailer(head, "soldr-lint")
        self.assertTrue(trailer.startswith("Ci-Proof: {"))
        self.assertEqual(len(trailer.splitlines()), 1)
        self.assertLessEqual(len(trailer.encode("utf-8")), 512, f"trailer too large: {len(trailer)} B")
        parsed = parse_proof_trailers(f"subject\n\n{trailer}\n")
        self.assertEqual(len(parsed), 1)
        self.assertIsNone(parsed[0].error)
        assert parsed[0].proof is not None
        self.assertEqual(parsed[0].proof.v, 3)
        self.assertEqual(parsed[0].proof.auth.kind, AuthKind.STAMP)
        self.assertEqual(parsed[0].proof.trailer(), trailer)
        # Zero collision with legacy Ci-Attestation parser:
        self.assertEqual(parse_trailers(f"subject\n\n{trailer}\n"), [])
        self.assertEqual(unreadable_records(f"subject\n\n{trailer}\n"), ())

    def test_discriminated_auth_variants_parse_strictly(self) -> None:
        head = self._commit("auth variants", {"docs/guide.md": "# Guide v2\n"})
        ed_trailer = self._make_v3_trailer(
            head, "guards", auth=ProofAuth(kind=AuthKind.ED25519, kid=WORKER_KEY[:16], val=B64_SIG)
        )
        oidc_trailer = self._make_v3_trailer(head, "guards", auth=ProofAuth(kind=AuthKind.OIDC, bundle=BUNDLE_SHA))
        parsed = parse_proof_trailers(f"msg\n\n{ed_trailer}\n{oidc_trailer}\n")
        self.assertEqual(len(parsed), 2)
        assert parsed[0].proof is not None and parsed[1].proof is not None
        self.assertEqual(parsed[0].proof.auth.kind, AuthKind.ED25519)
        self.assertEqual(parsed[0].proof.auth.kid, WORKER_KEY[:16])
        self.assertEqual(parsed[1].proof.auth.kind, AuthKind.OIDC)
        self.assertEqual(parsed[1].proof.auth.bundle, BUNDLE_SHA)

    def test_malformed_trailers_fail_closed(self) -> None:
        bad_lines = (
            'Ci-Proof: {"v":3,"surface":"soldr-lint"',
            "Ci-Proof: not-json",
            'Ci-Proof: {"v":2,"surface":"soldr-lint"}',
            'Ci-Proof: {"at":1,"auth":{"kind":"magic","val":"00"},"cmd":"soldr lint","domains":{"rust":"'
            + "a" * 32
            + '"},"host":"linux-x86_64","parents":[],"scope":"o/r","secs":1,"surface":"soldr-lint","tree":"'
            + "b" * 40
            + '","v":3}',
            'Ci-Proof: {"at":1,"auth":{"kind":"stamp","val":"short"},"cmd":"soldr lint","domains":{"rust":"'
            + "a" * 32
            + '"},"host":"linux-x86_64","parents":[],"scope":"o/r","secs":1,"surface":"soldr-lint","tree":"'
            + "b" * 40
            + '","v":3}',
        )
        for line in bad_lines:
            with self.subTest(line=line):
                errs = unreadable_records(f"subject\n\n{line}\n")
                self.assertTrue(errs, f"expected malformed error for {line}")

    def test_v2_only_definition_parses_cleanly_and_invalid_policy_fails(self) -> None:
        loaded = parse_definition(V2_ONLY_DEFINITION)
        self.assertEqual(loaded.findings, [])
        assert loaded.definition is not None and loaded.definition.proof_policy is not None
        self.assertEqual(loaded.definition.version, 2)
        self.assertEqual(loaded.definition.all_skip_jobs(), ("ci.yml:lint",))

        bad = parse_definition("version: 2\ndomains:\n  rust: {include-mandatory: bogus}\nsurfaces: {}\n")
        self.assertTrue(bad.findings)


class TestDualVerification(_ProofRepoCase):
    def test_legacy_v1_commit_stays_100_percent_compatible(self) -> None:
        self._commit("legacy change", {"crates/app/src/lib.rs": "pub fn answer() -> u32 { 7 }\n"})
        head = self._stamp_legacy("legacy change")
        defn, _policy = self._policy()
        verdict = verify_commit(self.repo, head, defn, base_sha=self.base, expected_scope="forge-ci/demo", now=self.now)
        self.assertEqual(verdict.malformed, ())
        self.assertEqual(verdict.valid, ("rust/all/lint",))
        inp = TrustInput("pull_request", head, self.base, "OWNER", "forge-ci/demo", "forge-ci/demo", ())
        decision = decide(self.repo, inp)
        self.assertTrue(decision.trusted, decision.detail)
        jobs = job_decisions(self.repo, inp, decision.trusted)
        self.assertEqual(len(jobs), 1)
        self.assertTrue(jobs[0].skip, jobs[0].reason)

    def test_ci_proof_v3_and_dual_emit_compat_verify_cleanly(self) -> None:
        self._commit("v3 change", {"crates/app/src/lib.rs": "pub fn answer() -> u32 { 9 }\n"})
        head = self._stamp_v3("v3 change", ("soldr-lint",))
        inp = TrustInput("pull_request", head, self.base, "OWNER", "forge-ci/demo", "forge-ci/demo", ())
        decision = decide(self.repo, inp)
        self.assertTrue(decision.trusted, decision.detail)
        self.assertIn("Ci-Proof v3", decision.detail)
        jobs = job_decisions(self.repo, inp, decision.trusted)
        self.assertTrue(jobs[0].skip, jobs[0].reason)
        self.assertIn("Ci-Proof v3", jobs[0].reason)

        # Dual-emit (--emit-compat): both Ci-Proof v3 and legacy Ci-Attestation on the same commit.
        sha = self._commit("dual emit", {"crates/app/src/lib.rs": "pub fn answer() -> u32 { 10 }\n"})
        v3_line = self._make_v3_trailer(sha, "soldr-lint")
        tree = _git(self.repo, "rev-parse", f"{sha}^{{tree}}")
        parents = tuple(_git(self.repo, "log", "-1", "--format=%P", sha).split())
        legacy_line = make(
            "rust/all/lint", tree=tree, parents=parents, lane="rust", key="k", via="run", secs=14, at=self.now
        ).trailer()
        dual_head = self._amend_trailers("dual emit", (v3_line, legacy_line))
        dual_inp = TrustInput("pull_request", dual_head, self.base, "OWNER", "forge-ci/demo", "forge-ci/demo", ())
        self.assertTrue(decide(self.repo, dual_inp).trusted)
        self.assertTrue(job_decisions(self.repo, dual_inp, True)[0].skip)

    def test_tampered_or_malformed_ci_proof_fails_closed(self) -> None:
        sha = self._commit("tampered", {"crates/app/src/lib.rs": "pub fn answer() -> u32 { 11 }\n"})
        raw_line = self._make_v3_trailer(sha, "soldr-lint")
        obj = json.loads(raw_line.removeprefix("Ci-Proof: "))
        obj["secs"] = 999  # tamper without recomputing stamp
        tampered_line = "Ci-Proof: " + json.dumps(obj, sort_keys=True, separators=(",", ":"))
        head = self._amend_trailers("tampered", (tampered_line,))
        self.assertTrue(tampered_attestation_problems(self.repo, head))
        inp = TrustInput("pull_request", head, self.base, "OWNER", "forge-ci/demo", "forge-ci/demo", ())
        decision = decide(self.repo, inp)
        self.assertFalse(decision.trusted)
        self.assertEqual(decision.reason, "head-not-attested")

        # Cut-off Ci-Proof beside a valid legacy Ci-Attestation still fails closed!
        sha2 = self._commit("cut-off", {"crates/app/src/lib.rs": "pub fn answer() -> u32 { 12 }\n"})
        tree = _git(self.repo, "rev-parse", f"{sha2}^{{tree}}")
        parents = tuple(_git(self.repo, "log", "-1", "--format=%P", sha2).split())
        legacy_line = make(
            "rust/all/lint", tree=tree, parents=parents, lane="rust", key="k", via="run", secs=14, at=self.now
        ).trailer()
        broken_head = self._amend_trailers("cut-off", ('Ci-Proof: {"v":3,"surface":"soldr-lint"', legacy_line))
        defn, _policy = self._policy()
        verdict = verify_commit(self.repo, broken_head, defn, base_sha=self.base, now=self.now)
        self.assertTrue(verdict.malformed)
        self.assertEqual(verdict.valid, ())
        self.assertFalse(decide_jobs(defn, ("ci.yml:lint",), head_trusted=True, commit=verdict)[0].skip)

    def test_ed25519_and_gate_019_test_surface_stamp_rejected(self) -> None:
        self.base = self._commit("v2 policy", {"ci-attestations.yml": V2_ONLY_DEFINITION})
        sha = self._commit("test surf", {"crates/app/src/lib.rs": "pub fn answer() -> u32 { 13 }\n"})
        _defn, policy = self._policy(self.base)
        # RED: local stamp on stage: test surface MUST be rejected (GATE-019)
        bad_stamp_line = self._make_v3_trailer(sha, "soldr-test")
        head = self._amend_trailers("test surf", (bad_stamp_line,))
        res = verify_proof_on_commit(self.repo, head, policy, allow_stamp=True, now=self.now)
        self.assertEqual(res.valid_domains, ())
        self.assertEqual(res.statuses[0].state, ProofState.UNTRUSTED_AUTH)

        # GREEN: OIDC verifier callback accepts runner-signed receipt for stage: test
        oidc_line = self._make_v3_trailer(sha, "soldr-test", auth=ProofAuth(kind=AuthKind.OIDC, bundle=BUNDLE_SHA))
        head_oidc = self._amend_trailers("test surf oidc", (oidc_line,))
        res_oidc = verify_proof_on_commit(
            self.repo,
            head_oidc,
            policy,
            allow_stamp=False,
            now=self.now,
            oidc_verifier=lambda b, _s, _t, _sf, _d: OidcBundleCheck(b == BUNDLE_SHA, self.now, "ok"),
        )
        self.assertEqual(res_oidc.valid_domains, ("rust",))


class TestGitDagComposition(_ProofRepoCase):
    def test_stacked_commits_inherit_rust_when_only_python_and_docs_change(self) -> None:
        # C1 touches Rust + Python and proves soldr-lint (rust, python, guards)
        self._commit(
            "c1 rust+py",
            {
                "crates/app/src/lib.rs": (
                    'pub const ENV_PY: &str = include_str!("../../../src/soldr/_env.py");\n'
                    "pub fn answer() -> u32 { 100 }\n"
                ),
                "src/soldr/cli.py": "def main() -> int:\n    return 1\n",
            },
        )
        c1 = self._stamp_v3("c1 rust+py", ("soldr-lint",))

        # C2 touches ONLY non-embedded cli.py + docs/guide.md, and attests only py-static + guards (~5s!)
        self._commit(
            "c2 py+docs",
            {
                "src/soldr/cli.py": "def main() -> int:\n    return 2\n",
                "docs/guide.md": "# Guide updated\n",
            },
        )
        c2 = self._stamp_v3("c2 py+docs", ("py-static", "guards"))

        _defn, policy = self._policy()
        dag = resolve_proofs(self.repo, self.base, c2, policy, expected_scope="forge-ci/demo", now=self.now)
        self.assertIsNone(dag.rejected_reason)
        self.assertEqual(dag.satisfied_jobs, ("ci.yml:lint",))
        by_dom = {item.domain: item for item in dag.domains}
        self.assertEqual(by_dom["rust"].anchor_sha, c1)
        self.assertEqual(by_dom["rust"].source, EvidenceSource.CI_PROOF_V3)
        self.assertEqual(by_dom["python"].anchor_sha, c2)
        self.assertEqual(by_dom["guards"].anchor_sha, c2)

        # Full GATE-008 + GATE-010 integration
        inp = TrustInput("pull_request", c2, self.base, "OWNER", "forge-ci/demo", "forge-ci/demo", ())
        decision = decide(self.repo, inp)
        self.assertTrue(decision.trusted, decision.detail)
        self.assertTrue(job_decisions(self.repo, inp, decision.trusted)[0].skip)

    def test_domain_invalidation_on_build_rs_cargo_toml_and_gate_022_include_str(self) -> None:
        self._commit("c1 full", {"src/soldr/cli.py": "def main() -> int:\n    return 5\n"})
        c1 = self._stamp_v3("c1 full", ("soldr-lint",))
        _defn, policy = self._policy()

        cases = (
            ("build-rs", {"build.rs": 'fn main() { println!("cargo:rerun-if-changed=build.rs"); }\n'}),
            ("cargo-toml", {"Cargo.toml": '[workspace]\nmembers = ["crates/app"]\n# touched\n'}),
            ("gate-022-include-str", {"src/soldr/_env.py": "ENV_VERSION = 2\n"}),
        )
        for name, files in cases:
            with self.subTest(case=name):
                _git(self.repo, "checkout", "-qf", "-B", f"neg-{name}", c1)
                self._commit(f"c2 {name}", files)
                c2 = self._stamp_v3(f"c2 {name}", ("py-static", "guards"))
                dag = resolve_proofs(self.repo, self.base, c2, policy, expected_scope="forge-ci/demo", now=self.now)
                self.assertFalse(dag.domain_satisfied("rust"), f"{name} must invalidate inherited rust proof")
                self.assertEqual(dag.satisfied_jobs, ())
                inp = TrustInput("pull_request", c2, self.base, "OWNER", "forge-ci/demo", "forge-ci/demo", ())
                self.assertFalse(decide(self.repo, inp).trusted)

    def test_evil_merge_is_rejected_and_clean_merge_composes(self) -> None:
        _defn, policy = self._policy()
        # Branch A: attested rust+python+guards
        self._commit("branch a", {"src/soldr/cli.py": "def main() -> int:\n    return 10\n"})
        p1 = self._stamp_v3("branch a", ("soldr-lint",))
        # Branch B: docs-only
        _git(self.repo, "checkout", "-qf", "-b", "docs-side", self.base)
        p2 = self._commit("docs side", {"docs/guide.md": "# Side doc\n"})
        _git(self.repo, "checkout", "-qf", "main")
        _git(self.repo, "reset", "--hard", p1)

        # Clean merge M_clean + guards proof on M_clean -> rust & python inherited cleanly!
        _git(self.repo, "merge", "-q", "--no-edit", p2)
        m_clean = self._stamp_v3("clean merge", ("guards",))
        dag_clean = resolve_proofs(self.repo, self.base, m_clean, policy, expected_scope="forge-ci/demo", now=self.now)
        self.assertIsNone(dag_clean.rejected_reason)
        self.assertEqual(dag_clean.satisfied_jobs, ("ci.yml:lint",))

        # Evil merge M_evil: secretly edits docs/evil.md outside diff(B..P1) U diff(B..P2)
        _git(self.repo, "reset", "--hard", p1)
        _git(self.repo, "merge", "-q", "--no-commit", "--no-ff", p2)
        (self.repo / "docs/evil.md").write_text("sneaky edit\n", encoding="utf-8")
        _git(self.repo, "add", "-A")
        _git(self.repo, "commit", "-q", "-m", "evil merge", env_extra=self._next_env())
        m_evil = self._stamp_v3("evil merge", ("guards",))
        dag_evil = resolve_proofs(self.repo, self.base, m_evil, policy, expected_scope="forge-ci/demo", now=self.now)
        self.assertEqual(dag_evil.rejected_reason, "evil-merge")
        self.assertEqual(dag_evil.satisfied_jobs, ())
        inp = TrustInput("pull_request", m_evil, self.base, "OWNER", "forge-ci/demo", "forge-ci/demo", ())
        self.assertFalse(decide(self.repo, inp).trusted)

    def test_no_skipping_past_tampered_pr_commit_and_bounded_depth(self) -> None:
        _defn, policy = self._policy()
        self._commit("c1 good", {"src/soldr/cli.py": "def main() -> int:\n    return 20\n"})
        c1 = self._stamp_v3("c1 good", ("soldr-lint",))
        # C2 carries a tampered Ci-Proof stamp
        sha2 = self._commit("c2 bad", {"docs/guide.md": "# mid\n"})
        raw = self._make_v3_trailer(sha2, "guards")
        obj = json.loads(raw.removeprefix("Ci-Proof: "))
        obj["secs"] = 777
        self._amend_trailers("c2 bad", ("Ci-Proof: " + json.dumps(obj, sort_keys=True, separators=(",", ":")),))
        # C3 is clean on top of tampered C2
        self._commit("c3 clean", {"docs/guide.md": "# top\n"})
        c3 = self._stamp_v3("c3 clean", ("guards",))
        dag = resolve_proofs(self.repo, self.base, c3, policy, expected_scope="forge-ci/demo", now=self.now)
        self.assertEqual(dag.rejected_reason, "tampered")
        self.assertEqual(dag.satisfied_jobs, ())

        # Bounded depth check: depth limit stops before reaching c1
        _git(self.repo, "checkout", "-qf", "-B", "deep", c1)
        for i in range(4):
            self._commit(f"docs {i}", {"docs/guide.md": f"# step {i}\n"})
        deep_head = self._stamp_v3("docs top", ("guards",))
        dag_bounded = resolve_proofs(
            self.repo, self.base, deep_head, policy, expected_scope="forge-ci/demo", now=self.now, max_depth=2
        )
        self.assertLessEqual(dag_bounded.max_depth_reached, 2)
        self.assertFalse(dag_bounded.domain_satisfied("rust"))


class TestSquashMergedBaseAnchor(_ProofRepoCase):
    def test_squash_merged_main_base_anchor_solves_5557(self) -> None:
        # Simulate squash-merged origin/main M0 containing stale pre-squash legacy Ci-Attestation trailers
        # whose tree/parents no longer match M0 (the exact forge-ci/soldr#5557 failure mode!).
        stale_trailer = make(
            "rust/all/lint",
            tree="1" * 40,
            parents=("2" * 40,),
            lane="rust",
            key="k",
            via="run",
            secs=15,
            at=self.now,
        ).trailer()
        self._commit("squash merge (#999)", {"docs/guide.md": "# squashed\n"})
        m0 = self._amend_trailers("squash merge (#999)", (stale_trailer,))
        self.base = m0

        # PR commit C1 touches ONLY non-embedded cli.py + docs and proves py-static + guards
        self._commit("pr py+docs", {"src/soldr/cli.py": "def main() -> int:\n    return 99\n"})
        c1 = self._stamp_v3("pr py+docs", ("py-static", "guards"))

        # RED without base anchor: M0 cannot satisfy rust
        _defn, policy = self._policy(m0)
        dag_no_anchor = resolve_proofs(self.repo, m0, c1, policy, expected_scope="forge-ci/demo", now=self.now)
        self.assertFalse(dag_no_anchor.domain_satisfied("rust"))
        self.assertEqual(dag_no_anchor.satisfied_jobs, ())

        # GREEN with OIDC signed-lint base anchor on M0:
        oidc_anchor = BaseAnchor(
            sha=m0, kind=AnchorKind.OIDC_SIGNED_LINT, verified_at=self.now, detail="signed-lint bundle"
        )
        dag_anchored = resolve_proofs(
            self.repo, m0, c1, policy, expected_scope="forge-ci/demo", now=self.now, base_anchor=oidc_anchor
        )
        self.assertEqual(dag_anchored.satisfied_jobs, ("ci.yml:lint",))
        by_dom = {d.domain: d for d in dag_anchored.domains}
        self.assertEqual(by_dom["rust"].source, EvidenceSource.PROTECTED_BASE_ANCHOR)
        self.assertEqual(by_dom["rust"].anchor_sha, m0)

        # GREEN via GitHub API green push CI base anchor + merge_group integration:
        queue_tree = _git(self.repo, "rev-parse", f"{c1}^{{tree}}")
        queue_head = _git(self.repo, "commit-tree", queue_tree, "-p", m0, "-m", "Merge PR #42")
        fetch = _ReplayFetch(
            {
                f"{API}/git/commits/{queue_head}": (
                    200,
                    {"sha": queue_head, "tree": {"sha": queue_tree}, "parents": [{"sha": m0}]},
                ),
                f"{API}/compare/main...{m0}": (200, {"status": "identical"}),
                f"{API}/pulls/42": (
                    200,
                    {
                        "state": "open",
                        "author_association": "OWNER",
                        "labels": [],
                        "head": {"sha": c1, "repo": {"full_name": "forge-ci/demo"}},
                        "base": {"ref": "main", "repo": {"full_name": "forge-ci/demo"}},
                    },
                ),
                f"{API}/git/commits/{c1}": (200, {"sha": c1, "tree": {"sha": queue_tree}}),
                f"{API}/actions/runs?head_sha={m0}&per_page=100": (
                    200,
                    {
                        "workflow_runs": [
                            {
                                "id": 1001,
                                "path": ".github/workflows/ci.yml",
                                "head_sha": m0,
                                "event": "push",
                                "status": "completed",
                                "conclusion": "success",
                                "created_at": "2026-12-27T00:00:00Z",
                                "head_repository": {"full_name": "forge-ci/demo"},
                            }
                        ]
                    },
                ),
            }
        )
        api_anchor = verify_base_anchor_from_api(
            "forge-ci/demo", m0, (".github/workflows/ci.yml",), fetch=fetch, token="tok", now=self.now
        )
        self.assertIsNotNone(api_anchor)
        assert api_anchor is not None
        self.assertEqual(api_anchor.kind, AnchorKind.GREEN_MAIN_CI)

        mg_event = MergeGroupEvent(
            repo_slug="forge-ci/demo",
            head_ref=f"refs/heads/gh-readonly-queue/main/pr-42-{m0}",
            head_sha=queue_head,
            base_sha=m0,
        )
        mg_decision = decide_merge_group(self.repo, "merge_group", mg_event, fetch=fetch, token="tok")
        self.assertTrue(mg_decision.decision.trusted, mg_decision.decision.detail)

        # RED if C1 actually touched Rust on top of anchored M0: rust cannot inherit from M0!
        _git(self.repo, "checkout", "-qf", "-B", "rust-on-m0", m0)
        self._commit("pr rust", {"crates/app/src/lib.rs": "pub fn answer() -> u32 { 777 }\n"})
        c1_rust = self._stamp_v3("pr rust", ("py-static", "guards"))
        dag_rust = resolve_proofs(
            self.repo, m0, c1_rust, policy, expected_scope="forge-ci/demo", now=self.now, base_anchor=oidc_anchor
        )
        self.assertFalse(dag_rust.domain_satisfied("rust"))
        self.assertEqual(dag_rust.satisfied_jobs, ())


@requires_yaml_tooling
class TestExternalPrOidcReceipts(_ProofRepoCase):
    def _api_fixtures_for_pr_attest(
        self, sha: str, *, job_conclusion: str = "success", tree_override: str | None = None
    ) -> _ReplayFetch:
        tree = tree_override or _git(self.repo, "rev-parse", f"{sha}^{{tree}}")
        return _ReplayFetch(
            {
                f"{API}/actions/runs?head_sha={sha}&per_page=100": (
                    200,
                    {
                        "workflow_runs": [
                            {
                                "id": 5001,
                                "path": ".github/workflows/ci.yml",
                                "head_sha": sha,
                                "event": "pull_request",
                                "status": "completed",
                                "conclusion": "success",
                                "created_at": "2026-12-27T01:00:00Z",
                            }
                        ]
                    },
                ),
                f"{API}/actions/runs/5001/jobs?per_page=100": (
                    200,
                    {
                        "jobs": [
                            {
                                "name": "pr-attest",
                                "status": "completed",
                                "conclusion": job_conclusion,
                            }
                        ]
                    },
                ),
                f"{API}/git/commits/{sha}": (200, {"sha": sha, "tree": {"sha": tree}}),
            }
        )

    def test_forged_local_stamp_on_fork_pr_is_rejected(self) -> None:
        self._commit("fork change", {"crates/app/src/lib.rs": "pub fn answer() -> u32 { 55 }\n"})
        head = self._stamp_v3("fork change", ("soldr-lint",))
        inp = TrustInput("pull_request", head, self.base, "CONTRIBUTOR", "external/demo", "forge-ci/demo", ())
        decision = decide(self.repo, inp)
        self.assertFalse(decision.trusted)
        self.assertEqual(decision.reason, "fork")
        self.assertFalse(job_decisions(self.repo, inp, False)[0].skip)

    def test_external_pr_oidc_receipt_derives_tree_from_api_and_rejects_tampered_artifact(self) -> None:
        _defn, policy = self._policy()
        c1 = self._commit("fork c1", {"crates/app/src/lib.rs": "pub fn answer() -> u32 { 66 }\n"})
        fetch = self._api_fixtures_for_pr_attest(c1)

        # RED: tampered fork artifact JSON lying about head_tree is strictly rejected!
        bad_check = verify_external_pr_receipt_from_api(
            self.repo,
            "forge-ci/demo",
            c1,
            surface_name="soldr-lint",
            policy=policy,
            fetch=fetch,
            token="tok",
            bundle_sha256=BUNDLE_SHA,
            bundle_payload={"head_tree": "f" * 40, "head_sha": c1},
            now=self.now,
        )
        self.assertFalse(bad_check.ok)
        self.assertEqual(bad_check.reason, "tampered-receipt")

        # RED: failed pr-attest job is strictly rejected!
        failed_check = verify_external_pr_receipt_from_api(
            self.repo,
            "forge-ci/demo",
            c1,
            surface_name="soldr-lint",
            policy=policy,
            fetch=self._api_fixtures_for_pr_attest(c1, job_conclusion="failure"),
            token="tok",
            now=self.now,
        )
        self.assertFalse(failed_check.ok)
        self.assertEqual(failed_check.reason, "pr-attest-failed")

        # GREEN: verified pr-attest + API-derived head_tree + OIDC DSSE callback!
        good_check = verify_external_pr_receipt_from_api(
            self.repo,
            "forge-ci/demo",
            c1,
            surface_name="soldr-lint",
            policy=policy,
            fetch=fetch,
            token="tok",
            bundle_sha256=BUNDLE_SHA,
            oidc_verifier=lambda b, slug, _tree, surf, _doms: OidcBundleCheck(
                b == BUNDLE_SHA and slug == "forge-ci/demo" and surf == "soldr-lint", self.now, "verified"
            ),
            now=self.now,
        )
        self.assertTrue(good_check.ok, good_check.detail)
        assert good_check.receipt is not None
        c1_receipt = good_check.receipt

        # Fork PR C1 passes decide(), job_decisions(), and verified_jobs()!
        inp_c1 = TrustInput(
            "pull_request",
            c1,
            self.base,
            "CONTRIBUTOR",
            "external/demo",
            "forge-ci/demo",
            (),
            external_receipts=(c1_receipt,),
        )
        decision = decide(self.repo, inp_c1)
        self.assertTrue(decision.trusted, decision.detail)
        self.assertIn("external PR OIDC receipt", decision.detail)
        self.assertTrue(job_decisions(self.repo, inp_c1, decision.trusted)[0].skip)

        payload: dict[str, JsonValue] = {
            "pull_request": {
                "head": {"sha": c1, "repo": {"full_name": "external/demo"}},
                "base": {"sha": self.base, "repo": {"full_name": "forge-ci/demo"}},
                "author_association": "CONTRIBUTOR",
                "labels": [],
                "user": {"login": "ext-user"},
            }
        }
        needs: dict[str, JsonValue] = {"verify": {"result": "success", "outputs": {"skip_lint": "true"}}}
        verified = verified_jobs(
            self.repo, "ci.yml", payload, event="pull_request", needs=needs, external_receipts=(c1_receipt,)
        )
        self.assertEqual([j.job for j in verified], ["lint"])

        # Follow-up commit C2 (docs-only) on fork PR composes C1's Rust+Python receipt with C2's guards receipt
        # AND reuses cleanly in merge_group!
        c2 = self._commit("fork c2 docs", {"docs/guide.md": "# external PR tweak\n"})
        while audit_sampled(c2, 20):
            c2 = self._amend_trailers("fork c2 docs", (), avoid_audit=True)
        c2_check = verify_external_pr_receipt_from_api(
            self.repo,
            "forge-ci/demo",
            c2,
            surface_name="guards",
            policy=policy,
            fetch=self._api_fixtures_for_pr_attest(c2),
            token="tok",
            now=self.now,
        )
        self.assertTrue(c2_check.ok, c2_check.detail)
        assert c2_check.receipt is not None
        receipts = (c1_receipt, c2_check.receipt)

        inp_c2 = replace(inp_c1, head_sha=c2, external_receipts=receipts)
        self.assertTrue(decide(self.repo, inp_c2).trusted)

        # Merge queue reuse with external PR OIDC receipts:
        q_tree = _git(self.repo, "rev-parse", f"{c2}^{{tree}}")
        q_head = _git(self.repo, "commit-tree", q_tree, "-p", self.base, "-m", "Merge PR #88")
        mg_fetch = _ReplayFetch(
            {
                f"{API}/git/commits/{q_head}": (
                    200,
                    {"sha": q_head, "tree": {"sha": q_tree}, "parents": [{"sha": self.base}]},
                ),
                f"{API}/compare/main...{self.base}": (200, {"status": "identical"}),
                f"{API}/pulls/88": (
                    200,
                    {
                        "state": "open",
                        "author_association": "CONTRIBUTOR",
                        "labels": [],
                        "head": {"sha": c2, "repo": {"full_name": "external/demo"}},
                        "base": {"ref": "main", "repo": {"full_name": "forge-ci/demo"}},
                    },
                ),
                f"{API}/git/commits/{c2}": (200, {"sha": c2, "tree": {"sha": q_tree}}),
            }
        )
        mg_payload: dict[str, JsonValue] = {
            "merge_group": {
                "head_ref": f"refs/heads/gh-readonly-queue/main/pr-88-{self.base}",
                "head_sha": q_head,
                "base_sha": self.base,
            },
            "repository": {"full_name": "forge-ci/demo"},
        }
        queue_reuse = verified_merge_group_jobs(
            self.repo,
            "ci.yml",
            mg_payload,
            event="merge_group",
            needs=needs,
            fetch=mg_fetch,
            token="tok",
            external_receipts=receipts,
        )
        assert queue_reuse is not None
        self.assertEqual([j.job for j in queue_reuse.jobs], ["lint"])

    def test_external_pr_touching_workflow_surface_still_fails_closed(self) -> None:
        _defn, policy = self._policy()
        c1 = self._commit("fork touches wf", {".github/workflows/ci.yml": WORKFLOW + "# comment\n"})
        check = verify_external_pr_receipt_from_api(
            self.repo,
            "forge-ci/demo",
            c1,
            surface_name="soldr-lint",
            policy=policy,
            fetch=self._api_fixtures_for_pr_attest(c1),
            token="tok",
            now=self.now,
        )
        self.assertTrue(check.ok)
        assert check.receipt is not None
        inp = TrustInput(
            "pull_request",
            c1,
            self.base,
            "CONTRIBUTOR",
            "external/demo",
            "forge-ci/demo",
            (),
            external_receipts=(check.receipt,),
        )
        decision = decide(self.repo, inp)
        self.assertFalse(decision.trusted)
        self.assertEqual(decision.reason, "surface-changed")


def _git_subcmd(argv: Sequence[str]) -> str:
    """Extract the git subcommand from `argv`, skipping global options (`-C`, `-c`, `--no-lazy-fetch`)."""
    idx = 1
    while idx < len(argv):
        tok = argv[idx]
        if tok in ("-C", "-c"):
            idx += 2
            continue
        if tok.startswith("-"):
            idx += 1
            continue
        return tok
    return ""


def _git_config_pairs(argv: Sequence[str]) -> tuple[str, ...]:
    pairs: list[str] = []
    idx = 1
    while idx < len(argv) - 1:
        if argv[idx] == "-c":
            pairs.append(argv[idx + 1])
            idx += 2
            continue
        idx += 1
    return tuple(pairs)


class TestEmbeddedRustBatchScan(_ProofRepoCase):
    def test_embedded_scan_handles_spaces_unicode_multibyte_and_duplicate_blobs(self) -> None:
        shared_rs = '// multi-byte UTF-8 comment: café → 🚀 — naïve\npub const D: &[u8] = include_bytes!("data.bin");\n'
        sha = self._commit(
            "multi-file embedded inputs",
            {
                "crates/app/src/my dir/my file.rs": (
                    '// spaced path with UTF-8: —\npub const S: &str = include_str!("data file.txt");\n'
                ),
                "crates/app/src/my dir/data file.txt": "space-v1\n",
                "crates/app/src/café.rs": (
                    '// unicode filename & body: résumé → ✓\npub const U: &str = include_str!("naïve.json");\n'
                ),
                "crates/app/src/naïve.json": '{"ok": 1}\n',
                "crates/dup_a/lib.rs": shared_rs,
                "crates/dup_a/data.bin": "bin-a\n",
                "crates/dup_b/lib.rs": shared_rs,
                "crates/dup_b/data.bin": "bin-b\n",
            },
        )
        entries = _ls_tree(self.repo, sha)
        embedded = _embedded_rust_paths_at(self.repo, sha, entries)
        self.assertEqual(
            embedded,
            frozenset(
                {
                    "src/soldr/_env.py",
                    "crates/app/src/my dir/data file.txt",
                    "crates/app/src/naïve.json",
                    "crates/dup_a/data.bin",
                    "crates/dup_b/data.bin",
                }
            ),
        )

        rust_dom = DomainDef(name="rust", include_mandatory=DomainClassifier.RUST_WORKSPACE)
        d_before = compute_domain_digest(self.repo, sha, rust_dom)

        sha_space = self._commit("edit spaced embedded", {"crates/app/src/my dir/data file.txt": "space-v2\n"})
        self.assertNotEqual(compute_domain_digest(self.repo, sha_space, rust_dom), d_before)

        sha_unicode = self._commit("edit unicode embedded", {"crates/app/src/naïve.json": '{"ok": 2}\n'})
        self.assertNotEqual(compute_domain_digest(self.repo, sha_unicode, rust_dom), d_before)

    def test_no_match_exit_code_1_and_bounded_subprocess_count(self) -> None:
        rust_dom = DomainDef(name="rust", include_mandatory=DomainClassifier.RUST_WORKSPACE)

        # Commit with 30 plain .rs files and ZERO include_str!/include_bytes! macros (git grep exits 1).
        plain_files: dict[str, str] = {"crates/app/src/lib.rs": "pub fn answer() -> u32 { 1 }\n"}
        for idx in range(30):
            plain_files[f"crates/app/src/plain_{idx:02d}.rs"] = f"pub fn f_{idx}() -> u32 {{ {idx} }}\n"
        no_match_sha = self._commit("no include macros", plain_files)

        calls: list[tuple[str, ...]] = []

        def _spy_text(argv: Sequence[str], **kwargs: object) -> object:
            calls.append(tuple(argv))
            return run_captured(argv, **kwargs)  # type: ignore[arg-type]

        def _spy_bytes(argv: Sequence[str], *, input_bytes: bytes | None = None) -> object:
            calls.append(tuple(argv))
            return _run_captured_bytes(argv, input_bytes=input_bytes)

        with (
            mock.patch("ci_lint.proof_v3.run_captured", side_effect=_spy_text),
            mock.patch("ci_lint.proof_v3._run_captured_bytes", side_effect=_spy_bytes),
        ):
            entries = _ls_tree(self.repo, no_match_sha)
            self.assertEqual(_embedded_rust_paths_at(self.repo, no_match_sha, entries), frozenset())
        self.assertEqual([_git_subcmd(c) for c in calls], ["ls-tree", "config", "grep"])
        grep_calls = [c for c in calls if _git_subcmd(c) == "grep"]
        self.assertEqual(len(grep_calls), 1)
        grep_cfg = _git_config_pairs(grep_calls[0])
        self.assertIn("gc.auto=0", grep_cfg)
        self.assertIn("maintenance.auto=false", grep_cfg)
        self.assertIn("grep.threads=1", grep_cfg)

        # Commit adding 5 macro-bearing .rs files on top of the 31 cached plain files:
        # incremental path skips git grep entirely and reads only the 5 new blobs.
        macro_files: dict[str, str] = {}
        for idx in range(5):
            macro_files[f"crates/app/src/emb_{idx}.rs"] = f'pub const F_{idx}: &str = include_str!("emb_{idx}.txt");\n'
            macro_files[f"crates/app/src/emb_{idx}.txt"] = f"payload-{idx}\n"
        multi_sha = self._commit("multi-file macros", macro_files)

        calls.clear()
        with (
            mock.patch("ci_lint.proof_v3.run_captured", side_effect=_spy_text),
            mock.patch("ci_lint.proof_v3._run_captured_bytes", side_effect=_spy_bytes),
        ):
            warm_digest = compute_domain_digest(self.repo, multi_sha, rust_dom)
        self.assertEqual(len(warm_digest), 32)
        warm_subcmds = [_git_subcmd(c) for c in calls]
        self.assertNotIn("show", warm_subcmds)
        self.assertNotIn("grep", warm_subcmds)
        self.assertEqual(warm_subcmds, ["ls-tree", "config", "cat-file"])

        # Cold scan on the same commit produces the exact same digest with bounded calls.
        clear_proof_v3_caches()
        calls.clear()
        with (
            mock.patch("ci_lint.proof_v3.run_captured", side_effect=_spy_text),
            mock.patch("ci_lint.proof_v3._run_captured_bytes", side_effect=_spy_bytes),
        ):
            cold_digest = compute_domain_digest(self.repo, multi_sha, rust_dom)
        self.assertEqual(cold_digest, warm_digest)
        cold_subcmds = [_git_subcmd(c) for c in calls]
        self.assertNotIn("show", cold_subcmds)
        self.assertEqual(cold_subcmds, ["ls-tree", "config", "grep", "cat-file"])

    def test_memoization_and_unchanged_rust_short_circuit_prevent_duplicate_grep(self) -> None:
        _defn, policy = self._policy()
        rust_dom = policy.domain("rust")
        assert rust_dom is not None

        # Base commit is anchored; head commit only edits docs (zero .rs changes).
        docs_sha = self._commit("docs only", {"docs/guide.md": "# memoized docs edit\n"})
        anchor = BaseAnchor(sha=self.base, kind=AnchorKind.GREEN_MAIN_CI, verified_at=int(self.now), detail="green")

        calls: list[tuple[str, ...]] = []

        def _spy_text(argv: Sequence[str], **kwargs: object) -> object:
            calls.append(tuple(argv))
            return run_captured(argv, **kwargs)  # type: ignore[arg-type]

        def _spy_bytes(argv: Sequence[str], *, input_bytes: bytes | None = None) -> object:
            calls.append(tuple(argv))
            return _run_captured_bytes(argv, input_bytes=input_bytes)

        with (
            mock.patch("ci_lint.proof_v3.run_captured", side_effect=_spy_text),
            mock.patch("ci_lint.proof_v3._run_captured_bytes", side_effect=_spy_bytes),
        ):
            res = resolve_proofs(self.repo, self.base, docs_sha, policy, base_anchor=anchor, now=self.now)
            # Repeat queries for the same revs hit memoization with zero extra git grep calls.
            d_head_1 = compute_domain_digest(self.repo, docs_sha, rust_dom)
            d_head_2 = compute_domain_digest(self.repo, docs_sha, rust_dom)
            d_base = compute_domain_digest(self.repo, self.base, rust_dom)
            self.assertFalse(domain_changed(self.repo, self.base, docs_sha, rust_dom))

        self.assertTrue(res.domain_satisfied("rust"))
        self.assertEqual(d_head_1, d_head_2)
        self.assertEqual(d_head_1, d_base)
        grep_calls = [c for c in calls if _git_subcmd(c) == "grep"]
        self.assertEqual(len(grep_calls), 1, f"expected at most 1 git grep across resolve_proofs, got {grep_calls}")

        # Editing an include_str!-embedded non-.rs file STILL invalidates rust_workspace!
        emb_sha = self._commit("edit embedded env.py", {"src/soldr/_env.py": "FLAG = 2\n"})
        self.assertTrue(domain_changed(self.repo, docs_sha, emb_sha, rust_dom))
        self.assertNotEqual(compute_domain_digest(self.repo, emb_sha, rust_dom), d_head_1)

        # Mutable ref 'HEAD' must not return stale memoized results after advancing HEAD.
        self.assertEqual(
            _embedded_rust_paths_at(self.repo, "HEAD", _ls_tree(self.repo, "HEAD")),
            frozenset({"src/soldr/_env.py"}),
        )
        self._commit(
            "add second include on HEAD",
            {
                "crates/app/src/extra.rs": 'pub const EXTRA: &str = include_str!("extra.txt");\n',
                "crates/app/src/extra.txt": "v1\n",
            },
        )
        self.assertEqual(
            _embedded_rust_paths_at(self.repo, "HEAD", _ls_tree(self.repo, "HEAD")),
            frozenset({"src/soldr/_env.py", "crates/app/src/extra.txt"}),
        )

    def test_blobless_partial_clone_batch_prefetches_missing_rust_blobs_once(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        origin_bare = root / "origin.git"
        seed = root / "seed"
        partial = root / "partial"
        origin_bare.mkdir()
        seed.mkdir()
        partial.mkdir()

        def _run_git(repo: Path, *args: str) -> str:
            res = run_captured(["git", "-C", str(repo), *args])
            self.assertTrue(res.ok, f"git {' '.join(args)} failed: {res.stderr}")
            return res.stdout.strip()

        _run_git(origin_bare, "init", "--bare")
        _run_git(origin_bare, "config", "uploadpack.allowfilter", "true")
        _run_git(origin_bare, "config", "uploadpack.allowanysha1inwant", "true")

        _run_git(seed, "init")
        _run_git(seed, "config", "user.name", "Test")
        _run_git(seed, "config", "user.email", "test@example.test")
        for idx in range(10):
            p = seed / f"crates/app/src/mod_{idx:02d}.rs"
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(f"pub fn f_{idx}() -> u32 {{ {idx} }}\n", encoding="utf-8")
        (seed / "crates/app/src/lib.rs").write_text(
            'pub const A: &str = include_str!("data.txt");\npub const B: &[u8] = include_bytes!("blob.bin");\n',
            encoding="utf-8",
        )
        (seed / "crates/app/src/data.txt").write_text("v1\n", encoding="utf-8")
        (seed / "crates/app/src/blob.bin").write_bytes(b"\x00\x01\x02")
        (seed / "README.md").write_text("# demo\n", encoding="utf-8")
        _run_git(seed, "add", ".")
        _run_git(seed, "commit", "-m", "base")
        base_sha = _run_git(seed, "rev-parse", "HEAD")

        (seed / "README.md").write_text("# demo updated\n", encoding="utf-8")
        _run_git(seed, "add", ".")
        _run_git(seed, "commit", "-m", "docs only")
        head_sha = _run_git(seed, "rev-parse", "HEAD")
        _run_git(seed, "push", str(origin_bare), "HEAD:refs/heads/main")
        _run_git(origin_bare, "symbolic-ref", "HEAD", "refs/heads/main")

        # Create a real blob:none partial clone (no working-tree checkout so all .rs blobs are missing).
        _run_git(partial, "init")
        _run_git(partial, "remote", "add", "origin", origin_bare.as_uri())
        _run_git(partial, "fetch", "--filter=blob:none", "origin", "main")
        self.assertEqual(_promisor_remote(partial), "origin")

        rust_dom = DomainDef(name="rust", include_mandatory=DomainClassifier.RUST_WORKSPACE)
        expected_digest = compute_domain_digest(seed, head_sha, rust_dom)
        expected_embedded = frozenset({"crates/app/src/data.txt", "crates/app/src/blob.bin"})

        # Verify all .rs blobs at head_sha are missing locally before our call.
        partial_entries = _ls_tree(partial, head_sha)
        rs_oids = tuple(sorted({e.blob_sha for e in partial_entries if e.path.endswith(".rs")}))
        check_before = _run_captured_bytes(
            ["git", "-C", str(partial), "--no-lazy-fetch", "cat-file", "--batch-check"],
            input_bytes=("\n".join(rs_oids) + "\n").encode("ascii"),
        )
        self.assertEqual(check_before.returncode, 0)
        self.assertTrue(all(line.endswith(" missing") for line in check_before.stdout.decode().splitlines()))

        calls: list[tuple[str, ...]] = []
        fetch_stdin_payloads: list[bytes] = []

        def _spy_text(argv: Sequence[str], **kwargs: object) -> object:
            calls.append(tuple(argv))
            return run_captured(argv, **kwargs)  # type: ignore[arg-type]

        def _spy_bytes(argv: Sequence[str], *, input_bytes: bytes | None = None) -> object:
            calls.append(tuple(argv))
            if _git_subcmd(argv) == "fetch" and input_bytes is not None:
                fetch_stdin_payloads.append(input_bytes)
            return _run_captured_bytes(argv, input_bytes=input_bytes)

        with (
            mock.patch("ci_lint.proof_v3.run_captured", side_effect=_spy_text),
            mock.patch("ci_lint.proof_v3._run_captured_bytes", side_effect=_spy_bytes),
        ):
            embedded_head = _embedded_rust_paths_at(partial, head_sha, partial_entries)
            actual_digest = compute_domain_digest(partial, head_sha, rust_dom)
            self.assertFalse(domain_changed(partial, base_sha, head_sha, rust_dom))

        self.assertEqual(embedded_head, expected_embedded)
        self.assertEqual(actual_digest, expected_digest)

        subcmds = [_git_subcmd(c) for c in calls]
        fetch_indices = [idx for idx, cmd in enumerate(subcmds) if cmd == "fetch"]
        grep_indices = [idx for idx, cmd in enumerate(subcmds) if cmd == "grep"]
        self.assertEqual(len(fetch_indices), 1, f"expected 1 batch fetch, got {calls}")
        self.assertEqual(len(grep_indices), 1, f"expected 1 git grep, got {calls}")
        self.assertLess(fetch_indices[0], grep_indices[0], "batch prefetch must happen before git grep")

        fetch_argv = calls[fetch_indices[0]]
        fetch_cfg = _git_config_pairs(fetch_argv)
        self.assertIn("core.packedGitWindowSize=1m", fetch_cfg)
        self.assertIn("core.packedGitLimit=4m", fetch_cfg)
        self.assertIn("gc.auto=0", fetch_cfg)
        self.assertIn("maintenance.auto=false", fetch_cfg)
        self.assertIn("fetch.negotiationAlgorithm=noop", fetch_cfg)
        self.assertIn("--filter=blob:none", fetch_argv)
        self.assertIn("--stdin", fetch_argv)
        self.assertEqual(len(fetch_stdin_payloads), 1)
        self.assertEqual(tuple(fetch_stdin_payloads[0].decode("ascii").splitlines()), rs_oids)

        grep_cfg = _git_config_pairs(calls[grep_indices[0]])
        self.assertIn("gc.auto=0", grep_cfg)
        self.assertIn("maintenance.auto=false", grep_cfg)
        self.assertIn("grep.threads=1", grep_cfg)

        # Also verify extensions.partialClone detection with a non-origin remote name.
        _run_git(partial, "config", "--unset", "remote.origin.promisor")
        _run_git(partial, "config", "extensions.partialClone", "upstream")
        self.assertEqual(_promisor_remote(partial), "upstream")

    def test_grep_error_and_malformed_cat_file_batch_fail_closed(self) -> None:
        entries = _ls_tree(self.repo, self.base)
        with self.assertRaises(RuntimeError):
            _embedded_rust_paths_at(self.repo, "deadbeef" * 5, entries)

        sha = "a" * 40
        bad_payloads = (
            f"{sha} missing\n".encode("ascii"),
            f"{sha} blob 5\nhi\n".encode("ascii"),
            f"{'b' * 40} blob 2\nhi\n".encode("ascii"),
            f"{sha} blob 2\nhi\nextra".encode("ascii"),
        )
        for raw in bad_payloads:
            with self.subTest(raw=raw):
                with self.assertRaises(RuntimeError):
                    _parse_cat_file_batch(raw, (sha,))

    def test_compute_domain_digest_sha_memoization_and_glob_to_regex_cache(self) -> None:
        from ci_lint.globs import glob_to_regex

        glob_to_regex.cache_clear()
        first_re = glob_to_regex("crates/**/*.rs")
        second_re = glob_to_regex("crates/**/*.rs")
        self.assertIs(first_re, second_re)
        self.assertGreaterEqual(glob_to_regex.cache_info().hits, 1)

        _defn, policy = self._policy()
        rust_dom = policy.domain("rust")
        assert rust_dom is not None

        clear_proof_v3_caches()
        d1 = compute_domain_digest(self.repo, self.base, rust_dom)
        with mock.patch("ci_lint.proof_v3._digest_domain_entries", side_effect=AssertionError("expected cache hit")):
            d2 = compute_domain_digest(self.repo, self.base, rust_dom)
        self.assertEqual(d1, d2)

        # Mutable ref 'HEAD' must bypass SHA-keyed memoization across commits.
        head_before = compute_domain_digest(self.repo, "HEAD", rust_dom)
        self._commit("modify rust file", {"crates/app/src/lib.rs": "pub fn changed() -> i32 { 2 }\n"})
        head_after = compute_domain_digest(self.repo, "HEAD", rust_dom)
        self.assertNotEqual(head_before, head_after)


if __name__ == "__main__":
    unittest.main()
