"""A `ci-attestations.yml` that cannot be trusted (any finding) skips nothing
and fails `local-gate verify` visibly (GATE-010).

Covers a broken file on the PR base and one introduced by the PR head, with
`[gate.trust]` and standalone, for both head proofs (`Ci-Attestation:` and
`Local-Gate:`), same-repository and fork PRs.
"""

from __future__ import annotations

import unittest

from ci_lint.cargo_messages import JsonValue
from ci_lint.gate_trust import TrustInput, decide
from ci_lint.hosted_attestations import job_decisions
from ci_lint.local_gate_cli import _definition_verdict
from ci_lint.tests.helpers import requires_yaml_tooling
from ci_lint.tests.test_standalone_ci_attestations import (
    STANDALONE_DEFINITION,
    HybridLocalGatePureCiAttestationTest,
    _git,
    _StandaloneRepoMixin,
)

TRUST = '[gate.trust]\nmode = "enforce"\nskip = ["ci.yml:lint"]\naudit-rate = 0\n'
BROKEN = (
    ("bad-remote", STANDALONE_DEFINITION + "remote: {repository: nope}\n"),
    ("unknown-key", STANDALONE_DEFINITION + "trust: everyone\n"),
    ("malformed-yaml", STANDALONE_DEFINITION + "gates: &anchor\n"),
)


class _Base(_StandaloneRepoMixin):
    def _adopt(self, definition: str, *, gate_trust: bool) -> str:
        files = {"ci-attestations.yml": definition}
        if gate_trust:
            files["local-gate.toml"] = HybridLocalGatePureCiAttestationTest._gate_toml(self, TRUST)  # type: ignore[arg-type]
            files["gate.py"] = "print('ok')\n"
        else:
            files["README.md"] = "standalone\n"
        return self._commit("adopt", files)

    def _head(self, proof: str, files: dict[str, str]) -> str:
        self._commit("feature", files)
        if proof == "ci-attestation":
            return self._stamp_ci_attestation(want_audit_sample=False)
        tree = _git(self.repo, "rev-parse", "HEAD^{tree}")
        message = f"feature\n\nLocal-Gate: v1 tree={tree} secs=1 lanes=rust:run,extra:run"
        _git(self.repo, "commit", "-q", "--amend", "-m", message, env_extra=self._next_date())
        return _git(self.repo, "rev-parse", "HEAD")

    def _assert_nothing_skipped(self, base: str, head: str, state: str) -> None:
        for head_repo in ("forge-ci/demo", "someone/demo"):
            with self.subTest(head_repo=head_repo):
                code, out, _err, outputs = self._run_verify(base, head, head_repo=head_repo)
                self.assertEqual(code, 2, out)
                self.assertEqual(outputs["state"], state, out)
                self.assertEqual(outputs["attested"], "false")
                self.assertEqual(outputs["trusted"], "false", out)
                self.assertNotEqual(outputs.get("skip_lint"), "true", out)
                self.assertIn("ci-attestations.yml", out)


@requires_yaml_tooling
class BrokenBaseDefinitionTest(_Base):
    def _check(self, *, gate_trust: bool, proofs: tuple[str, ...]) -> None:
        for name, broken in BROKEN:
            for proof in proofs:
                with self.subTest(case=name, proof=proof):
                    _git(self.repo, "checkout", "-qf", "-B", f"{name}-{proof}", self.base)
                    base = self._adopt(broken, gate_trust=gate_trust)
                    head = self._head(proof, {"src/lib.rs": "pub fn f() -> u32 { 2 }\n"})
                    self._assert_nothing_skipped(base, head, "invalid-base-policy")
                    # The aggregator and the merge queue re-decide with these two.
                    inp = TrustInput("pull_request", head, base, "OWNER", "forge-ci/demo", "forge-ci/demo", ())
                    self.assertFalse(decide(self.repo, inp).trusted)
                    self.assertFalse(any(item.skip for item in job_decisions(self.repo, inp, True)))

    def test_gate_trust_repository(self) -> None:
        self._check(gate_trust=True, proofs=("ci-attestation", "local-gate"))

    def test_standalone_repository(self) -> None:
        self._check(gate_trust=False, proofs=("ci-attestation",))


@requires_yaml_tooling
class BrokenHeadDefinitionTest(_Base):
    """The policy comes from the base, so a head cannot loosen it; a head that
    would merge a broken file still fails."""

    def _check(self, *, gate_trust: bool) -> None:
        for name, broken in BROKEN:
            with self.subTest(case=name):
                _git(self.repo, "checkout", "-qf", "-B", name, self.base)
                base = self._adopt(STANDALONE_DEFINITION, gate_trust=gate_trust)
                self._commit("feature", {"ci-attestations.yml": broken})
                head = _git(self.repo, "rev-parse", "HEAD")
                self._assert_nothing_skipped(base, head, "invalid-head-policy")

    def test_gate_trust_repository(self) -> None:
        self._check(gate_trust=True)

    def test_standalone_repository(self) -> None:
        self._check(gate_trust=False)


@requires_yaml_tooling
class RepairAndQueueTest(_Base):
    def test_a_head_that_repairs_the_base_file_passes_and_skips_nothing(self) -> None:
        for gate_trust in (True, False):
            for name, broken in BROKEN:
                with self.subTest(case=name, gate_trust=gate_trust):
                    _git(self.repo, "checkout", "-qf", "-B", f"{name}-{gate_trust}", self.base)
                    base = self._adopt(broken, gate_trust=gate_trust)
                    self._commit("repair", {"ci-attestations.yml": STANDALONE_DEFINITION})
                    head = self._stamp_ci_attestation(want_audit_sample=False)
                    code, out, _err, outputs = self._run_verify(base, head)
                    self.assertEqual(code, 0, out)
                    self.assertEqual(outputs["state"], "base-policy-repair", out)
                    self.assertEqual(outputs["trusted"], "false", out)
                    self.assertNotEqual(outputs.get("skip_lint"), "true", out)

    def test_merge_queue_run_on_a_broken_base_fails(self) -> None:
        base = self._adopt(BROKEN[0][1], gate_trust=True)
        head = self._commit("queued", {"src/lib.rs": "pub fn f() -> u32 { 3 }\n"})
        inp = TrustInput("merge_group", head, None, None, None, None, ())
        payload: dict[str, JsonValue] = {
            "merge_group": {
                "head_ref": f"refs/heads/gh-readonly-queue/main/pr-1-{base}",
                "head_sha": head,
                "base_sha": base,
            },
            "repository": {"full_name": "forge-ci/demo"},
        }
        verdict = _definition_verdict(self.repo, inp, payload)
        assert verdict is not None
        self.assertEqual((verdict.exit_code, verdict.state), (2, "invalid-base-policy"))


if __name__ == "__main__":
    unittest.main()
