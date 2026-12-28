"""A gate recorded twice is `duplicate`: every decision must run its job
(prooft#39 parity). A cut-off record is malformed, as prooft judges it."""

from __future__ import annotations

import contextlib
import io
import unittest

from ci_lint.attestations import CommitAttestations, load_definition, make, strip_trailers, verify_commit
from ci_lint.cli import main
from ci_lint.gate_trust import TrustInput, decide
from ci_lint.hosted_attestations import job_decisions
from ci_lint.python_attestation import PYTHON_LINT, require_python_attestation
from ci_lint.tests.helpers import requires_yaml_tooling
from ci_lint.tests.test_standalone_ci_attestations import (
    HybridLocalGatePureCiAttestationTest,
    _git,
    _StandaloneRepoMixin,
)

GATE = "rust/all/lint"
TRUST = '[gate.trust]\nmode = "enforce"\nskip = ["ci.yml:lint"]\naudit-rate = 0\n'
SOURCE = {"src/lib.rs": "pub fn f() -> u32 { 2 }\n"}


class _Base(_StandaloneRepoMixin):
    def _record(self, gate: str = GATE, lane: str = "rust") -> str:
        tree = _git(self.repo, "rev-parse", "HEAD^{tree}")
        parents = tuple(_git(self.repo, "log", "-1", "--format=%P", "HEAD").split())
        return make(gate, tree=tree, parents=parents, lane=lane, key="k", via="run", secs=3).trailer()

    def _amend(self, lines: list[str], *, local_gate: bool = False) -> str:
        """Amend HEAD with these trailer lines; keep the head out of the audit sample."""
        base_msg = strip_trailers(_git(self.repo, "log", "-1", "--format=%s", "HEAD")).strip()
        trailers = list(lines)
        if local_gate:
            tree = _git(self.repo, "rev-parse", "HEAD^{tree}")
            trailers.insert(0, f"Local-Gate: v1 tree={tree} secs=1 lanes=rust:run,extra:run")
        message = base_msg + "\n\n" + "\n".join(trailers)
        _git(self.repo, "commit", "-q", "--amend", "-m", message, env_extra=self._next_date())
        return _git(self.repo, "rev-parse", "HEAD")

    def _adopt_trust(self) -> str:
        return self._commit(
            "adopt",
            {
                "local-gate.toml": HybridLocalGatePureCiAttestationTest._gate_toml(self, TRUST),  # type: ignore[arg-type]
                "gate.py": "print('ok')\n",
            },
        )

    def _verdict(self, head: str) -> CommitAttestations:
        loaded = load_definition(self.repo, rev=head)
        assert loaded is not None and loaded.definition is not None
        return verify_commit(self.repo, head, loaded.definition)

    def _assert_runs(self, base: str, head: str) -> None:
        _code, out, _err, outputs = self._run_verify(base, head)
        self.assertNotEqual(outputs.get("skip_lint"), "true", out)
        # The aggregator and the merge queue re-decide with these two.
        inp = TrustInput("pull_request", head, base, "OWNER", "forge-ci/demo", "forge-ci/demo", ())
        trusted = decide(self.repo, inp).trusted
        self.assertFalse(any(item.skip for item in job_decisions(self.repo, inp, trusted)))

    def _attest_verify(self, head: str) -> tuple[int, str]:
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main(["attest", "verify", "--repo", str(self.repo), "--commit", head])
        return code, out.getvalue() + err.getvalue()


@requires_yaml_tooling
class DuplicateRecordTest(_Base):
    def _copies(self, *, edit_first: bool) -> list[str]:
        record = self._record()
        first = record.replace('"secs":3', '"secs":99') if edit_first else record
        return [first, record]

    def test_a_duplicated_gate_is_neither_valid_nor_emitted(self) -> None:
        self._commit("feature", SOURCE)
        head = self._amend(self._copies(edit_first=False))
        verdict = self._verdict(head)
        self.assertEqual(verdict.state(GATE), "duplicate")
        self.assertNotIn(GATE, verdict.valid)
        self.assertEqual(self._attest_verify(head)[0], 1)

    def test_a_standalone_duplicate_neither_passes_nor_skips(self) -> None:
        self._commit("feature", SOURCE)
        head = self._amend(self._copies(edit_first=False))
        _code, out, _err, outputs = self._run_verify(self.base, head)
        self.assertEqual(outputs["attested"], "false", out)
        self.assertEqual(outputs["trusted"], "false", out)
        self.assertEqual(outputs["state"], "duplicate", out)
        self._assert_runs(self.base, head)

    def test_a_gate_trust_duplicate_runs_the_job_with_either_head_proof(self) -> None:
        for local_gate in (False, True):
            with self.subTest(local_gate=local_gate):
                _git(self.repo, "checkout", "-qf", "-B", f"trust-{local_gate}", self.base)
                base = self._adopt_trust()
                self._commit("feature", SOURCE)
                head = self._amend(self._copies(edit_first=False), local_gate=local_gate)
                self._assert_runs(base, head)

    def test_a_bad_record_before_a_good_one_is_still_duplicate(self) -> None:
        self._commit("feature", SOURCE)
        head = self._amend(self._copies(edit_first=True))
        self.assertEqual(self._verdict(head).state(GATE), "duplicate")

    def test_a_repeated_remote_record_is_duplicate_even_beside_a_local_one(self) -> None:
        remote = f'Ci-Remote-Attestation: {{"evidence":"00","gate":"{GATE}","tree":"00","v":1}}'
        self._commit("feature", SOURCE)
        record = self._record()
        head = self._amend([record, remote])
        self.assertEqual(self._verdict(head).state(GATE), "valid")
        head = self._amend([record, remote, remote])
        self.assertEqual(self._verdict(head).state(GATE), "duplicate")
        self._assert_runs(self.base, head)

    def test_duplicated_python_lint_records_are_not_python_proof(self) -> None:
        self._commit("feature", {"tool.py": "x = 1\n"})
        records = [self._record(gate.path, gate.lane) for gate in PYTHON_LINT]
        head = self._amend(records)
        self.assertIsNone(require_python_attestation(self.repo, self.base, head))
        head = self._amend([*records, records[1]])
        self.assertIsNotNone(require_python_attestation(self.repo, self.base, head))


@requires_yaml_tooling
class UnreadableRecordTest(_Base):
    def test_unreadable_standalone_record_fails_and_skips_nothing(self) -> None:
        self._check_unreadable(gate_trust=False)

    def test_unreadable_gate_trust_record_fails_and_skips_nothing(self) -> None:
        self._check_unreadable(gate_trust=True)

    def _check_unreadable(self, *, gate_trust: bool) -> None:
        for name in ("unreadable", "cut-off", "cut-off-after-brace"):
            with self.subTest(case=name, gate_trust=gate_trust):
                _git(self.repo, "checkout", "-qf", "-B", f"{name}-{gate_trust}", self.base)
                base = self._adopt_trust() if gate_trust else self.base
                self._commit("feature", SOURCE)
                record = self._record()
                broken = {
                    "unreadable": "Ci-Attestation: {not json}",
                    "cut-off": record[: len(record) // 2],
                    "cut-off-after-brace": "Ci-Attestation: {",
                }[name]
                head = self._amend([record, broken], local_gate=gate_trust)
                self.assertTrue(self._verdict(head).malformed)
                code, out = self._attest_verify(head)
                self.assertEqual(code, 1, out)
                code, out, _err, outputs = self._run_verify(base, head)
                self.assertEqual(code, 1, out)
                self.assertEqual(outputs["state"], "tampered", out)
                self._assert_runs(base, head)


if __name__ == "__main__":
    unittest.main()
