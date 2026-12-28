"""A commit with a record that cannot be read proves nothing and skips no job
(ci.yml#701, prooft#42 parity): the record may have named any gate.

One case per record type ci-lint reads (`Ci-Attestation`,
`Ci-Remote-Attestation`, `Local-Gate`), cut off and garbled, each beside
otherwise good proof.
"""

from __future__ import annotations

import unittest
from functools import partialmethod

from ci_lint.attestations import decide_jobs, load_definition
from ci_lint.local_gate import check_commit, check_push
from ci_lint.tests.helpers import requires_yaml_tooling
from ci_lint.tests.test_duplicate_attestation import GATE, SOURCE, _Base
from ci_lint.tests.test_standalone_ci_attestations import _git

TREE = "a" * 40
REMOTE = f'Ci-Remote-Attestation: {{"evidence":"00","gate":"{GATE}","tree":"00","v":1}}'
BROKEN = (
    ("local-cut-off", f'Ci-Attestation: {{"v":1,"gate":"{GATE}"'),
    ("local-garbled", "Ci-Attestation: {not json}"),
    ("remote-cut-off", f'Ci-Remote-Attestation: {{"v":1,"gate":"{GATE}"'),
    ("remote-garbled", 'Ci-Remote-Attestation: {"v":9}'),
    ("local-gate-cut-off", f"Local-Gate: v1 tree={TREE[:12]}"),
    ("local-gate-cut-off-lanes", f"Local-Gate: v1 tree={TREE} secs=1 lanes=rust:run,extra"),
    ("local-gate-garbled", "Local-Gate: v9 ???"),
)


@requires_yaml_tooling
class UnreadableRecordTest(_Base):
    def _head_with(self, name: str, broken: str, *, local_gate: bool) -> tuple[str, str]:
        _git(self.repo, "checkout", "-qf", "-B", f"{name}-{local_gate}", self.base)
        base = self._adopt_trust() if local_gate else self.base
        self._commit("feature", SOURCE)
        # The broken line goes first: the last `Local-Gate:` line stays a good one.
        return base, self._amend_broken(broken, local_gate=local_gate)

    def _amend_broken(self, broken: str, *, local_gate: bool) -> str:
        lines = [broken, self._record()]
        if local_gate:
            tree = _git(self.repo, "rev-parse", "HEAD^{tree}")
            lines.append(f"Local-Gate: v1 tree={tree} secs=1 lanes=rust:run,extra:run")
        return self._amend(lines)

    def _check_broken_record(self, name: str, broken: str) -> None:
        for local_gate in (False, True):
            with self.subTest(case=name, local_gate=local_gate):
                base, head = self._head_with(name, broken, local_gate=local_gate)
                verdict = self._verdict(head)
                self.assertTrue(verdict.malformed)
                self.assertEqual(verdict.valid, ())
                loaded = load_definition(self.repo, rev=head)
                assert loaded is not None and loaded.definition is not None
                # Even a caller that already trusts the head skips nothing.
                jobs = decide_jobs(loaded.definition, ("ci.yml:lint",), head_trusted=True, commit=verdict)
                self.assertFalse(jobs[0].skip, jobs[0].reason)
                self.assertIn("unreadable", jobs[0].reason)
                self.assertFalse(check_commit(self.repo, head).ok)
                code, out = self._attest_verify(head)
                self.assertEqual(code, 1, out)
                code, out, _err, outputs = self._run_verify(base, head)
                self.assertEqual(code, 1, out)
                self.assertEqual(outputs["attested"], "false", out)
                self._assert_runs(base, head)
                ref = f"refs/heads/x {head} refs/heads/x {'0' * 40}\n"
                self.assertEqual(check_push(self.repo, ref).exit_code, 1)

    def test_a_merge_commit_over_an_unreadable_parent_is_not_attested(self) -> None:
        self._commit("feature", SOURCE)
        parent = self._amend_broken("Ci-Remote-Attestation: {", local_gate=True)
        tree = _git(self.repo, "rev-parse", "HEAD^{tree}")
        merge = _git(self.repo, "commit-tree", tree, "-p", parent, "-p", self.base, "-m", "update branch")
        self.assertFalse(check_commit(self.repo, merge).ok)

    def test_good_records_and_prose_stay_readable(self) -> None:
        self._commit("feature", SOURCE)
        record = self._record()
        tree = _git(self.repo, "rev-parse", "HEAD^{tree}")
        for gate_line in (
            f"Local-Gate: v1 tree={tree}",
            f"Local-Gate: v1 tree={tree} secs=12 lanes=rust:run,extra:n/a,other:reused@0123456789ab",
        ):
            with self.subTest(line=gate_line):
                head = self._amend(["The Local-Gate: line and `Ci-Attestation:` in prose.", gate_line, record, REMOTE])
                self.assertEqual(self._verdict(head).malformed, ())
                self.assertEqual(self._verdict(head).valid, (GATE,))


# Each record format has its own temporary repository. Let the runner schedule
# them independently instead of queuing all fourteen Git scenarios on one worker.
for _name, _broken in BROKEN:
    setattr(
        UnreadableRecordTest,
        "test_unreadable_" + _name.replace("-", "_"),
        partialmethod(UnreadableRecordTest._check_broken_record, _name, _broken),
    )


if __name__ == "__main__":
    unittest.main()
