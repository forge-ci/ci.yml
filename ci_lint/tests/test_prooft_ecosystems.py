"""ci-lint and prooft accept the same gate ecosystems (ci.yml#696).

Offline: the pinned copy catches a change here; a sibling prooft clone (or
`PROOFT_REPO`) catches a change there, read from its `origin/main` as last
fetched. Without a clone that half is skipped.
"""

from __future__ import annotations

import ast
import os
import unittest
from pathlib import Path

from ci_lint.attestations import (
    ECOSYSTEMS,
    MISSING,
    CommitAttestations,
    GateStatus,
    decide_jobs,
    parse_definition,
)
from ci_lint.proc import run_captured

# prooft/policy.py at 30644ec.
PROOFT_ECOSYSTEMS = ("rust", "python", "cpp", "general", "data", "swift")
PROOFT = Path(os.environ.get("PROOFT_REPO") or Path(__file__).resolve().parents[3] / "prooft")

DEFINITION = """version: 1
gates:
  data/all/qt-xml: {lane: data}
  swift/all/fmt: {lane: swift}
jobs:
  ci.yml:data: [data/all/qt-xml]
  ci.yml:swift: [swift/all/fmt]
"""


class ProoftEcosystemsTest(unittest.TestCase):
    def test_matches_the_pinned_prooft_list(self) -> None:
        self.assertEqual(ECOSYSTEMS, PROOFT_ECOSYSTEMS)

    def test_matches_the_sibling_prooft_clone(self) -> None:
        shown = run_captured(["git", "-C", str(PROOFT), "show", "origin/main:src/prooft/policy.py"])
        if not shown.ok:
            self.skipTest(f"no prooft clone with origin/main at {PROOFT}")
        declared = [
            ast.literal_eval(node.value)
            for node in ast.parse(shown.stdout).body
            if isinstance(node, ast.Assign) and any(getattr(t, "id", "") == "ECOSYSTEMS" for t in node.targets)
        ]
        self.assertEqual(declared, [ECOSYSTEMS], "prooft's ECOSYSTEMS moved: update ci_lint.attestations")

    def test_declaring_a_data_or_swift_gate_skips_nothing(self) -> None:
        load = parse_definition(DEFINITION)
        self.assertEqual(load.findings, [])
        assert load.definition is not None
        unattested = CommitAttestations(
            "0" * 40, tuple(GateStatus(gate.path, MISSING, "omitted") for gate in load.definition.gates), ()
        )
        for commit in (unattested, CommitAttestations("0" * 40, (), ())):
            decisions = decide_jobs(load.definition, ("ci.yml:data", "ci.yml:swift"), head_trusted=True, commit=commit)
            self.assertEqual([d.skip for d in decisions], [False, False])


if __name__ == "__main__":
    unittest.main()
