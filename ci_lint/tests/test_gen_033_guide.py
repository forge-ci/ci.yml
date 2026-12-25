"""GEN-033 (#571): the worker contract verifies publication before it releases its checkout."""

from __future__ import annotations

import unittest
from pathlib import Path

GUIDE = Path(__file__).resolve().parents[2] / "docs" / "agent-guide.md"


class PublicationBeforeReleaseTest(unittest.TestCase):
    def test_worker_verifies_publication_before_leaving_the_branch(self) -> None:
        guide = GUIDE.read_text(encoding="utf-8")
        contract = guide[guide.index("**Worker contract.**") : guide.index("**Chaperone contract.**")]
        self.assertIn("headRefOid", contract)
        self.assertIn("git rev-parse HEAD", contract)
        self.assertLess(contract.index("headRefOid"), contract.index("default branch"))
        self.assertIn("full head SHA", contract)
