"""GATE-010 revision (zackees/ci.yml#198, owner directive 2026-11-29).

Attested push gates are Clippy + Dylint (`soldr lint`, `rust/all/lint`) plus
Python lint per GATE-020; other lanes were too slow to attest at push and run
in CI. The caching half (`attest keys` side entries, `attest resolve`
hydration) is no longer part of the policy: it stays callable for old
workflows but warns, and the policy text no longer requires it. Trailer
verification is unchanged.
"""

from __future__ import annotations

import argparse
import contextlib
import io
import os
import unittest
from pathlib import Path
from unittest.mock import patch

from ci_lint.cache_lineage import LineageError

REPO = Path(__file__).resolve().parents[2]


def _parse(argv: list[str]) -> argparse.Namespace:
    from ci_lint.attest_cli import register  # noqa: PLC0415

    parser = argparse.ArgumentParser()
    register(parser.add_subparsers(dest="command"))
    return parser.parse_args(argv)


def _gate_010_section() -> str:
    text = (REPO / "docs" / "policy-general.md").read_text(encoding="utf-8")
    start = text.index("## Per-gate attestations (GATE-010)")
    return text[start : text.index("\n## ", start + 1)]


class RetiredCachingHalfTest(unittest.TestCase):
    def test_keys_warns_that_side_entries_are_retired(self) -> None:
        args = _parse(["attest", "keys", "--github-context", "--out-dir", "/unused", "--github-output"])
        err = io.StringIO()
        with (
            patch.dict(os.environ, {"GITHUB_EVENT_NAME": "release"}),
            patch("ci_lint.attest_cli._write_outputs"),
            contextlib.redirect_stderr(err),
        ):
            self.assertEqual(args.func(args), 0)
        self.assertIn("retired", err.getvalue())
        self.assertIn("GATE-010", err.getvalue())

    def test_resolve_warns_that_side_entries_are_retired(self) -> None:
        args = _parse(["attest", "resolve", "--family", "f"])
        err = io.StringIO()
        with patch("ci_lint.attest_cli._lineage", side_effect=LineageError("x")), contextlib.redirect_stderr(err):
            self.assertEqual(args.func(args), 2)
        self.assertIn("retired", err.getvalue())

    def test_verify_does_not_warn(self) -> None:
        from ci_lint import attest_cli  # noqa: PLC0415

        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            attest_cli._warn_retired("verify")
        self.assertEqual(err.getvalue(), "")


class PolicyTextTest(unittest.TestCase):
    def test_policy_no_longer_requires_side_entries(self) -> None:
        section = _gate_010_section()
        self.assertNotIn("Valid attestations may be saved as tiny side cache entries", section)
        self.assertIn("No side entries", section)
        self.assertIn("trailer", section)

    def test_policy_names_the_attested_push_gates(self) -> None:
        section = _gate_010_section()
        self.assertIn("rust/all/lint", section)
        self.assertIn("GATE-020", section)
        self.assertIn("not attested at push", section)


if __name__ == "__main__":
    unittest.main()
