"""GitHub-first distribution ordering."""

import tempfile
import unittest
from pathlib import Path

from ci_lint.finding import Status
from ci_lint.rules.release_order import check_rel_016
from ci_lint.tests.helpers import requires_yaml_tooling

GRAPH = """on: {push: {tags: ['*']}}
jobs:
  github:
    steps:
      - run: gh release create v1
  copy:
    needs: github
    steps:
      - run: gh release download v1
      - run: sha256sum --check SHA256SUMS
  python:
    needs: copy
    steps:
      - uses: pypa/gh-action-pypi-publish@release/v1
  node:
    needs: [python]
    steps:
      - run: npm publish package.tgz
"""


@requires_yaml_tooling
class ReleaseOrder(unittest.TestCase):
    def check(self, text: str) -> list[Status]:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / ".github/workflows/release.yml"
            path.parent.mkdir(parents=True)
            path.write_text(text, encoding="utf-8")
            return [f.status for f in check_rel_016(Path(directory))]

    def test_transitive(self):
        self.assertEqual(self.check(GRAPH), [])
        self.assertEqual(self.check(GRAPH.split("  node:")[0]), [])

    def test_parallel(self):
        self.assertIn(Status.VIOLATION, self.check(GRAPH.replace("needs: copy", "")))
        self.assertIn(Status.VIOLATION, self.check(GRAPH.replace("[python]", "copy")))

    def test_reverse(self):
        reverse = GRAPH.replace("needs: copy", "").replace("github:", "github:\n    needs: python")
        self.assertIn(Status.VIOLATION, self.check(reverse))

    def test_opaque(self):
        self.assertIn(Status.NEEDS_REVIEW, self.check(GRAPH.replace("gh release download", "./fetch")))

    def test_bypass(self):
        self.assertIn(Status.VIOLATION, self.check(GRAPH.replace("needs: copy", "needs: copy\n    if: always()")))

    def test_custom_gate(self):
        gated = GRAPH.replace("needs: github", "needs: github\n    if: always()")
        self.assertIn(Status.NEEDS_REVIEW, self.check(gated))

    def test_same_job(self):
        steps = GRAPH.split("  copy:")[0]
        self.assertEqual(self.check(steps), [])
        self.assertIn(
            Status.VIOLATION,
            self.check(steps.replace("gh release create v1", "twine upload dist/* && gh release create v1")),
        )
