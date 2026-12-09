"""Tests for REL-012: trusted Forge CI release build caching policy (report-only)."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from ci_lint.finding import Finding, Status
from ci_lint.precheck import YAML_DEPENDENT_RULES
from ci_lint.rules.release_forge_cache import RULE, check_rel_012
from ci_lint.tests.helpers import requires_yaml_tooling

SETUP_SOLDR = "zackees/setup-soldr@4cdeb7a54477924f1455be810e50b3571fe1a75a"


def _check(files: dict[str, str]) -> list[Finding]:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        for rel, content in files.items():
            path = root / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8")
        return check_rel_012(root)


@requires_yaml_tooling
class Rel012Test(unittest.TestCase):
    def test_forge_routed_release_job_with_cache_false_flags_needs_review(self) -> None:
        wf = f"""\
on:
  workflow_dispatch:
jobs:
  build_sdist:
    runs-on: ${{{{ fromJSON(needs.route.outputs.runs-on || '"ubuntu-24.04"') }}}}
    steps:
      - uses: {SETUP_SOLDR}
        with:
          toolchain: 1.98.1
          cache: false
          soldr-mini-cache: false
  publish-pypi:
    runs-on: ubuntu-24.04
    steps:
      - uses: pypa/gh-action-pypi-publish@release/v1
"""
        findings = _check({".github/workflows/auto-release.yml": wf})
        self.assertEqual(1, len(findings))
        self.assertEqual(RULE, findings[0].rule)
        self.assertEqual(Status.NEEDS_REVIEW, findings[0].status)
        self.assertIn("build_sdist", findings[0].message)

    def test_forge_cook_expression_with_soldr_mini_cache_false_passes(self) -> None:
        wf = f"""\
on:
  workflow_dispatch:
jobs:
  build:
    runs-on: ${{{{ fromJSON(needs.route.outputs.runs-on || '"ubuntu-24.04"') }}}}
    steps:
      - uses: {SETUP_SOLDR}
        with:
          toolchain: 1.98.1
          cache: ${{{{ env.FORGE_COOK == 'on' }}}}
          soldr-mini-cache: false
  publish-pypi:
    runs-on: ubuntu-24.04
    steps:
      - uses: pypa/gh-action-pypi-publish@release/v1
"""
        self.assertEqual([], _check({".github/workflows/auto-release.yml": wf}))

    def test_hosted_only_release_job_with_cache_false_is_ignored(self) -> None:
        wf = f"""\
on:
  push:
    tags: ['v*']
jobs:
  build:
    runs-on: ubuntu-24.04
    steps:
      - uses: {SETUP_SOLDR}
        with:
          cache: false
"""
        self.assertEqual([], _check({".github/workflows/release.yml": wf}))

    def test_deferred_setup_soldr_cook_or_forge_env_select_is_clean(self) -> None:
        wf = f"""\
on:
  push:
    tags: ['v*']
jobs:
  cross-build:
    runs-on: ${{{{ fromJSON(needs.route.outputs.runs-on) }}}}
    steps:
      - uses: {SETUP_SOLDR}
        with:
          cache: false
      - run: python3 .github/scripts/forge_env.py scope-version
      - uses: zackees/setup-soldr/cook@4cdeb7a54477924f1455be810e50b3571fe1a75a
        with:
          cache: true
"""
        self.assertEqual([], _check({".github/workflows/release.yml": wf}))

    def test_non_release_ci_workflow_is_ignored(self) -> None:
        wf = f"""\
on: [push, pull_request]
jobs:
  build:
    runs-on: ${{{{ fromJSON(needs.route.outputs.runs-on) }}}}
    steps:
      - uses: {SETUP_SOLDR}
        with:
          cache: false
"""
        self.assertEqual([], _check({".github/workflows/ci.yml": wf}))

    def test_allow_comment_excuses_step(self) -> None:
        wf = f"""\
on:
  push:
    tags: ['v*']
jobs:
  build:
    runs-on: ${{{{ fromJSON(needs.route.outputs.runs-on) }}}}
    steps:
      - uses: {SETUP_SOLDR}
        with:
          cache: false  # ci-lint: allow REL-012 deliberate cold build benchmark
"""
        self.assertEqual([], _check({".github/workflows/release.yml": wf}))

    def test_registered_as_yaml_dependent(self) -> None:
        self.assertIn(RULE, YAML_DEPENDENT_RULES)


if __name__ == "__main__":
    unittest.main()
