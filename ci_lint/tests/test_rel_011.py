"""Tests for REL-011: release workflow Python archive version-prefix & sdist pre-publish gating."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from ci_lint.cli import main as cli_main
from ci_lint.finding import Finding, Status
from ci_lint.precheck import YAML_DEPENDENT_RULES
from ci_lint.rules.release_sdist_gate import RULE, check_rel_011
from ci_lint.tests.helpers import requires_yaml_tooling


def _write_repo(root: Path, files: dict[str, str]) -> None:
    for rel, content in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")


def _check(files: dict[str, str]) -> list[Finding]:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        _write_repo(root, files)
        return check_rel_011(root)


BROKEN_SOLDR_RELEASE = """\
name: Auto Release
on:
  workflow_dispatch:
jobs:
  prepare:
    runs-on: ubuntu-24.04
    outputs:
      version: ${{ steps.v.outputs.version }}
    steps:
      - id: v
        run: echo "version=v0.9.66" >> "$GITHUB_OUTPUT"
  build_sdist:
    name: Build and smoke PyPI sdist
    needs: [prepare]
    runs-on: ubuntu-24.04
    steps:
      - name: Smoke source install from sdist in a clean venv
        run: >-
          uv run .github/scripts/build_release_sdist.py smoke
          --sdist "dist/soldr-${{ needs.prepare.outputs.version }}.tar.gz"
          --version "${{ needs.prepare.outputs.version }}"
  publish:
    name: Attest and publish release assets
    needs: [prepare]
    if: always() && needs.prepare.result == 'success'
    runs-on: ubuntu-24.04
    steps:
      - run: uv run .github/scripts/release_publish.py publish
  publish-pypi:
    needs: [prepare, build_sdist, publish]
    if: always() && needs.build_sdist.result == 'success'
    runs-on: ubuntu-24.04
    steps:
      - uses: pypa/gh-action-pypi-publish@release/v1
"""

FIXED_SOLDR_RELEASE = """\
name: Auto Release
on:
  workflow_dispatch:
jobs:
  prepare:
    runs-on: ubuntu-24.04
    outputs:
      version: ${{ steps.v.outputs.version }}
    steps:
      - id: v
        run: echo "version=v0.9.66" >> "$GITHUB_OUTPUT"
  build_sdist:
    name: Build and smoke PyPI sdist
    needs: [prepare]
    runs-on: ubuntu-24.04
    steps:
      - name: Smoke source install from sdist in a clean venv
        run: >-
          uv run .github/scripts/build_release_sdist.py smoke
          --dist dist --version "${{ needs.prepare.outputs.version }}"
  publish:
    name: Attest and publish release assets
    needs: [prepare, build_sdist]
    if: always() && needs.prepare.result == 'success' && needs.build_sdist.result == 'success'
    runs-on: ubuntu-24.04
    steps:
      - run: uv run .github/scripts/release_publish.py publish
  publish-pypi:
    needs: [prepare, build_sdist, publish]
    if: always() && needs.build_sdist.result == 'success'
    runs-on: ubuntu-24.04
    steps:
      - uses: pypa/gh-action-pypi-publish@release/v1
"""


@requires_yaml_tooling
class Rel011Test(unittest.TestCase):
    def test_broken_soldr_cde509c0_catches_both_bugs(self) -> None:
        findings = _check({".github/workflows/auto-release.yml": BROKEN_SOLDR_RELEASE})
        self.assertEqual(2, len(findings))
        self.assertTrue(all(f.rule == RULE and f.status == Status.VIOLATION for f in findings))
        messages = "\n".join(f.message for f in findings)
        self.assertIn("soldr-${{ needs.prepare.outputs.version }}.tar.gz", messages)
        self.assertIn("omits sdist job 'build_sdist' from `needs:`", messages)

    def test_fixed_soldr_release_is_clean(self) -> None:
        self.assertEqual([], _check({".github/workflows/auto-release.yml": FIXED_SOLDR_RELEASE}))

    def test_github_ref_name_and_inputs_version_wheel_flagged(self) -> None:
        wf = """\
on:
  push:
    tags: ['v*']
jobs:
  release:
    runs-on: ubuntu-24.04
    steps:
      - run: pip install dist/acme-${{ github.ref_name }}-cp310-abi3-manylinux_2_17_x86_64.whl
      - run: ls dist/acme-${{ inputs.version }}.tar.gz
"""
        findings = _check({".github/workflows/release.yml": wf})
        self.assertEqual(2, len(findings))
        self.assertTrue(all(f.rule == RULE for f in findings))

    def test_non_python_target_tarball_and_stripped_output_are_clean(self) -> None:
        wf = """\
on:
  push:
    tags: ['v*']
jobs:
  release:
    runs-on: ubuntu-24.04
    steps:
      - run: tar -czf dist/acme-${{ github.ref_name }}-x86_64-unknown-linux-gnu.tar.gz bin/
      - run: pip install dist/acme-${{ needs.prepare.outputs.bare_version }}.tar.gz
      - run: ls dist/*.tar.gz dist/*.whl
"""
        self.assertEqual([], _check({".github/workflows/release.yml": wf}))

    def test_publish_with_always_omitting_sdist_result_is_flagged(self) -> None:
        wf = """\
on:
  push:
    tags: ['v*']
jobs:
  build_sdist:
    runs-on: ubuntu-24.04
    steps:
      - run: echo build
  publish:
    needs: [build_sdist]
    if: always() && github.ref_type == 'tag'
    runs-on: ubuntu-24.04
    steps:
      - uses: softprops/action-gh-release@v2
  publish-pypi:
    needs: [build_sdist, publish]
    runs-on: ubuntu-24.04
    steps:
      - uses: pypa/gh-action-pypi-publish@release/v1
"""
        findings = _check({".github/workflows/release.yml": wf})
        self.assertEqual(1, len(findings))
        self.assertIn("omits `needs.build_sdist.result` from `if:`", findings[0].message)

    def test_publish_without_always_and_with_sdist_in_needs_is_clean(self) -> None:
        wf = """\
on:
  push:
    tags: ['v*']
jobs:
  build_sdist:
    runs-on: ubuntu-24.04
    steps:
      - run: echo build
  publish:
    needs: [build_sdist]
    runs-on: ubuntu-24.04
    steps:
      - uses: softprops/action-gh-release@v2
  publish-pypi:
    needs: [build_sdist, publish]
    runs-on: ubuntu-24.04
    steps:
      - uses: pypa/gh-action-pypi-publish@release/v1
"""
        self.assertEqual([], _check({".github/workflows/release.yml": wf}))

    def test_dev_channel_publish_is_not_flagged(self) -> None:
        wf = (
            FIXED_SOLDR_RELEASE
            + """\
  dev_publish:
    needs: [prepare]
    if: inputs.channel == 'dev'
    runs-on: ubuntu-24.04
    steps:
      - run: gh release create dev-abc dist/*
"""
        )
        self.assertEqual([], _check({".github/workflows/auto-release.yml": wf}))

    def test_allow_comments_excuse_both_clauses(self) -> None:
        wf = """\
on:
  push:
    tags: ['v*']
jobs:
  build_sdist:
    runs-on: ubuntu-24.04
    steps:
      - run: ls dist/acme-${{ github.ref_name }}.tar.gz  # ci-lint: allow REL-011 tags never carry v
  publish:  # ci-lint: allow REL-011 sdist published separately
    needs: []
    runs-on: ubuntu-24.04
    steps:
      - uses: softprops/action-gh-release@v2
  publish-pypi:
    needs: [build_sdist]
    runs-on: ubuntu-24.04
    steps:
      - uses: pypa/gh-action-pypi-publish@release/v1
"""
        self.assertEqual([], _check({".github/workflows/release.yml": wf}))

    def test_local_gate_lint_cli_enforces_rel_011(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_repo(
                root,
                {
                    "local-gate.toml": '[gate]\nrun = ["python3", "-c", "pass"]\n',
                    ".github/workflows/auto-release.yml": BROKEN_SOLDR_RELEASE,
                },
            )
            self.assertEqual(1, cli_main(["local-gate", "lint", "--repo", str(root)]))

    def test_registered_as_yaml_dependent(self) -> None:
        self.assertIn(RULE, YAML_DEPENDENT_RULES)


if __name__ == "__main__":
    unittest.main()
