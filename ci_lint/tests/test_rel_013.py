"""REL-013 (forge-ci/ci.yml#665/#666): npm publishes from a GitHub-hosted
side job with OIDC. RED fixtures are soldr's pre-#5152 routed publish and
ledmapper's registry-url + NPM_TOKEN shape; GREEN is the shared action on a
literal hosted label with `id-token: write`."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from ci_lint.finding import Finding, Status
from ci_lint.precheck import YAML_DEPENDENT_RULES
from ci_lint.rules.npm_publish import RULE, check_rel_013, is_hosted_label
from ci_lint.tests.helpers import requires_yaml_tooling

HEAD = "on:\n  push:\n    tags: ['v*']\npermissions:\n  contents: read\njobs:\n"

# soldr before forge-ci/soldr#5152: the publish job is pool-routed.
SOLDR_PRE_FIX = (
    HEAD
    + """\
  publish-npm:
    needs: [route, build]
    runs-on: ${{ fromJSON(needs.route.outputs.runs-on || '"ubuntu-24.04"') }}
    environment: release
    permissions:
      contents: read
      id-token: write
    steps:
      - uses: actions/checkout@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
      - run: |
          cd npm
          npm publish
"""
)

# zackees/ledmapper today: hosted, but registry-url + a long-lived token.
LEDMAPPER = (
    HEAD
    + """\
  publish:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      id-token: write
    steps:
      - uses: actions/setup-node@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
        with:
          node-version: 22
          registry-url: https://registry.npmjs.org
      - run: npm publish --provenance --access public
        env:
          NODE_AUTH_TOKEN: ${{ secrets.NPM_TOKEN }}
"""
)

COMPLIANT = (
    HEAD
    + """\
  build:
    runs-on: ${{ fromJSON(needs.route.outputs.runs-on || '"ubuntu-24.04"') }}
    steps:
      - run: npm pack --pack-destination dist
      - run: npm publish --dry-run
  publish-npm:
    needs: build
    runs-on: ubuntu-24.04
    environment: release
    permissions:
      contents: read
      id-token: write
    steps:
      - uses: forge-ci/ci.yml/actions/npm-publish@bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
        with:
          package: dist/pkg-1.0.0.tgz
"""
)


def _check(workflow: str) -> list[Finding]:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        path = root / ".github" / "workflows" / "release.yml"
        path.parent.mkdir(parents=True)
        path.write_text(workflow, encoding="utf-8")
        return check_rel_013(root)


def _clauses(findings: list[Finding]) -> list[str]:
    return sorted(f.message.split(":", 1)[0] for f in findings)


class HostedLabelTest(unittest.TestCase):
    def test_literal_hosted_labels(self) -> None:
        for label in ("ubuntu-24.04", "ubuntu-latest", "windows-2025", "macos-15", "macos-latest"):
            self.assertTrue(is_hosted_label(label), label)

    def test_non_hosted_shapes(self) -> None:
        for value in (
            "self-hosted",
            "forge-pool",
            ["ubuntu-24.04"],
            ["self-hosted", "forge-pool"],
            "${{ fromJSON(vars.FORGE_POOL_LABELS) }}",
            "${{ needs.pool.outputs.runs-on }}",
            None,
        ):
            self.assertFalse(is_hosted_label(value), value)


@requires_yaml_tooling
class Rel013Test(unittest.TestCase):
    def test_soldr_routed_runs_on_is_013a(self) -> None:
        findings = _check(SOLDR_PRE_FIX)
        self.assertEqual(["REL-013a"], _clauses(findings))
        self.assertEqual(RULE, findings[0].rule)
        self.assertEqual(Status.VIOLATION, findings[0].status)
        self.assertIn("'publish-npm'", findings[0].message)
        self.assertIn("ubuntu-24.04", findings[0].fix)
        self.assertEqual(9, findings[0].line)

    def test_ledmapper_registry_url_and_token_is_013c_and_013d_not_013a(self) -> None:
        findings = _check(LEDMAPPER)
        self.assertEqual(["REL-013c", "REL-013d"], _clauses(findings))
        status = {f.message.split(":", 1)[0]: f.status for f in findings}
        self.assertEqual(Status.VIOLATION, status["REL-013c"])
        self.assertEqual(Status.NEEDS_REVIEW, status["REL-013d"])

    def test_compliant_shared_action_job_is_clean(self) -> None:
        self.assertEqual([], _check(COMPLIANT))

    def test_missing_id_token_is_013b(self) -> None:
        workflow = COMPLIANT.replace("      id-token: write\n", "")
        findings = _check(workflow)
        self.assertEqual(["REL-013b"], _clauses(findings))
        self.assertIn("id-token: write", findings[0].fix)

    def test_workflow_level_id_token_satisfies_013b(self) -> None:
        workflow = (
            COMPLIANT.replace("      id-token: write\n", "")
            .replace("    permissions:\n      contents: read\n", "")
            .replace("permissions:\n  contents: read\n", "permissions:\n  contents: read\n  id-token: write\n")
        )
        self.assertEqual([], _check(workflow))

    def test_job_permissions_override_workflow_id_token(self) -> None:
        workflow = COMPLIANT.replace("      id-token: write\n", "").replace(
            "permissions:\n  contents: read\n", "permissions:\n  contents: read\n  id-token: write\n"
        )
        self.assertEqual(["REL-013b"], _clauses(_check(workflow)))

    def test_allow_comment_suppresses_013a_only(self) -> None:
        allowed = SOLDR_PRE_FIX.replace(
            "  publish-npm:\n", "  publish-npm:  # ci-lint: allow REL-013 bootstrap on a hosted fallback\n"
        )
        self.assertEqual([], _check(allowed))
        on_runs_on = SOLDR_PRE_FIX.replace(
            '"ubuntu-24.04"\') }}\n', '"ubuntu-24.04"\') }}  # ci-lint: allow REL-013 migrating in soldr#5153\n'
        )
        self.assertEqual([], _check(on_runs_on))
        no_token = on_runs_on.replace("      id-token: write\n", "")
        self.assertEqual(["REL-013b"], _clauses(_check(no_token)))

    def test_dry_run_and_pack_are_not_publishing(self) -> None:
        workflow = HEAD + (
            "  check:\n    runs-on: ${{ fromJSON(vars.FORGE_POOL_LABELS) }}\n    steps:\n"
            "      - run: npm pack\n      - run: npm publish --dry-run --access public\n"
            "      - run: echo done  # npm publish happens later\n"
        )
        self.assertEqual([], _check(workflow))

    def test_pnpm_yarn_and_js_devtools_are_publishing(self) -> None:
        for step in (
            "      - run: pnpm publish --no-git-checks\n",
            "      - run: yarn npm publish --access public\n",
            "      - uses: JS-DevTools/npm-publish@v3\n",
        ):
            workflow = HEAD + "  pub:\n    runs-on: [self-hosted, forge-pool]\n    steps:\n" + step
            self.assertEqual(["REL-013a", "REL-013b"], _clauses(_check(workflow)), step)

    def test_registered_as_yaml_dependent(self) -> None:
        self.assertIn(RULE, YAML_DEPENDENT_RULES)


if __name__ == "__main__":
    unittest.main()
