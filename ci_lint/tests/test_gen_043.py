"""GEN-043 (forge-ci/soldr#5404, PR forge-ci/soldr#5409): two-stage typed
workflow decision gates — tokenizer, clauses GEN-043a..d, merge-base ratchet,
allow-comment escape hatch, CLI wiring, and migrated soldr2 workflow smoke."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from ci_lint.cli import main as cli_main
from ci_lint.finding import Finding, Status
from ci_lint.gha_ast import WorkflowParseResult
from ci_lint.precheck import YAML_DEPENDENT_RULES
from ci_lint.proc import run_captured
from ci_lint.rules.typed_plan import check_typed_plan_contract
from ci_lint.rules.workflow_gates import (
    RULE,
    TransitiveSkipChain,
    WorkflowJobNode,
    analyze_expression,
    check_gen_043,
    evaluate_transitive_skip_ancestors,
    evaluate_transitive_skip_chains,
    extract_expressions,
)
from ci_lint.tests.helpers import requires_yaml_tooling

ALLOW = "ci-lint: allow GEN-043"
SOLDR2_ROOT = Path("/home/niteris/dev/forge-ci/soldr2")
MIGRATED_SOLDR2_WORKFLOWS = frozenset(
    {
        ".github/workflows/auto-release.yml",
        ".github/workflows/ci-pre.yml",
        ".github/workflows/cache-budget.yml",
        ".github/workflows/_build-and-test.yml",
    }
)


class _Repo(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def write(self, rel: str, content: str) -> None:
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")

    def findings(self) -> list[Finding]:
        return check_gen_043(self.root, env={})

    def clauses(self) -> list[str]:
        return [f.message.split(" ", 1)[0] for f in self.findings()]


class TokenizerTests(unittest.TestCase):
    def test_ignores_operators_parens_and_contexts_inside_single_quotes(self) -> None:
        m = analyze_expression("${{ inputs.msg == 'foo || bar && (baz) github.ref' }}")
        self.assertEqual(m.bool_ops, 0)
        self.assertEqual(m.total_ops, 1)
        self.assertFalse(m.mixes_and_or)
        self.assertEqual(m.max_paren_depth, 0)
        self.assertEqual(m.raw_contexts, frozenset({"inputs.msg"}))

    def test_handles_escaped_single_quotes(self) -> None:
        m = analyze_expression("${{ inputs.msg == 'it''s a || b && c' }}")
        self.assertEqual(m.bool_ops, 0)
        self.assertEqual(m.total_ops, 1)

    def test_function_call_parens_do_not_count_as_grouping_depth(self) -> None:
        m = analyze_expression("${{ contains(fromJSON(vars.LABELS), 'ci-full') }}")
        self.assertEqual(m.max_paren_depth, 0)
        self.assertEqual(m.total_ops, 0)
        self.assertEqual(m.raw_contexts, frozenset({"vars.labels"}))

    def test_nested_grouping_parens_measured_accurately(self) -> None:
        shallow = analyze_expression("${{ a && (b || c) }}")
        self.assertEqual(shallow.max_paren_depth, 1)
        self.assertTrue(shallow.mixes_and_or)

        deep = analyze_expression("${{ a && (b || (c && d)) }}")
        self.assertEqual(deep.max_paren_depth, 2)

    def test_detects_not_cancelled_always_and_checked_need_results(self) -> None:
        m = analyze_expression(
            "${{ always() && !cancelled() && needs.build.result == 'success' "
            "&& needs.smoke-windows.result != 'failure' }}"
        )
        self.assertTrue(m.has_always)
        self.assertTrue(m.has_not_cancelled)
        self.assertTrue(m.has_needs)
        self.assertEqual(m.checked_need_results, frozenset({"build", "smoke-windows"}))

    def test_extract_expressions_from_output_strings(self) -> None:
        self.assertEqual(extract_expressions("plain-literal"), [])
        self.assertEqual(
            extract_expressions("${{ steps.a.outputs.x == '1' && 'yes' || 'no' }}"),
            ["steps.a.outputs.x == '1' && 'yes' || 'no'"],
        )


@requires_yaml_tooling
class ClauseATests(_Repo):
    def test_flags_over_op_budget_mixed_and_deep_parens(self) -> None:
        self.write(
            ".github/workflows/ci.yml",
            "name: CI\non: push\njobs:\n"
            "  too_many_ops:\n"
            "    runs-on: ubuntu-24.04\n"
            "    if: ${{ needs.a.outputs.x == '1' && needs.b.outputs.y == '2' && needs.c.outputs.z == '3' }}\n"
            "    steps: [{run: echo hi}]\n"
            "  mixed_ops:\n"
            "    runs-on: ubuntu-24.04\n"
            "    if: ${{ needs.a.outputs.x && (needs.b.outputs.y || needs.c.outputs.z) }}\n"
            "    steps: [{run: echo hi}]\n"
            "  deep_parens:\n"
            "    runs-on: ubuntu-24.04\n"
            "    if: ${{ ((needs.a.outputs.x && needs.b.outputs.y)) }}\n"
            "    steps: [{run: echo hi}]\n",
        )
        found = self.findings()
        self.assertEqual(len(found), 3, found)
        self.assertTrue(all("GEN-043a" in f.message for f in found))
        self.assertIn("operators (max 3)", found[0].message)
        self.assertIn("mixes && and ||", found[1].message)
        self.assertIn("paren nesting depth 2", found[2].message)

    def test_flags_complex_gate_ternary_in_job_outputs(self) -> None:
        self.write(
            ".github/workflows/ci.yml",
            "name: CI\non: push\njobs:\n"
            "  plan:\n"
            "    runs-on: ubuntu-24.04\n"
            "    outputs:\n"
            "      runs_on: ${{ steps.p.outputs.runs_on || 'ubuntu-24.04' }}\n"
            "      should_run: ${{ github.event_name == 'push' && 'true' || 'false' }}\n"
            "    steps: [{id: p, run: echo hi}]\n",
        )
        found = self.findings()
        self.assertEqual(len(found), 1, found)
        self.assertIn("GEN-043a", found[0].message)
        self.assertIn("outputs.should_run", found[0].message)
        self.assertEqual(found[0].line, 8)

    def test_allows_thin_stage2_consumers(self) -> None:
        self.write(
            ".github/workflows/ci.yml",
            "name: CI\non: push\njobs:\n"
            "  plan:\n"
            "    runs-on: ubuntu-24.04\n"
            "    steps: [{run: echo plan}]\n"
            "  lint:\n"
            "    needs: plan\n"
            "    if: needs.plan.outputs.run_lint == 'true'\n"
            "    runs-on: ubuntu-24.04\n"
            "    steps: [{run: echo lint}]\n"
            "  cleanup:\n"
            "    needs: plan\n"
            "    if: always() && needs.plan.outputs.x == 'true'\n"
            "    runs-on: ubuntu-24.04\n"
            "    steps: [{run: echo cleanup}]\n"
            "  completeness:\n"
            "    needs: [plan, lint]\n"
            "    if: ${{ !cancelled() && needs.plan.outputs.allow_completeness == 'true' }}\n"
            "    runs-on: ubuntu-24.04\n"
            "    steps: [{run: echo done}]\n",
        )
        # GEN-043a..e allow thin Stage-2 consumers; GEN-043f emits a single needs_review
        # migration notice because this workflow has 3 flat `== 'true'` string-boolean gates.
        found = self.findings()
        self.assertEqual([], [f for f in found if "GEN-043f" not in f.message], found)
        self.assertEqual(1, len(found), found)
        self.assertEqual(Status.NEEDS_REVIEW, found[0].status)


@requires_yaml_tooling
class ClauseBTests(_Repo):
    def test_flags_non_planner_mixing_needs_and_raw_context(self) -> None:
        self.write(
            ".github/workflows/ci.yml",
            "name: CI\non: push\njobs:\n"
            "  build:\n"
            "    needs: plan\n"
            "    if: ${{ needs.plan.outputs.ok == 'true' && github.event_name == 'push' }}\n"
            "    runs-on: ubuntu-24.04\n"
            "    steps: [{run: echo build}]\n",
        )
        found = self.findings()
        self.assertTrue(any("GEN-043b" in f.message and "mixes `needs.*`" in f.message for f in found), found)

    def test_flags_consumer_referencing_multiple_raw_contexts(self) -> None:
        self.write(
            ".github/workflows/ci.yml",
            "name: CI\non: push\njobs:\n"
            "  deploy:\n"
            "    if: ${{ github.event_name == 'push' && vars.ENABLE_DEPLOY == 'true' }}\n"
            "    runs-on: ubuntu-24.04\n"
            "    steps: [{run: echo deploy}]\n",
        )
        found = self.findings()
        self.assertEqual(len(found), 1, found)
        self.assertIn("GEN-043b", found[0].message)
        self.assertIn("2 raw contexts", found[0].message)

    def test_allows_planner_gate_and_summary_jobs(self) -> None:
        self.write(
            ".github/workflows/ci.yml",
            "name: CI\non: push\njobs:\n"
            "  plan:\n"
            "    if: ${{ github.event_name == 'push' && vars.ENABLE == 'true' }}\n"
            "    runs-on: ubuntu-24.04\n"
            "    steps: [{run: echo plan}]\n"
            "  route:\n"
            "    if: ${{ github.event_name == 'push' && inputs.fast == 'true' }}\n"
            "    runs-on: ubuntu-24.04\n"
            "    steps: [{run: echo route}]\n"
            "  pre-publish-gate:\n"
            "    needs: [plan, route]\n"
            "    if: ${{ needs.plan.result == 'success' && inputs.channel != 'dev' }}\n"
            "    runs-on: ubuntu-24.04\n"
            "    steps: [{run: echo gate}]\n"
            "  ci-summary:\n"
            "    needs: [plan, route]\n"
            "    if: ${{ always() && github.event.action != 'closed' }}\n"
            "    runs-on: ubuntu-24.04\n"
            "    steps: [{run: echo summary}]\n"
            "  full-coverage:\n"
            "    needs: [plan, route]\n"
            "    if: ${{ always() && needs.plan.outputs.mode == 'full' }}\n"
            "    runs-on: ubuntu-24.04\n"
            "    steps: [{run: echo full}]\n",
        )
        self.assertEqual([], self.findings())


@requires_yaml_tooling
class ClauseCTests(_Repo):
    def test_auto_release_51879679274_repro_flagged(self) -> None:
        """Exact repro of auto-release.yml run 51879679274: verify_github_release
        ran after publish skipped because always() ignored publish.result."""
        self.write(
            ".github/workflows/auto-release.yml",
            "name: Auto Release\non: workflow_dispatch\njobs:\n"
            "  verify_github_release:\n"
            "    needs: [route, prepare, build, publish]\n"
            "    if: always() && needs.prepare.outputs.should_release == 'true'\n"
            "    runs-on: ubuntu-24.04\n"
            "    steps: [{run: echo verify}]\n",
        )
        found = self.findings()
        self.assertEqual(len(found), 1, found)
        msg = found[0].message
        self.assertIn("GEN-043c", msg)
        self.assertIn("!cancelled()", msg)
        self.assertIn("needs.build.result", msg)
        self.assertIn("needs.publish.result", msg)
        # Config jobs route/prepare are not required in needs.<job>.result checks.
        self.assertNotIn("needs.route.result", msg)
        self.assertNotIn("needs.prepare.result", msg)

    def test_fixed_two_stage_single_decision_gate_is_clean(self) -> None:
        self.write(
            ".github/workflows/auto-release.yml",
            "name: Auto Release\non: workflow_dispatch\njobs:\n"
            "  post_github_gate:\n"
            "    needs: [prepare, pre_publish_gate, publish]\n"
            "    if: ${{ !cancelled() && inputs.channel != 'dev' }}\n"
            "    runs-on: ubuntu-24.04\n"
            "    outputs:\n"
            "      allow_verify_github: ${{ steps.gate.outputs.allow_verify_github }}\n"
            "    steps:\n"
            "      - id: gate\n"
            "        env:\n"
            "          NEEDS_JSON: ${{ toJSON(needs) }}\n"
            "        run: python3 .github/scripts/release_plan.py gate --stage after-github\n"
            "  verify_github_release:\n"
            "    needs: [route, prepare, post_github_gate]\n"
            "    if: needs.post_github_gate.outputs.allow_verify_github == 'true'\n"
            "    runs-on: ubuntu-24.04\n"
            "    steps: [{run: echo verify}]\n",
        )
        self.assertEqual([], self.findings())

    def test_explicit_guards_satisfy_clause_c(self) -> None:
        self.write(
            ".github/workflows/ci.yml",
            "name: CI\non: push\njobs:\n"
            "  notify:\n"
            "    needs: [route, build, test]\n"
            "    if: always() && !cancelled() && needs.build.result == 'success' && needs.test.result == 'success'\n"
            "    runs-on: ubuntu-24.04\n"
            "    steps: [{run: echo notify}]\n",
        )
        found = self.findings()
        self.assertFalse(any("GEN-043c" in f.message for f in found), found)

    def test_terminal_notify_and_notifier_exempt_from_clause_c(self) -> None:
        self.write(
            ".github/workflows/ci.yml",
            "name: CI\non: push\njobs:\n"
            "  plan:\n"
            "    runs-on: ubuntu-24.04\n"
            "    steps: [{run: echo plan}]\n"
            "  build:\n"
            "    needs: plan\n"
            "    runs-on: ubuntu-24.04\n"
            "    steps: [{run: echo build}]\n"
            "  test:\n"
            "    needs: plan\n"
            "    runs-on: ubuntu-24.04\n"
            "    steps: [{run: echo test}]\n"
            "  main-red-notify:\n"
            "    needs: [plan, build, test]\n"
            "    if: ${{ always() && !cancelled() && fromJSON(needs.plan.outputs.plan || '{}').run_main_red_notify }}\n"
            "    runs-on: ubuntu-24.04\n"
            "    steps: [{run: echo notify}]\n"
            "  main-red-notifier:\n"
            "    needs: [plan, build, test]\n"
            "    if: ${{ always() && !cancelled() && fromJSON(needs.plan.outputs.plan || '{}').run_main_red_notify }}\n"
            "    runs-on: ubuntu-24.04\n"
            "    steps: [{run: echo notifier}]\n",
        )
        found = self.findings()
        self.assertEqual([], [f for f in found if "GEN-043c" in f.message], found)
        self.assertEqual([], found, found)


@requires_yaml_tooling
class ClauseDTests(_Repo):
    def test_flags_verbatim_duplicated_multi_op_job_if(self) -> None:
        self.write(
            ".github/workflows/ci.yml",
            "name: CI\non: push\njobs:\n"
            "  job_a:\n"
            "    needs: [plan]\n"
            "    if: ${{ needs.plan.outputs.a && needs.plan.outputs.b && needs.plan.outputs.c }}\n"
            "    runs-on: ubuntu-24.04\n"
            "    steps: [{run: echo a}]\n"
            "  job_b:\n"
            "    needs: [plan]\n"
            "    if: ${{ needs.plan.outputs.a   &&   needs.plan.outputs.b && needs.plan.outputs.c }}\n"
            "    runs-on: ubuntu-24.04\n"
            "    steps: [{run: echo b}]\n",
        )
        found = [f for f in self.findings() if "GEN-043d" in f.message]
        self.assertEqual(len(found), 1, found)
        self.assertIn("job 'job_b'", found[0].message)
        self.assertIn("job 'job_a'", found[0].message)
        self.assertEqual(found[0].line, 11)

    def test_allows_repeated_thin_single_output_gates(self) -> None:
        self.write(
            ".github/workflows/auto-release.yml",
            "name: Auto Release\non: workflow_dispatch\njobs:\n"
            "  smoke_macos_x64:\n"
            "    needs: [prepare, pre_smoke_gate]\n"
            "    if: needs.pre_smoke_gate.outputs.allow_smoke == 'true'\n"
            "    runs-on: macos-15-intel\n"
            "    steps: [{run: echo x64}]\n"
            "  smoke_windows:\n"
            "    needs: [prepare, pre_smoke_gate]\n"
            "    if: needs.pre_smoke_gate.outputs.allow_smoke == 'true'\n"
            "    runs-on: windows-2025\n"
            "    steps: [{run: echo win}]\n"
            "  pre_smoke_gate:\n"
            "    needs: [prepare, build]\n"
            "    if: ${{ !cancelled() && inputs.channel != 'dev' }}\n"
            "    runs-on: ubuntu-24.04\n"
            "    steps: [{run: echo gate1}]\n"
            "  post_github_gate:\n"
            "    needs: [prepare, publish]\n"
            "    if: ${{ !cancelled() && inputs.channel != 'dev' }}\n"
            "    runs-on: ubuntu-24.04\n"
            "    steps: [{run: echo gate2}]\n",
        )
        self.assertEqual([], self.findings())


@requires_yaml_tooling
class AllowEscapeTests(_Repo):
    def test_same_line_allow_with_reason_suppresses_and_empty_reason_does_not(self) -> None:
        self.write(
            ".github/workflows/ci.yml",
            "name: CI\non: push\njobs:\n"
            "  allowed_on_if:\n"
            "    needs: [a, b]\n"
            f"    if: always() && needs.a.outputs.x == 'true'  # {ALLOW} staged migration\n"
            "    runs-on: ubuntu-24.04\n"
            "    steps: [{run: echo ok}]\n"
            f"  allowed_on_header:  # {ALLOW} legacy transition\n"
            "    if: ${{ github.event_name == 'push' && vars.ENABLE == 'true' }}\n"
            "    runs-on: ubuntu-24.04\n"
            "    steps: [{run: echo ok}]\n"
            "  allowed_output:\n"
            "    runs-on: ubuntu-24.04\n"
            "    outputs:\n"
            f"      flag: ${{{{ github.event_name == 'push' && 'true' || 'false' }}}}  # {ALLOW} shim\n"
            "    steps: [{run: echo ok}]\n"
            "  missing_reason:\n"
            f"    if: ${{{{ github.event_name == 'push' && vars.ENABLE == 'true' }}}}  # {ALLOW}\n"
            "    runs-on: ubuntu-24.04\n"
            "    steps: [{run: echo bad}]\n"
            "  punct_only_reason:\n"
            f"    if: ${{{{ github.event_name == 'push' && vars.ENABLE == 'true' }}}}  # {ALLOW} ---\n"
            "    runs-on: ubuntu-24.04\n"
            "    steps: [{run: echo bad}]\n",
        )
        found = self.findings()
        self.assertEqual(len(found), 2, found)
        self.assertIn("missing_reason", found[0].message)
        self.assertIn("punct_only_reason", found[1].message)


@requires_yaml_tooling
class RatchetTests(_Repo):
    """Pre-existing violations at merge base -> needs_review; new ones -> violation."""

    def setUp(self) -> None:
        super().setUp()
        self.git("init", "-q", "-b", "main")
        self.write(
            ".github/workflows/legacy.yml",
            "name: Legacy\non: push\njobs:\n"
            "  legacy_job:\n"
            "    needs: [a, b]\n"
            "    if: always() && needs.a.outputs.x == 'true'\n"
            "    runs-on: ubuntu-24.04\n"
            "    steps: [{run: echo legacy}]\n",
        )
        self.base = self.commit()
        self.git("update-ref", "refs/remotes/origin/main", self.base)
        self.git("checkout", "-q", "-b", "topic")

    def git(self, *args: str) -> str:
        identity = ("-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false")
        done = run_captured(["git", *identity, "-c", "core.hooksPath=/dev/null", *args], cwd=self.root)
        self.assertTrue(done.ok, done.stderr)
        return done.stdout.strip()

    def commit(self) -> str:
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "x")
        return self.git("rev-parse", "HEAD")

    def pull_request(self, base_sha: str) -> dict[str, str]:
        event = Path(self.root).parent / f"{self.root.name}-gen043-event.json"
        event.write_text(json.dumps({"pull_request": {"base": {"sha": base_sha}}}), encoding="utf-8")
        self.addCleanup(event.unlink, missing_ok=True)
        return {"GITHUB_ACTIONS": "true", "GITHUB_EVENT_NAME": "pull_request", "GITHUB_EVENT_PATH": str(event)}

    def test_rename_keeps_baseline_and_uncommitted_new_gate_fails(self) -> None:
        self.git("mv", ".github/workflows/legacy.yml", ".github/workflows/legacy-renamed.yml")
        self.commit()
        renamed = check_gen_043(self.root, env=self.pull_request(self.base))
        self.assertEqual([Status.NEEDS_REVIEW], [f.status for f in renamed], renamed)

        # Uncommitted working-tree addition is caught immediately as VIOLATION.
        self.write(
            ".github/workflows/brand-new.yml",
            "name: Brand New\non: push\njobs:\n"
            "  worker:\n"
            "    needs: [build, publish]\n"
            "    if: always() && needs.build.outputs.ok == 'true'\n"
            "    runs-on: ubuntu-24.04\n"
            "    steps: [{run: echo hi}]\n",
        )
        dirty = check_gen_043(self.root, env=self.pull_request(self.base))
        violations = [f for f in dirty if f.status == Status.VIOLATION]
        self.assertEqual(len(violations), 1, dirty)
        self.assertEqual(violations[0].path, ".github/workflows/brand-new.yml")

    def test_preexisting_stays_needs_review_and_new_is_violation(self) -> None:
        # Unrelated change leaves pre-existing finding as needs_review.
        self.write("README.md", "hello\n")
        self.commit()
        baseline = check_gen_043(self.root, env=self.pull_request(self.base))
        self.assertEqual(len(baseline), 1, baseline)
        self.assertEqual(baseline[0].status, Status.NEEDS_REVIEW)

        # Adding a new complex gate in a new job fails as violation while baseline stays needs_review.
        self.write(
            ".github/workflows/legacy.yml",
            "name: Legacy\non: push\njobs:\n"
            "  legacy_job:\n"
            "    needs: [a, b]\n"
            "    if: always() && needs.a.outputs.x == 'true'\n"
            "    runs-on: ubuntu-24.04\n"
            "    steps: [{run: echo legacy}]\n"
            "  new_bad_job:\n"
            "    if: ${{ github.event_name == 'push' && vars.ENABLE == 'true' }}\n"
            "    runs-on: ubuntu-24.04\n"
            "    steps: [{run: echo new}]\n",
        )
        self.commit()
        after = check_gen_043(self.root, env=self.pull_request(self.base))
        violations = [f for f in after if f.status == Status.VIOLATION]
        reviews = [f for f in after if f.status == Status.NEEDS_REVIEW]
        self.assertEqual(len(violations), 1, after)
        self.assertIn("new_bad_job", violations[0].message)
        self.assertEqual(len(reviews), 1, after)
        self.assertIn("legacy_job", reviews[0].message)

    def test_cli_subcommand_exit_codes(self) -> None:
        self.assertEqual(cli_main(["workflow-gates", "--repo", str(self.root)]), 0)
        self.write(
            ".github/workflows/new.yml",
            "name: New\non: push\njobs:\n"
            "  bad:\n"
            "    if: ${{ needs.a.outputs.x && (needs.b.outputs.y || needs.c.outputs.z) }}\n"
            "    runs-on: ubuntu-24.04\n"
            "    steps: [{run: echo bad}]\n",
        )
        self.assertEqual(cli_main(["workflow-gates", "--repo", str(self.root)]), 1)


@requires_yaml_tooling
class ClauseAExemptionAndClauseETests(_Repo):
    """GEN-043a canonical 4-op Stage-2 exemption + GEN-043e transitive-skip DAG detector."""

    def test_clause_a_exempts_canonical_4op_stage2_consumers_and_allows_siblings(self) -> None:
        self.write(
            ".github/workflows/auto-release.yml",
            "name: Auto Release\non: workflow_dispatch\njobs:\n"
            "  prepare:\n"
            "    if: inputs.channel != 'dev'\n"
            "    runs-on: ubuntu-24.04\n"
            "    steps: [{run: echo prepare}]\n"
            "  build:\n"
            "    needs: [prepare]\n"
            "    if: needs.prepare.outputs.run_build == 'true'\n"
            "    runs-on: ubuntu-24.04\n"
            "    steps: [{run: echo build}]\n"
            "  pre_smoke_gate:\n"
            "    needs: [prepare, build]\n"
            "    if: ${{ !cancelled() && inputs.channel != 'dev' }}\n"
            "    runs-on: ubuntu-24.04\n"
            "    steps:\n"
            "      - env: {NEEDS_JSON: '${{ toJSON(needs) }}'}\n"
            "        run: echo gate\n"
            "  smoke_macos:\n"
            "    needs: [prepare, pre_smoke_gate]\n"
            "    if: ${{ always() && !cancelled() && needs.pre_smoke_gate.outputs.allow_smoke == 'true' }}\n"
            "    runs-on: macos-15\n"
            "    steps: [{run: echo smoke-macos}]\n"
            "  smoke_windows:\n"
            "    needs: [prepare, pre_smoke_gate]\n"
            "    if: ${{ always() && !cancelled() && needs.pre_smoke_gate.outputs.allow_smoke == 'true' }}\n"
            "    runs-on: windows-2025\n"
            "    steps: [{run: echo smoke-win}]\n"
            "  verify_typed_plan:\n"
            "    needs: [prepare, pre_smoke_gate]\n"
            "    if: ${{ always() && !cancelled() && needs.pre_smoke_gate.result == 'success' && fromJSON(needs.pre_smoke_gate.outputs.plan).allow_verify }}\n"
            "    runs-on: ubuntu-24.04\n"
            "    steps: [{run: echo verify}]\n"
            "  verify_typed_fallback:\n"
            "    needs: [prepare, pre_smoke_gate]\n"
            "    if: ${{ always() && !cancelled() && fromJSON(needs.pre_smoke_gate.outputs.plan || '{}').allow_verify }}\n"
            "    runs-on: ubuntu-24.04\n"
            "    steps: [{run: echo verify-fb}]\n",
        )
        m_true = analyze_expression(
            "${{ always() && !cancelled() && needs.pre_smoke_gate.outputs.allow_smoke == 'true' }}"
        )
        m_false = analyze_expression(
            "${{ always() && !cancelled() && needs.pre_smoke_gate.outputs.skip_verify != 'false' }}"
        )
        m_typed_unbridged = analyze_expression("${{ fromJSON(needs.plan.outputs.plan).run_ci_pre }}")
        m_typed_bridged = analyze_expression(
            "${{ always() && !cancelled() && needs.pre_smoke_gate.result == 'success' && fromJSON(needs.pre_smoke_gate.outputs.plan).allow_verify }}"
        )
        m_typed_fallback = analyze_expression(
            "${{ always() && !cancelled() && fromJSON(needs.pre_smoke_gate.outputs.plan || '{}').allow_verify }}"
        )
        self.assertTrue(m_true.is_canonical_stage2_consumer)
        self.assertFalse(m_false.is_canonical_stage2_consumer)
        self.assertTrue(m_typed_unbridged.is_canonical_stage2_consumer)
        self.assertTrue(m_typed_bridged.is_canonical_stage2_consumer)
        self.assertTrue(m_typed_fallback.is_canonical_stage2_consumer)
        # Only the 3-flat `== 'true'` migration needs_review notice fires; zero violations and zero GEN-043a..e.
        found = self.findings()
        self.assertEqual([], [f for f in found if f.status == Status.VIOLATION], found)
        self.assertEqual([], [f for f in found if "GEN-043f" not in f.message], found)

    def test_clause_e_red_flags_auto_release_transitive_skip_consumer(self) -> None:
        self.write(
            ".github/workflows/auto-release.yml",
            "name: Auto Release\non: workflow_dispatch\njobs:\n"
            "  prepare:\n"
            "    if: inputs.channel != 'dev'\n"
            "    runs-on: ubuntu-24.04\n"
            "    steps: [{run: echo prepare}]\n"
            "  build:\n"
            "    needs: [prepare]\n"
            "    if: needs.prepare.outputs.run_build == 'true'\n"
            "    runs-on: ubuntu-24.04\n"
            "    steps: [{run: echo build}]\n"
            "  pre_smoke_gate:\n"
            "    needs: [prepare, build]\n"
            "    if: ${{ !cancelled() && inputs.channel != 'dev' }}\n"
            "    runs-on: ubuntu-24.04\n"
            "    steps:\n"
            "      - env: {NEEDS_JSON: '${{ toJSON(needs) }}'}\n"
            "        run: echo gate\n"
            "  smoke_macos:\n"
            "    needs: [prepare, pre_smoke_gate]\n"
            "    if: needs.pre_smoke_gate.outputs.allow_smoke == 'true'\n"
            "    runs-on: macos-15\n"
            "    steps: [{run: echo smoke}]\n",
        )
        found = self.findings()
        self.assertEqual(1, len(found), found)
        self.assertIn("GEN-043e", found[0].message)
        self.assertIn("smoke_macos", found[0].message)
        self.assertIn("build", found[0].message)

    def test_pure_dag_evaluator_on_frozen_nodes(self) -> None:
        nodes = (
            WorkflowJobNode("prepare", (), has_conditional_if=False, overrides_implicit_success=False),
            WorkflowJobNode("opt_build", ("prepare",), has_conditional_if=True, overrides_implicit_success=False),
            WorkflowJobNode(
                "gate", ("prepare", "opt_build"), has_conditional_if=False, overrides_implicit_success=True
            ),
            WorkflowJobNode("consumer", ("gate",), has_conditional_if=True, overrides_implicit_success=False),
        )
        self.assertEqual(
            ("opt_build",),
            evaluate_transitive_skip_ancestors(nodes, "consumer", frozenset({"gate"}), has_always=False),
        )
        self.assertEqual(
            (),
            evaluate_transitive_skip_ancestors(nodes, "consumer", frozenset({"gate"}), has_always=True),
        )
        self.assertEqual(
            (
                TransitiveSkipChain(
                    skippable_ancestor="opt_build",
                    bridge_job="gate",
                    consumer_job="consumer",
                    path=("opt_build", "gate", "consumer"),
                ),
            ),
            evaluate_transitive_skip_chains(nodes, "consumer"),
        )

    def test_clause_e_red_flags_omitted_if_and_output_consumer_behind_not_cancelled_bridge(self) -> None:
        """Exact repro of forge-ci/soldr#5522 (runs 52031901565 & 52032288378):
        owner-attestation (pull_request) -> ci-mode (!cancelled()) -> python-tests (no if:)
        and lint-pool (if: needs.ci-mode.outputs.run_lint == 'true')."""
        self.write(
            ".github/workflows/ci.yml",
            "name: CI\non: [push, pull_request]\njobs:\n"
            "  owner-attestation:\n"
            "    if: ${{ github.event_name == 'pull_request' && github.event.action != 'closed' }}\n"
            "    runs-on: ubuntu-24.04\n"
            "    steps: [{run: echo attest}]\n"
            "  ci-mode:\n"
            "    needs: owner-attestation\n"
            "    if: ${{ !cancelled() && needs.owner-attestation.result != 'failure' }}\n"
            "    runs-on: ubuntu-24.04\n"
            "    steps: [{run: echo mode}]\n"
            "  python-tests:\n"
            "    needs: [ci-mode]\n"
            "    runs-on: ubuntu-24.04\n"
            "    steps: [{run: echo pytest}]\n"
            "  lint-pool:\n"
            "    needs: [ci-mode]\n"
            "    if: ${{ needs.ci-mode.outputs.run_lint == 'true' }}\n"
            "    runs-on: ubuntu-24.04\n"
            "    steps: [{run: echo lint-pool}]\n"
            "  non-output-implicit:\n"
            "    needs: [ci-mode]\n"
            "    if: ${{ needs.ci-mode.result == 'success' }}\n"
            "    runs-on: ubuntu-24.04\n"
            "    steps: [{run: echo implicit}]\n",
        )
        found = self.findings()
        self.assertEqual(3, len(found), found)
        by_msg = {f.message: f for f in found}
        self.assertTrue(
            any(
                "GEN-043e" in m
                and "'python-tests'" in m
                and "owner-attestation -> ci-mode -> python-tests" in m
                and f.line == 13
                for m, f in by_msg.items()
            ),
            found,
        )
        self.assertTrue(
            any(
                "GEN-043e" in m and "'lint-pool'" in m and "owner-attestation -> ci-mode -> lint-pool" in m
                for m in by_msg
            ),
            found,
        )
        self.assertTrue(
            any(
                "GEN-043e" in m
                and "'non-output-implicit'" in m
                and "owner-attestation -> ci-mode -> non-output-implicit" in m
                for m in by_msg
            ),
            found,
        )

    def test_clause_e_green_allows_not_cancelled_and_always_downstream_consumers(self) -> None:
        self.write(
            ".github/workflows/ci.yml",
            "name: CI\non: [push, pull_request]\njobs:\n"
            "  owner-attestation:\n"
            "    if: ${{ github.event_name == 'pull_request' && github.event.action != 'closed' }}\n"
            "    runs-on: ubuntu-24.04\n"
            "    steps: [{run: echo attest}]\n"
            "  ci-mode:\n"
            "    needs: owner-attestation\n"
            "    if: ${{ !cancelled() && needs.owner-attestation.result != 'failure' }}\n"
            "    runs-on: ubuntu-24.04\n"
            "    steps: [{run: echo mode}]\n"
            "  python-tests:\n"
            "    needs: [ci-mode]\n"
            "    if: ${{ !cancelled() && needs.ci-mode.result == 'success' }}\n"
            "    runs-on: ubuntu-24.04\n"
            "    steps: [{run: echo pytest}]\n"
            "  lint-pool:\n"
            "    needs: [ci-mode]\n"
            "    if: ${{ always() && !cancelled() && needs.ci-mode.outputs.run_lint == 'true' }}\n"
            "    runs-on: ubuntu-24.04\n"
            "    steps: [{run: echo lint-pool}]\n"
            "  build-linux:\n"
            "    needs: [ci-mode]\n"
            "    if: ${{ !cancelled() && needs.ci-mode.outputs.run_build == 'true' }}\n"
            "    runs-on: ubuntu-24.04\n"
            "    steps: [{run: echo build}]\n"
            "  disabled-job:\n"
            "    needs: [ci-mode]\n"
            "    if: false\n"
            "    runs-on: ubuntu-24.04\n"
            "    steps: [{run: echo off}]\n"
            f"  allowed-no-if:  # {ALLOW} intentional PR-only follow-up\n"
            "    needs: [ci-mode]\n"
            "    runs-on: ubuntu-24.04\n"
            "    steps: [{run: echo ok}]\n",
        )
        self.assertEqual([], self.findings())

    def test_clause_e_no_false_positive_on_normal_unbridged_cascade_and_mutually_exclusive_branches(self) -> None:
        self.write(
            ".github/workflows/ci.yml",
            "name: CI\non: [push, pull_request]\njobs:\n"
            "  pr-only:\n"
            "    if: ${{ github.event_name == 'pull_request' }}\n"
            "    runs-on: ubuntu-24.04\n"
            "    steps: [{run: echo pr}]\n"
            "  after-pr:\n"
            "    needs: [pr-only]\n"
            "    runs-on: ubuntu-24.04\n"
            "    steps: [{run: echo cascade}]\n"
            "  after-after-pr:\n"
            "    needs: [after-pr]\n"
            "    if: ${{ needs.after-pr.outputs.ok == 'true' }}\n"
            "    runs-on: ubuntu-24.04\n"
            "    steps: [{run: echo deeper}]\n"
            "  plan:\n"
            "    runs-on: ubuntu-24.04\n"
            "    steps: [{run: echo plan}]\n"
            "  branch-a:\n"
            "    needs: [plan]\n"
            "    if: ${{ needs.plan.outputs.branch == 'a' }}\n"
            "    runs-on: ubuntu-24.04\n"
            "    steps: [{run: echo a}]\n"
            "  after-a:\n"
            "    needs: [branch-a]\n"
            "    runs-on: ubuntu-24.04\n"
            "    steps: [{run: echo after-a}]\n"
            "  branch-b:\n"
            "    needs: [plan]\n"
            "    if: ${{ needs.plan.outputs.branch == 'b' }}\n"
            "    runs-on: ubuntu-24.04\n"
            "    steps: [{run: echo b}]\n"
            "  after-b:\n"
            "    needs: [branch-b]\n"
            "    runs-on: ubuntu-24.04\n"
            "    steps: [{run: echo after-b}]\n",
        )
        self.assertEqual([], self.findings())

    def test_clause_e_catches_multihop_chain_and_ignores_status_names_in_string_literals(self) -> None:
        self.write(
            ".github/workflows/ci.yml",
            "name: CI\non: [push, pull_request]\njobs:\n"
            "  attest:\n"
            "    if: ${{ github.event_name == 'pull_request' }}\n"
            "    runs-on: ubuntu-24.04\n"
            "    steps: [{run: echo a}]\n"
            "  mode:\n"
            "    needs: [attest]\n"
            "    if: ${{ !cancelled() }}\n"
            "    runs-on: ubuntu-24.04\n"
            "    steps: [{run: echo b}]\n"
            "  mid:\n"
            "    needs: [mode]\n"
            "    if: ${{ !cancelled() && needs.mode.result == 'success' }}\n"
            "    runs-on: ubuntu-24.04\n"
            "    steps: [{run: echo c}]\n"
            "  leaf:\n"
            "    needs: [mid]\n"
            "    runs-on: ubuntu-24.04\n"
            "    steps: [{run: echo d}]\n"
            "  literal-spoof:\n"
            "    needs: [mode]\n"
            "    if: ${{ needs.mode.outputs.label == 'always()' }}\n"
            "    runs-on: ubuntu-24.04\n"
            "    steps: [{run: echo spoof}]\n",
        )
        found = self.findings()
        self.assertEqual(2, len(found), found)
        self.assertTrue(
            any(
                "GEN-043e" in f.message and "'leaf'" in f.message and "attest -> mode -> mid -> leaf" in f.message
                for f in found
            ),
            found,
        )
        self.assertTrue(
            any("GEN-043e" in f.message and "'literal-spoof'" in f.message for f in found),
            found,
        )

    def test_clause_e_violation_under_git_ratchet_when_newly_introduced(self) -> None:
        """Introducing a bridged transitive-skip bug into a clean git repo yields Status.VIOLATION."""
        identity = ("-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false")

        def git(*args: str) -> str:
            done = run_captured(["git", *identity, "-c", "core.hooksPath=/dev/null", *args], cwd=self.root)
            self.assertTrue(done.ok, done.stderr)
            return done.stdout.strip()

        git("init", "-q", "-b", "main")
        self.write(
            ".github/workflows/ci.yml",
            "name: CI\non: [push, pull_request]\njobs:\n"
            "  ci-mode:\n"
            "    runs-on: ubuntu-24.04\n"
            "    steps: [{run: echo mode}]\n"
            "  python-tests:\n"
            "    needs: [ci-mode]\n"
            "    runs-on: ubuntu-24.04\n"
            "    steps: [{run: echo pytest}]\n",
        )
        git("add", "-A")
        git("commit", "-q", "-m", "base")
        base_sha = git("rev-parse", "HEAD")
        git("update-ref", "refs/remotes/origin/main", base_sha)
        git("checkout", "-q", "-b", "topic")

        self.write(
            ".github/workflows/ci.yml",
            "name: CI\non: [push, pull_request]\njobs:\n"
            "  owner-attestation:\n"
            "    if: ${{ github.event_name == 'pull_request' && github.event.action != 'closed' }}\n"
            "    runs-on: ubuntu-24.04\n"
            "    steps: [{run: echo attest}]\n"
            "  ci-mode:\n"
            "    needs: owner-attestation\n"
            "    if: ${{ !cancelled() && needs.owner-attestation.result != 'failure' }}\n"
            "    runs-on: ubuntu-24.04\n"
            "    steps: [{run: echo mode}]\n"
            "  python-tests:\n"
            "    needs: [ci-mode]\n"
            "    runs-on: ubuntu-24.04\n"
            "    steps: [{run: echo pytest}]\n"
            "  lint-pool:\n"
            "    needs: [ci-mode]\n"
            "    if: ${{ needs.ci-mode.outputs.run_lint == 'true' }}\n"
            "    runs-on: ubuntu-24.04\n"
            "    steps: [{run: echo lint-pool}]\n",
        )
        found = check_gen_043(self.root, env={})
        violations = [f for f in found if f.status == Status.VIOLATION]
        self.assertEqual(2, len(violations), found)
        self.assertTrue(all("GEN-043e" in f.message for f in violations), violations)
        self.assertEqual(1, cli_main(["workflow-gates", "--repo", str(self.root)]))


_SAMPLE_PLAN_SCRIPT = """\
from dataclasses import dataclass
from enum import Enum


class PlanMode(Enum):
    QUICK = "quick"
    FULL = "full"


@dataclass(frozen=True)
class NestedOpts:
    run_extra: bool


@dataclass(frozen=True)
class WorkflowPlan:
    run_ci_pre: bool
    run_janitor: bool
    mode: PlanMode
    timeout_mins: int
    label: str
    nested: NestedOpts
    reason: str
    summary: str
"""

_REUSABLE_CI_PRE = """\
name: CI Pre
on:
  workflow_call:
    inputs:
      run-janitor:
        type: boolean
        required: false
      max-mins:
        type: number
        required: false
jobs:
  noop:
    runs-on: ubuntu-24.04
    steps: [{run: echo ok}]
"""


@requires_yaml_tooling
class ClauseFTypedPlanContractTests(_Repo):
    """GEN-043f (`typed-plan-contract`): RED -> GREEN unit tests for all four rules."""

    def test_rule1_red_bans_fail_open_not_equal_false(self) -> None:
        self.write(
            ".github/workflows/ci.yml",
            "name: CI\non: push\njobs:\n"
            "  plan:\n"
            "    runs-on: ubuntu-24.04\n"
            "    outputs:\n"
            "      run_lint: ${{ steps.p.outputs.run_lint }}\n"
            "    steps: [{id: p, run: echo plan}]\n"
            "  lint:\n"
            "    needs: plan\n"
            "    if: ${{ needs.plan.outputs.run_lint != 'false' }}\n"
            "    runs-on: ubuntu-24.04\n"
            "    steps: [{run: echo lint}]\n",
        )
        found = [f for f in self.findings() if "GEN-043f" in f.message]
        self.assertEqual(1, len(found), found)
        self.assertEqual(Status.VIOLATION, found[0].status)
        self.assertIn("!= 'false'", found[0].message)

    def test_rule2_red_bans_unguarded_fromjson_on_bridged_always_and_green_guarded(self) -> None:
        self.write(
            ".github/workflows/ci.yml",
            "name: CI\non: push\njobs:\n"
            "  gate:\n"
            "    runs-on: ubuntu-24.04\n"
            "    outputs:\n"
            "      plan: ${{ steps.g.outputs.plan }}\n"
            "    steps: [{id: g, run: echo gate}]\n"
            "  bad_unguarded:\n"
            "    needs: [gate]\n"
            "    if: ${{ always() && !cancelled() && fromJSON(needs.gate.outputs.plan).allow }}\n"
            "    runs-on: ubuntu-24.04\n"
            "    steps: [{run: echo bad}]\n"
            "  bad_wrong_order:\n"
            "    needs: [gate]\n"
            "    if: ${{ always() && !cancelled() && fromJSON(needs.gate.outputs.plan).allow && needs.gate.result == 'success' }}\n"
            "    runs-on: ubuntu-24.04\n"
            "    steps: [{run: echo bad-order}]\n"
            "  good_result_guarded:\n"
            "    needs: [gate]\n"
            "    if: ${{ always() && !cancelled() && needs.gate.result == 'success' && fromJSON(needs.gate.outputs.plan).allow }}\n"
            "    runs-on: ubuntu-24.04\n"
            "    steps: [{run: echo good}]\n"
            "  good_fallback_guarded:\n"
            "    needs: [gate]\n"
            "    if: ${{ always() && !cancelled() && fromJSON(needs.gate.outputs.plan || '{}').allow }}\n"
            "    runs-on: ubuntu-24.04\n"
            "    steps: [{run: echo good-fb}]\n",
        )
        violations = [f for f in self.findings() if f.status == Status.VIOLATION and "GEN-043f" in f.message]
        self.assertEqual(2, len(violations), violations)
        self.assertTrue(any("'bad_unguarded'" in f.message for f in violations), violations)
        self.assertTrue(any("'bad_wrong_order'" in f.message for f in violations), violations)

    def test_rule2_red_bans_unguarded_fromjson_in_job_outputs_and_steps_and_green_fallback(self) -> None:
        """forge-ci/soldr#5798 (PR #5800): job `outputs:` always evaluate even after step failure/OOM."""
        self.write(
            ".github/workflows/ci.yml",
            "name: CI\non: push\njobs:\n"
            "  ci-mode:\n"
            "    runs-on: ubuntu-24.04\n"
            "    outputs:\n"
            "      plan: ${{ steps.plan.outputs.plan }}\n"
            "      skip_lint: ${{ fromJSON(steps.plan.outputs.plan).skip_lint }}\n"
            "      docs_only: ${{ fromJSON(steps.plan.outputs.plan || '{}').docs_only }}\n"
            "      allowed_out: ${{ fromJSON(steps.plan.outputs.plan).ok }}  # ci-lint: allow GEN-043 intentional\n"
            "    steps: [{id: plan, run: echo plan}]\n"
            "  downstream:\n"
            "    needs: [ci-mode]\n"
            "    runs-on: ubuntu-24.04\n"
            "    outputs:\n"
            "      bad_needs_out: ${{ fromJSON(needs.ci-mode.outputs.plan).docs_only }}\n"
            "      good_needs_out: ${{ fromJSON(needs.ci-mode.outputs.plan || '{}').docs_only }}\n"
            "    steps: [{run: echo downstream}]\n"
            "  bridged-failure:\n"
            "    needs: [ci-mode]\n"
            "    if: ${{ failure() && fromJSON(needs.ci-mode.outputs.plan).docs_only }}\n"
            "    runs-on: ubuntu-24.04\n"
            "    steps: [{run: echo fail}]\n"
            "  bridged-cancelled:\n"
            "    needs: [ci-mode]\n"
            "    if: ${{ cancelled() && fromJSON(needs.ci-mode.outputs.plan).docs_only }}\n"
            "    runs-on: ubuntu-24.04\n"
            "    steps: [{run: echo cancel}]\n"
            "  bridged-steps-env:\n"
            "    needs: [ci-mode]\n"
            "    if: ${{ always() && needs.ci-mode.result == 'success' }}\n"
            "    runs-on: ubuntu-24.04\n"
            "    steps:\n"
            "      - id: s\n"
            "        run: echo s\n"
            "      - env:\n"
            "          VAL: ${{ fromJSON(steps.s.outputs.data).x }}\n"
            "          SAFE: ${{ fromJSON(steps.s.outputs.data || '{}').x }}\n"
            "        run: echo use\n"
            "  consumer:\n"
            "    needs: [ci-mode, downstream]\n"
            "    if: ${{ fromJSON(needs.ci-mode.outputs.plan).docs_only }}\n"
            "    runs-on: ubuntu-24.04\n"
            "    env:\n"
            "      A: ${{ needs.ci-mode.outputs.skip_lint }}\n"
            "      B: ${{ needs.ci-mode.outputs.docs_only }}\n"
            "      C: ${{ needs.ci-mode.outputs.allowed_out }}\n"
            "      D: ${{ needs.downstream.outputs.bad_needs_out }}\n"
            "      E: ${{ needs.downstream.outputs.good_needs_out }}\n"
            "    steps: [{run: echo ok}]\n",
        )
        violations = [f for f in self.findings() if f.status == Status.VIOLATION and "GEN-043f" in f.message]
        msgs = [f.message for f in violations]
        self.assertEqual(5, len(violations), msgs)
        self.assertTrue(
            any("'ci-mode'" in m and "outputs.skip_lint" in m and "steps.plan.outputs.plan" in m for m in msgs),
            msgs,
        )
        self.assertTrue(
            any(
                "'downstream'" in m and "outputs.bad_needs_out" in m and "needs.ci-mode.outputs.plan" in m for m in msgs
            ),
            msgs,
        )
        self.assertTrue(any("'bridged-failure'" in m and "needs.ci-mode.outputs.plan" in m for m in msgs), msgs)
        self.assertTrue(any("'bridged-cancelled'" in m and "needs.ci-mode.outputs.plan" in m for m in msgs), msgs)
        self.assertTrue(any("'bridged-steps-env'" in m and "steps.s.outputs.data" in m for m in msgs), msgs)
        self.assertFalse(any("docs_only" in m and "outputs.docs_only" in m for m in msgs), msgs)
        self.assertFalse(any("allowed_out" in m for m in msgs), msgs)
        self.assertFalse(any("good_needs_out" in m for m in msgs), msgs)
        self.assertFalse(any("'consumer'" in m for m in msgs), msgs)

    def test_rule3_red_typo_field_non_bool_if_invalid_enum_timeout_with_and_missing_needs(self) -> None:
        self.write(".github/scripts/plan.py", _SAMPLE_PLAN_SCRIPT)
        self.write(".github/workflows/ci-pre.yml", _REUSABLE_CI_PRE)
        self.write(
            ".github/workflows/ci.yml",
            "name: CI\non: push\njobs:\n"
            "  # ci-plan: .github/scripts/plan.py::WorkflowPlan\n"
            "  plan:\n"
            "    runs-on: ubuntu-24.04\n"
            "    outputs:\n"
            "      plan: ${{ steps.decide.outputs.plan }}\n"
            "    steps: [{id: decide, run: echo plan}]\n"
            "  typo_job:\n"
            "    needs: plan\n"
            "    if: ${{ fromJSON(needs.plan.outputs.plan).run_ci_pr }}\n"
            "    runs-on: ubuntu-24.04\n"
            "    steps: [{run: echo typo}]\n"
            "  non_bool_if_job:\n"
            "    needs: plan\n"
            "    if: ${{ fromJSON(needs.plan.outputs.plan).label }}\n"
            "    runs-on: ubuntu-24.04\n"
            "    steps: [{run: echo str-in-if}]\n"
            "  bad_enum_job:\n"
            "    needs: plan\n"
            "    if: ${{ fromJSON(needs.plan.outputs.plan).mode == 'turbo' }}\n"
            "    runs-on: ubuntu-24.04\n"
            "    steps: [{run: echo bad-enum}]\n"
            "  bad_timeout_job:\n"
            "    needs: plan\n"
            "    if: ${{ fromJSON(needs.plan.outputs.plan).run_ci_pre }}\n"
            "    runs-on: ubuntu-24.04\n"
            "    timeout-minutes: ${{ fromJSON(needs.plan.outputs.plan).label }}\n"
            "    steps: [{run: echo bad-timeout}]\n"
            "  bad_with_bool_job:\n"
            "    needs: plan\n"
            "    uses: ./.github/workflows/ci-pre.yml\n"
            "    with:\n"
            "      run-janitor: ${{ fromJSON(needs.plan.outputs.plan).label }}\n"
            "      max-mins: ${{ fromJSON(needs.plan.outputs.plan).run_janitor }}\n"
            "  missing_needs_job:\n"
            "    if: ${{ fromJSON(needs.plan.outputs.plan).run_ci_pre }}\n"
            "    runs-on: ubuntu-24.04\n"
            "    steps: [{run: echo no-needs}]\n",
        )
        violations = [f for f in self.findings() if f.status == Status.VIOLATION and "GEN-043f" in f.message]
        msgs = [f.message for f in violations]
        self.assertTrue(any("unknown field `run_ci_pr`" in m for m in msgs), msgs)
        self.assertTrue(any("non-bool field `WorkflowPlan.label`" in m and "bare `if:`" in m for m in msgs), msgs)
        self.assertTrue(any("invalid member literal 'turbo'" in m for m in msgs), msgs)
        self.assertTrue(any("non-int field `WorkflowPlan.label`" in m and "timeout-minutes:" in m for m in msgs), msgs)
        self.assertTrue(any("workflow_call` boolean input 'run-janitor'" in m for m in msgs), msgs)
        self.assertTrue(any("workflow_call` number input 'max-mins'" in m for m in msgs), msgs)
        self.assertTrue(any("does not list 'plan' in `needs:`" in m for m in msgs), msgs)

    def test_rule3_red_non_frozen_dataclass_and_missing_script(self) -> None:
        self.write(
            ".github/scripts/mutable_plan.py",
            "from dataclasses import dataclass\n@dataclass\nclass BadPlan:\n    ok: bool\n",
        )
        self.write(
            ".github/workflows/ci.yml",
            "name: CI\non: push\njobs:\n"
            "  # ci-plan: .github/scripts/mutable_plan.py::BadPlan\n"
            "  plan:\n"
            "    runs-on: ubuntu-24.04\n"
            "    outputs:\n"
            "      plan: ${{ steps.p.outputs.plan }}\n"
            "    steps: [{id: p, run: echo p}]\n"
            "  # ci-plan: .github/scripts/missing.py::Ghost\n"
            "  plan2:\n"
            "    runs-on: ubuntu-24.04\n"
            "    outputs:\n"
            "      plan: ${{ steps.p.outputs.plan }}\n"
            "    steps: [{id: p, run: echo p}]\n"
            "  worker:\n"
            "    needs: [plan, plan2]\n"
            "    if: ${{ fromJSON(needs.plan.outputs.plan).ok }}\n"
            "    runs-on: ubuntu-24.04\n"
            "    steps: [{run: echo w}]\n",
        )
        violations = [f for f in self.findings() if f.status == Status.VIOLATION and "GEN-043f" in f.message]
        msgs = [f.message for f in violations]
        self.assertTrue(any("must be declared `@dataclass(frozen=True)`" in m for m in msgs), msgs)
        self.assertTrue(any("does not exist" in m for m in msgs), msgs)

    def test_rule4_orphaned_outputs_and_flat_migration_notice_are_needs_review(self) -> None:
        self.write(".github/scripts/plan.py", _SAMPLE_PLAN_SCRIPT)
        self.write(
            ".github/workflows/ci.yml",
            "name: CI\non: push\njobs:\n"
            "  # ci-plan: .github/scripts/plan.py::WorkflowPlan\n"
            "  plan:\n"
            "    runs-on: ubuntu-24.04\n"
            "    outputs:\n"
            "      plan: ${{ steps.decide.outputs.plan }}\n"
            "      stale_key: ${{ steps.decide.outputs.stale }}\n"
            "      reason: ${{ steps.decide.outputs.reason }}\n"
            "      summary: ${{ steps.decide.outputs.summary }}\n"
            "    steps: [{id: decide, run: echo plan}]\n"
            "  worker:\n"
            "    needs: plan\n"
            "    if: ${{ fromJSON(needs.plan.outputs.plan).run_ci_pre }}\n"
            "    runs-on: ubuntu-24.04\n"
            "    steps: [{run: echo w}]\n",
        )
        found = self.findings()
        self.assertEqual([], [f for f in found if f.status == Status.VIOLATION], found)
        msgs = [f.message for f in found]
        self.assertTrue(any("orphaned output `outputs.stale_key`" in m for m in msgs), msgs)
        self.assertTrue(any("`WorkflowPlan.run_janitor`" in m for m in msgs), msgs)
        # Diagnostic fields `reason` and `summary` are exempt both as outputs and as dataclass fields.
        self.assertFalse(any("reason" in m or "summary" in m for m in msgs), msgs)

    def test_green_valid_single_json_plan_passes_with_zero_findings(self) -> None:
        self.write(".github/scripts/plan.py", _SAMPLE_PLAN_SCRIPT)
        self.write(".github/workflows/ci-pre.yml", _REUSABLE_CI_PRE)
        self.write(
            ".github/workflows/ci.yml",
            "name: CI\non: push\njobs:\n"
            "  # ci-plan: .github/scripts/plan.py::WorkflowPlan\n"
            "  plan:\n"
            "    runs-on: ubuntu-24.04\n"
            "    outputs:\n"
            "      plan: ${{ steps.decide.outputs.plan }}\n"
            "    steps: [{id: decide, run: echo plan}]\n"
            "  ci-pre:\n"
            "    needs: plan\n"
            "    if: ${{ fromJSON(needs.plan.outputs.plan).run_ci_pre }}\n"
            "    uses: ./.github/workflows/ci-pre.yml\n"
            "    with:\n"
            "      run-janitor: ${{ fromJSON(needs.plan.outputs.plan).run_janitor }}\n"
            "      max-mins: ${{ fromJSON(needs.plan.outputs.plan).timeout_mins }}\n"
            "  full-job:\n"
            "    needs: plan\n"
            "    if: ${{ always() && !cancelled() && needs.plan.result == 'success' && fromJSON(needs.plan.outputs.plan).mode == 'full' }}\n"
            "    runs-on: ubuntu-24.04\n"
            "    timeout-minutes: ${{ fromJSON(needs.plan.outputs.plan).timeout_mins }}\n"
            "    env:\n"
            "      LBL: ${{ fromJSON(needs.plan.outputs.plan).label }}\n"
            "    steps: [{run: echo full}]\n"
            "  extra:\n"
            "    needs: plan\n"
            "    if: ${{ fromJSON(needs.plan.outputs.plan).nested.run_extra }}\n"
            "    runs-on: ubuntu-24.04\n"
            "    steps: [{run: echo extra}]\n",
        )
        self.assertEqual([], self.findings())


@requires_yaml_tooling
class ClauseGMandatoryTypedPlanConsumerTests(_Repo):
    """GEN-043g (`mandatory-typed-plan-consumer`): direct `violation` (zero baseline)
    enforced purely via GitHub Actions YAML + `${{ ... }}` Expression AST crawling."""

    def test_red_catches_soldr_ci_665_666_and_auto_release_1462_repros(self) -> None:
        self.write(".github/scripts/plan.py", _SAMPLE_PLAN_SCRIPT)
        self.write(
            ".github/workflows/ci.yml",
            "name: CI\non: [push, pull_request, merge_group]\njobs:\n"
            "  # ci-plan: .github/scripts/plan.py::WorkflowPlan\n"
            "  ci-mode:\n"
            "    runs-on: ubuntu-24.04\n"
            "    outputs:\n"
            "      plan: ${{ steps.decide.outputs.plan }}\n"
            "    steps:\n"
            "      - id: decide\n"
            "        env:\n"
            "          BASE_SHA: ${{ github.event.merge_group.base_sha }}\n"
            "          IS_PUSH: ${{ github.event_name == 'push' }}\n"
            "        run: echo plan\n"
            "  lint:\n"
            "    needs: [ci-mode]\n"
            "    if: ${{ fromJSON(needs.ci-mode.outputs.plan).run_ci_pre }}\n"
            "    runs-on: ubuntu-24.04\n"
            "    steps:\n"
            "      - name: Local gate (lint lane)\n"
            "        env:\n"
            "          SOLDR_SIGNED_MAIN_LINT: ${{ github.event_name == 'push' }}\n"
            "          BASE_SHA: ${{ github.event.merge_group.base_sha }}\n"
            "        run: echo lint\n",
        )
        self.write(
            ".github/workflows/auto-release.yml",
            "name: Auto Release\non: [workflow_dispatch]\njobs:\n"
            "  # ci-plan: .github/scripts/plan.py::WorkflowPlan\n"
            "  prepare:\n"
            "    runs-on: ubuntu-24.04\n"
            "    outputs:\n"
            "      plan: ${{ steps.decide.outputs.plan }}\n"
            "    steps: [{id: decide, run: echo prepare}]\n"
            "  publish-npm:\n"
            "    needs: [prepare]\n"
            "    if: ${{ fromJSON(needs.prepare.outputs.plan).run_ci_pre }}\n"
            "    runs-on: ubuntu-24.04\n"
            "    steps:\n"
            "      - name: Validate immutable npm recovery release\n"
            "        if: github.event_name == 'workflow_dispatch' && inputs.npm_release_ref != ''\n"
            "        run: echo validate\n",
        )
        g_violations = [f for f in self.findings() if "GEN-043g" in f.message]
        self.assertEqual(3, len(g_violations), [f.render() for f in g_violations])
        self.assertTrue(all(f.status == Status.VIOLATION for f in g_violations), g_violations)
        msgs = [f.message for f in g_violations]
        self.assertTrue(
            any("'lint'" in m and "SOLDR_SIGNED_MAIN_LINT" in m and "github.event_name ==" in m for m in msgs), msgs
        )
        self.assertTrue(
            any("'lint'" in m and "BASE_SHA" in m and "github.event.merge_group.base_sha" in m for m in msgs), msgs
        )
        self.assertTrue(
            any("'publish-npm'" in m and "step.if:" in m and "github.event_name ==" in m for m in msgs), msgs
        )

    def test_red_catches_all_slots_payloads_predicates_and_bracket_notation(self) -> None:
        self.write(".github/scripts/plan.py", _SAMPLE_PLAN_SCRIPT)
        self.write(".github/workflows/ci-pre.yml", _REUSABLE_CI_PRE)
        self.write(
            ".github/workflows/ci.yml",
            "name: CI\non: [push, pull_request, workflow_run, workflow_dispatch]\njobs:\n"
            "  # ci-plan: .github/scripts/plan.py::WorkflowPlan\n"
            "  plan:\n"
            "    runs-on: ubuntu-24.04\n"
            "    outputs:\n"
            "      plan: ${{ steps.p.outputs.plan }}\n"
            "    steps: [{id: p, run: echo p}]\n"
            "  mid:\n"
            "    needs: plan\n"
            "    if: ${{ fromJSON(needs.plan.outputs.plan).run_ci_pre }}\n"
            "    runs-on: ubuntu-24.04\n"
            "    steps: [{run: echo mid}]\n"
            "  downstream-all-slots:\n"
            "    needs: [mid]\n"
            "    if: ${{ always() && github.ref == 'refs/heads/main' }}\n"
            "    runs-on: ubuntu-24.04\n"
            "    outputs:\n"
            "      out_ref: ${{ github.event.push.after }}\n"
            "    env:\n"
            "      PR_HEAD: ${{ github.event.pull_request.head.sha }}\n"
            "      BRACKET_MG: ${{ github.event['merge_group'].base_sha }}\n"
            "    steps:\n"
            "      - name: checkout\n"
            "        uses: actions/checkout@v4\n"
            "        with:\n"
            "          ref: ${{ github.event.inputs.sha }}\n"
            "      - name: run-step\n"
            "        if: ${{ 'main' != github.ref_name }}\n"
            "        run: |\n"
            "          echo ok\n"
            "          echo ${{ github.event.workflow_run.id }}\n"
            "  reusable-caller:\n"
            "    needs: plan\n"
            "    uses: ./.github/workflows/ci-pre.yml\n"
            "    with:\n"
            "      run-janitor: ${{ github.event_name != 'pull_request' }}\n",
        )
        g_violations = [f for f in self.findings() if "GEN-043g" in f.message]
        msgs = [f.message for f in g_violations]
        self.assertEqual(8, len(g_violations), [f.render() for f in g_violations])
        self.assertTrue(any("`if:`" in m and "github.ref ==" in m for m in msgs), msgs)
        self.assertTrue(any("`outputs.out_ref`" in m and "github.event.push.after" in m for m in msgs), msgs)
        self.assertTrue(any("`env.PR_HEAD`" in m and "github.event.pull_request.head.sha" in m for m in msgs), msgs)
        self.assertTrue(any("`env.BRACKET_MG`" in m and "github.event.merge_group.base_sha" in m for m in msgs), msgs)
        self.assertTrue(any("`step.with.ref`" in m and "github.event.inputs.sha" in m for m in msgs), msgs)
        self.assertTrue(any("`step.if:`" in m and "github.ref_name !=" in m for m in msgs), msgs)
        self.assertTrue(any("`step.run:`" in m and "github.event.workflow_run.id" in m for m in msgs), msgs)
        self.assertTrue(any("`with.run-janitor`" in m and "github.event_name !=" in m for m in msgs), msgs)

    def test_green_exemptions_runs_on_planner_top_level_root_job_strings_and_allow_with_reason(self) -> None:
        self.write(".github/scripts/plan.py", _SAMPLE_PLAN_SCRIPT)
        self.write(
            ".github/workflows/ci.yml",
            "name: CI\n"
            "run-name: ${{ github.event_name == 'workflow_run' && format('id={0}', github.event.workflow_run.id) || 'CI' }}\n"
            "concurrency:\n"
            "  group: ci-${{ github.event_name == 'pull_request' && github.event.pull_request.number || github.ref }}\n"
            "  cancel-in-progress: ${{ github.event_name == 'pull_request' }}\n"
            "env:\n"
            "  PR_CACHE_TAG: ${{ github.event_name == 'pull_request' && format('-pr-{0}', github.event.pull_request.number) || '' }}\n"
            "on: [push, pull_request]\n"
            "jobs:\n"
            "  # ci-plan: .github/scripts/plan.py::WorkflowPlan\n"
            "  plan:\n"
            "    if: ${{ github.event_name != 'pull_request' }}\n"
            "    runs-on: ${{ vars.FORGE_QUICK_LABELS != '' && (github.event_name != 'pull_request' || github.event.pull_request.head.repo.full_name == github.repository) && fromJSON(vars.FORGE_QUICK_LABELS) || 'ubuntu-24.04' }}\n"
            "    outputs:\n"
            "      plan: ${{ steps.p.outputs.plan }}\n"
            "    steps:\n"
            "      - id: p\n"
            "        env:\n"
            "          PR_SHA: ${{ github.event.pull_request.head.sha }}\n"
            "        run: echo plan\n"
            "  # ci-plan: .github/scripts/plan.py::WorkflowPlan\n"
            "  chained-planner:\n"
            "    needs: [plan]\n"
            "    runs-on: ubuntu-24.04\n"
            "    outputs:\n"
            "      plan: ${{ steps.g.outputs.plan }}\n"
            "    steps:\n"
            "      - id: g\n"
            "        env:\n"
            "          IS_PUSH: ${{ github.event_name == 'push' }}\n"
            "        run: echo gate\n"
            "  unrelated-root:\n"
            "    if: ${{ github.event_name == 'pull_request' }}\n"
            "    runs-on: ubuntu-24.04\n"
            "    steps:\n"
            "      - env:\n"
            "          PR_NUM: ${{ github.event.pull_request.number }}\n"
            "        run: echo root\n"
            "  clean-consumer:\n"
            "    needs: [plan]\n"
            "    if: ${{ fromJSON(needs.plan.outputs.plan).run_ci_pre }}\n"
            "    runs-on: ${{ vars.FORGE_QUICK_LABELS != '' && (github.event_name != 'pull_request' || github.event.pull_request.head.repo.full_name == github.repository) && fromJSON(vars.FORGE_QUICK_LABELS) || 'ubuntu-24.04' }}\n"
            "    env:\n"
            "      PASSIVE_EVENT: ${{ github.event_name }}\n"
            "      PASSIVE_REF: ${{ github.ref }}\n"
            "      SHA: ${{ github.sha }}\n"
            "      LITERAL_ONLY: ${{ 'github.event.pull_request.head.sha github.event_name == push' }}\n"
            "      ALLOWED_LINE: ${{ github.event.merge_group.base_sha }}  # ci-lint: allow GEN-043g staged shim\n"
            "    steps:\n"
            "      - run: echo clean\n"
            "  bare-allow-rejected:\n"
            "    needs: [plan]\n"
            "    if: ${{ fromJSON(needs.plan.outputs.plan).run_janitor }}\n"
            "    runs-on: ubuntu-24.04\n"
            "    env:\n"
            "      BAD1: ${{ github.event.merge_group.base_sha }}  # ci-lint: allow GEN-043g\n"
            "      BAD2: ${{ github.event_name == 'push' }}  # ci-lint: allow GEN-043g ---\n"
            "    steps:\n"
            "      - run: echo bad\n",
        )
        g_violations = [f for f in self.findings() if "GEN-043g" in f.message]
        self.assertEqual(2, len(g_violations), [f.render() for f in g_violations])
        self.assertTrue(all("'bare-allow-rejected'" in f.message for f in g_violations), g_violations)
        self.assertTrue(any("BAD1" in f.message for f in g_violations), g_violations)
        self.assertTrue(any("BAD2" in f.message for f in g_violations), g_violations)

    def test_red_unknown_dataclass_field_in_env_with_and_bare_step_if(self) -> None:
        self.write(".github/scripts/plan.py", _SAMPLE_PLAN_SCRIPT)
        self.write(".github/workflows/ci-pre.yml", _REUSABLE_CI_PRE)
        self.write(
            ".github/workflows/ci.yml",
            "name: CI\non: push\njobs:\n"
            "  # ci-plan: .github/scripts/plan.py::WorkflowPlan\n"
            "  plan:\n"
            "    runs-on: ubuntu-24.04\n"
            "    outputs:\n"
            "      plan: ${{ steps.p.outputs.plan }}\n"
            "    steps: [{id: p, run: echo p}]\n"
            "  consumer:\n"
            "    needs: plan\n"
            "    if: ${{ fromJSON(needs.plan.outputs.plan).run_ci_pre }}\n"
            "    runs-on: ubuntu-24.04\n"
            "    env:\n"
            "      BOGUS_ENV: ${{ fromJSON(needs.plan.outputs.plan).no_such_env_field }}\n"
            "    steps:\n"
            "      - name: bare-step-if\n"
            "        if: fromJSON(needs.plan.outputs.plan).no_such_step_if_field\n"
            "        uses: actions/checkout@v4\n"
            "        with:\n"
            "          ref: ${{ fromJSON(needs.plan.outputs.plan || '{}').no_such_with_field }}\n"
            "  reusable:\n"
            "    needs: plan\n"
            "    uses: ./.github/workflows/ci-pre.yml\n"
            "    with:\n"
            "      run-janitor: ${{ fromJSON(needs.plan.outputs.plan).no_such_job_with }}\n",
        )
        violations = [f for f in self.findings() if f.status == Status.VIOLATION]
        msgs = [f.message for f in violations]
        self.assertTrue(any("unknown field `no_such_env_field`" in m for m in msgs), msgs)
        self.assertTrue(any("unknown field `no_such_step_if_field`" in m for m in msgs), msgs)
        self.assertTrue(any("unknown field `no_such_with_field`" in m for m in msgs), msgs)
        self.assertTrue(any("unknown field `no_such_job_with`" in m for m in msgs), msgs)

    def test_direct_enforcement_zero_baseline_even_when_preexisting_at_merge_base(self) -> None:
        identity = ("-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false")

        def git(*args: str) -> str:
            done = run_captured(["git", *identity, "-c", "core.hooksPath=/dev/null", *args], cwd=self.root)
            self.assertTrue(done.ok, done.stderr)
            return done.stdout.strip()

        git("init", "-q", "-b", "main")
        self.write(".github/scripts/plan.py", _SAMPLE_PLAN_SCRIPT)
        self.write(
            ".github/workflows/ci.yml",
            "name: CI\non: push\njobs:\n"
            "  # ci-plan: .github/scripts/plan.py::WorkflowPlan\n"
            "  plan:\n"
            "    runs-on: ubuntu-24.04\n"
            "    outputs:\n"
            "      plan: ${{ steps.p.outputs.plan }}\n"
            "    steps: [{id: p, run: echo p}]\n"
            "  worker:\n"
            "    needs: plan\n"
            "    if: ${{ fromJSON(needs.plan.outputs.plan).run_ci_pre }}\n"
            "    runs-on: ubuntu-24.04\n"
            "    env:\n"
            "      BASE: ${{ github.event.merge_group.base_sha }}\n"
            "    steps: [{run: echo w}]\n",
        )
        git("add", "-A")
        git("commit", "-q", "-m", "base")
        base_sha = git("rev-parse", "HEAD")
        git("update-ref", "refs/remotes/origin/main", base_sha)
        git("checkout", "-q", "-b", "topic")
        self.write("README.md", "touch\n")
        git("add", "-A")
        git("commit", "-q", "-m", "unrelated")

        found = check_gen_043(self.root, env={})
        g_findings = [f for f in found if "GEN-043g" in f.message]
        self.assertEqual(1, len(g_findings), found)
        self.assertEqual(Status.VIOLATION, g_findings[0].status)
        self.assertEqual(1, cli_main(["workflow-gates", "--repo", str(self.root)]))

    def test_wired_into_local_gate_lint_and_precheck(self) -> None:
        self.write(".github/scripts/plan.py", _SAMPLE_PLAN_SCRIPT)
        self.write("local-gate.toml", '[gate]\nrun = ["true"]\n')
        self.write(
            ".github/workflows/ci.yml",
            "name: CI\non: push\njobs:\n"
            "  # ci-plan: .github/scripts/plan.py::WorkflowPlan\n"
            "  plan:\n"
            "    runs-on: ubuntu-24.04\n"
            "    outputs:\n"
            "      plan: ${{ steps.p.outputs.plan }}\n"
            "    steps: [{id: p, run: echo p}]\n"
            "  worker:\n"
            "    needs: plan\n"
            "    if: ${{ fromJSON(needs.plan.outputs.plan).run_ci_pre }}\n"
            "    runs-on: ubuntu-24.04\n"
            "    env:\n"
            "      BASE: ${{ github.event.merge_group.base_sha }}\n"
            "    steps: [{run: echo w}]\n",
        )
        self.assertEqual(1, cli_main(["local-gate", "lint", "--repo", str(self.root)]))
        self.assertEqual(1, cli_main(["workflow-gates", "--repo", str(self.root)]))

    def test_red_fails_closed_when_pyyaml_missing_or_ast_unavailable(self) -> None:
        wf_text = (
            "name: CI\non: push\njobs:\n"
            "  # ci-plan: .github/scripts/plan.py::WorkflowPlan\n"
            "  plan:\n"
            "    runs-on: ubuntu-24.04\n"
            "    outputs:\n"
            "      plan: ${{ steps.p.outputs.plan }}\n"
            "    steps: [{id: p, run: echo p}]\n"
            "  worker:\n"
            "    needs: plan\n"
            "    if: ${{ fromJSON(needs.plan.outputs.plan).run_ci_pre }}\n"
            "    runs-on: ubuntu-24.04\n"
            "    steps: [{run: echo w}]\n"
        )
        self.write(".github/scripts/plan.py", _SAMPLE_PLAN_SCRIPT)
        self.write(".github/workflows/ci.yml", wf_text)

        missing_pyyaml = WorkflowParseResult(None, "PyYAML is not installed")
        with mock.patch("ci_lint.rules.typed_plan.parse_workflow_ast", return_value=missing_pyyaml):
            found = [f for f in self.findings() if "GEN-043g" in f.message]
            self.assertEqual(1, len(found), found)
            self.assertEqual(Status.VIOLATION, found[0].status)
            self.assertEqual(".github/workflows/ci.yml", found[0].path)
            self.assertIn("PyYAML is not installed", found[0].message)
            self.assertIn("PyYAML", found[0].fix)
            self.assertEqual(1, cli_main(["workflow-gates", "--repo", str(self.root)]))

        unexpected_none = WorkflowParseResult(None, None)
        with mock.patch("ci_lint.rules.typed_plan.parse_workflow_ast", return_value=unexpected_none):
            found_none = [f for f in self.findings() if "GEN-043g" in f.message]
            self.assertEqual(1, len(found_none), found_none)
            self.assertEqual(Status.VIOLATION, found_none[0].status)

        with mock.patch.dict(sys.modules, {"yaml": None}):
            direct = check_typed_plan_contract(self.root, ".github/workflows/ci.yml", {"jobs": {}}, wf_text)
        g_direct = [f for f in direct if "GEN-043g" in f.message]
        self.assertEqual(1, len(g_direct), direct)
        self.assertEqual(Status.VIOLATION, g_direct[0].status)
        self.assertIn("PyYAML is not installed", g_direct[0].message)


class WiringAndLiveSmokeTests(unittest.TestCase):
    def test_registered_in_yaml_dependent_rules(self) -> None:
        self.assertIn(RULE, YAML_DEPENDENT_RULES)

    @requires_yaml_tooling
    def test_live_smoke_against_migrated_soldr2_workflows(self) -> None:
        if not (SOLDR2_ROOT / ".git").exists():
            self.skipTest("local soldr2 checkout not present")
        findings = check_gen_043(SOLDR2_ROOT, env={})
        # GEN-043a..f remain clean across all four migrated workflows; GEN-043g is
        # clean across ci-pre/cache-budget/_build-and-test while auto-release.yml:1462
        # awaits forge-ci/soldr#5798 migration.
        gen_af_violations = [
            f
            for f in findings
            if f.path in MIGRATED_SOLDR2_WORKFLOWS and f.status == Status.VIOLATION and "GEN-043g" not in f.message
        ]
        self.assertEqual([], gen_af_violations, [f.render() for f in gen_af_violations])
        gen_g_clean_workflows = MIGRATED_SOLDR2_WORKFLOWS - {".github/workflows/auto-release.yml"}
        gen_g_violations = [
            f
            for f in findings
            if f.path in gen_g_clean_workflows and f.status == Status.VIOLATION and "GEN-043g" in f.message
        ]
        self.assertEqual([], gen_g_violations, [f.render() for f in gen_g_violations])


if __name__ == "__main__":
    unittest.main()
