"""Tests for `ci_lint.workflow_dsl` (`GEN-043f`, forge-ci/soldr#5607):

- Stage-1 frozen `@dataclass` JSON serialization (`write_typed_plan`, `serialize_typed_plan`)
- Typed expression AST (`PlanRef[T]`, `Expr[T]`, `when_plan`, `when_gated`, `.eq()`, `.ne()`)
- `RUN-004`/`RUN-006`-compliant runner helpers verified directly by `check_run_004` and `check_run_006`
- Deterministic `WorkflowSpec` -> YAML rendering & `check_workflow_sync` verified by `check_gen_043`
- Static `basedpyright --strict` negative proof: field typos, `Expr[str]` in `when_plan`/`when_gated`,
  and invalid `Enum` literals fail type-checking statically while valid usage passes with 0 errors.
"""

from __future__ import annotations

import json
import shutil
import tempfile
import unittest
from dataclasses import dataclass
from enum import Enum
from pathlib import Path

from ci_lint.proc import run_captured
from ci_lint.rules.forge_quick import check_run_004, check_run_006
from ci_lint.rules.workflow_gates import check_gen_043
from ci_lint.tests.helpers import requires_yaml_tooling
from ci_lint.workflow_dsl import (
    ConcurrencySpec,
    JobSpec,
    KeyValue,
    StepSpec,
    WorkflowSpec,
    and_expr,
    check_workflow_sync,
    forge_pool_runs_on,
    forge_quick_runs_on,
    not_expr,
    plan_ref,
    render_workflow_yaml,
    routed_quick_runs_on,
    serialize_typed_plan,
    when_gated,
    when_plan,
    write_typed_plan,
)

REPO_ROOT = Path(__file__).resolve().parents[2]


class PlanMode(Enum):
    QUICK = "quick"
    FULL = "full"


@dataclass(frozen=True)
class NestedConfig:
    run_extra: bool


@dataclass(frozen=True)
class SamplePlan:
    run_ci_pre: bool
    run_janitor: bool
    mode: PlanMode
    timeout_mins: int
    tags: tuple[str, ...]
    nested: NestedConfig
    reason: str


@dataclass
class MutablePlan:
    ok: bool


class SerializationTests(unittest.TestCase):
    def test_write_typed_plan_serializes_frozen_dataclass_to_single_line_json(self) -> None:
        plan = SamplePlan(
            run_ci_pre=True,
            run_janitor=False,
            mode=PlanMode.FULL,
            timeout_mins=15,
            tags=("a", "b"),
            nested=NestedConfig(run_extra=True),
            reason="main\npush",
        )
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "github_output.txt"
            encoded = write_typed_plan(plan, out)
            raw_line = out.read_text(encoding="utf-8")
        self.assertEqual(raw_line, f"plan={encoded}\n")
        self.assertNotIn("\n", encoded)
        parsed = json.loads(encoded)
        self.assertEqual(
            parsed,
            {
                "run_ci_pre": True,
                "run_janitor": False,
                "mode": "full",
                "timeout_mins": 15,
                "tags": ["a", "b"],
                "nested": {"run_extra": True},
                "reason": "main\npush",
            },
        )

    def test_rejects_non_frozen_dataclass_and_bad_key(self) -> None:
        with self.assertRaises(TypeError):
            serialize_typed_plan(MutablePlan(ok=True))
        with self.assertRaises(ValueError):
            write_typed_plan(NestedConfig(run_extra=True), None, key="bad key\n")


class TypedExprAndGateTests(unittest.TestCase):
    def test_plan_ref_and_gate_builders_emit_canonical_expressions_and_needs(self) -> None:
        plan = plan_ref("plan", SamplePlan, script_path=".github/scripts/sample_plan.py")
        gate = plan_ref("pre_publish_gate", SamplePlan)

        f_ci = plan.field(lambda p: p.run_ci_pre)
        f_extra = plan.field(lambda p: p.nested.run_extra)
        f_mode = plan.field(lambda p: p.mode)

        g_unbridged = when_plan(f_ci)
        self.assertEqual("${{ fromJSON(needs.plan.outputs.plan).run_ci_pre }}", g_unbridged.expression)
        self.assertEqual(("plan",), g_unbridged.needs)
        self.assertFalse(g_unbridged.is_bridged)

        g_nested = when_plan(f_extra)
        self.assertEqual("${{ fromJSON(needs.plan.outputs.plan).nested.run_extra }}", g_nested.expression)

        g_enum = when_plan(f_mode.eq(PlanMode.FULL))
        self.assertEqual("${{ fromJSON(needs.plan.outputs.plan).mode == 'full' }}", g_enum.expression)

        g_bridged = when_gated(gate.field(lambda p: p.run_janitor))
        self.assertEqual(
            "${{ always() && !cancelled() && needs.pre_publish_gate.result == 'success' "
            "&& fromJSON(needs.pre_publish_gate.outputs.plan).run_janitor }}",
            g_bridged.expression,
        )
        self.assertEqual(("pre_publish_gate",), g_bridged.needs)
        self.assertTrue(g_bridged.is_bridged)

        neg = not_expr(f_ci)
        self.assertEqual("!fromJSON(needs.plan.outputs.plan).run_ci_pre", neg.raw)
        combo = and_expr(f_ci, f_mode.ne(PlanMode.QUICK))
        self.assertEqual(("plan",), combo.needs_jobs)
        self.assertEqual("# ci-plan: .github/scripts/sample_plan.py::SamplePlan", plan.binding().comment())

    def test_runtime_rejects_unknown_field_and_non_frozen_schema(self) -> None:
        with self.assertRaises(TypeError):
            plan_ref("plan", MutablePlan)
        plan = plan_ref("plan", SamplePlan)
        with self.assertRaises(AttributeError):
            plan.field(lambda p: getattr(p, "no_such_field"))


@requires_yaml_tooling
class WorkflowRenderAndPolicyComplianceTests(unittest.TestCase):
    def test_runner_trust_checks_pr_metadata_without_event_name(self) -> None:
        for labels, builder in (("QUICK", forge_quick_runs_on), ("POOL", forge_pool_runs_on)):
            with self.subTest(labels=labels):
                self.assertEqual(
                    "${{ vars.FORGE_" + labels + "_LABELS != '' && "
                    "((!github.base_ref && !github.event.pull_request) || "
                    "github.event.pull_request.head.repo.full_name == github.repository) "
                    "&& fromJSON(vars.FORGE_" + labels + "_LABELS) || 'ubuntu-24.04' }}",
                    builder(),
                )
                self.assertEqual(("self-hosted", "forge-" + labels.lower()), builder(private=True))
                self.assertNotIn("github.", builder(trust_guard=False))

    def test_generated_workflow_passes_gen043_run004_run006_and_sync_check(self) -> None:
        plan = plan_ref("plan", SamplePlan, script_path=".github/scripts/sample_plan.py")
        spec = WorkflowSpec(
            name="Typed Demo",
            header_comment="GENERATED by workflow_dsl test",
            on_block="push:\n  branches: [main]\nworkflow_dispatch:",
            concurrency=ConcurrencySpec(group="typed-demo-${{ github.ref }}", cancel_in_progress=True),
            permissions=(KeyValue("contents", "read"),),
            jobs=(
                JobSpec(
                    job_id="plan",
                    name="Plan",
                    plan_binding=plan.binding(),
                    runs_on=forge_quick_runs_on(),
                    timeout_minutes=5,
                    outputs=(
                        KeyValue("plan", "${{ steps.decide.outputs.plan }}"),
                        KeyValue("quick-runs-on", "${{ steps.route.outputs.quick-runs-on || '\"ubuntu-24.04\"' }}"),
                    ),
                    steps=(
                        StepSpec(
                            name="Decide",
                            id="decide",
                            run="python3 .github/scripts/sample_plan.py",
                        ),
                        StepSpec(
                            name="Route",
                            id="route",
                            env=(KeyValue("FORGE_QUICK_LABELS", "${{ vars.FORGE_QUICK_LABELS }}"),),
                            run="echo quick-runs-on=ubuntu-24.04 >> $GITHUB_OUTPUT",
                        ),
                    ),
                ),
                JobSpec(
                    job_id="ci-pre",
                    name="CI Pre",
                    gate=when_plan(plan.field(lambda p: p.run_ci_pre)),
                    uses="./.github/workflows/ci-pre.yml",
                    with_inputs=(
                        KeyValue("run-janitor", plan.field(lambda p: p.run_janitor)),
                        KeyValue("max-mins", plan.field(lambda p: p.timeout_mins)),
                    ),
                ),
                JobSpec(
                    job_id="full-runner",
                    name="Full Runner",
                    gate=when_gated(plan.field(lambda p: p.mode).eq(PlanMode.FULL)),
                    runs_on=routed_quick_runs_on("plan"),
                    timeout_minutes=5,
                    env=(
                        KeyValue("TAGS", plan.field(lambda p: p.tags).as_gha()),
                        KeyValue("EXTRA", plan.field(lambda p: p.nested.run_extra)),
                    ),
                    steps=(StepSpec(run="echo full"),),
                ),
            ),
        )
        rendered = render_workflow_yaml(spec)
        self.assertIn("# ci-plan: .github/scripts/sample_plan.py::SamplePlan", rendered)
        self.assertIn("needs: plan", rendered)
        self.assertIn("FORGE_POOL_LABELS", str(forge_pool_runs_on()))
        self.assertEqual(("self-hosted", "forge-quick"), forge_quick_runs_on(private=True))

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            script = root / ".github" / "scripts" / "sample_plan.py"
            script.parent.mkdir(parents=True)
            script.write_text(
                "from dataclasses import dataclass\n"
                "from enum import Enum\n"
                "class PlanMode(Enum):\n"
                "    QUICK = 'quick'\n"
                "    FULL = 'full'\n"
                "@dataclass(frozen=True)\n"
                "class NestedConfig:\n"
                "    run_extra: bool\n"
                "@dataclass(frozen=True)\n"
                "class SamplePlan:\n"
                "    run_ci_pre: bool\n"
                "    run_janitor: bool\n"
                "    mode: PlanMode\n"
                "    timeout_mins: int\n"
                "    tags: tuple[str, ...]\n"
                "    nested: NestedConfig\n"
                "    reason: str\n",
                encoding="utf-8",
            )
            reusable = root / ".github" / "workflows" / "ci-pre.yml"
            reusable.parent.mkdir(parents=True)
            reusable.write_text(
                "name: CI Pre\n"
                "on:\n"
                "  workflow_call:\n"
                "    inputs:\n"
                "      run-janitor:\n"
                "        type: boolean\n"
                "      max-mins:\n"
                "        type: number\n"
                "jobs:\n"
                "  ok:\n"
                "    runs-on: ubuntu-24.04\n"
                "    steps: [{run: echo ok}]\n",
                encoding="utf-8",
            )
            wf_path = root / ".github" / "workflows" / "demo.yml"
            wf_path.write_text(rendered, encoding="utf-8")

            self.assertTrue(check_workflow_sync(spec, wf_path).in_sync)
            wf_path.write_text(rendered + "# drift\n", encoding="utf-8")
            drifted = check_workflow_sync(spec, wf_path)
            self.assertFalse(drifted.in_sync)
            self.assertIn("# drift", drifted.diff)

            wf_path.write_text(rendered, encoding="utf-8")
            self.assertEqual([], check_gen_043(root, env={}))
            self.assertEqual([], check_run_004(root))
            self.assertEqual([], check_run_006(root))


class BasedpyrightStrictProofTests(unittest.TestCase):
    """Prove `basedpyright --strict` rejects typos, `Expr[str]` in `when_plan`, and bad Enum literals."""

    def test_basedpyright_strict_rejects_typo_type_mismatch_and_bad_enum_and_accepts_valid(self) -> None:
        exe = shutil.which("basedpyright")
        if exe is None:
            self.skipTest("basedpyright is not on PATH in this environment")

        common_header = (
            "# pyright: strict\n"
            "from dataclasses import dataclass\n"
            "from enum import Enum\n"
            "from ci_lint.workflow_dsl import plan_ref, when_gated, when_plan\n\n"
            "class Mode(Enum):\n"
            "    QUICK = 'quick'\n"
            "    FULL = 'full'\n\n"
            "@dataclass(frozen=True)\n"
            "class MyPlan:\n"
            "    run_ci: bool\n"
            "    mode: Mode\n"
            "    label: str\n\n"
            "plan = plan_ref('plan', MyPlan)\n"
        )
        valid_src = (
            common_header
            + "g1 = when_plan(plan.field(lambda p: p.run_ci))\n"
            + "g2 = when_gated(plan.field(lambda p: p.mode).eq(Mode.FULL))\n"
        )
        invalid_src = (
            common_header
            + "bad_typo = when_plan(plan.field(lambda p: p.run_c))\n"
            + "bad_str = when_plan(plan.field(lambda p: p.label))\n"
            + "bad_enum = when_gated(plan.field(lambda p: p.mode).eq('bogus'))\n"
        )

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg = root / "pyrightconfig.json"
            cfg.write_text(
                json.dumps({"extraPaths": [str(REPO_ROOT)], "typeCheckingMode": "strict", "pythonVersion": "3.11"}),
                encoding="utf-8",
            )
            valid_file = root / "valid_dsl.py"
            invalid_file = root / "invalid_dsl.py"
            valid_file.write_text(valid_src, encoding="utf-8")
            invalid_file.write_text(invalid_src, encoding="utf-8")

            ok_res = run_captured([exe, "-p", str(cfg), str(valid_file)], cwd=root, timeout=60)
            self.assertEqual(0, ok_res.returncode, ok_res.stdout + ok_res.stderr)

            bad_res = run_captured([exe, "-p", str(cfg), str(invalid_file)], cwd=root, timeout=60)
            self.assertNotEqual(0, bad_res.returncode, "expected basedpyright --strict to fail")
            combined = bad_res.stdout + bad_res.stderr
            self.assertIn("run_c", combined)
            self.assertIn("PlanField[str]", combined)
            self.assertIn("Mode", combined)


if __name__ == "__main__":
    unittest.main()
