# pyright: strict
"""Unit tests for `ci_lint.gha_ast`: line-preserving PyYAML Workflow AST,
recursive-descent `${{ ... }}` Expression Parser, and `ConsumerSlot` AST walker."""

from __future__ import annotations

import sys
import types
import unittest
from unittest import mock

from ci_lint.gha_ast import (
    DOWNSTREAM_GATED_SLOTS,
    BinaryOp,
    BinaryOpNode,
    CallNode,
    ConsumerSlot,
    IdentNode,
    IndexAccessNode,
    LiteralKind,
    LiteralNode,
    OutputNamespace,
    PropAccessNode,
    UnaryOp,
    UnaryOpNode,
    WorkflowParseResult,
    expr_calls_status_override,
    expr_guarantees_need_success,
    extract_fromjson_accesses,
    maximal_prop_chains,
    parse_expression,
    parse_workflow_ast,
    prop_chain,
    walk_expr,
    walk_workflow,
)
from ci_lint.tests.helpers import requires_yaml_tooling


class ExpressionParserTests(unittest.TestCase):
    def test_precedence_or_and_eq_cmp_unary_postfix(self) -> None:
        parsed = parse_expression(
            "!cancelled() && needs.ci-mode.result == 'success' || fromJSON(needs.ci-mode.outputs.plan).count >= 2"
        )
        self.assertIsNone(parsed.error)
        node = parsed.node
        self.assertIsInstance(node, BinaryOpNode)
        assert isinstance(node, BinaryOpNode)
        self.assertEqual(node.op, BinaryOp.OR)
        self.assertIsInstance(node.left, BinaryOpNode)
        assert isinstance(node.left, BinaryOpNode)
        self.assertEqual(node.left.op, BinaryOp.AND)
        self.assertIsInstance(node.left.left, UnaryOpNode)
        assert isinstance(node.left.left, UnaryOpNode)
        self.assertEqual(node.left.left.op, UnaryOp.NOT)
        self.assertEqual(node.left.left.operand, CallNode("cancelled", ()))

        self.assertIsInstance(node.right, BinaryOpNode)
        assert isinstance(node.right, BinaryOpNode)
        self.assertEqual(node.right.op, BinaryOp.GE)
        self.assertEqual(node.right.right, LiteralNode(LiteralKind.NUMBER, "2"))

    def test_single_quoted_string_escaping_and_braces_inside_string(self) -> None:
        parsed = parse_expression("inputs.msg == 'it''s }} && github.event.pull_request.head.sha'")
        self.assertIsNone(parsed.error)
        node = parsed.node
        self.assertIsInstance(node, BinaryOpNode)
        assert isinstance(node, BinaryOpNode)
        self.assertEqual(
            node.right,
            LiteralNode(LiteralKind.STR, "it's }} && github.event.pull_request.head.sha"),
        )
        self.assertEqual(maximal_prop_chains(node), (("inputs", "msg"),))

    def test_prop_chain_supports_dot_and_bracket_index_and_wildcards(self) -> None:
        parsed = parse_expression("github.event['merge_group'].base_sha")
        self.assertIsNone(parsed.error)
        assert parsed.node is not None
        self.assertIsInstance(parsed.node, PropAccessNode)
        self.assertEqual(prop_chain(parsed.node), ("github", "event", "merge_group", "base_sha"))

        wild = parse_expression("needs.*.result")
        self.assertIsNone(wild.error)
        assert wild.node is not None
        self.assertEqual(prop_chain(wild.node), ("needs", "*", "result"))

    def test_index_access_with_dynamic_index_walks_both_sides(self) -> None:
        parsed = parse_expression("github.event.pull_request[github.event.push.ref]")
        self.assertIsNone(parsed.error)
        assert parsed.node is not None
        self.assertIsInstance(parsed.node, IndexAccessNode)
        self.assertIsNone(prop_chain(parsed.node))
        self.assertEqual(
            maximal_prop_chains(parsed.node),
            (("github", "event", "pull_request"), ("github", "event", "push", "ref")),
        )

    def test_literals_bool_null_number_and_ident(self) -> None:
        self.assertEqual(parse_expression("true").node, LiteralNode(LiteralKind.BOOL, True))
        self.assertEqual(parse_expression("FALSE").node, LiteralNode(LiteralKind.BOOL, False))
        self.assertEqual(parse_expression("null").node, LiteralNode(LiteralKind.NULL, None))
        self.assertEqual(parse_expression("-42").node, UnaryOpNode(UnaryOp.NEG, LiteralNode(LiteralKind.NUMBER, "42")))
        self.assertEqual(parse_expression("ci-mode").node, IdentNode("ci-mode"))

    def test_walk_expr_visits_every_node(self) -> None:
        parsed = parse_expression("always() && !cancelled() && fromJSON(needs.plan.outputs.plan || '{}').ok")
        assert parsed.node is not None
        nodes = tuple(walk_expr(parsed.node))
        self.assertTrue(any(isinstance(n, CallNode) and n.name == "always" for n in nodes))
        self.assertTrue(any(isinstance(n, CallNode) and n.name == "fromJSON" for n in nodes))
        self.assertTrue(expr_calls_status_override(parsed.node))

    def test_status_override_ignores_string_literals(self) -> None:
        parsed = parse_expression("needs.plan.outputs.label == 'always()'")
        assert parsed.node is not None
        self.assertFalse(expr_calls_status_override(parsed.node))

    def test_extract_fromjson_accesses_tracks_fallback_fields_and_result_guard_order(self) -> None:
        guarded = parse_expression(
            "always() && !cancelled() && needs.gate.result == 'success' && fromJSON(needs.gate.outputs.plan).mode == 'full'"
        )
        assert guarded.node is not None
        self.assertTrue(expr_guarantees_need_success(guarded.node, "gate"))
        accesses = extract_fromjson_accesses(guarded.node)
        self.assertEqual(len(accesses), 1)
        a = accesses[0]
        self.assertEqual(a.namespace, OutputNamespace.NEEDS)
        self.assertEqual(a.producer_id, "gate")
        self.assertEqual(a.output_key, "plan")
        self.assertEqual(a.fields, ("mode",))
        self.assertFalse(a.has_fallback)
        self.assertEqual(a.cmp_op, BinaryOp.EQ)
        self.assertEqual(a.cmp_literal, "full")
        self.assertTrue(a.guarded_by_result_success)

        wrong_order = parse_expression(
            "always() && fromJSON(needs.gate.outputs.plan).allow && needs.gate.result == 'success'"
        )
        assert wrong_order.node is not None
        accesses_wrong = extract_fromjson_accesses(wrong_order.node)
        self.assertEqual(len(accesses_wrong), 1)
        self.assertFalse(accesses_wrong[0].guarded_by_result_success)

        with_fb = parse_expression("fromJSON(steps.decide.outputs.plan || '{}').nested.flag")
        assert with_fb.node is not None
        accesses_fb = extract_fromjson_accesses(with_fb.node)
        self.assertEqual(len(accesses_fb), 1)
        self.assertEqual(accesses_fb[0].namespace, OutputNamespace.STEPS)
        self.assertEqual(accesses_fb[0].fields, ("nested", "flag"))
        self.assertTrue(accesses_fb[0].has_fallback)

    def test_malformed_expressions_return_error_without_raising(self) -> None:
        for bad in ("", "'unterminated", "a &&", "foo(1, )"):
            res = parse_expression(bad)
            self.assertIsNone(res.node, bad)
            self.assertIsNotNone(res.error, bad)


@requires_yaml_tooling
class WorkflowAstTests(unittest.TestCase):
    def test_line_preserving_ast_plan_binding_does_not_bleed_into_preceding_job(self) -> None:
        yml = (
            "name: CI\n"
            "on: [push, pull_request]\n"
            "jobs:\n"
            "  pre-job:\n"
            "    runs-on: ubuntu-24.04\n"
            "    steps:\n"
            "      - run: echo pre\n"
            "\n"
            "  # ci-plan: .github/scripts/ci_plan.py::CiPlan\n"
            "  ci-mode:\n"
            "    runs-on: ubuntu-24.04\n"
            "    outputs:\n"
            "      plan: ${{ steps.decide.outputs.plan }}\n"
            "    steps:\n"
            "      - id: decide\n"
            "        run: echo plan\n"
            "  # ci-plan: .github/scripts/gate.py::GatePlan\n"
            "  stage-gate:\n"
            "    needs: [ci-mode]\n"
            "    runs-on: ubuntu-24.04\n"
            "    steps:\n"
            "      - run: echo gate\n"
            "  leaf:\n"
            "    needs: stage-gate\n"
            "    runs-on: ${{ vars.FORGE_QUICK_LABELS != '' && github.event_name != 'pull_request' && fromJSON(vars.FORGE_QUICK_LABELS) || 'ubuntu-24.04' }}\n"
            "    env:\n"
            "      VAL: ${{ 'a }} b' }}\n"
            "    steps:\n"
            "      - name: multi\n"
            "        run: |\n"
            "          echo first\n"
            "          echo ${{ github.event.merge_group.base_sha }}\n"
        )
        res = parse_workflow_ast(".github/workflows/ci.yml", yml)
        self.assertIsNone(res.error)
        wf = res.workflow
        assert wf is not None

        # Only ci-mode and stage-gate own `# ci-plan:` bindings; pre-job must NOT steal ci-mode's comment.
        self.assertEqual(wf.planner_job_ids(), frozenset({"ci-mode", "stage-gate"}))
        # Downstream excludes both pre-job (unrelated root) and stage-gate (itself a `# ci-plan:` job).
        self.assertEqual(wf.downstream_of_planners(), frozenset({"leaf"}))

        walked = list(walk_workflow(wf, slots=DOWNSTREAM_GATED_SLOTS, job_ids=wf.downstream_of_planners()))
        # `runs-on:` is excluded by DOWNSTREAM_GATED_SLOTS; `env.VAL` and `step.run` are visited with exact lines.
        self.assertEqual([w.slot for w in walked], [ConsumerSlot.JOB_ENV, ConsumerSlot.STEP_RUN])
        self.assertEqual(walked[0].expr.ast, LiteralNode(LiteralKind.STR, "a }} b"))
        self.assertEqual(walked[0].expr.line, 27)
        self.assertEqual(walked[1].expr.line, 32)
        assert walked[1].expr.ast is not None
        self.assertEqual(prop_chain(walked[1].expr.ast), ("github", "event", "merge_group", "base_sha"))


class WorkflowAstFailClosedTests(unittest.TestCase):
    def test_missing_pyyaml_fails_closed(self) -> None:
        with mock.patch.dict(sys.modules, {"yaml": None}):
            res = parse_workflow_ast(".github/workflows/ci.yml", "name: CI\njobs:\n  lint:\n    steps: []\n")
        self.assertEqual(res, WorkflowParseResult(None, "PyYAML is not installed"))

    def test_malformed_yaml_fails_closed(self) -> None:
        try:
            import yaml as _yaml  # noqa: F401  # pyright: ignore[reportMissingTypeStubs]
        except ImportError:

            class _FakeYamlError(Exception):
                pass

            fake_yaml = types.SimpleNamespace(
                YAMLError=_FakeYamlError,
                SafeLoader=object,
                compose=mock.Mock(side_effect=_FakeYamlError("expected ',' or ']', got '<stream end>'")),
            )
            with mock.patch.dict(sys.modules, {"yaml": fake_yaml}):
                res = parse_workflow_ast(".github/workflows/ci.yml", "jobs:\n  lint: [unclosed\n")
        else:
            res = parse_workflow_ast(".github/workflows/ci.yml", "jobs:\n  lint: [unclosed\n")
        self.assertIsNone(res.workflow)
        self.assertIsNotNone(res.error)
        assert res.error is not None
        self.assertTrue(res.error.startswith("PyYAML compose error: "), res.error)


if __name__ == "__main__":
    unittest.main()
