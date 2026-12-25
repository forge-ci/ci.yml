"""RUN-008: a private repository never uses a GitHub-hosted runner
(forge-ci/ci.yml#684) -- ci_lint/rules/private_hosted.py."""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from ci_lint.finding import Finding, Status
from ci_lint.fleet import check_workflows
from ci_lint.precheck import render_text, run_precheck
from ci_lint.rules.forge_quick import check_run_004, check_run_006
from ci_lint.rules.private_hosted import check_run_008, hosted_hits, repo_visibility
from ci_lint.tests.helpers import requires_yaml_tooling

POOL_SELECT = "forge-ci/ci.yml/actions/pool-select@f8fc3b6771d6fb9ca5444d86e7a88ef04a3057b7"
NO_EVENT = {"GITHUB_EVENT_PATH": "", "GITHUB_WORKSPACE": "", "GITHUB_REPOSITORY": "", "ACT": ""}


def _repo(tmp: str, files: dict[str, str]) -> Path:
    root = Path(tmp)
    for name, text in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return root


def _wf(jobs: str, on: str = "[push]") -> str:
    return f"name: ci\non: {on}\njobs:\n{jobs}"


def _job(runs_on: str, extra: str = "", name: str = "lint") -> str:
    return f"  {name}:\n    runs-on: {runs_on}\n{extra}    steps:\n      - run: echo hi\n"


def _hits(files: dict[str, str]) -> list[Finding]:
    with tempfile.TemporaryDirectory() as tmp:
        return hosted_hits(_repo(tmp, files))


def _one(jobs: str) -> list[Finding]:
    return _hits({".github/workflows/ci.yml": _wf(jobs)})


@requires_yaml_tooling
class HostedFormsTest(unittest.TestCase):
    def assert_hit(self, findings: list[Finding], label: str) -> None:
        self.assertEqual(1, len(findings), [f.message for f in findings])
        self.assertEqual("RUN-008", findings[0].rule)
        self.assertEqual(Status.VIOLATION, findings[0].status)
        self.assertIn(label, findings[0].message)

    def test_plain_labels(self) -> None:
        for label in (
            "ubuntu-latest",
            "ubuntu-24.04",
            "ubuntu-24.04-arm",
            "ubuntu-slim",
            "windows-2025",
            "windows-11-arm",
            "windows-latest-8-cores",
            "macos-15-intel",
            "macos-26-xlarge",
            "Ubuntu-Latest",
        ):
            with self.subTest(label=label):
                findings = _one(_job(label))
                self.assert_hit(findings, label)
                self.assertEqual(5, findings[0].line)

    def test_list_form(self) -> None:
        self.assert_hit(_one(_job("[ubuntu-24.04]")), "ubuntu-24.04")

    def test_group_and_labels(self) -> None:
        self.assert_hit(_one(_job("{group: forge, labels: ubuntu-latest}")), "ubuntu-latest")
        self.assert_hit(_one(_job("{group: forge, labels: [ubuntu-24.04]}")), "ubuntu-24.04")
        self.assert_hit(_one(_job("{group: GitHub Actions}")), "GitHub Actions")

    def test_expression_fallbacks(self) -> None:
        for expr in (
            "${{ vars.X || 'ubuntu-latest' }}",
            "${{ vars.X != '' && fromJSON(vars.X) || 'ubuntu-latest' }}",
            "${{ fromJSON(vars.X || '\"ubuntu-latest\"') }}",
            "${{ fromJSON(vars.X || '[\"ubuntu-latest\"]') }}",
            "${{ github.event_name == 'push' && 'forge-quick' || 'ubuntu-latest' }}",
            "${{ format('ubuntu-{0}', vars.V || 'latest') }}",
            "ubuntu-${{ vars.V }}",
        ):
            with self.subTest(expr=expr):
                self.assert_hit(_one(_job(json.dumps(expr))), "ubuntu-")

    def test_matrix_values(self) -> None:
        cases = {
            "list": ("${{ matrix.os }}", "      matrix:\n        os: [forge-quick, windows-2025]\n"),
            "include": ("${{ matrix.os }}", "      matrix:\n        include:\n          - os: windows-2025\n"),
            "field": ("${{ matrix.t.runner }}", "      matrix:\n        t:\n          - {runner: windows-2025}\n"),
            "json": ("${{ matrix.os }}", "      matrix:\n        os: ${{ fromJSON('[\"windows-2025\"]') }}\n"),
            "whole": ("${{ matrix.os }}", '      matrix: ${{ fromJSON(\'{"os":["forge-pool","windows-2025"]}\') }}\n'),
            "index": ("${{ matrix['os'] }}", "      matrix:\n        os: [windows-2025]\n"),
        }
        for name, (runs_on, matrix) in cases.items():
            with self.subTest(name=name):
                self.assert_hit(_one(_job(runs_on, "    strategy:\n" + matrix)), "windows-2025")

    def test_matrix_from_needs_output(self) -> None:
        jobs = (
            "  plan:\n    runs-on: forge-quick\n    outputs:\n"
            "      os: ${{ vars.OS || '[\"windows-2025\"]' }}\n    steps:\n      - run: echo\n"
            + _job(
                "${{ matrix.os }}",
                "    needs: plan\n    strategy:\n      matrix:\n        os: ${{ fromJSON(needs.plan.outputs.os) }}\n",
            )
        )
        self.assert_hit(_one(jobs), "windows-2025")

    def test_needs_output_written_by_a_script(self) -> None:
        jobs = (
            "  pick:\n    runs-on: forge-quick\n    outputs:\n      r: ${{ steps.s.outputs.r }}\n"
            "    steps:\n      - id: s\n        run: echo 'r=ubuntu-latest' >> \"$GITHUB_OUTPUT\"\n"
            + _job("${{ needs.pick.outputs.r }}", "    needs: pick\n")
        )
        self.assert_hit(_one(jobs), "ubuntu-latest")

    def test_local_reusable_workflow_input(self) -> None:
        callee = _wf(
            _job("${{ inputs.runner }}"),
            on="\n  workflow_call:\n    inputs:\n      runner:\n        type: string\n        required: true",
        )
        for value in ("ubuntu-latest", "'[\"ubuntu-latest\"]'", "${{ vars.R || 'ubuntu-latest' }}"):
            with self.subTest(value=value):
                caller = _wf(f"  call:\n    uses: ./.github/workflows/r.yml\n    with:\n      runner: {value}\n")
                findings = _hits({".github/workflows/ci.yml": caller, ".github/workflows/r.yml": callee})
                self.assert_hit(findings, "ubuntu-latest")
                self.assertEqual(".github/workflows/ci.yml", findings[0].path)

    def test_nested_reusable_workflow_input(self) -> None:
        call = "on:\n  workflow_call:\n    inputs:\n      r:\n        type: string\n"
        files = {
            ".github/workflows/ci.yml": _wf(
                "  a:\n    uses: ./.github/workflows/mid.yml\n    with:\n      r: ubuntu-latest\n"
            ),
            ".github/workflows/mid.yml": f"name: m\n{call}jobs:\n  b:\n    uses: ./.github/workflows/leaf.yml\n"
            "    with:\n      r: ${{ inputs.r }}\n",
            ".github/workflows/leaf.yml": f"name: l\n{call}jobs:\n" + _job("${{ inputs.r }}"),
        }
        self.assert_hit(_hits(files), "ubuntu-latest")

    def test_remote_reusable_workflow_input(self) -> None:
        caller = _wf(
            "  call:\n    uses: forge-ci/x/.github/workflows/y.yml@abc\n    with:\n      runs-on: ubuntu-latest\n"
        )
        self.assert_hit(_hits({".github/workflows/ci.yml": caller}), "ubuntu-latest")

    def test_input_default_and_dispatch_options(self) -> None:
        for inputs in (
            "        default: ubuntu-latest\n",
            "        type: choice\n        options: [forge-quick, ubuntu-latest]\n",
        ):
            with self.subTest(inputs=inputs):
                on = "\n  workflow_dispatch:\n    inputs:\n      runner:\n" + inputs.rstrip("\n")
                text = _wf(_job("${{ inputs.runner }}"), on=on)
                self.assert_hit(_hits({".github/workflows/ci.yml": text}), "ubuntu-latest")

    def test_pool_select_fallback(self) -> None:
        def step(with_: str) -> str:
            return f"  pool:\n    runs-on: forge-quick\n    steps:\n      - uses: {POOL_SELECT}\n{with_}"

        self.assert_hit(_one(step("")), "ubuntu-latest")
        self.assert_hit(_one(step("        with:\n          fallback: ubuntu-24.04\n")), "ubuntu-24.04")
        self.assert_hit(_one(step("        with:\n          fallback: '[\"ubuntu-24.04\"]'\n")), "ubuntu-24.04")
        self.assertEqual([], _one(step('        with:\n          fallback: \'["self-hosted","forge-pool"]\'\n')))

    def test_pool_select_in_composite_action(self) -> None:
        action = f"runs:\n  using: composite\n  steps:\n    - uses: {POOL_SELECT}\n"
        self.assert_hit(_hits({".github/actions/pick/action.yml": action}), "ubuntu-latest")

    def test_ci_toml_platform(self) -> None:
        toml = '[platforms.linux]\ntarget = "x"\nruns-on = "ubuntu-24.04"\ngroup = "g"\n'
        findings = _hits({"ci.toml": toml})
        self.assert_hit(findings, "ubuntu-24.04")
        self.assertEqual("ci.toml", findings[0].path)


@requires_yaml_tooling
class FalsePositiveTest(unittest.TestCase):
    def test_self_hosted_forms(self) -> None:
        for runs_on in (
            "forge-quick",
            "[self-hosted, forge-pool]",
            "[self-hosted, linux, x64]",
            "[self-hosted, forge-pool, ubuntu-2404]",
            "[self-hosted, ubuntu-24.04]",
            "ubuntu-2404",
            "{group: forge, labels: [self-hosted, forge-pool]}",
            "{group: forge}",
            '"${{ fromJSON(vars.FORGE_QUICK_LABELS) }}"',
            '"${{ fromJSON(vars.X || \'[\\"self-hosted\\",\\"forge-quick\\"]\') }}"',
            '"${{ needs.pool.outputs.runs-on }}"',
        ):
            with self.subTest(runs_on=runs_on):
                self.assertEqual([], _one(_job(runs_on)))

    def test_comparisons_are_not_runner_values(self) -> None:
        for expr in (
            "${{ inputs.os == 'ubuntu-latest' && 'forge-pool' || 'forge-quick' }}",
            "${{ 'windows-2025' != inputs.os && 'forge-pool' || 'forge-quick' }}",
            "${{ contains(inputs.os, 'macos-15') && 'forge-pool' || 'forge-quick' }}",
        ):
            with self.subTest(expr=expr):
                self.assertEqual([], _one(_job(json.dumps(expr))))

    def test_matrix_names_that_do_not_reach_runs_on(self) -> None:
        strategy = "    strategy:\n      matrix:\n        target: [windows-2025]\n"
        self.assertEqual([], _one(_job("forge-quick", strategy)))
        self.assertEqual([], _one(_job("${{ matrix.host }}", strategy)))

    def test_unrelated_strings(self) -> None:
        jobs = (
            "  a:\n    name: build (ubuntu-latest)\n    runs-on: forge-quick\n"
            "    env: {OS: ubuntu-latest}\n    steps:\n      - run: echo ubuntu-latest\n"
        )
        self.assertEqual([], _one(jobs))

    def test_reusable_input_that_is_not_a_runner(self) -> None:
        callee = _wf(_job("forge-quick"), on="\n  workflow_call:\n    inputs:\n      target:\n        type: string")
        caller = _wf(
            "  call:\n    uses: ./.github/workflows/r.yml\n    with:\n      target: windows-2025\n"
            "  far:\n    uses: forge-ci/x/.github/workflows/y.yml@abc\n    with:\n      target: windows-2025\n"
        )
        self.assertEqual([], _hits({".github/workflows/ci.yml": caller, ".github/workflows/r.yml": callee}))


def _ci_toml(extra: str) -> str:
    return 'schema = 3\nprofile = "github-action"\nlinter = "forge-ci/ci.yml@' + "a" * 40 + '"\n' + extra


HOSTED_WF = _wf(_job("ubuntu-24.04"))


@requires_yaml_tooling
class VisibilityTest(unittest.TestCase):
    def _event(self, tmp: str, private: bool, slug: str = "o/r") -> dict[str, str]:
        event = Path(tmp) / "event.json"
        event.write_text(json.dumps({"repository": {"private": private, "full_name": slug}}), encoding="utf-8")
        return {"GITHUB_EVENT_PATH": str(event), "GITHUB_WORKSPACE": tmp, "GITHUB_REPOSITORY": "o/r", "ACT": ""}

    def test_sources(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with mock.patch.dict(os.environ, NO_EVENT):
                self.assertIsNone(repo_visibility(root, None))
                self.assertEqual("private", repo_visibility(root, "private"))
                self.assertEqual("public", repo_visibility(root, "public"))
            with mock.patch.dict(os.environ, self._event(tmp, True)):
                self.assertEqual("private", repo_visibility(root, None))
                self.assertEqual("private", repo_visibility(root, "public"))
            with mock.patch.dict(os.environ, self._event(tmp, False)):
                self.assertEqual("public", repo_visibility(root, None))
                self.assertEqual("private", repo_visibility(root, "private"))
            with mock.patch.dict(os.environ, self._event(tmp, True, slug="other/repo")):
                self.assertIsNone(repo_visibility(root, None))
            with mock.patch.dict(os.environ, self._event(tmp, True) | {"ACT": "true"}):
                self.assertIsNone(repo_visibility(root, None))

    def test_event_for_another_checkout_is_ignored(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryDirectory() as other:
            with mock.patch.dict(os.environ, self._event(tmp, True)):
                self.assertIsNone(repo_visibility(Path(other), None))

    def _precheck(self, extra: str) -> tuple[list[Finding], str]:
        with tempfile.TemporaryDirectory() as tmp:
            root = _repo(tmp, {"ci.toml": _ci_toml(extra), ".github/workflows/ci.yml": HOSTED_WF})
            with mock.patch.dict(os.environ, NO_EVENT):
                result = run_precheck(root, local=True)
        # The fixture omits unrelated required tables; keep only what this rule touches.
        kept = [
            f
            for f in result.findings
            if f.rule == "RUN-008" or "repo" in f.message.split("'")[1:2] or "'repo" in f.message
        ]
        return kept, render_text(result)

    def test_precheck_private(self) -> None:
        findings, _ = self._precheck('[repo]\nvisibility = "private"\n')
        self.assertEqual(["RUN-008"], [f.rule for f in findings], [f.message for f in findings])

    def test_precheck_public_is_silent(self) -> None:
        findings, text = self._precheck('[repo]\nvisibility = "public"\n')
        self.assertEqual([], findings)
        self.assertNotIn("RUN-008", text)

    def test_precheck_unknown_says_not_checked_without_a_finding(self) -> None:
        findings, text = self._precheck("")
        self.assertEqual([], findings)
        self.assertIn("RUN-008: not checked", text)

    def test_precheck_rejects_a_bad_value(self) -> None:
        findings, _ = self._precheck('[repo]\nvisibility = "secret"\n')
        self.assertEqual(["CT-002"], [f.rule for f in findings])

    def test_check_run_008_only_reports_private(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = _repo(tmp, {".github/workflows/ci.yml": HOSTED_WF})
            with mock.patch.dict(os.environ, NO_EVENT):
                self.assertEqual([], check_run_008(root, "public").findings)
                self.assertEqual(1, len(check_run_008(root, "private").findings))

    def test_fleet_scan_uses_the_api_visibility(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = _repo(tmp, {".github/workflows/ci.yml": HOSTED_WF})
            public = {f.rule for f in check_workflows(root).findings}
            private = {f.rule for f in check_workflows(root, private=True).findings}
        self.assertNotIn("RUN-008", public)
        self.assertIn("RUN-008", private)


@requires_yaml_tooling
class ForgeQuickInPrivateReposTest(unittest.TestCase):
    """RUN-004/006 require a hosted fallback; a private repository must not."""

    def test_self_hosted_forge_quick_satisfies_the_kill_switch(self) -> None:
        for runs_on in (
            "[self-hosted, forge-quick]",
            '"${{ fromJSON(vars.FORGE_QUICK_LABELS || \'[\\"self-hosted\\",\\"forge-quick\\"]\') }}"',
        ):
            job = _job(runs_on, "    timeout-minutes: 2\n").replace("- run: echo hi", f"- uses: {POOL_SELECT}")
            with self.subTest(runs_on=runs_on), tempfile.TemporaryDirectory() as tmp:
                root = _repo(tmp, {".github/workflows/ci.yml": _wf(job)})
                self.assertEqual([], check_run_006(root, private=True))
                self.assertTrue(check_run_006(root))
                kill = [f for f in check_run_004(root, private=True) if "kill switch" in f.message]
                self.assertEqual([], kill)
                self.assertTrue([f for f in check_run_004(root) if "kill switch" in f.message])

    def test_hosted_runner_still_fails_run_006_when_private(self) -> None:
        job = _job("ubuntu-latest").replace("- run: echo hi", f"- uses: {POOL_SELECT}")
        with tempfile.TemporaryDirectory() as tmp:
            root = _repo(tmp, {".github/workflows/ci.yml": _wf(job)})
            self.assertTrue(check_run_006(root, private=True))


if __name__ == "__main__":
    unittest.main()
