"""WF-005: a network-store step with a fallback has a deadline."""

from __future__ import annotations

import tempfile
import textwrap
import unittest
from pathlib import Path

from ci_lint.finding import Finding
from ci_lint.rules.deadlines import check_wf_005
from ci_lint.workflow_scan import load_composite_actions, load_workflows

# soldr's .github/workflows/_ci-target-run.yml on 2027-01-01, cut down.
FETCH = """\
on: push
jobs:
  target:
    runs-on: ubuntu-24.04
    timeout-minutes: 60
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
      # opt-in fast path; falls back to actions/download-artifact
      - name: Fetch cross-build artifact
        id: fetch
        shell: bash
        run: |
          if python .github/scripts/forge_artifact_transfer.py fetch \\
            --key "$key" --out artifact; then
            echo "fetched=true" >> "$GITHUB_OUTPUT"
          else
            echo "::warning::falling back"
            echo "fetched=false" >> "$GITHUB_OUTPUT"
          fi
      - name: Download cross-build artifact
        if: steps.fetch.outputs.fetched != 'true'
        uses: actions/download-artifact@d3f86a106a0bac45b974a628896c90dbdf5c8093
"""

# clud's .github/actions/setup-exec: composite steps cannot take timeout-minutes.
ACTION = """\
runs:
  using: composite
  steps:
    - name: Fetch bundle
      id: fetch
      shell: bash
      run: |
        "$VENV_PY" .github/scripts/forge_artifact_transfer.py fetch \\
          --key "$key" --out bundle || echo "::warning::miss"
    - name: Download bundle
      if: inputs.name != '' && steps.fetch.outputs.fetched != 'true'
      uses: actions/download-artifact@d3f86a106a0bac45b974a628896c90dbdf5c8093
"""


def _scan(text: str, path: str = ".github/workflows/ci.yml") -> list[Finding]:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / path).parent.mkdir(parents=True)
        (root / path).write_text(textwrap.dedent(text), encoding="utf-8")
        return check_wf_005(root, load_workflows(root), load_composite_actions(root))


class Wf005Test(unittest.TestCase):
    def test_fetch_with_a_fallback_and_no_deadline_is_reported_with_its_line(self) -> None:
        findings = _scan(FETCH)
        self.assertEqual([f.rule for f in findings], ["WF-005"])
        self.assertEqual(findings[0].status.value, "needs_review")
        self.assertEqual(findings[0].line, 9)
        self.assertIn("Fetch cross-build artifact", findings[0].message)
        self.assertIn("Download cross-build artifact", findings[0].message)
        self.assertIn("macOS may have no `timeout`", findings[0].fix)

    def test_step_timeout_of_five_minutes_or_less_is_a_deadline(self) -> None:
        self.assertEqual(_scan(FETCH.replace("id: fetch\n", "id: fetch\n        timeout-minutes: 5\n")), [])

    def test_longer_or_computed_step_timeouts_are_not(self) -> None:
        for value in ("6", "30", "${{ inputs.minutes }}"):
            with self.subTest(value=value):
                text = FETCH.replace("id: fetch\n", f"id: fetch\n        timeout-minutes: {value}\n")
                self.assertEqual(len(_scan(text)), 1)

    def test_timeout_in_front_of_the_store_command_is_a_deadline(self) -> None:
        for wrap in ("timeout 300 ", "timeout --foreground -k 10 4m "):
            with self.subTest(wrap=wrap):
                self.assertEqual(_scan(FETCH.replace("if python", f"if {wrap}python")), [])

    def test_a_timeout_over_five_minutes_or_on_another_command_is_not(self) -> None:
        for old, new in (("if python", "if timeout 1800 python"), ("if python", "timeout 5 true; python")):
            with self.subTest(new=new):
                self.assertEqual(len(_scan(FETCH.replace(old, new))), 1)

    def test_a_wait_flag_of_the_script_is_not_a_deadline(self) -> None:
        self.assertEqual(len(_scan(FETCH.replace('--key "$key"', '--wait-secs 30 --key "$key"'))), 1)

    def test_composite_step_is_reported_and_takes_only_the_command_form(self) -> None:
        path = ".github/actions/setup-exec/action.yml"
        findings = _scan(ACTION, path)
        self.assertEqual([(f.rule, f.path, f.line) for f in findings], [("WF-005", path, 4)])
        self.assertNotIn("timeout-minutes: 5", findings[0].fix.split("Prefer")[0])
        self.assertEqual(_scan(ACTION.replace('"$VENV_PY"', 'timeout 240 "$VENV_PY"'), path), [])

    def test_store_step_with_continue_on_error_needs_a_deadline(self) -> None:
        text = """\
        on: push
        jobs:
          save:
            runs-on: ubuntu-24.04
            timeout-minutes: 30
            steps:
              - uses: actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02
                continue-on-error: true
                with:
                  name: logs
                  path: logs
        """
        self.assertEqual(len(_scan(text)), 1)

    def test_no_fallback_or_no_store_is_out_of_scope(self) -> None:
        without_fallback = FETCH.split("      - name: Download")[0]
        self.assertEqual(_scan(without_fallback), [])
        no_store = FETCH.replace("python .github/scripts/forge_artifact_transfer.py fetch", "python probe.py")
        self.assertEqual(_scan(no_store), [])

    def test_cache_miss_path_is_not_a_fallback_from_a_stalled_store(self) -> None:
        text = """\
        on: push
        jobs:
          build:
            runs-on: ubuntu-24.04
            timeout-minutes: 30
            steps:
              - id: sdk
                uses: actions/cache/restore@1bd1e32a3bdc45362d1e726936510720a7c30a57
                with:
                  path: sdk
                  key: sdk
              - if: steps.sdk.outputs.cache-hit != 'true'
                uses: actions/cache/save@1bd1e32a3bdc45362d1e726936510720a7c30a57
                with:
                  path: sdk
                  key: sdk
        """
        self.assertEqual(_scan(text), [])

    def test_allow_comment_needs_a_reason_and_stays_on_its_step(self) -> None:
        allowed = FETCH.replace(
            "        id: fetch\n", "        id: fetch  # ci-lint: allow WF-005 300 s in the script\n"
        )
        self.assertEqual(_scan(allowed), [])
        above = FETCH.replace("      # opt-in", "      # ci-lint: allow WF-005 300 s in the script\n      # opt-in")
        self.assertEqual(_scan(above), [])
        bare = FETCH.replace("        id: fetch\n", "        id: fetch  # ci-lint: allow WF-005\n")
        self.assertEqual(len(_scan(bare)), 1)
        elsewhere = FETCH + "        # ci-lint: allow WF-005 not this step\n"
        self.assertEqual(len(_scan(elsewhere)), 1)


if __name__ == "__main__":
    unittest.main()
