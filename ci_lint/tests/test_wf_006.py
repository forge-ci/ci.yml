"""WF-006: the step that sends a job down the slow path says why."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from ci_lint.finding import Finding
from ci_lint.rules.deadlines import check_wf_006
from ci_lint.workflow_scan import load_composite_actions, load_workflows

FETCH_LINE = "python .github/scripts/forge_artifact_transfer.py fetch --key k"


def _scan(script: str, condition: str = "steps.fetch.outputs.fetched != 'true'", comment: str = "") -> list[Finding]:
    body = "".join(f"          {line}\n" for line in script.strip().splitlines())
    text = (
        "on: push\njobs:\n  run:\n    runs-on: ubuntu-24.04\n    timeout-minutes: 30\n    steps:\n"
        f"      - id: fetch{comment}\n        run: |\n{body}"
        f'      - if: "{condition}"\n        run: cargo build\n'
    )
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / ".github" / "workflows").mkdir(parents=True)
        (root / ".github" / "workflows" / "ci.yml").write_text(text, encoding="utf-8")
        return check_wf_006(root, load_workflows(root), load_composite_actions(root))


SILENT = f"""
if {FETCH_LINE}; then
  echo "fetched=true" >> "$GITHUB_OUTPUT"
else
  echo "fetched=false" >> "$GITHUB_OUTPUT"
fi
"""


class Wf006Test(unittest.TestCase):
    def test_silent_false_branch_is_reported(self) -> None:
        findings = _scan(SILENT)
        self.assertEqual([(f.rule, f.line, f.status.value) for f in findings], [("WF-006", 7, "needs_review")])

    def test_warning_or_summary_in_that_branch_passes(self) -> None:
        for say in ('echo "::warning::store unreachable"', 'echo "fell back" >> "$GITHUB_STEP_SUMMARY"'):
            with self.subTest(say=say):
                self.assertEqual(_scan(SILENT.replace("else\n", f"else\n  {say}\n")), [])

    def test_warning_in_the_success_branch_does_not_count(self) -> None:
        self.assertEqual(len(_scan(SILENT.replace("then\n", 'then\n  echo "::warning::slow"\n'))), 1)

    def test_success_only_output_needs_an_announcement_somewhere(self) -> None:
        script = f'{FETCH_LINE} && echo "fetched=true" >> "$GITHUB_OUTPUT" || true'
        self.assertEqual(len(_scan(script)), 1)
        self.assertEqual(_scan(script.replace("|| true", '|| echo "::warning::fetch failed"')), [])

    def test_variable_output_needs_an_announcement_somewhere(self) -> None:
        # clud's setup-exec: `fetched=$fetched` after a retry loop.
        script = f'fetched=false\n{FETCH_LINE} && fetched=true\necho "fetched=$fetched" >> "$GITHUB_OUTPUT"'
        self.assertEqual(len(_scan(script)), 1)
        self.assertEqual(_scan(script + '\n[ "$fetched" = true ] || echo "::warning::fetch failed"'), [])

    def test_output_written_by_a_called_program_is_not_judged(self) -> None:
        self.assertEqual(_scan(f"{FETCH_LINE} --github-output"), [])

    def test_no_fallback_no_store_or_allowed_is_quiet(self) -> None:
        self.assertEqual(_scan(SILENT, condition="always()"), [])
        self.assertEqual(_scan(SILENT.replace(FETCH_LINE, "python probe.py")), [])
        self.assertEqual(_scan(SILENT, comment="  # ci-lint: allow WF-006 the next step reports it"), [])


if __name__ == "__main__":
    unittest.main()
