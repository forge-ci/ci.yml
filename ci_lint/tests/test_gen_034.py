"""GEN-034 -- ci_lint/rules/pool_select_policy.py (forge-ci/ci.yml#575): a
pool-select step with a `min-idle` above the bound, or a bypass with no
expiry (or a malformed one)."""

from __future__ import annotations

import unittest

from ci_lint.finding import Status
from ci_lint.rules.pool_select_policy import check_gen_034, scan_text
from ci_lint.tests.helpers import fixture

USES = "      - uses: forge-ci/ci.yml/actions/pool-select@abc\n        with:\n"


class Gen034Test(unittest.TestCase):
    def test_green_is_clean(self) -> None:
        self.assertEqual([], check_gen_034(fixture("GEN-034", "green")))

    def test_red_flags_each_mistake(self) -> None:
        findings = check_gen_034(fixture("GEN-034", "red"))
        self.assertTrue(all(f.rule == "GEN-034" and f.status == Status.VIOLATION for f in findings))
        by_line = {f.line: f.message for f in findings}
        self.assertEqual([9, 23, 30], sorted(by_line))  # the raised-bound step (max-min-idle: 8) is fine
        self.assertIn("min-idle: 99", by_line[9])
        self.assertIn("no bypass-until", by_line[23])
        self.assertIn("bypass-until: next week", by_line[30])

    def test_raised_bound_input_is_honoured(self) -> None:
        text = USES + "          min-idle: 6\n          max-min-idle: 8\n"
        self.assertEqual([], scan_text(text, "w.yml"))
        text = USES + "          min-idle: 9\n          max-min-idle: 8\n"
        self.assertEqual(1, len(scan_text(text, "w.yml")))

    def test_quoted_literals_are_compared(self) -> None:
        self.assertEqual(1, len(scan_text(USES + "          min-idle: '5'\n", "w.yml")))
        self.assertEqual([], scan_text(USES + "          min-idle: 4\n", "w.yml"))

    def test_expression_values_are_not_evaluated(self) -> None:
        text = USES + "          bypass-reason: ${{ vars.WHY }}\n          bypass-until: ${{ vars.UNTIL }}\n"
        self.assertEqual([], scan_text(text, "w.yml"))

    def test_empty_expiry_with_a_reason_is_flagged(self) -> None:
        text = USES + "          bypass-reason: stall\n          bypass-until: ''\n"
        self.assertEqual(1, len(scan_text(text, "w.yml")))

    def test_same_line_allow_with_reason_excuses_it(self) -> None:
        text = USES + "          min-idle: 99  # ci-lint: allow GEN-034 load test\n"
        self.assertEqual([], scan_text(text, "w.yml"))

    def test_other_actions_and_comments_are_ignored(self) -> None:
        text = "      - uses: actions/checkout@v4\n        with:\n          min-idle: 99\n"
        text += "      # - uses: forge-ci/ci.yml/actions/pool-select@abc\n"
        self.assertEqual([], scan_text(text, "w.yml"))


if __name__ == "__main__":
    unittest.main()
