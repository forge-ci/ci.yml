"""ci.yml#634: SEC-002 accepts `id-token: write` on a lease-only pool-select
selector job, which RUN-007 requires -- and on nothing wider."""

from __future__ import annotations

import shutil
import tempfile
import unittest
from pathlib import Path

from ci_lint.rules.secrets_rules import check_sec_002
from ci_lint.schema import load_ci_toml
from ci_lint.tests.helpers import fixture, requires_yaml_tooling

SHA = "837ae7f3ed55d1aaa74044601a62842845400d67"
SELECT = f"forge-ci/ci.yml/actions/pool-select@{SHA}"


def _workflow(
    *,
    uses: str = SELECT,
    source: str = "lease",
    step_extra: str = "",
    job_extra: str = "",
    more_steps: str = "",
    top_extra: str = "",
) -> str:
    return (
        "on: push\n"
        "permissions:\n  contents: read\n"
        f"{top_extra}"
        "jobs:\n"
        "  pool-lint:\n"
        "    runs-on: ubuntu-24.04\n"
        "    permissions:\n      contents: read\n      id-token: write\n"
        f"{job_extra}"
        "    steps:\n"
        f"      - uses: {uses}\n"
        "        id: select\n"
        f"{step_extra}"
        "        with:\n"
        "          lease-job: lint\n"
        f"          source: {source}\n"
        f"{more_steps}"
    )


@requires_yaml_tooling
class PoolLeaseSelectorTest(unittest.TestCase):
    def _messages(self, workflow: str, *, listed: bool = True) -> list[str]:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            shutil.copy(fixture("SEC-002", "green-job-grant") / "ci.toml", repo / "ci.toml")
            if listed:
                toml = (repo / "ci.toml").read_text(encoding="utf-8")
                toml = toml.replace('"actions: write" = ["cache-maint"]', '"id-token: write" = ["pool-lint"]')
                (repo / "ci.toml").write_text(toml, encoding="utf-8")
            wf_dir = repo / ".github" / "workflows"
            wf_dir.mkdir(parents=True)
            (wf_dir / "ci.yml").write_text(workflow, encoding="utf-8")
            return [f.message for f in check_sec_002(load_ci_toml(repo).ci, repo)]

    def _assert_rejected(self, workflow: str) -> None:
        messages = self._messages(workflow)
        self.assertEqual(1, len(messages), msg=messages)
        self.assertIn("is only allowed on", messages[0])

    def test_listed_lease_only_selector_is_accepted(self) -> None:
        self.assertEqual([], self._messages(_workflow()))

    def test_unlisted_job_is_rejected(self) -> None:
        messages = self._messages(_workflow(), listed=False)
        self.assertTrue(any("is not granted to job 'pool-lint'" in m for m in messages), msg=messages)

    def test_other_or_computed_source_is_rejected(self) -> None:
        for source in (
            "route",
            "signal",
            "merge-queue",
            "Lease",
            "''",
            "${{ vars.POOL_SOURCE }}",
            "${{ 'lease' }}",
            "[lease]",
        ):
            with self.subTest(source=source):
                self._assert_rejected(_workflow(source=source))

    def test_missing_source_is_rejected(self) -> None:
        self._assert_rejected(_workflow().replace("          source: lease\n", ""))

    def test_lookalike_action_is_rejected(self) -> None:
        for slug in (
            "forge-c1/ci.yml/actions/pool-select",
            "evil/ci.yml/actions/pool-select",
            "zackees/ci.yml/actions/pool-select",
            "forge-ci/ci.yml-fork/actions/pool-select",
            "forge-ci/ci.yml/actions/pool-select-evil",
            "forge-ci/ci.yml/actions/pool-select/nested",
            "forge-ci/ci.yml/evil/pool-select",
        ):
            with self.subTest(slug=slug):
                self._assert_rejected(_workflow(uses=f"{slug}@{SHA}"))
        self._assert_rejected(_workflow(uses="./actions/pool-select"))

    def test_unpinned_ref_is_rejected(self) -> None:
        for ref in ("main", "v1", SHA[:12]):
            with self.subTest(ref=ref):
                self._assert_rejected(_workflow(uses=f"forge-ci/ci.yml/actions/pool-select@{ref}"))

    def test_any_other_step_is_rejected(self) -> None:
        for step in (
            "      - run: echo hi\n",
            f"      - uses: actions/checkout@{SHA}\n",
            "      - uses: ./.github/actions/local\n",
        ):
            with self.subTest(step=step):
                self._assert_rejected(_workflow(more_steps=step))

    def test_second_selector_step_must_also_be_lease(self) -> None:
        self._assert_rejected(_workflow(more_steps=f"      - uses: {SELECT}\n"))

    def test_code_injection_surfaces_are_rejected(self) -> None:
        env = "BASH_ENV: '$(true)'\n"
        cases = {
            "step env": _workflow(step_extra=f"        env:\n          {env}"),
            "job env": _workflow(job_extra=f"    env:\n      {env}"),
            "workflow BASH_ENV": _workflow(top_extra=f"env:\n  {env}"),
            "container": _workflow(job_extra="    container: alpine\n"),
            "services": _workflow(job_extra="    services:\n      db:\n        image: alpine\n"),
        }
        for name, workflow in cases.items():
            with self.subTest(name=name):
                self._assert_rejected(workflow)

    def test_unrelated_workflow_env_is_accepted(self) -> None:
        self.assertEqual([], self._messages(_workflow(top_extra="env:\n  CARGO_TERM_COLOR: always\n")))


if __name__ == "__main__":
    unittest.main()
