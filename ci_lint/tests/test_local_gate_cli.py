# pyright: strict
"""Lazy per-subcommand import regressions for ci_lint.cli and ci_lint.local_gate_cli
(forge-ci/soldr#5609).

Importing `ci_lint.cli` or running `ci_lint local-gate verify` on a `push` event
must not eagerly load the whole 200+ module `ci_lint` rule/replay/network graph
(which caused `CI mode` OOM kills on 256 MiB `forge-quick` runners).
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from dataclasses import dataclass
from pathlib import Path
from typing import cast

REPO_ROOT = Path(__file__).resolve().parents[2]

_FORBIDDEN_ON_CLI_IMPORT: tuple[str, ...] = (
    "ci_lint.precheck",
    "ci_lint.plan",
    "ci_lint.local_gate_cli",
    "ci_lint.local_gate",
    "ci_lint.fleet_cli",
    "ci_lint.py_lint",
    "ci_lint.github_api",
    "ci_lint.cache.audit",
    "ci_lint.rules.workflow_gates",
    "ci_lint.workflow_replay_runtime",
    "ci_lint.workflow_replay_static",
    "ci_lint.act_static",
    "ci_lint.first_pass",
    "hashlib",
    "urllib.request",
    "ssl",
    "yaml",
)

_FORBIDDEN_ON_LOCAL_GATE_CLI_IMPORT: tuple[str, ...] = (
    "ci_lint.workflow_replay",
    "ci_lint.workflow_replay_runtime",
    "ci_lint.workflow_replay_static",
    "ci_lint.act_static",
    "ci_lint.first_pass",
    "ci_lint.lane_cache",
    "ci_lint.github_api",
    "ci_lint.hosted_attestations",
    "ci_lint.schema",
    "ci_lint.rules.host_sweeps",
    "ci_lint.rules.pool_select_policy",
    "hashlib",
    "urllib.request",
    "ssl",
    "yaml",
)

_FORBIDDEN_ON_VERIFY_PUSH: tuple[str, ...] = (
    "ci_lint.precheck",
    "ci_lint.plan",
    "ci_lint.fleet_cli",
    "ci_lint.py_lint",
    "ci_lint.github_api",
    "ci_lint.hosted_attestations",
    "ci_lint.cache.audit",
    "ci_lint.rules.workflow_gates",
    "ci_lint.workflow_replay_runtime",
    "ci_lint.workflow_replay_static",
    "ci_lint.act_static",
    "ci_lint.first_pass",
    "ci_lint.schema",
    "hashlib",
    "urllib.request",
    "ssl",
    "yaml",
)


@dataclass(frozen=True)
class _ProbeResult:
    rc: int
    modules: tuple[str, ...]


def _probe_subprocess(code: str, *, env_extra: dict[str, str] | None = None) -> _ProbeResult:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(REPO_ROOT)
    if env_extra:
        env.update(env_extra)
    proc = subprocess.run(
        [sys.executable, "-B", "-c", code],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    if proc.returncode != 0:
        raise AssertionError(f"probe failed (rc={proc.returncode}):\nstdout:\n{proc.stdout}\nstderr:\n{proc.stderr}")
    raw_payload: object = json.loads(proc.stdout.strip().splitlines()[-1])
    assert isinstance(raw_payload, dict)
    payload = cast(dict[str, object], raw_payload)
    raw_rc = payload["rc"]
    assert isinstance(raw_rc, int)
    raw_mods = payload["modules"]
    assert isinstance(raw_mods, list)
    mods = tuple(str(m) for m in cast(list[object], raw_mods))
    return _ProbeResult(rc=raw_rc, modules=mods)


class LazyCliImportsTest(unittest.TestCase):
    def test_importing_cli_is_lazy(self) -> None:
        code = "import json, sys, ci_lint.cli\nprint(json.dumps({'rc': 0, 'modules': sorted(sys.modules)}))\n"
        res = _probe_subprocess(code)
        self.assertEqual(0, res.rc)
        loaded = set(res.modules)
        leaked = [m for m in _FORBIDDEN_ON_CLI_IMPORT if m in loaded]
        self.assertEqual([], leaked, f"ci_lint.cli eagerly imported: {leaked}")
        ci_mods = [m for m in res.modules if m == "ci_lint" or m.startswith("ci_lint.")]
        self.assertLessEqual(len(ci_mods), 5, f"too many ci_lint modules on cli import: {ci_mods}")

    def test_importing_local_gate_cli_is_lazy(self) -> None:
        code = (
            "import json, sys, ci_lint.local_gate_cli\nprint(json.dumps({'rc': 0, 'modules': sorted(sys.modules)}))\n"
        )
        res = _probe_subprocess(code)
        self.assertEqual(0, res.rc)
        loaded = set(res.modules)
        leaked = [m for m in _FORBIDDEN_ON_LOCAL_GATE_CLI_IMPORT if m in loaded]
        self.assertEqual([], leaked, f"ci_lint.local_gate_cli eagerly imported: {leaked}")
        ci_mods = [m for m in res.modules if m == "ci_lint" or m.startswith("ci_lint.")]
        self.assertLessEqual(len(ci_mods), 5, f"too many ci_lint modules on local_gate_cli import: {ci_mods}")

    def test_local_gate_verify_on_push_avoids_heavy_imports(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            repo.mkdir()
            (repo / "local-gate.toml").write_text(
                '[gate]\nrun = ["uv", "run", "pytest"]\nmode = "shadow"\n\n'
                '[gate.trust]\nmode = "enforce"\nskip = ["ci.yml:lint"]\n',
                encoding="utf-8",
            )
            gh_out = Path(tmp) / "github_output.txt"
            sha = "a" * 40
            code = (
                "import io, json, sys\n"
                "from contextlib import redirect_stdout\n"
                "from ci_lint.cli import main\n"
                f"argv = ['local-gate', 'verify', '--repo', {str(repo)!r}, '--sha', {sha!r}, '--trust', '--github-output']\n"
                "buf = io.StringIO()\n"
                "with redirect_stdout(buf):\n"
                "    rc = main(argv)\n"
                "print(json.dumps({'rc': rc, 'modules': sorted(sys.modules)}))\n"
            )
            res = _probe_subprocess(
                code,
                env_extra={
                    "GITHUB_EVENT_NAME": "push",
                    "GITHUB_OUTPUT": str(gh_out),
                    "GITHUB_SHA": sha,
                },
            )
            self.assertEqual(0, res.rc)
            outputs = gh_out.read_text(encoding="utf-8").splitlines()
            self.assertIn("attested=false", outputs)
            self.assertIn("state=not-applicable", outputs)
            self.assertIn("trusted=false", outputs)
            self.assertIn("would_trust=false", outputs)
            self.assertIn("trust_reason=not-pull-request", outputs)

            loaded = set(res.modules)
            leaked = [m for m in _FORBIDDEN_ON_VERIFY_PUSH if m in loaded]
            self.assertEqual([], leaked, f"local-gate verify on push imported heavy modules: {leaked}")
            ci_mods = [m for m in res.modules if m == "ci_lint" or m.startswith("ci_lint.")]
            self.assertLessEqual(
                len(ci_mods), 25, f"too many ci_lint modules on push verify ({len(ci_mods)}): {ci_mods}"
            )

    def test_build_parser_still_registers_all_top_level_commands(self) -> None:
        from ci_lint.cli import build_parser

        parser = build_parser()
        choices: set[str] = set()
        for action in parser._actions:  # pyright: ignore[reportPrivateUsage]
            action_choices: object = getattr(action, "choices", None)
            if isinstance(action_choices, dict):
                choices.update(str(k) for k in cast(dict[object, object], action_choices))
        for expected in (
            "act",
            "agent-docs",
            "attest",
            "audit",
            "cache",
            "complexity",
            "dylint",
            "env-registry",
            "example",
            "fbuild",
            "fleet",
            "gate",
            "gh-cache",
            "history",
            "lint-entrypoint",
            "local-gate",
            "merge-policy",
            "perf",
            "plan",
            "precheck",
            "publish",
            "py",
            "queue-health",
            "release",
            "remote-only",
            "reuse-check",
            "reuse-report",
            "rust",
            "selftest",
            "suite",
            "sync-issues",
            "tests",
            "units",
            "wheel",
            "workflow-gates",
        ):
            self.assertIn(expected, choices)

    def test_lazy_default_constants_match_canonical_modules(self) -> None:
        from ci_lint import cli, first_pass, local_gate_cli, settings_audit

        self.assertEqual(cli._DEFAULT_GATE_CHECK_NAME, settings_audit.DEFAULT_GATE_CHECK_NAME)  # pyright: ignore[reportPrivateUsage]
        self.assertEqual(local_gate_cli._DEFAULT_FIRST_PASS_TARGET, first_pass.DEFAULT_TARGET)  # pyright: ignore[reportPrivateUsage]
        self.assertEqual(local_gate_cli._DEFAULT_FIRST_PASS_MIN_PRS, first_pass.DEFAULT_MIN_PRS)  # pyright: ignore[reportPrivateUsage]
        self.assertEqual(local_gate_cli._DEFINITION_FILE, "ci-attestations.yml")  # pyright: ignore[reportPrivateUsage]


if __name__ == "__main__":
    unittest.main()
