"""#5443 -- Compositional merge_group attestation trust (GATE-008).

Verifies that a `merge_group` synthetic merge commit M with parents
`(P_main, P_pr)` grants compositional trust (`compositional-queue-trust`,
`skip_lint=true`) ONLY when:
1. `P_main` is on the default branch and verified (green `push`/`merge_group`
   CI run for every skip workflow, or valid fresh commit attestations when
   CI has no failing decisive run);
2. `P_pr` passes the unchanged GATE-008 + GATE-010 policy and attestation
   checks under `P_main`'s policy;
3. `M` is a pure disjoint merge of `B..P_main` and `B..P_pr` (where
   `B = merge-base(P_main, P_pr)`), with zero overlapping lane inputs,
   zero policy/trust-surface changes on `P_main`, and zero cross-cutting
   manifest/config edits on both sides.

Every other case fails closed (`overlap-rerun`, `main-unverified`,
`head-not-attested`, `queue-unreadable`, etc.) with `skip_lint=false`.
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from dataclasses import dataclass
from pathlib import Path
from unittest.mock import patch

from ci_lint.attestations import make as make_attestation
from ci_lint.attestations import strip_trailers
from ci_lint.cargo_messages import JsonValue
from ci_lint.cli import main as cli_main
from ci_lint.gate_trust import audit_sampled
from ci_lint.github_api import GitHubApiError
from ci_lint.hosted_attestations import verified_merge_group_jobs
from ci_lint.merge_queue_trust import MergeGroupEvent, decide_merge_group
from ci_lint.proc import run_captured
from ci_lint.runtime.gate import compute_gate
from ci_lint.tests.helpers import requires_yaml_tooling

API = "https://api.github.com/repos/o/r"

WORKFLOW = """name: CI
on:
  push:
    branches: [main]
  pull_request:
  merge_group:
jobs:
  verify:
    runs-on: ubuntu-24.04
    outputs:
      trusted: ${{ steps.v.outputs.trusted }}
      skip_lint: ${{ steps.v.outputs.skip_lint }}
    steps:
      - id: v
        run: python3 -m ci_lint local-gate verify --repo . --trust --github-output
  lint:
    needs: [verify]
    if: ${{ !cancelled() && needs.verify.outputs.skip_lint != 'true' }}
    runs-on: ubuntu-24.04
    steps:
      - run: PY gate.py
"""

CI_ATTESTATIONS_SCOPED = """version: 1
lanes:
  py-static:
    run: [python3, gate.py, --lane, py-static]
    stage: lint
    inputs: ["ci/**", "*.py", "pyproject.toml", "uv.lock", "ci/py-lint-baseline.json", "ci/python-stringly-baseline.json"]
  rust:
    run: [python3, gate.py, --lane, rust]
    stage: lint
    inputs: ["crates/**", "Cargo.toml", "Cargo.lock", "rust-toolchain.toml"]
  docs:
    run: [python3, gate.py, --lane, docs]
    stage: lint
    inputs: ["docs/**"]
gates:
  python/all/static: {lane: py-static}
  rust/all/lint: {lane: rust}
  general/all/docs: {lane: docs}
jobs:
  ci.yml:lint: [python/all/static, rust/all/lint, general/all/docs]
"""


def _git(repo: Path, *args: str, env_extra: dict[str, str] | None = None) -> str:
    env = {**os.environ, **env_extra} if env_extra else None
    proc = run_captured(["git", "-C", str(repo), *args], env=env)
    if not proc.ok:
        raise subprocess.CalledProcessError(proc.returncode, ["git", *args], proc.stdout, proc.stderr)
    return proc.stdout.strip()


def _parse_github_output(path: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            out[k] = v
    return out


def _scoped_local_gate_toml(*, mode: str = "enforce", audit_rate: int = 0, include_guards: bool = False) -> str:
    py = sys.executable
    guards_block = (
        f'\n[gate.lanes.guards]\nrun = ["{py}", "gate.py", "--lane", "guards"]\ntools = ["uv"]\n'
        if include_guards
        else ""
    )
    return (
        "[gate]\n"
        f'run = ["{py}", "gate.py"]\n'
        'mirrors = ["ci.yml:lint"]\n'
        'verify = "ci.yml:verify"\n'
        "\n"
        "[gate.lanes.py-static]\n"
        f'run = ["{py}", "gate.py", "--lane", "py-static"]\n'
        'tools = ["uv"]\n'
        'exclude = ["crates/**", "docs/**", "*.md", "Cargo.toml", "Cargo.lock", "rust-toolchain.toml", ".github/**"]\n'
        'keep = ["ci/py-lint-baseline.json", "ci/python-stringly-baseline.json"]\n'
        "\n"
        "[gate.lanes.rust]\n"
        f'run = ["{py}", "gate.py", "--lane", "rust"]\n'
        'tools = ["soldr"]\n'
        'exclude = ["docs/**", "*.md", "ci/**", "*.py", "pyproject.toml", "uv.lock", ".github/**"]\n'
        "\n"
        "[gate.lanes.docs]\n"
        f'run = ["{py}", "gate.py", "--lane", "docs"]\n'
        'tools = ["git"]\n'
        'exclude = ["crates/**", "ci/**", "*.py", "*.rs", "Cargo.toml", "Cargo.lock", "pyproject.toml", "uv.lock", "rust-toolchain.toml", ".github/**"]\n'
        + guards_block
        + "\n"
        "[gate.trust]\n"
        f'mode = "{mode}"\n'
        'skip = ["ci.yml:lint"]\n'
        f"audit-rate = {audit_rate}\n"
    )


class _ReplayFetch:
    def __init__(self, responses: dict[str, tuple[int, JsonValue]], *, broken_urls: set[str] | None = None) -> None:
        self.responses = responses
        self.broken_urls = broken_urls or set()
        self.urls: list[str] = []

    def __call__(self, url: str, token: str) -> tuple[int, JsonValue]:
        self.urls.append(url)
        if url in self.broken_urls:
            raise GitHubApiError(f"GET {url} failed: timeout")
        return self.responses.get(url, (404, {"message": "Not Found"}))


def _ci_run(
    sha: str,
    *,
    event: str = "merge_group",
    status: str = "completed",
    conclusion: str | None = "success",
    path: str = ".github/workflows/ci.yml",
    run_id: int = 101,
    created_at: str = "2026-12-26T20:00:00Z",
    head_repo: str = "o/r",
) -> dict[str, JsonValue]:
    return {
        "id": run_id,
        "path": path,
        "head_sha": sha,
        "event": event,
        "status": status,
        "conclusion": conclusion,
        "created_at": created_at,
        "head_repository": {"full_name": head_repo},
    }


@dataclass(frozen=True)
class OverlapCase:
    name: str
    main: dict[str, str]
    pr: dict[str, str]
    merged: dict[str, str] | None = None


class CompositionalMergeQueueTest(unittest.TestCase):
    def setUp(self) -> None:
        if shutil.which("git") is None:
            self.skipTest("git not on PATH")
        self.repo = Path(tempfile.mkdtemp(prefix="comp-mq-"))
        self.addCleanup(shutil.rmtree, self.repo, ignore_errors=True)
        _git(self.repo, "init", "-q", "-b", "main")
        _git(self.repo, "config", "user.email", "dev@example.test")
        _git(self.repo, "config", "user.name", "Dev")
        self._tick = 0
        self.base = self._commit(
            "base",
            {
                "local-gate.toml": _scoped_local_gate_toml(),
                "ci-attestations.yml": CI_ATTESTATIONS_SCOPED,
                "gate.py": "print('ok')\n",
                "Cargo.toml": '[package]\nname = "demo"\nversion = "0.1.0"\n',
                "Cargo.lock": "# lock v1\n",
                "rust-toolchain.toml": '[toolchain]\nchannel = "1.100.1"\n',
                "pyproject.toml": '[project]\nname = "demo"\n',
                "uv.lock": "# uv lock v1\n",
                "ci/py-lint-baseline.json": "{}\n",
                "ci/python-stringly-baseline.json": "{}\n",
                "ci/existing.py": "x = 1\n",
                "crates/core/src/lib.rs": "pub fn f() -> u32 { 1 }\n",
                "docs/guide.md": "# Guide\n",
                ".github/workflows/ci.yml": WORKFLOW.replace("PY", sys.executable),
            },
        )

    def _next_date(self) -> dict[str, str]:
        self._tick += 1
        ts = f"2026-12-26T12:{self._tick // 60:02d}:{self._tick % 60:02d}Z"
        return {"GIT_AUTHOR_DATE": ts, "GIT_COMMITTER_DATE": ts}

    def _commit(self, message: str, files: dict[str, str]) -> str:
        for rel, body in files.items():
            path = self.repo / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(body, encoding="utf-8")
        _git(self.repo, "add", "-A")
        _git(self.repo, "commit", "-q", "-m", message, env_extra=self._next_date())
        return _git(self.repo, "rev-parse", "HEAD")

    def _attest_head(
        self,
        *,
        gates: tuple[tuple[str, str], ...] = (
            ("python/all/static", "py-static"),
            ("rust/all/lint", "rust"),
            ("general/all/docs", "docs"),
        ),
        local_gate_lanes: str | None = "py-static:run,rust:run,docs:run",
        want_audit_sample: bool | None = None,
        audit_rate: int = 20,
    ) -> str:
        tree = _git(self.repo, "rev-parse", "HEAD^{tree}")
        parents = tuple(_git(self.repo, "log", "-1", "--format=%P", "HEAD").split())
        base_msg = strip_trailers(_git(self.repo, "log", "-1", "--format=%B", "HEAD")).strip()
        trailers = [
            make_attestation(gate, tree=tree, parents=parents, lane=lane, key="k", via="run", secs=1).trailer()
            for gate, lane in gates
        ]
        if local_gate_lanes is not None:
            trailers.insert(0, f"Local-Gate: v1 tree={tree} secs=1 lanes={local_gate_lanes}")
        for nonce in range(200):
            note = f"\n\nnonce-{nonce}" if nonce else ""
            msg = base_msg + note + "\n\n" + "\n".join(trailers)
            _git(self.repo, "commit", "-q", "--amend", "-m", msg, env_extra=self._next_date())
            sha = _git(self.repo, "rev-parse", "HEAD")
            if want_audit_sample is None or audit_sampled(sha, audit_rate) == want_audit_sample:
                return sha
        self.fail("could not find commit matching audit sample predicate")

    def _make_merge_scenario(
        self,
        *,
        base_sha: str | None = None,
        main_files: dict[str, str],
        pr_files: dict[str, str],
        attest_pr: bool = True,
        attest_main: bool = False,
        pr_local_gate_lanes: str | None = "py-static:run,rust:run,docs:run",
        pr_gates: tuple[tuple[str, str], ...] = (
            ("python/all/static", "py-static"),
            ("rust/all/lint", "rust"),
            ("general/all/docs", "docs"),
        ),
        extra_merge_files: dict[str, str] | None = None,
        want_audit_sample: bool | None = None,
        audit_rate: int = 20,
    ) -> tuple[str, str, str]:
        """Return (p_main, p_pr, m_queue) with merge commit M having parents (p_main, p_pr)."""
        start = base_sha or self.base
        _git(self.repo, "checkout", "-q", "-B", "pr-branch", start)
        p_pr = self._commit("pr change", pr_files)
        if attest_pr:
            p_pr = self._attest_head(
                gates=pr_gates,
                local_gate_lanes=pr_local_gate_lanes,
                want_audit_sample=want_audit_sample,
                audit_rate=audit_rate,
            )
        _git(self.repo, "checkout", "-q", "-B", "main-moved", start)
        p_main = self._commit("main advance", main_files)
        if attest_main:
            p_main = self._attest_head(gates=pr_gates, local_gate_lanes=pr_local_gate_lanes)
        # Build synthetic merge commit M with parents [p_main, p_pr].
        _git(self.repo, "checkout", "-q", p_main)
        for rel, body in pr_files.items():
            path = self.repo / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(body, encoding="utf-8")
        if extra_merge_files:
            for rel, body in extra_merge_files.items():
                path = self.repo / rel
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(body, encoding="utf-8")
        _git(self.repo, "add", "-A")
        m_tree = _git(self.repo, "write-tree")
        m_queue = _git(
            self.repo,
            "commit-tree",
            m_tree,
            "-p",
            p_main,
            "-p",
            p_pr,
            "-m",
            "Merge pull request #7 into main",
        )
        _git(self.repo, "checkout", "-q", "-f", m_queue)
        return p_main, p_pr, m_queue

    def _fixtures(
        self,
        p_main: str,
        p_pr: str,
        m_queue: str,
        *,
        main_runs: list[dict[str, JsonValue]] | None = None,
        main_runs_status: int = 200,
        compare: str = "identical",
        labels: list[dict[str, JsonValue]] | None = None,
        head_repo: str = "o/r",
        author_association: str = "OWNER",
    ) -> dict[str, tuple[int, JsonValue]]:
        m_tree = _git(self.repo, "rev-parse", f"{m_queue}^{{tree}}")
        pr_tree = _git(self.repo, "rev-parse", f"{p_pr}^{{tree}}")
        runs: list[JsonValue] = list([_ci_run(p_main)] if main_runs is None else main_runs)
        pr_labels: list[JsonValue] = list(labels or [])
        pull_body: JsonValue = {
            "state": "open",
            "author_association": author_association,
            "labels": pr_labels,
            "head": {"sha": p_pr, "repo": {"full_name": head_repo}},
            "base": {"ref": "main", "repo": {"full_name": "o/r"}},
        }
        runs_body: JsonValue = (
            {"total_count": len(runs), "workflow_runs": runs} if main_runs_status == 200 else {"message": "error"}
        )
        resp: dict[str, tuple[int, JsonValue]] = {
            f"{API}/git/commits/{m_queue}": (
                200,
                {
                    "sha": m_queue,
                    "tree": {"sha": m_tree},
                    "parents": [{"sha": p_main}, {"sha": p_pr}],
                },
            ),
            f"{API}/compare/main...{p_main}": (200, {"status": compare}),
            f"{API}/pulls/7": (200, pull_body),
            f"{API}/git/commits/{p_pr}": (200, {"sha": p_pr, "tree": {"sha": pr_tree}}),
            f"{API}/actions/runs?head_sha={p_main}&per_page=100": (main_runs_status, runs_body),
        }
        return resp

    def _event(self, p_main: str, m_queue: str) -> MergeGroupEvent:
        return MergeGroupEvent(
            repo_slug="o/r",
            head_ref=f"refs/heads/gh-readonly-queue/main/pr-7-{p_main}",
            head_sha=m_queue,
            base_sha=p_main,
        )

    def _run_cli_verify(self, p_main: str, m_queue: str, fetch: _ReplayFetch) -> tuple[int, str, str, dict[str, str]]:
        payload: dict[str, JsonValue] = {
            "repository": {"full_name": "o/r"},
            "merge_group": {
                "head_ref": f"refs/heads/gh-readonly-queue/main/pr-7-{p_main}",
                "head_sha": m_queue,
                "base_sha": p_main,
            },
        }
        event_path = self.repo / ".git" / "mg-event.json"
        event_path.write_text(json.dumps(payload), encoding="utf-8")
        output_path = self.repo / ".git" / "mg-output.txt"
        output_path.write_text("", encoding="utf-8")
        env = {
            "GITHUB_EVENT_NAME": "merge_group",
            "GITHUB_EVENT_PATH": str(event_path),
            "GITHUB_OUTPUT": str(output_path),
            "GITHUB_SHA": m_queue,
            "GITHUB_TOKEN": "tok",
            "ACT": "false",
        }
        out, err = io.StringIO(), io.StringIO()
        with (
            patch.dict(os.environ, env),
            patch("ci_lint.local_gate_cli.default_fetch_status", side_effect=fetch),
            contextlib.redirect_stdout(out),
            contextlib.redirect_stderr(err),
        ):
            code = cli_main(["local-gate", "verify", "--repo", str(self.repo), "--trust", "--github-output"])
        return code, out.getvalue(), err.getvalue(), _parse_github_output(output_path)

    # ── Disjoint compositional trust (GREEN path) ────────────────────────────

    @requires_yaml_tooling
    def test_disjoint_docs_on_main_and_python_on_pr_grants_compositional_trust(self) -> None:
        p_main, p_pr, m_queue = self._make_merge_scenario(
            main_files={"docs/foo.md": "# new doc\n"},
            pr_files={"ci/bar.py": "y = 2\n"},
        )
        # Live GitHub merge-queue pattern: merge_group succeeded on P_main while push is still queued.
        runs = [
            _ci_run(p_main, event="push", status="queued", conclusion=None, run_id=202),
            _ci_run(p_main, event="merge_group", status="completed", conclusion="success", run_id=201),
        ]
        fetch = _ReplayFetch(self._fixtures(p_main, p_pr, m_queue, main_runs=runs))
        result = decide_merge_group(self.repo, "merge_group", self._event(p_main, m_queue), fetch=fetch, token="t")
        self.assertTrue(result.decision.trusted, result.decision.detail)
        self.assertEqual(result.decision.reason, "compositional-queue-trust")

        # End-to-end CLI verify emits skip_lint=true and compositional-queue-trust.
        code, stdout, stderr, outputs = self._run_cli_verify(p_main, m_queue, fetch)
        self.assertEqual(code, 0, stderr)
        self.assertIn("[GATE-008] skip remote quick gate (compositional-queue-trust):", stdout)
        self.assertEqual(outputs["trusted"], "true")
        self.assertEqual(outputs["trust_reason"], "compositional-queue-trust")
        self.assertEqual(outputs["skip_lint"], "true")

        # Aggregator re-derivation accepts the compositional skip cleanly.
        payload: dict[str, JsonValue] = {
            "repository": {"full_name": "o/r"},
            "merge_group": {
                "head_ref": f"refs/heads/gh-readonly-queue/main/pr-7-{p_main}",
                "head_sha": m_queue,
                "base_sha": p_main,
            },
        }
        needs: dict[str, JsonValue] = {
            "verify": {"result": "success", "outputs": {"skip_lint": "true"}},
            "lint": {"result": "skipped"},
        }
        queue = verified_merge_group_jobs(
            self.repo, "ci.yml", payload, event="merge_group", needs=needs, fetch=fetch, token="t"
        )
        assert queue is not None
        report = compute_gate({"required_jobs": ["lint"]}, needs, queue_reuse=queue)
        self.assertTrue(report.ok, report.findings)

    @requires_yaml_tooling
    def test_disjoint_rust_on_main_and_python_on_pr_grants_compositional_trust(self) -> None:
        p_main, p_pr, m_queue = self._make_merge_scenario(
            main_files={"crates/core/src/lib.rs": "pub fn f() -> u32 { 2 }\n"},
            pr_files={"ci/bar.py": "y = 2\n"},
        )
        runs = [_ci_run(p_main, event="push", status="completed", conclusion="success", run_id=301)]
        fetch = _ReplayFetch(self._fixtures(p_main, p_pr, m_queue, main_runs=runs))
        code, _stdout, stderr, outputs = self._run_cli_verify(p_main, m_queue, fetch)
        self.assertEqual(code, 0, stderr)
        self.assertEqual(outputs["trusted"], "true")
        self.assertEqual(outputs["trust_reason"], "compositional-queue-trust")
        self.assertEqual(outputs["skip_lint"], "true")

    @requires_yaml_tooling
    def test_disjoint_main_attested_commit_without_completed_ci_grants_compositional_trust(self) -> None:
        p_main, p_pr, m_queue = self._make_merge_scenario(
            main_files={"docs/foo.md": "# attested main\n"},
            pr_files={"ci/bar.py": "y = 2\n"},
            attest_main=True,
        )
        fetch = _ReplayFetch(self._fixtures(p_main, p_pr, m_queue, main_runs=[]))
        code, _stdout, stderr, outputs = self._run_cli_verify(p_main, m_queue, fetch)
        self.assertEqual(code, 0, stderr)
        self.assertEqual(outputs["trusted"], "true")
        self.assertEqual(outputs["trust_reason"], "compositional-queue-trust")
        self.assertEqual(outputs["skip_lint"], "true")

    # ── Standalone ci-attestations.yml (zero local-gate.toml) ────────────────

    @requires_yaml_tooling
    def test_standalone_ci_attestations_disjoint_and_overlapping_and_unbounded(self) -> None:
        _git(self.repo, "checkout", "-q", "-B", "standalone", self.base)
        _git(self.repo, "rm", "-q", "local-gate.toml")
        standalone_base = self._commit("drop local-gate.toml", {})

        # Disjoint docs (main) + python (PR) -> compositional-queue-trust.
        p_main, p_pr, m_queue = self._make_merge_scenario(
            base_sha=standalone_base,
            main_files={"docs/foo.md": "# standalone docs\n"},
            pr_files={"ci/bar.py": "z = 3\n"},
            pr_local_gate_lanes=None,
            want_audit_sample=False,
        )
        fetch = _ReplayFetch(self._fixtures(p_main, p_pr, m_queue))
        code, _stdout, stderr, outputs = self._run_cli_verify(p_main, m_queue, fetch)
        self.assertEqual(code, 0, stderr)
        self.assertEqual(outputs["trusted"], "true")
        self.assertEqual(outputs["trust_reason"], "compositional-queue-trust")
        self.assertEqual(outputs["skip_lint"], "true")

        # Overlapping python on both sides -> overlap-rerun.
        p_main2, p_pr2, m_queue2 = self._make_merge_scenario(
            base_sha=standalone_base,
            main_files={"ci/main_edit.py": "a = 1\n"},
            pr_files={"ci/pr_edit.py": "b = 2\n"},
            pr_local_gate_lanes=None,
            want_audit_sample=False,
        )
        fetch2 = _ReplayFetch(self._fixtures(p_main2, p_pr2, m_queue2))
        code2, _stdout2, _stderr2, outputs2 = self._run_cli_verify(p_main2, m_queue2, fetch2)
        self.assertEqual(code2, 0)
        self.assertEqual(outputs2["trusted"], "false")
        self.assertEqual(outputs2["trust_reason"], "overlap-rerun")
        self.assertEqual(outputs2["skip_lint"], "false")

        # Standalone lane without declared `inputs:` -> conservatively fails closed (overlap-rerun).
        unbounded_def = (
            "version: 1\n"
            "lanes:\n"
            "  rust:\n"
            "    run: soldr\n"
            "    stage: lint\n"
            "gates:\n"
            "  rust/all/lint: {lane: rust}\n"
            "jobs:\n"
            "  ci.yml:lint: [rust/all/lint]\n"
        )
        _git(self.repo, "checkout", "-q", "-B", "unbounded", standalone_base)
        unbounded_base = self._commit("unbounded lane", {"ci-attestations.yml": unbounded_def})
        p_main3, p_pr3, m_queue3 = self._make_merge_scenario(
            base_sha=unbounded_base,
            main_files={"docs/foo.md": "# docs\n"},
            pr_files={"ci/bar.py": "z = 4\n"},
            pr_local_gate_lanes=None,
            pr_gates=(("rust/all/lint", "rust"),),
            want_audit_sample=False,
        )
        fetch3 = _ReplayFetch(self._fixtures(p_main3, p_pr3, m_queue3))
        result3 = decide_merge_group(self.repo, "merge_group", self._event(p_main3, m_queue3), fetch=fetch3, token="t")
        self.assertFalse(result3.decision.trusted)
        self.assertEqual(result3.decision.reason, "overlap-rerun")

    # ── Overlapping lane inputs / cross-cutting configs / evil merges ────────

    @requires_yaml_tooling
    def test_overlapping_sources(self) -> None:
        self._check_overlaps(
            (
                OverlapCase("both-python", {"ci/a.py": "a = 1\n"}, {"ci/b.py": "b = 2\n"}),
                OverlapCase(
                    "both-rust",
                    {"crates/core/src/a.rs": "pub fn a() {}\n"},
                    {"crates/core/src/b.rs": "pub fn b() {}\n"},
                ),
                OverlapCase(
                    "same-file",
                    {"ci/existing.py": "x = 2\n"},
                    {"ci/existing.py": "x = 1\ny = 3\n"},
                    {"ci/existing.py": "x = 2\ny = 3\n"},
                ),
            )
        )

    @requires_yaml_tooling
    def test_overlapping_rust_build_inputs(self) -> None:
        self._check_overlaps(
            (
                OverlapCase(
                    "main-cargo-toml-pr-rust",
                    {"Cargo.toml": '[package]\nname = "demo"\nversion = "0.2.0"\n'},
                    {"crates/core/src/lib.rs": "pub fn f() -> u32 { 9 }\n"},
                ),
                OverlapCase(
                    "main-cargo-lock-pr-rust",
                    {"Cargo.lock": "# lock v2\n"},
                    {"crates/core/src/lib.rs": "pub fn f() -> u32 { 9 }\n"},
                ),
                OverlapCase(
                    "main-rust-toolchain-pr-rust",
                    {"rust-toolchain.toml": '[toolchain]\nchannel = "1.101.0"\n'},
                    {"crates/core/src/lib.rs": "pub fn f() -> u32 { 9 }\n"},
                ),
            )
        )

    @requires_yaml_tooling
    def test_overlapping_python_build_inputs(self) -> None:
        self._check_overlaps(
            (
                OverlapCase(
                    "main-pyproject-pr-python",
                    {"pyproject.toml": '[project]\nname = "demo2"\n'},
                    {"ci/bar.py": "y = 2\n"},
                ),
                OverlapCase(
                    "main-py-baseline-pr-python",
                    {"ci/py-lint-baseline.json": '{"a": 1}\n'},
                    {"ci/bar.py": "y = 2\n"},
                ),
                OverlapCase(
                    "main-stringly-baseline-pr-python",
                    {"ci/python-stringly-baseline.json": '{"a": 1}\n'},
                    {"ci/bar.py": "y = 2\n"},
                ),
            )
        )

    @requires_yaml_tooling
    def test_overlapping_gate_inputs(self) -> None:
        self._check_overlaps(
            (
                OverlapCase(
                    "main-local-gate-toml-pr-python",
                    {"local-gate.toml": _scoped_local_gate_toml() + "\n# edit\n"},
                    {"ci/bar.py": "y = 2\n"},
                ),
                OverlapCase(
                    "main-ci-attestations-pr-python",
                    {"ci-attestations.yml": CI_ATTESTATIONS_SCOPED + "# edit\n"},
                    {"ci/bar.py": "y = 2\n"},
                ),
                OverlapCase(
                    "main-workflow-pr-python",
                    {".github/workflows/ci.yml": WORKFLOW.replace("PY", sys.executable) + "# edit\n"},
                    {"ci/bar.py": "y = 2\n"},
                ),
                OverlapCase(
                    "both-cross-cutting",
                    {"Cargo.toml": '[package]\nname = "demo"\nversion = "0.2.0"\n'},
                    {"pyproject.toml": '[project]\nname = "demo2"\n'},
                ),
            )
        )

    def _check_overlaps(self, cases: tuple[OverlapCase, ...]) -> None:
        for case in cases:
            with self.subTest(case=case.name):
                p_main, p_pr, m_queue = self._make_merge_scenario(
                    main_files=case.main, pr_files=case.pr, extra_merge_files=case.merged
                )
                fetch = _ReplayFetch(self._fixtures(p_main, p_pr, m_queue))
                code, stdout, stderr, outputs = self._run_cli_verify(p_main, m_queue, fetch)
                self.assertEqual(code, 0, stderr)
                self.assertIn("[GATE-008] run remote quick gate (overlap-rerun):", stdout)
                self.assertEqual(outputs["trusted"], "false")
                self.assertEqual(outputs["trust_reason"], "overlap-rerun")
                self.assertEqual(outputs["skip_lint"], "false")

    def test_unscoped_lane_without_excludes_fails_closed_with_overlap_rerun(self) -> None:
        _git(self.repo, "checkout", "-q", "-B", "with-guards", self.base)
        guards_base = self._commit("add guards lane", {"local-gate.toml": _scoped_local_gate_toml(include_guards=True)})
        p_main, p_pr, m_queue = self._make_merge_scenario(
            base_sha=guards_base,
            main_files={"docs/foo.md": "# new doc\n"},
            pr_files={"ci/bar.py": "y = 2\n"},
            pr_local_gate_lanes="py-static:run,rust:run,docs:run,guards:run",
        )
        fetch = _ReplayFetch(self._fixtures(p_main, p_pr, m_queue))
        result = decide_merge_group(self.repo, "merge_group", self._event(p_main, m_queue), fetch=fetch, token="t")
        self.assertFalse(result.decision.trusted)
        self.assertEqual(result.decision.reason, "overlap-rerun")
        self.assertIn("lane guards", result.decision.detail)

    def test_evil_merge_introducing_extra_file_fails_closed_with_overlap_rerun(self) -> None:
        p_main, p_pr, m_queue = self._make_merge_scenario(
            main_files={"docs/foo.md": "# new doc\n"},
            pr_files={"ci/bar.py": "y = 2\n"},
            extra_merge_files={"crates/core/src/sneaky.rs": "pub fn sneaky() {}\n"},
        )
        fetch = _ReplayFetch(self._fixtures(p_main, p_pr, m_queue))
        result = decide_merge_group(self.repo, "merge_group", self._event(p_main, m_queue), fetch=fetch, token="t")
        self.assertFalse(result.decision.trusted)
        self.assertEqual(result.decision.reason, "overlap-rerun")
        self.assertIn("outside disjoint parent diffs", result.decision.detail)

    # ── Unverified P_main (NEVER trust unverified main!) ─────────────────────

    @requires_yaml_tooling
    def test_unverified_or_red_main_parent_fails_closed_with_main_unverified(self) -> None:
        p_main, p_pr, m_queue = self._make_merge_scenario(
            main_files={"docs/foo.md": "# new doc\n"},
            pr_files={"ci/bar.py": "y = 2\n"},
            attest_main=False,
        )
        cases: tuple[tuple[str, list[dict[str, JsonValue]], int], ...] = (
            ("no-runs", [], 200),
            ("in-progress-only", [_ci_run(p_main, event="push", status="in_progress", conclusion=None)], 200),
            (
                "pull-request-only",
                [_ci_run(p_main, event="pull_request", status="completed", conclusion="success")],
                200,
            ),
            ("wrong-workflow", [_ci_run(p_main, event="push", path=".github/workflows/docs.yml")], 200),
            ("fork-run", [_ci_run(p_main, event="push", head_repo="evil/r")], 200),
            ("failed-merge-group", [_ci_run(p_main, event="merge_group", conclusion="failure")], 200),
            (
                "failed-push-overrides-green-merge-group",
                [
                    _ci_run(
                        p_main, event="merge_group", conclusion="success", run_id=10, created_at="2026-12-26T19:00:00Z"
                    ),
                    _ci_run(p_main, event="push", conclusion="failure", run_id=11, created_at="2026-12-26T20:00:00Z"),
                ],
                200,
            ),
            ("api-403-no-attestation", [], 403),
        )
        for name, runs, status in cases:
            with self.subTest(case=name):
                fetch = _ReplayFetch(self._fixtures(p_main, p_pr, m_queue, main_runs=runs, main_runs_status=status))
                code, _stdout, _stderr, outputs = self._run_cli_verify(p_main, m_queue, fetch)
                self.assertEqual(code, 0)
                self.assertEqual(outputs["trusted"], "false")
                self.assertEqual(outputs["trust_reason"], "main-unverified")
                self.assertEqual(outputs["skip_lint"], "false")

    def test_red_main_ci_overrides_main_commit_attestation(self) -> None:
        p_main, p_pr, m_queue = self._make_merge_scenario(
            main_files={"docs/foo.md": "# new doc\n"},
            pr_files={"ci/bar.py": "y = 2\n"},
            attest_main=True,
        )
        runs = [_ci_run(p_main, event="push", conclusion="failure")]
        fetch = _ReplayFetch(self._fixtures(p_main, p_pr, m_queue, main_runs=runs))
        result = decide_merge_group(self.repo, "merge_group", self._event(p_main, m_queue), fetch=fetch, token="t")
        self.assertFalse(result.decision.trusted)
        self.assertEqual(result.decision.reason, "main-unverified")

    def test_main_runs_api_transport_or_500_fails_closed_as_queue_unreadable(self) -> None:
        p_main, p_pr, m_queue = self._make_merge_scenario(
            main_files={"docs/foo.md": "# new doc\n"},
            pr_files={"ci/bar.py": "y = 2\n"},
        )
        runs_url = f"{API}/actions/runs?head_sha={p_main}&per_page=100"
        fetch_timeout = _ReplayFetch(self._fixtures(p_main, p_pr, m_queue), broken_urls={runs_url})
        res_timeout = decide_merge_group(
            self.repo, "merge_group", self._event(p_main, m_queue), fetch=fetch_timeout, token="t"
        )
        self.assertFalse(res_timeout.decision.trusted)
        self.assertEqual(res_timeout.decision.reason, "queue-unreadable")

        fetch_500 = _ReplayFetch(self._fixtures(p_main, p_pr, m_queue, main_runs_status=500))
        res_500 = decide_merge_group(self.repo, "merge_group", self._event(p_main, m_queue), fetch=fetch_500, token="t")
        self.assertFalse(res_500.decision.trusted)
        self.assertEqual(res_500.decision.reason, "queue-unreadable")

    # ── Unattested / out-of-policy PR head ───────────────────────────────────

    @requires_yaml_tooling
    def test_unattested_or_out_of_policy_pr_fails_closed(self) -> None:
        # Unattested PR with verified disjoint main -> head-not-attested.
        p_main, p_pr, m_queue = self._make_merge_scenario(
            main_files={"docs/foo.md": "# new doc\n"},
            pr_files={"ci/bar.py": "y = 2\n"},
            attest_pr=False,
        )
        fetch = _ReplayFetch(self._fixtures(p_main, p_pr, m_queue))
        code, _stdout, _stderr, outputs = self._run_cli_verify(p_main, m_queue, fetch)
        self.assertEqual(code, 0)
        self.assertEqual(outputs["trusted"], "false")
        self.assertEqual(outputs["trust_reason"], "head-not-attested")
        self.assertEqual(outputs["skip_lint"], "false")

        # Attested PR with ci-full label -> full-label.
        p_main2, p_pr2, m_queue2 = self._make_merge_scenario(
            main_files={"docs/foo.md": "# new doc\n"},
            pr_files={"ci/bar.py": "y = 2\n"},
        )
        fetch_label = _ReplayFetch(self._fixtures(p_main2, p_pr2, m_queue2, labels=[{"name": "ci-full"}]))
        res_label = decide_merge_group(
            self.repo, "merge_group", self._event(p_main2, m_queue2), fetch=fetch_label, token="t"
        )
        self.assertFalse(res_label.decision.trusted)
        self.assertEqual(res_label.decision.reason, "full-label")

        # Fork PR -> fork.
        fetch_fork = _ReplayFetch(self._fixtures(p_main2, p_pr2, m_queue2, head_repo="fork/r"))
        res_fork = decide_merge_group(
            self.repo, "merge_group", self._event(p_main2, m_queue2), fetch=fetch_fork, token="t"
        )
        self.assertFalse(res_fork.decision.trusted)
        self.assertEqual(res_fork.decision.reason, "fork")

    def test_shadow_mode_and_audit_sample_still_govern_compositional_trust(self) -> None:
        _git(self.repo, "checkout", "-q", "-B", "shadow-base", self.base)
        shadow_base = self._commit("shadow", {"local-gate.toml": _scoped_local_gate_toml(mode="shadow")})
        p_main, p_pr, m_queue = self._make_merge_scenario(
            base_sha=shadow_base,
            main_files={"docs/foo.md": "# new doc\n"},
            pr_files={"ci/bar.py": "y = 2\n"},
        )
        fetch = _ReplayFetch(self._fixtures(p_main, p_pr, m_queue))
        res_shadow = decide_merge_group(self.repo, "merge_group", self._event(p_main, m_queue), fetch=fetch, token="t")
        self.assertFalse(res_shadow.decision.trusted)
        self.assertTrue(res_shadow.decision.would_trust)
        self.assertEqual(res_shadow.decision.reason, "shadow")

        _git(self.repo, "checkout", "-q", "-B", "audit-base", self.base)
        audit_base = self._commit("audit", {"local-gate.toml": _scoped_local_gate_toml(audit_rate=2)})
        p_main2, p_pr2, m_queue2 = self._make_merge_scenario(
            base_sha=audit_base,
            main_files={"docs/foo.md": "# new doc\n"},
            pr_files={"ci/bar.py": "y = 2\n"},
            want_audit_sample=True,
            audit_rate=2,
        )
        fetch2 = _ReplayFetch(self._fixtures(p_main2, p_pr2, m_queue2))
        res_audit = decide_merge_group(
            self.repo, "merge_group", self._event(p_main2, m_queue2), fetch=fetch2, token="t"
        )
        self.assertFalse(res_audit.decision.trusted)
        self.assertEqual(res_audit.decision.reason, "audit-sample")


if __name__ == "__main__":
    unittest.main()
