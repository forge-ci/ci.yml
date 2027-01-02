"""The static precheck: run every group 1-10 rule, cheapest first, and
report every finding (round-1A brief, section B).

Exit code: 1 if any finding's status is `violation` after exceptions are
applied; 0 otherwise. A `needs_review` finding does not by itself fail the
run (agent-guide.md: it is a distinct status from both pass and violation),
but it is always printed prominently so it cannot be silently treated as a
pass.
"""

from __future__ import annotations

import json
import os
import time
from dataclasses import dataclass
from pathlib import Path

from ci_lint.act_static import check_act_002, check_act_003
from ci_lint.exceptions import apply_exceptions
from ci_lint.finding import Finding, Status
from ci_lint.gate_bare_tools import check_no_bare_rust
from ci_lint.gate_lint_host import check_gate_016, gate_replay_jobs, gate_replay_lanes
from ci_lint.gate_push_prooft import check_push_prooft
from ci_lint.gate_trust import check_gate_008_repo
from ci_lint.local_gate import GATE_FILE, check_gate_static
from ci_lint.remote_only import check_gate_012
from ci_lint.repo_files import list_repo_files, share_inventory
from ci_lint.rules.acceptance_evidence import check_rel_008
from ci_lint.rules.agent_docs import check_gen_044
from ci_lint.rules.bin_artifacts import check_group_bin
from ci_lint.rules.build_parallelism import check_gen_012
from ci_lint.rules.cache_paging import check_cache_033
from ci_lint.rules.cache_payload import check_cache_007_static
from ci_lint.rules.cache_restore_copy import check_gen_013
from ci_lint.rules.cache_static import check_group9
from ci_lint.rules.cache_stats_summary import check_gen_023
from ci_lint.rules.cache_target_settings import check_cache_039
from ci_lint.rules.cargo_registry_cache import check_cache_037
from ci_lint.rules.ci_pre import check_group12
from ci_lint.rules.command_scan import scan_repo
from ci_lint.rules.complexity import ComplexityScope, check_complexity
from ci_lint.rules.contract import check_ct_006, check_tag_001, check_tag_002
from ci_lint.rules.cook_cache import check_group_cook_cache
from ci_lint.rules.cpp_ctest import check_cpp_001
from ci_lint.rules.default_branch_skip import check_gen_021
from ci_lint.rules.doc_claims import check_gen_010_static
from ci_lint.rules.env_registry import check_gen_035
from ci_lint.rules.fleet_build_config import OptOut, check_fleet_build_config, evaluate_rust_042
from ci_lint.rules.forge_first import check_run_007
from ci_lint.rules.forge_quick import check_run_004, check_run_006
from ci_lint.rules.full_label import check_gen_031
from ci_lint.rules.ghapi_reread import check_ghapi_001
from ci_lint.rules.host_sweeps import check_gen_030
from ci_lint.rules.int_groups import check_gen_049
from ci_lint.rules.layout import check_group6
from ci_lint.rules.lint_entrypoint import check_gen_039
from ci_lint.rules.lint_job_tests import check_gen_019
from ci_lint.rules.m2_22 import check_group_m2_22
from ci_lint.rules.macos_signing import check_rel_006
from ci_lint.rules.main_lint import check_gate_023
from ci_lint.rules.merge_queue import check_gen_022
from ci_lint.rules.needs_graph import check_needs_graph
from ci_lint.rules.new_since_base import Base
from ci_lint.rules.npm_publish import check_rel_013
from ci_lint.rules.packaging import NATIVE_WHEEL_PROFILES, check_group8
from ci_lint.rules.pipeline_circuit_breaker import check_pipe_001
from ci_lint.rules.pkg_sdist_hygiene import check_pkg_011
from ci_lint.rules.pkg_sdist_pax import check_pkg_012
from ci_lint.rules.platform_runners import check_gen_050
from ci_lint.rules.pool_select_faults import check_gen_040
from ci_lint.rules.pool_select_policy import check_gen_034
from ci_lint.rules.private_hosted import check_run_008
from ci_lint.rules.product_builds import check_gen_047
from ci_lint.rules.profile_required import check_group13
from ci_lint.rules.py_benchmark import check_group14
from ci_lint.rules.py_safety import check_py_004_timeout, check_py_005_regex_slice
from ci_lint.rules.py_threads import check_py_006
from ci_lint.rules.release_channels import check_rel_010
from ci_lint.rules.release_forge_cache import check_rel_012
from ci_lint.rules.release_gate import check_group11
from ci_lint.rules.release_order import check_rel_016
from ci_lint.rules.release_parallelism import check_rel_015
from ci_lint.rules.release_recompute import check_rel_007
from ci_lint.rules.release_sdist_gate import check_rel_011
from ci_lint.rules.release_symbols import check_rel_009
from ci_lint.rules.rust_accept_loop import check_rust_046
from ci_lint.rules.rust_async_guards import check_rust_019
from ci_lint.rules.rust_ban_redb import check_rust_040
from ci_lint.rules.rust_concurrency_hygiene import check_rust_037, check_rust_038
from ci_lint.rules.rust_doc_lane import check_rust_027
from ci_lint.rules.rust_double_check import check_rust_023
from ci_lint.rules.rust_dylint_target import check_rust_016
from ci_lint.rules.rust_fs_sqlite_hygiene import check_rust_036
from ci_lint.rules.rust_integration_tests import check_rust_037_integration_tests
from ci_lint.rules.rust_nocapture import check_rust_017
from ci_lint.rules.rust_one_lint_pass import check_rust_047
from ci_lint.rules.rust_system_packages import check_rust_028
from ci_lint.rules.rust_test_selectors import check_rust_015
from ci_lint.rules.rust_toolchain import check_rust_035, check_rust_036_toolchain_conformance
from ci_lint.rules.rust_units import check_group7
from ci_lint.rules.sanitizer_lanes import check_test_005
from ci_lint.rules.script_tests import check_gate_018
from ci_lint.rules.secrets_rules import check_group5
from ci_lint.rules.setup_soldr_pins import check_rust_045
from ci_lint.rules.shell import check_group3
from ci_lint.rules.soldr_cache import check_gen_048
from ci_lint.rules.soldr_settings import consumer_scan
from ci_lint.rules.status_badges import check_gen_026
from ci_lint.rules.swatinem_ban import check_cache_025
from ci_lint.rules.test_parallelism import check_test_003
from ci_lint.rules.tools import check_group4
from ci_lint.rules.version_published import check_rel_014
from ci_lint.rules.wheel_soldr_only import check_pkg_010
from ci_lint.rules.workflow_concurrency import check_wf_conc_001
from ci_lint.rules.workflow_gates import check_gen_043
from ci_lint.rules.workflows import check_group2
from ci_lint.run_cache import run_scope
from ci_lint.schema import CiToml, load_ci_toml, profile_excludes_rule
from ci_lint.workflow_scan import discover_composite_actions, discover_workflow_files
from ci_lint.yaml_io import yaml_tooling_available


# Checks issue #6 §9 documents as needing live GitHub Actions API/cache
# state ("cache (live)": CACHE-005/006/008, plus the local `act`-store
# variant ACT-001). Round-4A implemented CACHE-001/003/005/006/008/009 as
# `ci_lint.cache.audit` (`ci-lint cache audit`, and `precheck --live` --
# see `_cmd_precheck` in ci_lint/cli.py, which is the layer that actually
# calls the GitHub API and folds the live findings in, keeping this module
# itself network-free). ACT-001 (the local act cache-store audit) is still
# a later round's scope. `--local` (or env ACT=true) without `--live` must
# not leave CACHE-005/006/008's absence unexplained -- it reports each one
# explicitly as skipped, with `needs_review` (never `passed`), so a local
# run is never mistaken for having covered live cache state.
@dataclass(frozen=True)
class SkippedCheck:
    rule: str
    desc: str


LOCAL_SKIPPED_CHECKS: tuple[SkippedCheck, ...] = (
    SkippedCheck("CACHE-005", "live cache poisoned/superseded-entry audit (GitHub Actions cache API)"),
    SkippedCheck("CACHE-006", "live cache usage-near-budget audit (GitHub Actions cache API)"),
    SkippedCheck(
        "CACHE-008",
        "PR cache save/trim policy audit against live cache entries (GitHub Actions cache API + GraphQL PR state)",
    ),
    SkippedCheck(
        "ACT-001",
        "local act cache-store audit against the remote cache policy -- implemented as a "
        "distinct command, 'ci-lint act audit --store-dir <dir>' (round M2-20), not folded into "
        "precheck because it needs a real local act cache-store path",
    ),
)

# The subset of LOCAL_SKIPPED_CHECKS that `--live` actually covers (round
# 4A). ACT-001 is deliberately excluded: it audits the *local* act cache
# store, a different mechanism `--live` (the remote GitHub Actions cache
# API) does not touch.
LIVE_COVERED_RULES: frozenset[str] = frozenset({"CACHE-005", "CACHE-006", "CACHE-008"})


def _local_skip_findings(*, live: bool = False) -> list[Finding]:
    checks = LOCAL_SKIPPED_CHECKS
    if live:
        checks = tuple(c for c in checks if c.rule not in LIVE_COVERED_RULES)
    return [
        Finding(
            rule=c.rule,
            status=Status.NEEDS_REVIEW,
            message=f"skipped (local): {c.desc}",
            fix="run 'ci-lint precheck' without --local (in CI, where the GitHub API is reachable, "
            "or under bosn -> act's remote-equivalent lane) to cover this check; it is never treated "
            "as passing in a --local/ACT=true run",
        )
        for c in checks
    ]


# Rules whose evidence is a parsed workflow/composite-action document. With
# no YAML parser (PyYAML not importable, yq not on PATH) every one of these
# loads `document=None` and most return nothing, so precheck would report a
# clean pass it never earned. `ci_lint.mini_yaml` is NOT a fallback: it
# rejects block scalars (`run: |`) and mappings inside block sequences
# (`steps: - uses: ...`), which every real workflow uses.
YAML_DEPENDENT_RULES: tuple[str, ...] = (
    "GEN-001",
    "GEN-002",
    "GEN-003",
    "GEN-004",
    "GEN-005",
    "GEN-007",
    "GEN-008",
    "GEN-012",
    "GEN-013",
    "GEN-014",
    "GEN-015",
    "GEN-016",
    "GEN-017",
    "GEN-018",
    "GEN-019",
    "GEN-021",
    "GATE-023",
    "GEN-022",
    "GEN-023",
    "GEN-024",
    "GEN-025",
    "GEN-026",
    "GEN-031",
    "GEN-043",
    "GEN-047",
    "GEN-048",
    "TAG-003",
    "SEC-001",
    "SEC-002",
    "SEC-003",
    "SEC-004",
    "RUN-001",
    "RUN-002",
    "RUN-003",
    "RUN-004",
    "RUN-006",
    "RUN-007",
    "RUN-008",
    "WF-001",
    "WF-002",
    "WF-003",
    "WF-004",
    "WF-005",
    "WF-006",
    "WF-CONC-001",
    "CT-004",
    "TOOL-001",
    "TOOL-002",
    "TOOL-003",
    "RUST-001",
    "RUST-002",
    "RUST-008",
    "RUST-010",
    "RUST-015",
    "RUST-016",
    "RUST-017",
    "RUST-023",
    "RUST-024",
    "RUST-025",
    "RUST-027",
    "RUST-045",
    "CACHE-001",
    "CACHE-002",
    "CACHE-007",
    "CACHE-009",
    "CACHE-010",
    "CACHE-013",
    "CACHE-018",
    "CACHE-024",
    "CACHE-025",
    "CACHE-033",
    "CACHE-037",
    "CACHE-038",
    "CACHE-039",
    "GATE-001",
    "GATE-002",
    "GATE-008",
    "GATE-012",
    "ACT-002",
    "ACT-003",
    "PKG-011",
    "REL-006",
    "REL-007",
    "REL-009",
    "REL-010",
    "REL-016",
    "REL-011",
    "REL-012",
    "REL-013",
    "REL-015",
    "TEST-003",
    "CPP-001",
    "GHAPI-001",
)
YAML_TOOLING_RULE = "PRECHECK-YAML"


def yaml_unavailable_findings(repo_root: Path, *, tooling_available: bool | None = None) -> list[Finding]:
    """One explicit needs_review finding when workflow files exist but
    nothing can parse them -- never a silent pass (fail closed)."""

    available = yaml_tooling_available() if tooling_available is None else tooling_available
    if available:
        return []
    if not discover_workflow_files(repo_root) and not discover_composite_actions(repo_root):
        return []
    return [
        Finding(
            rule=YAML_TOOLING_RULE,
            status=Status.NEEDS_REVIEW,
            message="no YAML parser available (PyYAML not importable, yq not on PATH): workflow-parsing "
            "rules were NOT evaluated and their silence is not a pass -- skipped: " + ", ".join(YAML_DEPENDENT_RULES),
            fix="re-run with PyYAML importable (e.g. 'uv run --no-project --with pyyaml python3 -m ci_lint "
            "precheck' or 'uvx --from git+https://github.com/zackees/ci.yml ci-lint precheck') or put "
            "'yq' on PATH",
        )
    ]


GROUP_LABELS: dict[int, str] = {
    1: "contract (CT-001..006, TAG-001, TAG-002)",
    2: "workflows (GEN-001/002/008/012, TAG-003, SEC-003/004, RUN-001/002, WF-001..006, CT-004)",
    3: "shell budget (GEN-005)",
    4: "tools (TOOL-001/002/003, CACHE-009, RUST-002, GEN-004)",
    5: "secrets (SEC-001/002)",
    6: "layout (LAYOUT-001)",
    7: "tests & units (RUST-005/011/012/013)",
    8: "packaging (PKG-001/002/003/004/005)",
    9: "cache static (CACHE-001/002/003/004/007)",
    10: "lint pin (CT-004, checked inside group 2)",
    11: "release gate (REL-001/002/005)",
    12: "ci-pre.yml shape + PR cache keys (GEN-014..018, CACHE-013)",
    15: "paths blast radius + platform check-only coverage + cook safety (GEN-007, RUST-008/010)",
    16: "default-branch skips only through verified reuse (GEN-021); a repository that can skip lint on a proof lints every default-branch push (GATE-023)",
    17: "local gate first: remote quick gate mirrors the local gate, PR entry verifies it (GATE-001/002); lint runs on the host through soldr lint, never under bosn (GATE-016); ./push delegates to the prooft runner (GATE-014); a runnable lint lane comes before any build (GATE-017); the push attests lint for every target, test-class gates run in CI (GATE-019)",
    18: "remote-only checks never gate a PR: CodeRabbit suppressed, act-impossible steps confined, no app waits (GATE-012); local workflow runs go through bosn -> pinned act2, no legacy action-cache flags (ACT-002); no unregistered ACT-keyed workaround in a workflow (ACT-003)",
    19: "function complexity: clippy and ruff ratchet (RUST-018, PY-004), structured input advice (GEN-045)",
    20: "GitHub API budget: no unbounded GitHub re-read loops in run:, ci/ or skill/tool scripts (GHAPI-001)",
    21: "async guard lints: workspace deny + member inheritance + clippy.toml well-formed (RUST-019)",
    22: "cook cache interim: env after cook, hand-rolled cook caches, PR-only cooks (RUST-024/025, CACHE-018)",
    23: "env key registry: declared keys across Rust/Python/TS/YAML/shell, ratchet then enforce (GEN-035)",
}


@dataclass(frozen=True)
class PrecheckResult:
    findings: tuple[Finding, ...]
    elapsed_seconds: float
    ci: CiToml | None
    cache_arithmetic: str | None
    local: bool = False
    visibility_note: str | None = None
    # Same-line `# ci-lint: allow <RULE> <reason>` opt-outs a rule reports
    # instead of a finding (RUST-042, forge-ci/soldr#5346).
    opt_outs: tuple[OptOut, ...] = ()


def is_local_run(local_flag: bool) -> bool:
    """`--local` OR env `ACT=true` (bosn -> act's local runner sets this,
    matching `actions/checkout`'s own convention) -- round-2A brief, part 2e."""

    return local_flag or os.environ.get("ACT") == "true"


def run_precheck(
    repo_root: Path, *, title: str = "", local: bool = False, live: bool = False, workflow_only: bool = False
) -> PrecheckResult:
    start = time.monotonic()
    with share_inventory(repo_root), run_scope():
        contract = repo_root / "ci.toml"
        if workflow_only and repo_root.is_dir() and not contract.exists() and not contract.is_symlink():
            findings = _workflow_findings(repo_root)
            return PrecheckResult(tuple(findings), time.monotonic() - start, None, None, local=is_local_run(local))
        return _run_precheck(repo_root, title=title, local=local, live=live, start=start)


def _workflow_findings(repo_root: Path) -> list[Finding]:
    consumer = consumer_scan(repo_root)
    return (
        check_gen_012(repo_root, consumer)
        + check_gen_039(repo_root)
        + check_gate_008_repo(repo_root)
        + check_gen_047(repo_root)
        + check_gen_050(repo_root)
        + check_gen_048(repo_root, consumer)
        + check_rust_017(repo_root, consumer)
        + yaml_unavailable_findings(repo_root)
    )


def _run_precheck(repo_root: Path, *, title: str, local: bool, live: bool, start: float) -> PrecheckResult:
    _loaded = load_ci_toml(repo_root)
    ci = _loaded.ci
    findings = _loaded.findings
    all_findings: list[Finding] = list(findings)
    cache_arithmetic: str | None = None
    opt_outs: tuple[OptOut, ...] = ()
    visibility_note: str | None = None
    local_run = is_local_run(local)

    if ci is not None:
        all_findings.extend(check_tag_001(ci, title))
        all_findings.extend(check_tag_002(title))
        all_findings.extend(check_ct_006(ci, repo_root))

        all_findings.extend(check_group2(ci, repo_root))
        scan = scan_repo(repo_root)
        consumer = consumer_scan(repo_root, scan)
        all_findings.extend(check_gen_012(repo_root, consumer))
        all_findings.extend(check_gen_013(repo_root))
        all_findings.extend(check_group3(ci, repo_root))
        all_findings.extend(check_group4(ci, repo_root))
        all_findings.extend(check_group5(ci, repo_root))
        all_findings.extend(check_group6(ci, repo_root))
        all_findings.extend(check_group7(ci, repo_root))
        all_findings.extend(check_group8(ci, repo_root))
        all_findings.extend(check_pkg_011(repo_root))
        all_findings.extend(check_pkg_012(repo_root))
        if ci.profile in NATIVE_WHEEL_PROFILES:
            all_findings.extend(check_pkg_010(repo_root))
        group9 = check_group9(ci, repo_root, consumer)
        cache_arithmetic = group9.arithmetic
        all_findings.extend(group9.findings)
        all_findings.extend(check_cache_007_static(ci, repo_root))
        all_findings.extend(check_cache_037(ci, repo_root))
        all_findings.extend(check_cache_025(repo_root))
        all_findings.extend(check_cache_033(repo_root))
        all_findings.extend(check_group_bin(ci, repo_root))
        all_findings.extend(check_group11(ci, repo_root))
        all_findings.extend(check_group12(ci, repo_root))
        all_findings.extend(check_group13(ci, repo_root))
        all_findings.extend(check_group14(ci, repo_root))
        all_findings.extend(check_gen_010_static(repo_root).findings)
        all_findings.extend(check_group_m2_22(ci, repo_root))
        all_findings.extend(check_group_cook_cache(ci, repo_root))
        all_findings.extend(check_rust_017(repo_root, consumer))
        all_findings.extend(check_test_003(repo_root))
        all_findings.extend(check_test_005(repo_root))
        all_findings.extend(check_gen_019(repo_root))
        all_findings.extend(check_gen_031(repo_root))
        run_008 = check_run_008(repo_root, ci.visibility)
        visibility_note = run_008.note
        all_findings.extend(check_run_004(repo_root, private=run_008.private))
        all_findings.extend(check_run_006(repo_root, private=run_008.private))
        all_findings.extend(check_run_007(repo_root))
        all_findings.extend(run_008.findings)
        all_findings.extend(check_rust_023(repo_root))
        all_findings.extend(check_cpp_001(repo_root))
        all_findings.extend(check_needs_graph(repo_root))
        all_findings.extend(check_rust_015(repo_root))
        all_findings.extend(check_rust_016(repo_root))
        all_findings.extend(check_rust_027(repo_root))
        all_findings.extend(check_rust_028(repo_root))
        all_findings.extend(check_cache_039(repo_root))
        all_findings.extend(check_gen_021(repo_root))
        all_findings.extend(check_gate_023(repo_root))
        all_findings.extend(check_gen_022(ci, repo_root))
        all_findings.extend(check_gate_012(repo_root))
        repo_files = tuple(list_repo_files(repo_root))
        scope = ComplexityScope(files=repo_files, input_base=Base(ref="origin/HEAD"))
        all_findings.extend(check_complexity(repo_root, scope=scope).findings)
        all_findings.extend(check_rust_019(repo_root))
        all_findings.extend(check_rust_036(repo_root))
        all_findings.extend(check_rust_037(repo_root))
        all_findings.extend(check_rust_038(repo_root))
        all_findings.extend(check_rust_040(repo_root))
        all_findings.extend(check_rust_045(repo_root))
        all_findings.extend(check_rust_046(repo_root, repo_files=repo_files))
        all_findings.extend(check_rust_035(repo_root))
        all_findings.extend(check_rust_047(repo_root))
        all_findings.extend(check_rust_036_toolchain_conformance(repo_root))
        all_findings.extend(check_rust_037_integration_tests(repo_root, repo_files=repo_files))
        all_findings.extend(check_py_004_timeout(repo_root, repo_files=repo_files))
        all_findings.extend(check_py_005_regex_slice(repo_root, repo_files=repo_files))
        all_findings.extend(check_gen_049(repo_root, repo_files=repo_files))
        all_findings.extend(check_pipe_001(repo_root))
        all_findings.extend(check_py_006(repo_root, scan, repo_files=repo_files))
        all_findings.extend(check_fleet_build_config(repo_root, scan))
        opt_outs = evaluate_rust_042(repo_root, scan).opt_outs
        all_findings.extend(check_gen_039(repo_root, scan))
        all_findings.extend(check_gen_047(repo_root))
        all_findings.extend(check_gen_050(repo_root))
        all_findings.extend(check_gen_048(repo_root, consumer))
        all_findings.extend(check_gen_035(ci, repo_root))
        all_findings.extend(check_ghapi_001(repo_root))
        all_findings.extend(check_rel_006(repo_root))
        all_findings.extend(check_rel_007(repo_root))
        all_findings.extend(check_rel_008(repo_root))
        all_findings.extend(check_rel_009(repo_root))
        all_findings.extend(check_rel_010(repo_root))
        all_findings.extend(check_rel_016(repo_root))
        all_findings.extend(check_rel_011(repo_root))
        all_findings.extend(check_rel_012(repo_root))
        all_findings.extend(check_rel_013(repo_root))
        all_findings.extend(check_rel_014(repo_root, ci.publish.release))
        all_findings.extend(check_rel_015(repo_root))
        all_findings.extend(check_gen_023(repo_root))
        all_findings.extend(check_gen_030(repo_root))
        all_findings.extend(check_gen_034(repo_root))
        all_findings.extend(check_gen_040(repo_root))
        all_findings.extend(check_gen_043(repo_root))
        all_findings.extend(check_wf_conc_001(repo_root))
        all_findings.extend(check_gen_044(repo_root))
        all_findings.extend(check_gen_026(repo_root))
        gate_cfg = ci.local.gate
        gate_runs = () if gate_cfg is None else (gate_cfg.run, *(lane.run for lane in gate_cfg.lanes))
        all_findings.extend(check_act_002(repo_root, gate_runs))
        all_findings.extend(check_gate_018(repo_root, gate_runs, gate_cfg is not None))
        all_findings.extend(check_act_003(repo_root))
        all_findings.extend(
            check_gate_016(
                repo_root,
                () if gate_cfg is None else gate_cfg.run,
                () if gate_cfg is None else gate_cfg.lanes,
                gate_replay_jobs(None if gate_cfg is None else gate_cfg.replay),
                gate_replay_lanes(None if gate_cfg is None else gate_cfg.replay),
                full_run=gate_cfg is not None and gate_cfg.full_run is not None,
            )
        )
        all_findings.extend(check_push_prooft(repo_root))
        if ci.local.gate is not None:
            all_findings.extend(check_gate_static(ci.local.gate, repo_root))
            all_findings.extend(check_no_bare_rust(repo_root, ci.local.gate.run, workflows=False))
            if (repo_root / GATE_FILE).is_file():
                all_findings.append(
                    Finding(
                        rule="GATE-001",
                        path=GATE_FILE,
                        message="the local gate is declared in both ci.toml [local.gate] and local-gate.toml",
                        fix="delete local-gate.toml; ci.toml's [local.gate] is the declaration",
                    )
                )
        else:
            all_findings.extend(check_gate_008_repo(repo_root))

        # A profile's excluded rule families never apply (e.g. no RUST-*/PKG-*
        # for a `github-action` repository); drop them before exceptions.
        all_findings = [f for f in all_findings if not profile_excludes_rule(ci.profile, f.rule)]

        outcome = apply_exceptions(ci, all_findings)
        all_findings = outcome.findings

        # Administrative, like the local-skip notice: not waivable.
        all_findings.extend(yaml_unavailable_findings(repo_root))

        if local_run:
            # Never run through apply_exceptions: these are an explicit,
            # administrative "not covered locally" notice, not a violation
            # an exception entry could legitimately waive.
            all_findings.extend(_local_skip_findings(live=live))
    else:
        # Repositories without `ci.toml` (or with an unparseable one) still
        # enforce GATE-008, GEN-039, GEN-047 and GEN-048 alongside the missing or
        # invalid configuration finding (forge-ci/soldr#5888, ci.yml#799).
        all_findings.extend(_workflow_findings(repo_root))

    elapsed = time.monotonic() - start
    return PrecheckResult(
        findings=tuple(all_findings),
        elapsed_seconds=elapsed,
        ci=ci,
        cache_arithmetic=cache_arithmetic,
        visibility_note=visibility_note,
        local=local_run,
        opt_outs=opt_outs,
    )


def render_text(result: PrecheckResult) -> str:
    lines: list[str] = []
    if result.local:
        lines.append("ci-lint precheck: --local/ACT=true -- checks needing the GitHub API are skipped (see below).")
        lines.append("")
    by_rule: dict[str, list[Finding]] = {}
    for f in result.findings:
        by_rule.setdefault(f.rule, []).append(f)

    if not result.findings:
        lines.append("ci-lint precheck: no findings.")
    for rule in sorted(by_rule):
        lines.append(f"== {rule} ({len(by_rule[rule])}) ==")
        for f in by_rule[rule]:
            lines.append(f.render())
        lines.append("")

    if result.opt_outs:
        lines.append(f"== opt-outs ({len(result.opt_outs)}) ==")
        lines.extend(o.render() for o in result.opt_outs)
        lines.append("")

    if result.cache_arithmetic:
        lines.append(result.cache_arithmetic)
        lines.append("")

    if result.visibility_note:
        lines.append(result.visibility_note)
        lines.append("")

    n_violation = sum(1 for f in result.findings if f.status == Status.VIOLATION)
    n_exception = sum(1 for f in result.findings if f.status == Status.APPROVED_EXCEPTION)
    n_review = sum(1 for f in result.findings if f.status == Status.NEEDS_REVIEW)
    lines.append(
        f"ci-lint precheck: {n_violation} violation(s), {n_exception} approved exception(s), "
        f"{n_review} needs_review, in {result.elapsed_seconds:.2f}s"
    )
    return "\n".join(lines)


def render_markdown_summary(result: PrecheckResult) -> str:
    lines: list[str] = ["# ci-lint precheck", ""]
    by_rule: dict[str, list[Finding]] = {}
    for f in result.findings:
        by_rule.setdefault(f.rule, []).append(f)
    if not result.findings:
        lines.append("No findings.")
    for rule in sorted(by_rule):
        lines.append(f"## {rule}")
        lines.append("")
        lines.append("| status | location | what | fix |")
        lines.append("| --- | --- | --- | --- |")
        for f in by_rule[rule]:
            lines.append(f"| {f.status.value} | `{f.location()}` | {f.message} | {f.fix} |")
        lines.append("")
    if result.opt_outs:
        lines.extend(["## Opt-outs", "", "| rule | location | reason |", "| --- | --- | --- |"])
        lines.extend(f"| {o.rule} | `{o.location()}` | {o.reason} |" for o in result.opt_outs)
        lines.append("")
    if result.cache_arithmetic:
        lines.append("```")
        lines.append(result.cache_arithmetic)
        lines.append("```")
        lines.append("")
    n_violation = sum(1 for f in result.findings if f.status == Status.VIOLATION)
    lines.append(f"**{n_violation} violation(s)** in {result.elapsed_seconds:.2f}s")
    return "\n".join(lines)


def render_json(result: PrecheckResult) -> str:
    payload = [
        {
            "rule": f.rule,
            "status": f.status.value,
            "path": f.path,
            "line": f.line,
            "message": f.message,
            "fix": f.fix,
        }
        for f in result.findings
    ]
    return json.dumps(
        {
            "findings": payload,
            "opt_outs": [{"rule": o.rule, "path": o.path, "line": o.line, "reason": o.reason} for o in result.opt_outs],
            "elapsed_seconds": result.elapsed_seconds,
            "violations": sum(1 for f in result.findings if f.status == Status.VIOLATION),
        },
        indent=2,
    )


def has_violations(result: PrecheckResult) -> bool:
    return any(f.status == Status.VIOLATION for f in result.findings)


def write_step_summary(result: PrecheckResult) -> None:
    path = os.environ.get("GITHUB_STEP_SUMMARY")
    if not path:
        return
    try:
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(render_markdown_summary(result))
            fh.write("\n")
    except OSError:
        pass
