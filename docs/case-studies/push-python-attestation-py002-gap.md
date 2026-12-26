# Retrospective: Python `PY-002` & `basedpyright` Drift Escaping Local `./push` Attestation (`GATE-020`)

**Date:** 2026-12-26
**Evidence:** `forge-ci/soldr` PRs [#5409](https://github.com/forge-ci/soldr/pull/5409), [#5410](https://github.com/forge-ci/soldr/pull/5410), [#5424](https://github.com/forge-ci/soldr/pull/5424), and [#5428](https://github.com/forge-ci/soldr/pull/5428) (run `52004925422` / job `160794274933`).

## 1. What Happened

Three consecutive `forge-ci/soldr` PRs passed local checks and entered remote CI only to fail fast in the remote `Lint` job on pure static Python lint rules (`basedpyright` and `PY-002`):

1. **PR #5409 -> #5410 (`basedpyright` version drift):** Local `soldr lint attest-plan` pinned `basedpyright==1.40.2`, while remote CI (`ci/local_gate.py`) pinned `basedpyright==1.40.0` (`soldr#5131`: `1.40.1+` embeds pyright `1.1.414`, which silently excludes dotfiles including `.github/` and `.claude/`!). Local runs saw 0 errors on `.github/scripts/*.py`; remote CI failed with 6 errors.
2. **PR #5410 -> #5424 & PR #5428 (`PY-002` missing from local Python attestation):** `ci-lint py lint` (`PY-002`/`PY-003`) lived only in `Lane.GUARDS`, NOT in `PYTHON_LINT_CHECKS` (`Lane.PY_STATIC`), and `./push` offloaded immediately to Dell / `prooft` (spinning up 18 cross-target Rust checks) without running a fast local `py-static` preflight. On PR #5428, four trivial `tuple[...]` annotations in `ci/pipeline_health.py` and `tests/test_pipeline_health.py` wasted a full remote CI dispatch before failing in 39s on `Lint`.

## 2. Root Causes

1. **Local `./push` treated Python attestation as secondary to Rust.** `./push` handed straight off to remote Dell attestation (`remote-gate.py`) or `prooft` without running the ~20s local `py-static` gate (`ruff check`, `ruff format --check`, `basedpyright`, `ci-lint py lint`) first.
2. **`PY-002`/`PY-003` lived outside `PYTHON_LINT_CHECKS` (`py-static`).** Any script calling `ci/local_gate.py --lane py-static` or `push_lint.run_python_lint()` silently skipped `ci-lint py lint`, and `ci/py-lint-baseline.json` was excluded from `py-static`'s `local-gate.toml` lane inputs and `GATE-020`'s `CONFIG_NAMES`.
3. **Unpinned/drifted `basedpyright` between Rust attestation engine and CI.** `crates/soldr-cli/src/lint_attest_plan.rs` and `crates/soldr-cli-build/src/cargo_metadata_soldr.rs` hardcoded `1.40.2` while `ci/local_gate.py` pinned `1.40.0`.

## 3. Fixes & Fleet Policy Codification (`GATE-020`)

- **In `forge-ci/soldr`:**
  - Moved `Python policy ratchet (PY-002 records, PY-003 no pipe capture)` into `PYTHON_LINT_CHECKS` (`Lane.PY_STATIC`) and added `keep = ["ci/py-lint-baseline.json"]` to `[gate.lanes.py-static]` in `local-gate.toml`.
  - Added `run_local_python_preflight` in `./push` to run `ci/local_gate.py --lane py-static` (~20s: Ruff 0.2s, `PY-002`/`PY-003` 4.7s, `basedpyright==1.40.0` ~19s) **locally before Dell offload or pushing**.
  - Aligned `lint_attest_plan.rs` and `cargo_metadata_soldr.rs` to `basedpyright==1.40.0`.
- **In `forge-ci/ci.yml` (`GATE-020`):**
  - Added `py-lint-baseline.json` to `ci_lint.python_attestation.CONFIG_NAMES` so baseline edits always invalidate Python attestation.
  - Extended `check_gate_020` so any repository tracking `ci/py-lint-baseline.json` MUST wire `ci-lint py lint` into its local Python lint / `./push` attestation surface (`lint`, `push`, `ci/local_gate.py`, `ci/push_*.py`, or `Cargo.toml` `[workspace.metadata.soldr.lint].extra`), failing `GATE-020` if `PY-002`/`PY-003` runs only in remote CI.
