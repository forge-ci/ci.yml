# Retrospective: Required CI Summaries & Decision Jobs Trapped Off `forge-quick` (`RUN-006`, `#724`)

**Date:** 2026-12-26
**Trigger:** [forge-ci/ci.yml#724](https://github.com/forge-ci/ci.yml/issues/724), pilot [forge-ci/soldr#4545](https://github.com/forge-ci/soldr/issues/4545)

## 1. Executive Summary

A green build should never wait for a compiler runner just to publish a 20-second merge verdict. Yet on 2026-12-26, `forge-ci/soldr`'s sole required merge check (`CI summary`) queued behind heavy Dell `forge-pool` compilation slots:

- **Merge-group #5388** (`run 51920667067`, job `160542424856`): created `09:03:01 UTC`, started `09:48:00 UTC`, finished `09:48:20 UTC` — **44m 59s queue wait for 20s of execution** (99.3% pure queue starvation).
- **Merge-group #5389** (`run 51942704395`): **7m 39s queue wait for 18s of execution**.
- **Baseline sample (8 successful Soldr merge groups, Dec 26):** median queue wait **52s**, median execution **20s**, worst-case tail **44m 59s**.

When we audited **16 active repositories across the fleet** right after discovering this in `soldr`, we confirmed the suspicion: **this bottleneck exists everywhere**. Almost every repository's required summary (`ci-summary`, `ci-ok`, `ci-gate`), mode/plan selector (`ci-mode`, `static`, `plan`, `preflight`), local-gate verifier (`verify`), cancellation job (`cancel-superseded`), and cache janitor was still running on either heavy `forge-pool` compiler slots or GitHub's congested `ubuntu-24.04` / `ubuntu-latest` hosted queue instead of `forge-quick`.

---

## 2. Why This Happened Everywhere (Four Systemic Root Causes)

1. **`RUN-006` stopped at routing & `cancel_superseded` (#629).**
   The original `RUN-006` rule matched only `actions/pool-select`, `fleet_route.py`/`signal.forge-ci.com/v1/pool`, and `cancel_superseded`. Required check aggregators (`ci-summary`, `ci-ok`, `ci-gate`, `full-coverage`), mode/plan selectors (`ci-mode`, `preflight`, `plan`), and `local-gate verify` jobs were completely invisible to `RUN-006`.
2. **Legacy heavy `runs-on` copied verbatim from pre-`forge-quick` workflows.**
   `soldr` (`needs.route.outputs.runs-on`), `bosn`, `ghd`, `kernal-api`, `setup-soldr`, and `zccache` all routed their summary/janitor jobs through the same `FORGE_POOL_LABELS` / `needs.route.outputs.runs-on` path as `cargo test`, creating head-of-line blocking behind long compilation jobs.
3. **Unapproved actions trapped summaries off `forge-quick` (`RUN-004` friction).**
   `soldr`'s `ci-summary` carried three `RUN-004` blockers:
   - `actions/checkout@de0fac2e...` (`v6`) instead of the pre-seeded `forge-quick` pin `actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1` (`v7.0.1`),
   - `actions/setup-python@v6.2.0` (unnecessary: `soldrix/image/quick` already ships preinstalled Ubuntu 26.04 `python3`!),
   - `actions/upload-artifact@v7` (not in `forge_quick_allowlist.toml` and had zero downstream downloaders for `ci-summary-*`, whereas `$GITHUB_STEP_SUMMARY` surfaces the exact `fleet-ci-summary/v1` JSON report with zero unapproved actions).
4. **Unbounded polling & cancel sleeps conflicted with `forge-quick`'s 120s watchdog.**
   `ci_summary.py` could sleep up to `70s` polling GitHub's Jobs API (`8 × 10s`), issue multiple `30s` HTTP calls, and sleep `120s` in `CANCEL_GRACE_SECONDS` — risking a hard container kill by `forge-quick`'s watchdog instead of an orderly fail-closed verdict.

---

## 3. Fleet-Wide Audit of Non-`forge-quick` Summary & Decision Jobs (16 Repositories)

Live scan conducted on 2026-12-26 across all 16 local fleet repositories (`ci.yml`, `ci-pre.yml`, `auto-release.yml`, and operational workflows):

| Repository | Offending Workflow : Job(s) | Current `runs-on` | Category / Impact |
| --- | --- | --- | --- |
| **`forge-ci/soldr`** *(Pilot #4545)* | `ci.yml:ci-summary` *(fixed in pilot)*, `ci.yml:full-coverage`, `ci.yml:signed-lint`, `auto-release.yml:{prepare,full_ci_gate,release-completeness}` | `needs.route.outputs.runs-on` (`forge-pool`) | **P0** — sole required merge check waited 45m behind builds |
| **`forge-ci/bosn`** | `ci.yml:{ci-summary,full-coverage,queue-cache-janitor}`, `ci.yml:verify`, `ci-pre.yml:{attestations,cache-maint}` | `FORGE_POOL_LABELS` / `ubuntu-latest` | **P0** — required `ci-summary` + `verify` + janitors burn Dell/hosted slots |
| **`forge-ci/ghd`** | `ci.yml:ci-ok`, `ci.yml:{verify,cache-janitor}`, `ci-pre.yml:cache-janitor` | `needs.pool.outputs.runs-on` (`forge-pool`) / `ubuntu-24.04` | **P0** — required `CI OK` waits on heavy pool slot |
| **`forge-ci/setup-soldr`** | `setup-soldr-contract.yml:{ci-summary,ci-mode,cancel-superseded}` | `FORGE_POOL_LABELS` | **P0** — summary, mode selector, and `cancel-superseded` all burn Dell slots |
| **`forge-ci/reld`** | `ci.yml:{ci-summary,cancel-superseded,cache-janitor}`, `release.yml:preflight` | `ubuntu-24.04` | **P1** — required `CI summary` + `cancel-superseded` sit in hosted queue |
| **`forge-ci/kernal-api`** | `ci.yml:{full-coverage,cache-janitor}`, `auto-release.yml:{prepare,full-ci-gate}` | `FORGE_POOL_LABELS` / `ubuntu-24.04` | **P1** — coverage gate & janitor burn Dell slots |
| **`forge-ci/zccache`** | `ci.yml:cache-janitor`, `auto-release.yml:preflight`, `cache-pre-prune.yml:pre-prune`, `bench-fingerprint.yml:summary` | `FORGE_POOL_LABELS` | **P1** — janitor & preflight burn Dell compiler slots |
| **`talos-hq/clud`** | `ci.yml:{ci-ok,static,queue-cache-janitor}`, `auto-release.yml:{preflight,candidate-acceptance-gate,released-acceptance-gate}`, `installer-check.yml:{candidate-aggregate,installer-acceptance}` | `ubuntu-24.04` | **P1** — required `CI OK` + `CI mode` + release gates on hosted queue |
| **`obs-rust/obs-studio`** | `ci.yml:{ci-gate,cancel-superseded,cache-janitor}` | `ubuntu-latest` | **P1** — required `CI Gate` + `cancel-superseded` on hosted queue |
| **`zackees/running-process`** | `ci.yml:{ci-mode,cancel-superseded,queue-cache-janitor}`, `auto-release.yml:preflight`, 5× secondary `ci-mode` jobs | `ubuntu-latest` / `ubuntu-24.04` | **P1** — `cancel-superseded` + 6 mode selectors on hosted queue |
| **`FastLED/fbuild`** | `dylint.yml:queue-cache-janitor`, `nightly-platforms.yml:plan`, `release-auto.yml:prepare` | `ubuntu-24.04` / `ubuntu-latest` | **P2** — planners & janitors on hosted queue |
| **`zackees/soldr-toolchain`** | `{dylint-release,forge-dispatch,validate-dylint-published}.yml:plan` | `ubuntu-24.04` | **P2** — release/dispatch planners on hosted queue |
| **`zackees/llvm-ld`** | `{correctness,link-benchmark,release}.yml:precheck` | `ubuntu-24.04` / `ubuntu-latest` | **P2** — precheck selectors on hosted queue |
| **`FastLED/FastLED`** | `memory_report.yml:plan` | `ubuntu-latest` | **P2** — planner on hosted queue |

---

## 4. Solution Implemented (`forge-ci/soldr#4545` + `forge-ci/ci.yml#724`)

### A. Pilot in `forge-ci/soldr` (`#4545`)
1. **Route green `CI summary` to `forge-quick` (`quick-runs-on`)** while keeping fork isolation (`forge_route.py`), the `FORGE_QUICK_LABELS` kill switch, and the `#5011` dead-run fallback (`ubuntu-24.04` whenever any need failed or was cancelled).
2. **Meet `RUN-004` strictly**:
   - Pin `actions/checkout` to the pre-seeded `forge-quick` SHA (`3d3c42e5aac5ba805825da76410c181273ba90b1`, `v7.0.1`).
   - Drop `actions/setup-python` (use preinstalled `python3` + `STDLIB_PYTHON_FLOOR = (3, 10)` in `ci_summary.py`, registered in `check_workflow_python_pin.py`'s `STDLIB_SCRIPTS`).
   - Drop unapproved `actions/upload-artifact` and publish the exact `fleet-ci-summary/v1` JSON report to `$GITHUB_STEP_SUMMARY`.
3. **Bound wall-clock time inside `ci_summary.py`**:
   - Shared monotonic deadline (`SUMMARY_DEADLINE_SECONDS = 90s`, `CLEANUP_HEADROOM_SECONDS = 10s`, per-request `HTTP_TIMEOUT_SECONDS = 15s`, `CANCEL_GRACE_SECONDS = 30s`).
   - Fail-closed semantics preserved: deadline exhaustion returns the latest snapshot so unfinished, stale, or failed jobs never pass.

### B. Fleet Enforcement in `forge-ci/ci.yml` (`RUN-006` + `RUN-004`, `#724`)
- Extended `ci_lint.rules.forge_quick.check_run_006` to catch **required CI summaries, check aggregators, mode/plan/verify jobs, and cancellation jobs** by behavior (`ci_summary.py`, `ci_full_coverage.py`, `ci_mode.py`, `*_plan.py`, `ci-lint gate`, `ci-lint local-gate verify`, `gh run cancel`, and lightweight multi-`needs` `toJSON(needs)` / `needs.*.result` aggregators) while ignoring heavy build/test/container/artifact/publish jobs.
- Accepted **approved indirect quick routing** (`needs.<route>.outputs.quick-runs-on` backed by a `FORGE_QUICK_LABELS` producer, with hosted fallback on public repos and self-hosted-only on `RUN-008` private repos) while rejecting `needs.route.outputs.runs-on` (heavy `forge-pool`), `FORGE_POOL_LABELS`, and hardcoded `ubuntu-*`.
- Extended `check_run_004` so indirect `quick-runs-on` consumers are ALSO statically enforced for `timeout-minutes <= 5`, allowlisted action SHAs, and zero `container:`/`services:`.

---

## 5. Fleet Rollout Checklist & Target SLOs

- **SLOs for every required summary on `forge-quick`:**
  - Median allocation (creation -> start): **< 5s**
  - Median end-to-end: **< 25s**
  - p95 end-to-end: **< 45s** under normal load (never requesting a `forge-pool` compiler slot when `forge-quick` is enabled and healthy)
- **Rollout order (highest merge-queue impact first):**
  1. `forge-ci/soldr` (pilot landed; record live PR + `merge_group` before/after p50/p95 timings)
  2. `forge-ci/bosn`, `forge-ci/ghd`, `forge-ci/setup-soldr` (currently burning Dell `forge-pool` slots on required summaries!)
  3. `forge-ci/reld`, `talos-hq/clud`, `obs-rust/obs-studio`, `zackees/running-process` (currently sitting on hosted `ubuntu-*` queues)
  4. `forge-ci/kernal-api`, `forge-ci/zccache`, `FastLED/fbuild`, `zackees/soldr-toolchain`, `zackees/llvm-ld`, `FastLED/FastLED`
  5. Bump `ci-lint` pin across consumers so `RUN-006` prevents regressions permanently.
