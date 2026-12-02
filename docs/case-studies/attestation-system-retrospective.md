# How Our Attestation System Works — and Why It Is Critical for Rust Apps (Retrospective)

**Date:** 2026-12-01  
**Scope:** End-to-end attestation architecture across `prooft`, `soldr lint`, paired Dell workers (`gh-runner`), commit-message `Ci-Attestation:` trailers (`GATE-010`/`014`/`016`/`019`/`020`), hosted GitHub Actions verification, and `forge-ci.com` Signal telemetry.  
**Related:** [ci-attestations.md](../ci-attestations.md), [prooft-retrospective.md](prooft-retrospective.md), [local-gate-pilot-retrospective.md](local-gate-pilot-retrospective.md), [forge-ci/soldr#4531](https://github.com/forge-ci/soldr/issues/4531), [forge-ci/soldr#4534](https://github.com/forge-ci/soldr/issues/4534).

> **Note:** This is a case study and architecture retrospective, not binding policy. Binding rules stay in [docs/policy-general.md](../policy-general.md) and [docs/policy-rust.md](../policy-rust.md).
>
> **2026-12-02 Addendum ([#595](https://github.com/forge-ci/ci.yml/issues/595), [#597](https://github.com/forge-ci/ci.yml/issues/597), [#602](https://github.com/forge-ci/ci.yml/issues/602), [#609](https://github.com/forge-ci/ci.yml/pull/609)):** Following the 2026-12-01/02 `soldr lint` + paired Dell worker + OIDC Sigstore (`prooft#29`) milestone, **client-side push attestation (`./push` / `prooft --push`) is now strictly an optional accelerator — never push-blocking or PR-failing**. Plain `git push`, GitHub Web UI edits, external contributor PRs, and WIP branches are always accepted without client trailers (`GATE-003`/`GATE-014`/`GATE-020`), and unattested PR heads cleanly dispatch to the **warm CI attestation engine** (running `soldr lint` on Dell runners with OIDC Sigstore signed CI attestations verified via `prooft verify-signed`). Tampered or malformed `Ci-Attestation:` trailers still fail closed, tests remain on the CI pool (`GATE-019`), and releases still recompute from scratch (`REL-007`).

---

## 1. Executive Summary

Our Rust applications (`soldr`, `zccache`, `clud`, `fbuild`, `kernal-api`, `reld`, `ghd`, `bosn`, `running-process`) ship across **6–9 platform triples** (`x86_64`/`aarch64` Linux gnu & musl, Windows MSVC & GNU, macOS Intel & Apple Silicon) and enforce strict workspace-wide lint invariants (`rustfmt`, `clippy --all-targets -D warnings`, and custom nightly `dylint` libraries) in addition to unit and integration tests.

Running that entire multi-target lint matrix from scratch inside every GitHub Actions PR job is catastrophically slow and expensive:

| Path (live 2026-12-01 `forge-ci/soldr` measurement) | Hosted `Lint` Wall Time | Runner Pool Impact |
| --- | --- | --- |
| **Attested PR** (e.g. merge queue run `46828185091`) | **3m 00s** | Skips `Build Soldr` + 18-pass cross-lint matrix |
| **Unattested PR / push** (runs `46825962810`, `46827583852`) | **20–36+ min** | Ties up self-hosted Dell runners (`Build Soldr` 3–4m + full lint lane 15–32m+) |

Our attestation system solves this by **shifting deterministic static verification (multi-target lint, formatting, policy guards) to push time on warm machines**, binding tamper-evident receipts into the Git commit message (never the source tree), and having CI **verify and skip** those lint jobs while focusing the self-hosted runner pool on what actually needs fresh CI execution: **tests, packaging, default-branch pushes, and releases**.

---

## 2. How the Attestation System Works End-to-End

```
Developer checkout (clean HEAD)
   │
   ▼  ./push  (GATE-014: single publishing entrypoint)
   ├─ 1. Offload (optional): gh-runner/scripts/remote-gate.py auto <repo> --prooft
   │     └─ Uploads git bundle to least-loaded Dell worker (or runs locally on exit 75)
   │
   ├─ 2. Lint execution: prooft runs ci-attestations.yml lint-stage lanes (GATE-019/020)
   │     └─ Blessed Rust path: `soldr lint` (host + cross Clippy & Dylint, rustfmt, repo extras)
   │        backed by warm zccache + cached dylint drivers/libraries + paired workers
   │
   ├─ 3. Receipt stamping: prooft amends HEAD (commit message ONLY; tree is untouched)
   │     └─ Writes one compact JSON `Ci-Attestation:` trailer per passed gate:
   │        {"at":...,"gate":"rust/<triple>/clippy","host":"linux-x86_64",
   │         "parents":[...],"secs":...,"stamp":"<sha256[:32]>","tree":"<tree-sha>","v":1,"via":"run"}
   │
   ├─ 4. Return & publish:
   │     └─ Workstation verifies tree + parents + base verifier, resets HEAD to stamped SHA,
   │        enforces pre-push hook (`prooft check-push`), pushes `--force-with-lease`, opens PR
   │
   ▼  GitHub Actions (`ci-pre.yml` / `ci.yml`)
   ├─ 5. Hosted verify (from PR BASE, never PR head!):
   │     ├─ Checks `ci-attestations.yml` & `[gate.trust]` read from `base_sha`
   │     ├─ Verifies every `Ci-Attestation:` stamp binds `HEAD^{tree}` and `parents`,
   │     │  checks freshness (`max-age-hours`, default 24h), checks trust surfaces
   │     │  (forks, trust-surface edits, `ci-full` label, audit samples run unskipped)
   │     └─ Emits `skip_<job>` outputs -> CI skips attested lint jobs, runs tests!
   │
   └─ 6. Post-merge & release safety rails:
         ├─ Merge queue (`merge_group`): credits single-PR groups whose tree matches attested PR head
         ├─ `push` to `main`: never trusts push-time skip blindly (GEN-021 verified reuse only)
         └─ Release workflows: ALWAYS recompute from scratch, ignoring all attestations (REL-007)
```

### Core Design Properties

1. **Zero tree pollution:** Receipts live exclusively in commit-message trailers (`Ci-Attestation: {...}`). Amending trailers never changes `HEAD^{tree}`, so source hashes, Cargo fingerprints, and zccache keys remain identical before and after stamping.
2. **Tree- and parent-bound tamper evidence:** Each trailer carries `stamp = sha256(tree + "\n" + parents + "\n" + canonical_json_without_stamp)[:32]`. Editing code, rebasing onto a new parent, or mutating a trailer invalidates the stamp immediately (`wrong-tree`, `wrong-parents`, `bad-stamp`).
3. **Fail-closed base-owned verification:** Hosted CI always loads `ci-attestations.yml`, `[gate.trust]`, and the verifier code from the **PR base**, never the untrusted PR head (see [prooft-retrospective.md](prooft-retrospective.md) finding #3). A PR editing workflow or policy trust surfaces automatically triggers full remote execution.
4. **Strict lint-vs-test split (`GATE-019`):** Push-time attestation covers **lint only** (`rustfmt`, host + cross `clippy`, host + cross `dylint`, fast static Python/policy guards). Product test suites are never attested at push; they run on the self-hosted CI pool on every PR so push latency stays bounded while test fidelity stays 100% real.
5. **Host-native lint (`GATE-016`):** Lint runs directly on the host/Dell via `soldr lint` — never inside `bosn` containers — so zccache, rustup sysroots, and prebuilt dylint drivers stay warm across branches and repos.
6. **Observability via Signal (`forge-ci.com/dashboard`):** Paired workers and `remote-gate` report stage timings (lock wait, prep, command execution, cache hits/misses, exit codes) to `signal.forge-ci.com` so tail regressions and worker faults surface immediately.

---

## 3. Why Attestation Is Critical for Our Rust Apps

Rust has four structural properties that make traditional "push blindly and let CI run everything" uniquely painful:

### 3.1 Multi-target cross-checking is 18× heavier than single-target linting
A Rust binary with OS-specific FFI, process management, sockets, and filesystem logic (`soldr`, `zccache`, `clud`, `running-process`) routinely breaks `cfg(windows)`, `cfg(target_os = "macos")`, or `cfg(target_env = "musl")` from Linux edits. Checking all 9 shipped triples with both `clippy --all-targets` and nightly `dylint` means **18 full workspace analysis passes** per commit.
- Without attestation, every single PR push and force-push re-pays this entire matrix on CI runners (20–36+ min per push, plus 3–4m bootstrapping `soldr` itself in `Build Soldr for hosted attestation`).
- Because Rust crates compile slowly when cold, **4 concurrent unattested `soldr` runs saturated 100% of the org's busy self-hosted runners** in the 2026-12-01 audit (`#4531`).

### 3.2 First-push pass rates collapse without a mandatory local/remote push gate
In the earlier `#166` baseline ([soldr-first-pass.md](soldr-first-pass.md)), `soldr`'s first-push PR pass rate was **43%** — over half of all CI runs failed on lint, formatting, cross-target `cfg` breaks, or policy guards that could have been caught before opening the PR. With push-time attestation, those failures are caught *before* a branch ever enters GitHub Actions or the merge queue, eliminating wasted CI queues and broken-window PR churn.

### 3.3 Warm compiler caches live where you attest, not on ephemeral runners
Rust `clippy` and `dylint` depend on hundreds of proc-macros, build scripts, and `.rmeta` artifacts plus 8 compiled nightly Dylint dynamic libraries. Ephemeral hosted runners pay multi-minute cache download/extraction and cold-build penalties every run. Warm Dell attestation workers share a persistent NVMe-backed zccache + cached `dylint-driver` + pre-materialized cross sysroots — when cache hits work properly, an attested rerun drops from **10–40 minutes to seconds–minutes**.

### 3.4 Fast merge-queue throughput requires skipping redundant lint
With GitHub Merge Queue enabled, every queued PR must pass CI before merging. Re-running 25–35 minutes of cross-target Clippy and Dylint in every `merge_group` run caps org-wide merge throughput to ~2 PRs/hour. Attested merge-queue credit cuts `soldr`'s merge-queue `Lint` job from **36m to 3m 00s** — a **12× throughput multiplier** on merging.

---

## 4. What Broke in Practice (2026-12-01 Production Audit)

The 2026-12-01 live audit (`#4531` and `#4534`) showed that while the attestation *protocol* works cleanly (attested CI runs finish in 3m 00s), four implementation gaps caused push-time attestation itself to degrade to 25–42 minutes:

1. **Fragmented attestation producers across repos (the biggest architectural drift):**
   - While `soldr` is converging on `soldr lint` (`#4493`, `#4530`), **`forge-ci/zccache`** (and `kernal-api`, `reld`, `ghd`) still invoke `ci/push_gate.py` -> `ci-lint local-gate run` with 6 parallel heavy `local-gate.toml` lanes (`lint`, `docs`, `rust-lint`, `dylint-libraries`, `linux-check`, `test-compile`), and `soldr` itself still fanned out 18 serial subprocesses from `ci/push_rust_lint.py`.
   - Every divergent wrapper re-implements process spawning, misses shared workspace planning, duplicates dylint preparation, and drifts from `soldr lint`'s paired-worker and telemetry contracts.
2. **Cache-bypass bugs silently destroyed zccache hit rates on cross targets:**
   - Live Dell gate logs showed **0–1% cache hits on 8 of 9 Clippy targets** (`100–160s` per target) and **0.8% hit rate** (`6 HIT / 759 MISS`) on paired-worker `soldr lint`.
   - Root causes identified and fixed under `#4531`:
     - `soldr` `blessed_build` emitted bare `rustc-link-search=["<dir>"]` instead of `native=<dir>`, making zccache mark every downstream Linux cross-compile crate non-cacheable (`128 non_cacheable` -> **`0 non_cacheable`** after fix; warm rerun **1.53s**).
     - `zccache-compiler` omitted `-Z` from `RUSTC_FLAGS_WITH_VALUE`, rejecting nightly/dylint `-Z checksum-hash-algorithm=blake3` compiles.
     - `zccache-daemon-core` ran rustc metadata/identity probes without forwarding client `RUSTUP_TOOLCHAIN` / `RUSTUP_HOME` / `cwd`, causing `rustc version mismatch` bypasses on rustup proxy compilers.
3. **Missing fail-fast burned 25–30 minutes after a 6-second failure:**
   - `ci/push_lint.py` ran fast policy/Python guards *concurrently* with the 18-pass Rust matrix, and `remote-gate.py` defaulted `fail_fast=False` (and didn't pass `fail_fast` to `prooft` lanes at all). A 6.2-second Python policy violation still burned 30+ minutes of Dell capacity before exiting.
4. **Telemetry & health-banner blind spots (`#4534`):**
   - `attestation_stats.rs` and `forge-ci.com`'s `evaluateSystemHealth` counted *all* non-zero exits as worker/delivery faults — so normal developer lint failures triggered red "Intervention needed · Degenerate performance or delivery fault" banners alongside real worker environment faults (e.g. missing `openssl`/`perl`/`python3` in `forge-soldr-worker.service`).
   - Pooling all repos and actions into one global `p50` (`3m 46s`) caused healthy full-workspace `soldr`/`fbuild` lints to fire false `>2× p50` tail warnings.

---

## 5. Architecture Mandate Going Forward: `soldr lint` Only

To keep attestation fast, uniform, and maintainable across the fleet, every Rust repository should converge on a single invariant:

> **All Rust repos use ONLY `soldr lint` for push-time and hosted attestation.**

Specifically:
1. **One lint engine (`soldr lint`):** `ci-attestations.yml` declares `run: soldr` (delegating to `soldr lint`, with repo-specific extra checks declared in `[workspace.metadata.soldr.lint]`). Retire `ci/push_gate.py`, `ci/push_rust_lint.py`, and multi-lane `ci-lint local-gate run` wrappers in `zccache`, `kernal-api`, `reld`, `ghd`, and all other Rust repos.
2. **One planner, warm caches:** `soldr lint` owns host + cross Clippy/Dylint target scheduling, shared workspace metadata, cached Dylint library builds, zccache integration, and paired-worker offload (`SOLDR_REMOTE_BUILD=1`). A cache-hit or scheduling win in `soldr` immediately speeds up every repo in the fleet.
3. **Fail-fast by default everywhere:** Fast static/Python/policy checks gate heavy Rust matrices before a single `rustc` spawns (`ci/push_lint.py`, `ci/local_gate.py`), and `remote-gate.py` defaults `--fail-fast` on (including `prooft` lanes) with `--no-fail-fast` opt-out.
4. **Clean observability:** Separate infrastructure/delivery faults from user lint failures in `attestation_stats` and compute per-repo/per-action latency baselines so red alerts on `forge-ci.com/dashboard` always mean actionable fleet health issues.
5. **Preserve the trust boundary:** Keep `prooft` as the thin, auditable trailer stamper and base-side verifier; keep tests in CI (`GATE-019`); keep releases recomputed from scratch (`REL-007`).
