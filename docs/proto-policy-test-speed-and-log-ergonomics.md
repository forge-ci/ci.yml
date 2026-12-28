# Proto-Policy: High-Speed Test Execution & Anti-Log-Spam CI Ergonomics

> **Status:** Proto-Policy (Evolving — Advisory, Non-Blocking)
> **Scope:** Fleet-wide pilot guidance (Pilot #1: [`forge-ci/soldr#5684`](https://github.com/forge-ci/soldr/issues/5684) / [`#5692`](https://github.com/forge-ci/soldr/issues/5692); candidate follow-on pilots: `zccache`, `kernal-api`, `obs-rust`)
> **Enforcement:** None — **deliberately advisory**. Adding blocking `ci_lint` rules, merge-blocking checks, or strict ratchets for these patterns is **explicitly prohibited** while this document remains in Proto-Policy status.

---

## Anti-Ossification & Freedom-to-Evolve Clause

Test acceleration and CI log ergonomics are under active, high-velocity evolution across the fleet. Locking early patterns into rigid policy or lint gates would slow down the exact experimentation producing 3×–10× speedups.

1. **Full freedom to evolve and diverge.** Pilot and adopting repositories are explicitly authorized to experiment, rearrange step boundaries, try faster test runners/tiers, tune admission concurrency, or replace any pattern below with a cleaner or faster mechanism **without waiting for a policy update** and **without filing `ci.toml` `[[exceptions]]`**.
2. **No blocking enforcement while Proto-Policy.** While this document carries `Status: Proto-Policy (Evolving — Advisory, Non-Blocking)`, no `ci_lint` static violation, runtime blocker, or merge-blocking ratchet may be added to enforce it. Every pattern here is shared field wisdom, not a compliance gate.
3. **Preserve real coverage (`GEN-003` still applies).** Freedom to evolve covers *how* tests compile, isolate, schedule, and render logs — not silently dropping required test coverage.
4. **Lightweight, per-pattern graduation criteria.** Individual patterns graduate out of Proto-Policy into `docs/policy-general.md` or `docs/policy-rust.md` only when:
   - the specific pattern has stabilized across **at least 2 fleet repositories** with pinned live before/after CI run evidence;
   - its failure modes and escape hatches are well understood; and
   - maintainers explicitly approve graduating that pattern (leaving the rest of the Proto-Policy free to keep evolving).

---

## Pilot #1 Evidence (`forge-ci/soldr#5684`)

Across **Wave 1** (7 coordinated slices `SPD-1`..`SPD-7` + hardening PRs `#5710`, `#5715` on `main` `2afae5e49`) and **Wave 2** (`#5739` scheduled acceptance fixes, `#5740` non-full `main` duplicate-lint skip & `Python tests` offload to `ubuntu-24.04`, `#5741` Step 37 `--quiet`, `compile_boundaries` daemon-spin opt-out, and `soldr-cold-start-linux` `max-threads = 3 -> 6` on `main` `29d76a452`), `forge-ci/soldr` proved all six patterns live without sharding `merge_group` across extra Dell runner slots:

| Metric | Baseline (`merge_group` [`52184181615`](https://github.com/forge-ci/soldr/actions/runs/52184181615) / [`job/161369268749`](https://github.com/forge-ci/soldr/actions/runs/52184181615/job/161369268749)) | Wave 1 `main` `2afae5e49` ([`52238657077`](https://github.com/forge-ci/soldr/actions/runs/52238657077) / [`job/161555820011`](https://github.com/forge-ci/soldr/actions/runs/52238657077/job/161555820011)) | Wave 1 Warm PR `#5722` ([`52243499752`](https://github.com/forge-ci/soldr/actions/runs/52243499752) / [`job/161595580918`](https://github.com/forge-ci/soldr/actions/runs/52243499752/job/161595580918)) | Wave 2 `#5741` MQ ([`52369612596`](https://github.com/forge-ci/soldr/actions/runs/52369612596) / [`job/161984079177`](https://github.com/forge-ci/soldr/actions/runs/52369612596/job/161984079177)) |
| --- | --- | --- | --- | --- |
| **Total `Linux x64` job wall clock** | **27m 12s** (`1,632s`) | **19m 01s** (`1,141s`, incl. `5m 31s` cold `Lint & Dylint`) | **12m 29s** (`749s`, `Lint` skipped) | **10m 53s** (`653s`, **2.50× faster**; `Lint` skipped) |
| **Host validation structure** | 1 monolithic step (`13m 47s`, `7,399` L / `1,475.1 KiB`; `15,258` L / `3.0 MiB` raw log) | 6 discrete GitHub Actions steps (`0` recompiles) | 5 discrete active steps (`Lint` skipped, `0` recompiles) | 5 discrete active steps (`Lint` skipped on MQ & non-full `main` via `#5740`; `Python tests` on `ubuntu-24.04`) |
| **Total Rust test execution (~6,400+ tests)** | **9m 31s** (`571.1s` Nextest) | **3m 23s** (`203s` = `78s` + `125s`; **2.81× faster**) | **3m 09s** (`189s` = `72s` + `117s`; **3.02× faster**) | **2m 13s** (`133s` = `72s` + `61s`; **4.29× faster / -76.7%**) |
| **Integration test step (Step #38)** | Folded (`571.1s`, `7,399` L / `1,475.1 KiB`) | **`2m 05s`** (`125s`), **`183` L / `16.9 KiB`** (**40×** fewer lines, **87×** smaller) | **`1m 57s`** (`117s`), **`181` L / `16.7 KiB`** (`< 1s` render) | **`1m 01s`** (`61s`, **2.05× faster vs Wave 1**), **`180` L / `16.5 KiB`** (`< 1s` render) |
| **Unit & Guard step (Step #37)** | Folded into Nextest (~`190s`, 5,389 isolated spawns) | **`1m 18s`** (`78s`), `7,451` L (`925.3 KiB`, `5,421` `... ok` lines) | **`1m 12s`** (`72s`), `7,457` L (`926.4 KiB`) | **`1m 12s`** (`72s`), **`2,065` L / `298.1 KiB`** (`--quiet`: `1` `... ok` line; **3.6×** fewer lines) |
| **Dependency policy + Summary steps** | Folded into monolithic step | `7s` (`214` L) + `< 1s` (`157` L) | `6s` (`214` L) + `< 1s` (`~157` L) | `6s` + `< 1s` |

*Live `main` routing note:* Following `#5740` (`ec43c5009`, run [`52373041528`](https://github.com/forge-ci/soldr/actions/runs/52373041528)) and `#5741` (`29d76a452`, run [`52374397424`](https://github.com/forge-ci/soldr/actions/runs/52374397424)), `Python tests` runs off the saturated Rust `forge-pool` on ephemeral `ubuntu-24.04` runners (`job/161994403606` green in `2m 02s`), and non-full `main` pushes skip redundant Step #35 `1. Lint & Dylint` (`5m 31s`) once the required upstream `Lint` job passes.

---

## Six Field-Proven Patterns

### 1. Explicit Fast-Path CLI Allowlist (Avoid Cold Infrastructure Spin-Up)

**Problem.** Denylist-based front doors silently pay full daemon/broker bootstrap cost (binary hashing, staging copy + `fsync`, IPC server spawn, teardown) on read-only or metadata CLI verbs (`version --json`, `status`, `help`, `logs`, `cache`). In `forge-ci/soldr`, `soldr version --json` under an isolated test root took **`8,540 ms`** vs **`67 ms`** without autospawn (**127× slower**).

**Pattern.** Switch front-door routing to an **explicit allowlist** of verbs that genuinely require the daemon/broker or compile pipeline. Every other verb stays on a zero-infrastructure fast path. For integration tests that intentionally invoke an allowlisted compiler-wrapper verb solely for tiny ephemeral probes (e.g., 6-line `--emit=metadata` `rustc` boundary checks), opt out of daemon/cache spin-up explicitly (`SOLDR_BROKER_AUTOSPAWN=0`, `ZCCACHE_DISABLE=1`) so throwaway probes never boot per-test daemons under Nextest isolation.

- *Pilot #1 evidence:* `forge-ci/soldr#5683` / PR `#5701` (`-171.3s` Nextest test-seconds from allowlisting); Wave 2 PR `#5741` (opting 15 `compile_boundaries` probes out eliminated **`392.2`** cumulative test-seconds — `0.66s` locally).

### 2. Cheap Binary Identity & O(1) Staging

**Problem.** Content-hashing a 100+ MiB debug executable with SHA-256 on every isolated test invocation, then byte-copying and `fsync()`-ing it into a throwaway test root, turns every cold invocation into a multi-second I/O storm (`2,121 ms` hash + `5,655 ms` copy/`fsync`).

**Pattern.**
- Emit a fast linker build ID on Linux (`-Clink-arg=-Wl,--build-id=fast`) and read `.note.gnu.build-id` directly as the binary identity key when present.
- Preserve a machine-scoped read-only hash memo across isolated test roots so identical test binaries are hashed at most once per build.
- Stage ephemeral test binaries via `hard_link()` (falling back to copy only across filesystems) and skip `fsync()` on ephemeral test roots.

- *Pilot #1 evidence:* `forge-ci/soldr#5685` / PR `#5700` (**18.1×** faster cold broker staging).

### 3. Fast-Path Test-Wrapper Isolation

**Problem.** Wrapping thousands of tests in a process-isolation binary that spawns nested `/bin/sh` shells, initializes eager background monitors, and scans all `/proc/*/environ` entries on a 64-core host imposes a `150–270 ms` floor on every single test (`0` tests under `40 ms` in a 5,400-test suite).

**Pattern.**
- Skip full `/proc` scans on freshly created empty private test roots.
- Restrict process reaping to the current UID and prefer cgroup v2 leaf reaping where available.
- Fold redundant `CARGO` wrapper hops and remove double `/bin/sh` wrappers in workflow/driver invocations.
- Initialize heavy resource/tree monitors lazily (only when a test crosses a duration or child-process threshold).
- Compile the test-wrapper binary itself at `opt-level = 3`.

- *Pilot #1 evidence:* `forge-ci/soldr#5689` / PR `#5697` (**15.5×** faster wrapper overhead: `271 ms -> 17.5 ms`, saving **`-10m 41s`** live in its first merge-queue run).

### 4. Two-Tier Rust Test Execution & Unified Cargo `--config` Placement

**Problem.** Running 5,400+ pure in-process unit/guard tests through per-test OS process isolation (`5,400 × execve` of a 100 MiB ELF) wastes minutes of kernel/loader overhead, while blunt global memory-cap formulas (e.g., `(16384 - 8192) / 2048 = 4` threads on 16–64 vCPU Dell runners) starve CPU-bound unit tests with 16 GiB still free. Separately, compiling hot third-party dependencies (`zstd`, `rusqlite`, `serde`, `prost`, `clap`, `fjall`) at `opt-level = 0`, polling daemon readiness via 50 ms subprocess spawns, spinning up daemons for tiny compiler probes, and leaving stale `test-groups` concurrency caps low after optimizing per-test cost slow integration suites 2–4×.

**Pattern.**
- **Tier A — In-process unit & static guard tests:** Run `--lib --bins` and static guard suites in-process at full runner parallelism (e.g., `12–16` threads on Dell runners, without per-test 4 GiB ceilings that trip multi-threaded unit binaries). Guard tests that mutate process-global state (`env::set_var`, `PATH`, cwd) with a single shared crate/workspace mutex (`TEST_PROCESS_ENV_LOCK`) so high-concurrency in-process runs stay 100% race-free.
- **Tier B — Isolated integration tests:** Reserve per-test process isolation (Nextest `[profile.ci]`) for stateful/daemon/filesystem integration tests, bound heavy groups by measured RSS (`test-groups`) rather than flat global thread caps, re-tune group caps after cutting per-test overhead (e.g., raising `soldr-cold-start-linux` `max-threads` from `3 -> 6`), opt ephemeral compiler-probe tests out of daemon/cache spin-up, optimize hot third-party crates under `[profile.dev/test.package.*]` (`opt-level = 1/3`), and poll test daemons via direct in-process IPC rather than spawning CLI status subprocesses.
- **Watch out for Cargo Clap `global = true` `--config` placement:** Always pass `--config ...` **after** the Cargo subcommand (e.g. `cargo test --config ...`) identically across compile and execute steps. Passing `--config` before a subcommand can be silently dropped or mirrored differently across wrapper paths, mutating Cargo's fingerprint hash and triggering a hidden full-workspace recompile between "compile test binaries" and "run unit tests."

- *Pilot #1 evidence:* Wave 1 `forge-ci/soldr#5686` / PR `#5693`, `#5688` / PR `#5706`, `#5710`, `#5715` (5/5 stress runs = 16,275+ in-process unit runs with 0 flakes; `--config` mirror fix eliminated a hidden **`4m 30s`** double-compile, dropping Step 37 from `5m 18s -> 1m 18s`); Wave 2 PR `#5741` (eliminating `392.2s` of `compile_boundaries` daemon spin + raising `soldr-cold-start-linux` `max-threads = 3 -> 6` cut Step 38 integration wall clock **2.05×** from `2m 05s -> 1m 01s`).

### 5. Bounded Multi-Step CI Validation & Anti-Log-Spam Ergonomics

**Problem.** Packing preflight, Clippy, Dylint, test compilation, 6,200+ verbose ANSI `PASS` lines, and dependency audits into one monolithic 14-minute GitHub Actions step dumps `15k–21k` lines (`3–4 MiB`) into a single web DOM view, causing `github.com` log pages to hang or time out and burying failures under thousands of passing lines.

**Pattern.**
- **Discrete logical steps & non-duplicate lint routing:** Split host validation into bounded, single-purpose GitHub Actions steps (e.g., `1. Lint & Dylint`, `2. Compile test binaries`, `3. Unit & Guard tests`, `4. Integration tests`, `5. Dependency policy checks`, `6. Render test timing & failure summary`) backed by a modular driver (`--stage <name>`). Skip redundant inline `1. Lint & Dylint` stages when `pr-attest` or a required upstream `Lint` job has already verified the identical commit (including non-full `main` pushes), and route lightweight non-Rust suites (e.g., `Python tests`) off saturated Rust build pools onto ephemeral runners (`ubuntu-24.04`).
- **Compact console output by default:**
  - In Nextest `[profile.ci]`, set `status-level = "fail"` and `final-status-level = "slow"` (or `fail`), emitting full per-test details to JUnit XML uploaded as a build artifact.
  - In libtest (`cargo test --lib`), pass `-- --quiet` (`-q`) under CI profiles so 5,000+ passing unit tests emit dots/summary instead of 5,000+ `test ... ok` lines into the console log.
- **Actionable `$GITHUB_STEP_SUMMARY`:** Render a compact Markdown summary from the JUnit XML (pass/fail/skip totals, failure diagnostics, and a Top-20 Slowest Tests table) so developers see both failures and timing regressions in `< 1s` without expanding raw logs.

- *Pilot #1 evidence:* Wave 1 `forge-ci/soldr#5688` / PR `#5706` and `#5690` / PR `#5707` (Step #38 dropped to `181–183` lines / `16.7–16.9 KiB`; summary renders in `< 1s`); Wave 2 PR `#5740` (skipped redundant `5m 31s` `Lint & Dylint` on non-full `main` pushes and offloaded `Python tests` to `ubuntu-24.04`) and PR `#5741` (Step #37 `--quiet` cut `7,457 -> 2,065` lines / `926.4 -> 298.1 KiB` with `1` `... ok` line; Step #38 `180` lines / `16.5 KiB`).

### 6. Per-Crate Merkle Verdict Narrowing

**Problem.** Repo-wide test verdict entries (`inputs: ["**/*"]`, `per_package: false`) invalidate the entire workspace's test verdict whenever any single crate or doc file changes.

**Pattern.** Scope unit-tier test verdicts per crate using tight package-scoped input globs and dependency edges so untouched crates reuse passing verdicts cleanly and fail closed whenever inputs or dependency hashes change.

- *Pilot #1 evidence:* `forge-ci/soldr#5687` / PR `#5699`.

---

## Companion Binding Requirement: Unified `soldr lint` + Client-Side `zccache fp` Caching (`#775`)

While the six test-speed and log-ergonomics patterns above remain advisory Proto-Policy, linting across every repository (Rust, Python, and polyglot Rust+Python) is governed by binding policy (`GEN-039`, `RUST-034`, `GATE-020`, [`forge-ci/ci.yml#775`](https://github.com/forge-ci/ci.yml/issues/775)):

- **Single Linting Engine (`soldr lint` ONLY):** Every repository MUST lint exclusively via `soldr lint` (`soldr lint --check` / `soldr lint rust --check --cross-dylint` / `soldr lint python --check`) — no standalone `ruff`, `basedpyright`, ad-hoc lint wrappers, or alternative linting strategies.
- **Warm Lint SLA (`< 120s`, target `~12s`) & Client-Side `zccache fp` Caching:** Warm `soldr lint` runs MUST finish in `< 120s` (target `~12s`). Local/client-side lint entrypoints MUST wrap/cache via `zccache fp --cache-file .cache/soldr-lint-fp.json check|mark-success|mark-failure` (two-layer fingerprinting, or `soldr lint`'s built-in `zccache::fingerprint::TwoLayerCache`) so unchanged trees skip in `< 1s` (`< 1ms` daemon hit).

---

## Open Evolution Frontier (Actively Welcome Experiments)

Wave 2 closed all four Wave-1 frontier items (`-- --quiet` in Step #37, `compile_boundaries` opt-out + `soldr-cold-start-linux` `3 -> 6`, non-full `main` duplicate-lint skip, and `Python tests` offload to `ubuntu-24.04`), bringing total Rust test execution down to **`2m 13s`** (`133s`, **4.29× faster** than baseline) and `Linux x64` total job wall clock to **`10m 53s`** (**2.50× faster**). Pilot repos are encouraged to keep pushing toward **`< 60s`** total test execution and **`< 1,000`** total validation log lines:

- **Parallel multi-binary unit-test runner (Wave 3):** Invoke compiled unit/guard test binaries concurrently rather than serially via `cargo test --lib`, collapsing Step #37's `1m 12s` tail across workspace crates.
- **Fast unit, cargo, and broker/daemon test suites (Wave 3):** Trim remaining multi-second outliers in unit/guard tests, `cargo` wrapper tests, and broker/daemon integration tests to push Step #38 well under `45s`.
- **Sub-`500`-line Step #37 logs:** Suppress Cargo's per-binary `Running unittests ...` / `Doc-tests ...` headers in quiet CI mode alongside `-- --quiet`.

See Pilot #1's full post-mortem and measurement ledger in `forge-ci/soldr`: `docs/knowledge/spd-test-speed-and-log-ergonomics.md` (tracking [`forge-ci/soldr#5684`](https://github.com/forge-ci/soldr/issues/5684) and [`#5692`](https://github.com/forge-ci/soldr/issues/5692)).
