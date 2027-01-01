# Forge CI Repo-Readiness Contract

**Verdict:** Standardizing every repository (Rust, Python, and polyglot Rust+Python) exclusively on `soldr lint` (`GEN-039`, `RUST-034`, `GATE-020`, [#775](https://github.com/forge-ci/ci.yml/issues/775)) with client-side `zccache fp` fingerprint caching (`< 120s` warm SLA, target `~12s`, `< 1s` unchanged cache hit), fleet-aligned toolchain and dependency profiles (`RUST-035`), Dell-first `actions/pool-select` routing (`GEN-034`), node-local cache tier scoping (`CACHE-042`), and fail-fast `outcome_kind` observability (`GEN-036`) unlocks Forge CI's full acceleration stack — lifting cross-repo third-party `zccache` hit rates from `0/187` to `≥85–90%`, cutting warm cross-target lint reruns to `1.53 s`, and preventing 25–30 minute wasted lint runs after early failures.

This document is the onboarding and architecture contract showing how `soldr` and its `soldrix`, `forge-node`, `setup-soldr`, `zccache`, and `gh-runner` extensions accelerate a Rust or Rust+Python repository. Binding policy rules live in [docs/policy-rust.md](policy-rust.md) (`RUST-034`, `RUST-035`) and [docs/policy-general.md](policy-general.md) (`CACHE-042`, `GEN-036`, `GEN-034`, `CACHE-041`). Companion documents: [docs/artifact-cache.md](artifact-cache.md), [docs/case-studies/attestation-system-retrospective.md](case-studies/attestation-system-retrospective.md), and `forge-ci/gh-runner` [`docs/caches.md`](https://github.com/forge-ci/gh-runner/blob/main/docs/caches.md). Source issues: [forge-ci/ci.yml#585](https://github.com/forge-ci/ci.yml/issues/585), [#595](https://github.com/forge-ci/ci.yml/issues/595), [#596](https://github.com/forge-ci/ci.yml/issues/596), [#601](https://github.com/forge-ci/ci.yml/issues/601), and [#605](https://github.com/forge-ci/ci.yml/issues/605).

## Repo-readiness checklist

Apply these nine items in one pass to make any Rust or Rust+Python repository Forge-CI-ready:

| # | Requirement | Exact file / setting | Rule | What it unlocks |
| --- | --- | --- | --- | --- |
| 1 | Declare authoritative targets and lint steps once | Root `Cargo.toml`: `[workspace.metadata.soldr].targets`, `[workspace.metadata.soldr.lint]` (`steps`, `dylint_targets`, `extra`), `[workspace.metadata.dylint]`; root `pyproject.toml` for Python (`[tool.ruff]`, `[tool.basedpyright]`) | `RUST-034`, `GEN-039`, `GATE-020` | Single-pass metadata (`81 → 1`), shared host-triple Dylint store (`64 → 8`), unified Rust+Python linting via `soldr lint`, paired-worker offload (`SOLDR_REMOTE_BUILD=1`) |
| 2 | Standardize exclusively on `soldr lint` + client-side `zccache fp` caching | `soldr lint --check --cross-dylint` / `soldr lint rust --check --cross-dylint` (Rust/polyglot) or `soldr lint python --check` (pure Python) — NO standalone `ruff`/`basedpyright`/ad-hoc lint wrappers; local invocations cache via `zccache fp --cache-file .cache/soldr-lint-fp.json check\|mark-success\|mark-failure` | `RUST-034`, `GEN-039`, `#775` | Warm lint `< 120s` (target `~12s`), `< 1s` (`< 1ms` daemon hit) on unchanged trees, identical local, paired-worker, and hosted lint plans |
| 3 | Use the one fleet compiler | `rust-toolchain.toml` and every `dylints/*/rust-toolchain.toml`: `channel = "nightly-2026-11-13"`; Dylint `6.8.0` (`6.6.0` is accepted during the transition); no floating `[workspace.metadata.soldr.toolchain]` | `RUST-035` | With one compiler, Clippy and Dylint share compiled dependencies; cross-repo `zccache` sharing and warm `public/rustup` / `soldrix` layer hits |
| 4 | Set the canonical dependency profile block | Root `Cargo.toml`: `[profile.dev.package."*"]` and `[profile.test.package."*"]` with `debug = false`, `opt-level = 0`, `codegen-units = 256`; no undeclared global `--cfg` `rustflags` | `RUST-035` | `≥85–90%` cross-repo third-party `zccache` hit rate (`0/187` fresh `lokr` baseline fixed; `#585`) |
| 5 | Pin `setup-soldr` `v0.9.65+` and keep threads uncapped | `forge-ci/setup-soldr` `v0.9.65+` (or `@v0` resolving to `v0.9.65+`); no global `NEXTEST_TEST_THREADS=1`; per-slot `SOLDR_CACHE_DIR` unless `FORGE_SOLDR_DELTA=1` | `RUST-034`, `RUST-035` | Warm FS toolchain fast-path, host-shared `nodeSoldrRoot`, v1 extracted-tree reuse, auto-sized Dell test threads |
| 6 | Route eligible Linux jobs Dell-first via `pool-select` | `forge-ci/ci.yml/actions/pool-select` (empty `source` = Dell-first Signal default; `min-idle <= 4`; expiring `bypass-reason` + `bypass-until`) | `GEN-034` | Automatic access to Tier 1–3 btrfs bases, `soldrix` EROFS layers, Layer-B/C mirrors, and `forge-artifact daemon` |
| 7 | Pair large inter-job handoffs with streaming artifacts | `artifacts.forge-ci.com` + `zstd -9` + fail-open `actions/upload-artifact@v4` fallback (`retention-days: 1..3`) | `CACHE-041` | `1–38 s` cross-build handoffs and `15–27 s` target-run fetches ([docs/artifact-cache.md](artifact-cache.md)) |
| 8 | Respect RO base invariants and drop redundant Actions caches | Never mutate `nodeSoldrRoot` or `/opt/forge-cache/public`; no host-CA assumptions on rootful Docker; omit `dylint-output`, `cook` Actions tar, and PR delta Actions caches on Dell-first repos | `RUST-035`, `CACHE-042` | Zero RO-base corruption; avoids GitHub 10 GiB Actions Cache churn on node-local pools |
| 9 | Gate heavy Rust matrices with fail-fast checks and emit `outcome_kind` | Fast Python (`GATE-020`), `fmt`, and policy guards gate Rust cross-target passes; `--fail-fast` default on; classify exits as `ok` / `command_failed` / `worker_fault` | `GEN-036` | Stops `6.2 s` failures from burning `25–30 min`; accurate `forge-ci.com` health alerts and per-class latency baselines |

---

## Pillar 1: Unified `soldr lint` engine manifest & `zccache fp` caching (`RUST-034`, `GEN-039`, `#775`)

**Single Linting Engine (`soldr lint` ONLY).** Every repository (Rust, Python, and polyglot Rust+Python) MUST lint exclusively via `soldr lint` — no standalone `ruff`/`basedpyright`/ad-hoc lint wrappers or alternative linting strategies. Rust and polyglot workspaces declare their shipped target triples, lint steps (`fmt`, `clippy`, `dylint`, `python`), Dylint library roots, and repo-policy `extra` checks once in root `Cargo.toml` (plus root `pyproject.toml` for Python); pure-Python repositories configure Ruff and basedpyright in root `pyproject.toml` and run `soldr lint python --check`. Both client-optional attestation (`./push` / `prooft --push`) and CI workflows execute `soldr lint` directly.

[Full Rust attestations](policy-rust.md#single-engine-soldr-lint-manifest-contract-rust-034)
include Clippy and Dylint across all declared platforms by default. The Rust
example below keeps the explicit flag for older clients. A local fingerprint
hit alone cannot prove that scope.

**Warm Lint SLA (`< 120s`, target `~12s`) & Client-Side `zccache fp` Caching.** Warm `soldr lint` runs MUST complete in `< 120s`, targeting `~12s`. Local/client-side lint entrypoints MUST wrap/cache via `zccache fp --cache-file .cache/soldr-lint-fp.json check|mark-success|mark-failure` (two-layer fingerprinting, or `soldr lint`'s built-in `zccache::fingerprint::TwoLayerCache`) so unchanged trees skip in `< 1s` (`< 1ms` daemon hit):

```bash
# Client-side zccache fp cache pattern (exit 1 = skip / unchanged; exit 0 = run lint)
if zccache fp --cache-file .cache/soldr-lint-fp.json check --root . --ext rs --ext py --ext toml --exclude target --exclude .cache --exclude .git; then
  if soldr lint --check --cross-dylint; then
    zccache fp --cache-file .cache/soldr-lint-fp.json mark-success
  else
    zccache fp --cache-file .cache/soldr-lint-fp.json mark-failure
    exit 1
  fi
fi
```

### Canonical `Cargo.toml` manifest block

Modeled on `forge-ci/soldr` ([`Cargo.toml`](https://github.com/forge-ci/soldr/blob/main/Cargo.toml), [soldr#4530](https://github.com/forge-ci/soldr/pull/4530)) and `forge-ci/zccache` ([`Cargo.toml`](https://github.com/forge-ci/zccache/blob/main/Cargo.toml)):

```toml
[workspace.metadata.soldr]
# Authoritative target list consumed by `soldr lint`, `soldr prepare --target all`,
# and `ci.toml` [platforms] parity (`CT-006`).
targets = [
    "x86_64-unknown-linux-gnu",
    "aarch64-unknown-linux-gnu",
    "x86_64-unknown-linux-musl",
    "aarch64-unknown-linux-musl",
    "x86_64-pc-windows-msvc",
    "aarch64-pc-windows-msvc",
    "x86_64-apple-darwin",
    "aarch64-apple-darwin",
]

[workspace.metadata.dylint]
libraries = [{ path = "dylints/*" }]

[workspace.metadata.soldr.lint]
# Built-in `python` step runs basedpyright + ruff check + ruff format --check
# directly from root `pyproject.toml` (`GEN-039`, `GATE-020`, `#775`).
steps = ["fmt", "clippy", "dylint", "python"]
# Declarative Dylint target scope (`DylintTargetScope`, soldr#4530 S2):
# "all" (every declared target), "host", or an explicit triple list.
dylint_targets = "all"
# Repo-policy guards that `soldr lint` does not execute natively.
extra = [
    ["uv", "run", "--no-project", "python", "ci/check_policy.py"],
]
```

### Engine properties unlocked by the manifest

| Capability | Implementation & evidence | Measured effect |
| --- | --- | --- |
| **Single-pass workspace metadata** | [forge-ci/soldr#4184](https://github.com/forge-ci/soldr/issues/4184), [forge-ci/soldr#4539](https://github.com/forge-ci/soldr/pull/4539) | Filters target and `RUSTFLAGS` env vars out of `closure_fingerprint`, reducing `cargo metadata` invocations from **`81` to `1`**. |
| **Shared host-triple Dylint store** | [forge-ci/soldr#4539](https://github.com/forge-ci/soldr/pull/4539) | Keys all target link dirs to the host-triple store so cross-target lints reuse host-compiled lint cdylibs (**`64 → 8`** builds across 9 targets, eliminating 9× redundant builds). Caches `dylint-driver -V` probes in `.probe-v1.json`. |
| **Batched target installs & fast verdict GC** | [forge-ci/soldr#4524](https://github.com/forge-ci/soldr/pull/4524) | Batches `rustup target add`, skips warm `rust-std` probes via on-disk `lib/rustlib/components`, and fast-paths verdict garbage collection. |
| **Paired-worker offload with `split_extra_steps`** | [forge-ci/soldr#4530](https://github.com/forge-ci/soldr/pull/4530) | Under `SOLDR_REMOTE_BUILD=1`, `soldr lint` delegates Rust passes (`Action::Lint`) to the warm Dell paired worker even when `extra` steps exist, then runs `extra` steps locally after remote success. |
| **Deterministic Dylint toolchain precedence** | [forge-ci/soldr#4530](https://github.com/forge-ci/soldr/pull/4530) (S1) | Pinned workspace `LintLibraries` (`dylints/*/rust-toolchain.toml`) beat a non-nightly ambient `RUSTUP_TOOLCHAIN`, while explicit flags, `SOLDR_DYLINT_*`, and nightly `RUSTUP_TOOLCHAIN` overrides remain respected. |
| **Single client + CI engine** | [forge-ci/soldr#4530](https://github.com/forge-ci/soldr/pull/4530), [forge-ci/prooft#25](https://github.com/forge-ci/prooft/pull/25) | Optional client pushes (`./push` / `prooft --push`) and hosted CI attestation jobs run the identical `soldr lint rust --check --cross-dylint` plan, eliminating bespoke `ci/push_gate.py` / `ci/push_rust_lint.py` wrappers. |

---

## Pillar 2: Cross-repo `zccache`, toolchain & `soldrix` / btrfs base alignment (`RUST-035`)

Cross-repo compiler caching only hits when repositories compile shared third-party crates with the same toolchain and flags. On 2026-11-29 ([forge-ci/ci.yml#585](https://github.com/forge-ci/ci.yml/issues/585)), a fresh-target `forge-ci/lokr` build hit **`0` of `187`** third-party compiles (`context_not_found`) even though sister repos had compiled `94` of those crates that day. Only one key matched because repos disagreed on Rust version (`1.95.0` vs `1.98.1`), dependency debuginfo (`full` vs `line-tables-only` vs `none`), dependency `opt-level` (`0` vs `1`), `codegen-units` (`1` vs `256`), and global `--cfg` `rustflags`.

### Required toolchain and Cargo profile alignment

1. **Use the one fleet compiler: `nightly-2026-11-13` (rustc 1.102.0-nightly) with Dylint `6.8.0` ([forge-ci/soldr#5952](https://github.com/forge-ci/soldr/issues/5952)).** With one compiler, Clippy and Dylint share compiled dependencies. Dylint `6.6.0` is accepted during the transition. Builds, tests, Clippy and Dylint all use it:

```toml
# rust-toolchain.toml (and every dylints/*/rust-toolchain.toml)
[toolchain]
channel = "nightly-2026-11-13"
```

   Do not add a floating `[workspace.metadata.soldr.toolchain]` channel: it overrides `rust-toolchain.toml` with a stable compiler. A deliberate exception needs a documented `# ci-lint: allow RUST-035 <reason>` comment or `[[exceptions]]` entry. See [policy-rust.md](policy-rust.md#fleet-toolchain-dependency-profile-and-soldrix-base-alignment-rust-035).

2. **Declare the canonical dev profile block in root `Cargo.toml`** (`RUST-041`): copy the block from [policy-rust.md](policy-rust.md#fleet-toolchain-dependency-profile-and-soldrix-base-alignment-rust-035). `test` inherits `dev`; a `[profile.test*]` section may only mirror it. A hot crate for test speed (`RUST-031`) is added to that fleet list, not locally. Omitting `codegen-units = 256` on `package."*"` is what caused `19` shared-crate misses in [forge-ci/kernal-api#684](https://github.com/forge-ci/kernal-api/pull/684) (fixed in [#687](https://github.com/forge-ci/kernal-api/pull/687); see also [forge-ci/reld#248](https://github.com/forge-ci/reld/pull/248)).

3. **Zero undeclared global `--cfg` `rustflags`:** The one fleet-wide global flag is `--cfg tokio_unstable`: every Rust workspace leads `.cargo/config.toml` `[build] rustflags`, and every other rustflags source it sets, with `"--cfg", "tokio_unstable"` (`RUST-042`, [forge-ci/soldr#5346](https://github.com/forge-ci/soldr/issues/5346); see [policy-rust.md](policy-rust.md)). Do not place any other global `--cfg` flag there without a recorded `[[exceptions]]` entry or a crate-scoped cfg mechanism ([forge-ci/ci.yml#585](https://github.com/forge-ci/ci.yml/issues/585)). A global `--cfg` flag that differs between repositories partitions every third-party crate out of the shared fleet cache.

Aligning these three settings lifts reachable cross-repo third-party `zccache` hit rates to **`≥85–90%`** of shared crates; Cargo feature unification accounts for the remaining gap.

### Dual-key `zccache`, lint key fixes, and memory-bounded admission

- **Dual-key exclusive full-repo-path namespace & manifest env-dep portability ([forge-ci/zccache#2328](https://github.com/forge-ci/zccache/pull/2328), [forge-ci/soldr#4536](https://github.com/forge-ci/soldr/issues/4536)):** Third-party crates use the shared portable cache key across repositories, while workspace-private units that encode full repository paths use an exclusive full-repo-path namespace without polluting shared entries or breaking manifest env-dep portability.
- **Cross-target lint cache key fixes ([forge-ci/zccache#2325](https://github.com/forge-ci/zccache/pull/2325)):** Fixing bare `rustc-link-search`, `-Z` value-flag parsing (`-Z checksum-hash-algorithm=blake3`), and rustup env forwarding during compiler metadata probes cut cross-target Clippy/Dylint non-cacheable units from **`128 non_cacheable` to `0`** and brought warm cross-target reruns down to **`1.53 s`**.
- **Memory-bounded adaptive compile admission ([forge-ci/zccache#2325](https://github.com/forge-ci/zccache/pull/2325), [forge-ci/soldr#4520](https://github.com/forge-ci/soldr/pull/4520), [forge-ci/soldr#4526](https://github.com/forge-ci/soldr/pull/4526)):** `zccache` enforces an embedded RSS cap and `soldr-daemon` bounds total adaptive compile slots against cgroup memory headroom (throttling below the memory floor), preventing multi-slot OOM kills on Dell build hosts without requiring manual `-j` caps (`GEN-012`).

### How `soldrix`, `forge-node`, and `gh-runner` consume a ready repository

```text
  Ready Repository (Cargo.toml manifest + fleet nightly + canonical dev profile)
                                        │
        ┌───────────────────────────────┴───────────────────────────────┐
        ▼                                                               ▼
  Dell NVMe Btrfs Stack (gh-runner)                       MicroVM / EROFS Stack (soldrix + forge-node)
  ├─ Tier 1: RO @forge-attest-bases (exact-tree /         ├─ Deterministic sealed EROFS layers built
  │          branch-ancestor; cross-Dell btrfs send|recv) │  directly from staging trees (soldrix#465-#466)
  ├─ Tier 2: RO @forge-shared-bases + O(1) CoW delta-1    ├─ Firecracker microVMs: 6 DAX lowers + hugepage
  │          (toolcache, runner-home, repo worktree)      │  backing + freeze/pageout reclaim (forge-node#78,#81)
  ├─ Tier 3: Persistent dual-key zccache + /opt/forge-    ├─ Utility-guest overlay sealing (soldrix#473,
  │          cache/public (32 GiB LRU) + nodeSoldrRoot    │  forge-node#84,#86) & pipelined verified EROFS
  ├─ GC: 4-tier btrfs-layer-gc (150 GiB free floor) +     │  pulls (cache#10-#13)
  │      1.82 TiB RAID 1 cold HDD caches (#565, #574)     └─ Host-local Name-Constrained Node Proxy CA
  └─ Mirrors: Layer-B HTTP (:7879) + Layer-C zero-CA APT     (soldrix#468,#472) for isolated microVM guests
```

| Infrastructure layer | Implementation & PRs | Behavior & repo invariant |
| --- | --- | --- |
| **Tier 1–3 RO btrfs bases & O(1) CoW delta-1** | `gh-runner` [`docs/caches.md`](https://github.com/forge-ci/gh-runner/blob/main/docs/caches.md), [#494–#515](https://github.com/forge-ci/gh-runner/pulls), [#565](https://github.com/forge-ci/gh-runner/pull/565), [#574](https://github.com/forge-ci/gh-runner/pull/574) | Sealed RO `@forge-attest-bases` and `@forge-shared-bases` snapshot O(1) writable delta-1 trees per slot and discard PR deltas on exit. Idle-IO `btrfs send \| receive` replicates bases across Dells. 4-tier `btrfs-layer-gc` keeps a `150 GiB` free floor (critical exit `< 20 GiB`) backed by `1.82 TiB` RAID 1 cold HDD caches. |
| **`soldrix` sealed EROFS layers & `forge-node` microVMs** | [soldrix#465–#474](https://github.com/forge-ci/soldrix/pulls), [forge-node#67–#86](https://github.com/forge-ci/forge-node/pulls), [cache#10–#13](https://github.com/forge-ci/cache/pulls) | Deterministic EROFS layers are built directly from staging trees (`#465`, `#466`), mounted as 6 DAX lowers with hugepage backing and bounded freeze/pageout reclaim (`forge-node#78`, `#81`), sealed through a utility microVM (`soldrix#473`, `forge-node#84`, `#86`), and fetched via pipelined verified EROFS pulls (`cache#10–#13`) with a host-local Name-Constrained Node Proxy CA (`soldrix#468`, `#472`). |
| **Read-only base invariants** | [setup-soldr#744](https://github.com/forge-ci/setup-soldr/pull/744), [gh-runner#365](https://github.com/forge-ci/gh-runner/issues/365), [gh-runner#546](https://github.com/forge-ci/gh-runner/issues/546) | **1.** Never write to or mutate RO shared bases (`nodeSoldrRoot`, `/opt/forge-cache/public`, `@forge-attest-bases`, `@forge-shared-bases`). **2.** Never assume host CA injection on legacy rootful Docker: `Layer-C` zero-CA APT DNS overrides only the three signed HTTP Ubuntu APT mirrors (`archive.ubuntu.com`, `azure.archive.ubuntu.com`, `security.ubuntu.com`), and `Layer-B` (`http://172.17.0.1:7879`) serves HTTP package mirrors with zero TLS MITM. **3.** Keep `SOLDR_CACHE_DIR` per-slot unless explicit delta-layer isolation (`FORGE_SOLDR_DELTA=1`) is active (`setup-soldr#744`). |

---

## Pillar 3: `setup-soldr` & Dell-first Signal routing (`actions/pool-select`, `GEN-034`)

### Pin `forge-ci/setup-soldr` to `v0.9.65+`

Workflows must consume `forge-ci/setup-soldr` at `v0.9.65+` (either `@v0` resolving to `v0.9.65+` per `SEC-004`, or an explicit 40-hex commit SHA at or after `v0.9.65`). Releases through [setup-soldr#735–#749](https://github.com/forge-ci/setup-soldr/pulls) deliver five Forge node fast-paths:

- **Warm toolchain filesystem fast-path & shallow before-ledger probe ([setup-soldr#748](https://github.com/forge-ci/setup-soldr/pull/748)):** skips cold rustup/ledger scans when the host-mounted toolchain tree is already warm.
- **Host-shared `nodeSoldrRoot` precedence ([setup-soldr#744](https://github.com/forge-ci/setup-soldr/pull/744)):** resolves host-shared Forge node roots ahead of per-slot `persistentRoot` without sharing a mutable `SOLDR_CACHE_DIR` across concurrent slots unless `FORGE_SOLDR_DELTA=1` is set.
- **`soldr` v1 extracted-tree reuse ([setup-soldr#738](https://github.com/forge-ci/setup-soldr/pull/738)):** reuses pre-extracted `soldr` binaries on Forge nodes instead of unpacking per job.
- **Delegated house Actions cache restores ([setup-soldr#740](https://github.com/forge-ci/setup-soldr/pull/740), [#741](https://github.com/forge-ci/setup-soldr/pull/741)):** delegates opted-in Actions cache restores through the runner-local node proxy (`172.17.0.1:7883`).
- **Forge public Rust cache ([setup-soldr#735](https://github.com/forge-ci/setup-soldr/pull/735), [#737](https://github.com/forge-ci/setup-soldr/pull/737)):** verifies and consumes `/opt/forge-cache/public` toolchains while preserving a writable per-slot `RUSTUP_HOME` overlay.

### Route eligible Linux jobs via `actions/pool-select`

Leave `source` empty on `forge-ci/ci.yml/actions/pool-select` so house orgs (`FastLED`, `forge-ci`, `obs-rust`, `talos-hq`) automatically receive **Dell-first Signal routing** ([forge-ci/ci.yml#592](https://github.com/forge-ci/ci.yml/pull/592), [#593](https://github.com/forge-ci/ci.yml/pull/593); [setup-soldr#736](https://github.com/forge-ci/setup-soldr/pull/736), [#749](https://github.com/forge-ci/setup-soldr/pull/749)). Fork PRs and pool outages fail open to hosted `ubuntu-24.04`. Temporary bypasses must set both `bypass-reason` and an RFC 3339 `bypass-until` (`GEN-034`).

```yaml
jobs:
  select-pool:
    runs-on: ${{ vars.FORGE_QUICK_LABELS != '' && fromJSON(vars.FORGE_QUICK_LABELS) || 'ubuntu-24.04' }}
    timeout-minutes: 2
    outputs:
      runs-on: ${{ steps.pool.outputs.runs-on }}
    steps:
      - id: pool
        uses: forge-ci/ci.yml/actions/pool-select@<40-hex-sha>
        with:
          fallback: ubuntu-24.04
          # Leave `source` unset for Dell-first Signal routing (GEN-034).
          # Temporary bypass requires both `bypass-reason` and RFC 3339 `bypass-until`.

  test-linux:
    needs: [select-pool]
    runs-on: ${{ fromJSON(needs.select-pool.outputs.runs-on) }}
    timeout-minutes: 25
    steps:
      - uses: actions/checkout@<40-hex-sha>
      - uses: forge-ci/setup-soldr@v0
        with:
          soldr-version: "0.9.65"
```

### Keep `nextest` threads uncapped and stream large artifacts

- **Auto-sized `nextest` threads ([forge-ci/soldr#4527](https://github.com/forge-ci/soldr/pull/4527)):** Never pin `NEXTEST_TEST_THREADS=1` globally on Dell runners (`RUST-017`). Let `soldr` / `nextest` auto-size safe concurrency from host CPU and memory headroom, and isolate only genuinely cross-process shared-resource tests into narrow `max-threads = 1` groups.
- **Streaming artifact handoffs ([docs/artifact-cache.md](artifact-cache.md), `CACHE-041`):** Pair Dell-first cross-build jobs with `artifacts.forge-ci.com` cut-through streaming (`zstd -9` + fail-open `actions/upload-artifact@v4` fallback) so cross-build slots release in `1–38 s` instead of stalling `8–20 min` on GitHub artifact uploads.

---

## Pillar 4: Node-local vs Actions-cache tier scoping (`CACHE-042`)

GitHub Actions enforces a **10 GiB per-repository remote cache cap**. Existing `ci.yml` cache-budget rules (`CACHE-004`, `CACHE-014`, `CACHE-022`, `CACHE-023`, `CACHE-029`, `CACHE-034`, `RUST-022`, `CACHE-015`, `CACHE-016`, `FLEET-002`, `GEN-009`) were designed to stop hosted-runner tar caches from thrashing that 10 GiB cap. Under `CACHE-042`, those rules apply **strictly to GitHub Actions Cache usage** (hosted fallback runners and non-Dell lanes), not to node-local Forge CI storage.

| Dimension | GitHub Actions Cache tier (hosted fallback) | Node-local Forge CI tier (Dell-first `pool-select`) |
| --- | --- | --- |
| **Backing store** | GitHub Actions Cache API (10 GiB repo cap, 7-day idle eviction) | Dell NVMe Tier 1–3 RO btrfs bases, persistent dual-key `zccache`, `nodeSoldrRoot`, `/opt/forge-cache/public`, `soldrix` EROFS, `artifacts.forge-ci.com` (R2) |
| **Eviction owner** | `ci-lint cache janitor` + `[cache].budget` (`CACHE-004`/`029`, `FLEET-002`, `GEN-009`) | Host `forge-btrfs-layer-gc` (`150 GiB` free floor) + `forge-node-cache-prune` (`32 GiB` public / `80 GiB` tenant) + `artifacts.forge-ci.com` janitor |
| **Required tar/delta caches** | Deps-only lint layer (`RUST-022`), uncancellable main writer (`CACHE-015`/`016`), PR delta budgets (`CACHE-014`) | **Not required.** Drop `setup-soldr:dylint-output`, `cook` Actions tar caches, and PR delta Actions caches when jobs route Dell-first. |
| **Invariants that ALWAYS apply** | `CACHE-007` (no test binaries in cross-run caches), `CACHE-025` (no `Swatinem/rust-cache`), `REL-007` (fresh release recomputation) | Same — `CACHE-007`, `CACHE-025`, and `REL-007` apply identically on every runner tier. |

---

## Pillar 5: Fail-fast ordering & `outcome_kind` observability (`GEN-036`)

### Gate heavy Rust matrices behind fast static checks

In the 2026-12-01 production audit ([forge-ci/soldr#4531](https://github.com/forge-ci/soldr/issues/4531)), running fast Python/policy checks concurrently with an 18-pass Rust cross-target matrix while `fail_fast=False` burned **25–30 minutes** of Dell worker capacity after a **`6.2 s`** early failure. Under `GEN-036`:

1. **Cheap checks run first and gate Rust matrices:** Run `GATE-020` Python lint (`basedpyright`, `ruff check -I`, `ruff format --check`), `cargo fmt --check`, and fast repository policy ratchets before spawning cross-target Clippy/Dylint passes.
2. **`--fail-fast` is on by default:** `remote-gate` ([forge-ci/gh-runner#578](https://github.com/forge-ci/gh-runner/pull/578)) and `soldr lint` default to fail-fast execution and forward `--fail-fast` to `prooft` lanes, cancelling remaining passes immediately on the first failure (`--no-fail-fast` remains an explicit opt-out for full diagnostic sweeps).

### Classify every attestation completion by `outcome_kind`

Previously, `attestation_stats` and `forge-ci.com` treated every non-zero exit as a worker/delivery fault and pooled all repositories into a single global `p50` (`3m 46s`), causing normal developer lint failures and healthy full-workspace runs to fire false red health banners ([forge-ci/soldr#4534](https://github.com/forge-ci/soldr/issues/4534)).

Under `GEN-036` ([forge-ci/soldr#4530](https://github.com/forge-ci/soldr/pull/4530) S4, [#4537](https://github.com/forge-ci/soldr/issues/4537), [forge-ci/gh-runner#580](https://github.com/forge-ci/gh-runner/pull/580), [forge-ci/forge-ci.com#66](https://github.com/forge-ci/forge-ci.com/pull/66)):

- **Typed `outcome_kind` taxonomy:** Every attestation worker completion records one of three values:
  - `ok` — the attested command exited `0` and receipts were produced.
  - `command_failed` — the worker executed cleanly, and the repository's own lint/policy check returned a non-zero exit (normal developer signal; never triggers an infrastructure fault alert).
  - `worker_fault` — transport, host provisioning, missing system tool, timeout, or daemon crash prevented clean execution (actionable fleet-health alert).
- **Per-repo and per-action latency baselines:** Dashboards and anomaly detectors compute `p50`/`p95` baselines segmented by `(repo, action)` rather than pooling fast single-crate repos with 9-target workspace lints.
