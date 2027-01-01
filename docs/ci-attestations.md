# `ci-attestations.yml`: per-gate lint attestations (GATE-010)

**Status:** active format reference for `GATE-003`, `GATE-008`, `GATE-010`, `GATE-014`, `GATE-017`, `GATE-019`, and `GATE-020` (revised 2026-12-02 per [#595](https://github.com/forge-ci/ci.yml/issues/595), [#597](https://github.com/forge-ci/ci.yml/issues/597), [#602](https://github.com/forge-ci/ci.yml/issues/602), [#609](https://github.com/forge-ci/ci.yml/pull/609); evolved `Ci-Proof:` v3 compact command-surface format added per [forge-ci/soldr#5579](https://github.com/forge-ci/soldr/issues/5579)). Binding policy stays in [policy-general.md](policy-general.md#per-gate-attestations-gate-010) and [policy-rust.md](policy-rust.md#single-engine-soldr-lint-manifest-contract-rust-034).

## Goal

Shift deterministic multi-target **lint** verification off redundant CI reruns without ever blocking plain pushes, Web UI edits, or external contributors:

- **Definition:** `ci-attestations.yml` (restricted YAML, comments allowed), always read from the **PR base**.
- **Client-optional commit transport (`GATE-003` / `GATE-014`):** optional `./push` (`prooft --push`) runs lint locally or on a paired Dell worker and stamps compact JSON `Ci-Attestation:` commit-message trailers (never touching the source tree).
- **Warm CI attestation engine + OIDC Sigstore (`prooft#29`):** unattested pushes (plain `git push`, Web UI, forks, WIP branches) are **never refused or failed**; CI cleanly dispatches them to the warm CI attestation engine (`soldr lint` on Dell runners), which can emit cryptographic OIDC Sigstore signed CI attestations verified via `prooft verify-signed` (`SEC-002` / `GATE-012` carve-out, PR #609).
- **Lint-only skips (`GATE-019`):** CI skips only validly attested **lint** jobs (`skip_<job>`). Product tests always run on the self-hosted CI pool.

## Rust coverage for a full attestation

For `rust/all/lint`, require Clippy and Dylint on the host and all declared
platforms by default under [RUST-034](policy-rust.md#single-engine-soldr-lint-manifest-contract-rust-034).
For example, when Linux is the host and Windows is declared, Clippy on both
plus Dylint on Linux alone leaves Windows Dylint outstanding. Run the missing
check before skipping the lint job. A local opt-out cannot narrow CI policy.

## Canonical `ci-attestations.yml`

Every Rust and Rust+Python repository declares its shipped targets and lint commands once in root `Cargo.toml` (`[workspace.metadata.soldr].targets`, `[workspace.metadata.soldr.lint]`, `[workspace.metadata.dylint]`, `RUST-034`), and wires `ci-attestations.yml` to `run: soldr` (`rust/all/lint`) plus `py-static` (`GATE-020`) when the repository contains Python sources:

```yaml
# Canonical Forge CI lint-only attestation definition (restricted YAML; comments allowed)
version: 1

lanes:
  rust:
    run: soldr          # invokes `soldr lint` across all [workspace.metadata.soldr].targets
    stage: lint
  py-static:
    run: [python3, -m, ci.py_lint]   # or wired via [workspace.metadata.soldr.lint].extra
    stage: lint

gates:
  rust/all/lint: {lane: rust}
  python/all/basedpyright: {lane: py-static}
  python/all/ruff-check: {lane: py-static}
  python/all/ruff-format: {lane: py-static}

jobs:
  ci.yml:lint:
    - rust/all/lint
    - python/all/basedpyright
    - python/all/ruff-check
    - python/all/ruff-format
```

- **Gate path:** `<ecosystem>/<platform>/<check>`. The ecosystem is `rust`, `python`, `cpp`, `general`, `data`, or `swift`, the same list as `prooft`. `data` and `swift` behave like `general`.
  - For Rust (`RUST-034`, `GATE-019`), `rust/all/lint` backed by `run: soldr` covers formatting, Clippy, and Dylint across all `[workspace.metadata.soldr].targets` triples.
  - For Python (`GATE-020`), declare `python/all/basedpyright`, `python/all/ruff-check`, and `python/all/ruff-format` under lane `py-static` (a push with no Python input changes may record `python/all/unchanged`).
  - For C/C++ (`cpp`, [policy-cpp.md](policy-cpp.md)), the platform is `all`, `<os>-<arch>` (e.g. `linux-x64`), or a target triple.
- **No test-class gates or VM/emulation lanes (`GATE-019`):** `ci-attestations.yml` must not declare `stage: test`, test-class check names (`test`, `unit`, `nextest`, `doctest`, `wine`, `vm`, `winvm`, `replay`, `e2e`, `integration`, `run`, `tier2`, `tier3`, `smoke`), or `fidelity: vm`/`emulation` (retiring `GATE-011`).
- **`jobs`:** maps each skippable remote **lint** job (`<workflow>:<job id>`) to the lint gates it runs. A job skips only when every gate listed for it has a valid attestation. Never map test jobs or mixed lint+test jobs.
- **Restricted YAML** (`ci_lint.mini_yaml`, stdlib-only): allows block mappings/sequences, scalar flow `{..}`/`[..]`, and comments; rejects anchors, aliases, tags, merge keys, block scalars, and multiple documents so developer machines and CI runners parse identically with zero dependencies.
- **Base-owned trust surface:** CI always reads `ci-attestations.yml` from `base_sha`, never the untrusted PR head, and any PR editing `ci-attestations.yml` automatically runs lint in CI (`GATE-008`).

### Evolved `Ci-Proof:` v3 command-surface declaration (`domains:` & `surfaces:`, `forge-ci/soldr#5579`)

To eliminate 20+ per-target `Ci-Attestation:` trailer bloat (~6.3 KB median per commit -> ~320–410 B single line), base `ci-attestations.yml` supports an additive `domains:` + `surfaces:` schema alongside `version: 1` `lanes`/`gates`/`jobs` (or standalone `version: 2` once legacy per-gate mappings are retired). Dual-read / dual-verify keeps 100% backward compatibility with all existing v1/v2 `Ci-Attestation:` and `Local-Gate: v1` repos:

```yaml
version: 1
domains:
  rust:
    include-mandatory: rust-workspace   # *.rs, build.rs, Cargo.toml/lock, rust-toolchain.toml, dylints/**, _vender/**, GATE-022 include_str!
  python:
    include-mandatory: python-static    # **/*.py, **/*.pyi, pyproject.toml, uv.lock, ruff/basedpyright configs & baselines
  guards:
    include-mandatory: repo-all         # repo-wide guards (always invalidates on any tree edit)
surfaces:
  soldr-lint:
    cmd: [soldr, lint]
    stage: lint
    proves-domains: [rust, python, guards]
    proves-jobs: [ci.yml:lint]
  py-static:
    cmd: [soldr, lint, --only, python]
    stage: lint
    proves-domains: [python]
  guards:
    cmd: [soldr, lint, --only, guards]
    stage: lint
    proves-domains: [guards]
```

- **Distinct trailer key `Ci-Proof:` (zero collision with older pins):** `Ci-Proof:` trailers carry compact canonical JSON with `v: 3`, `surface`, `cmd`, `domains` (`<domain> -> <32-hex SHA-256 input digest>`), `tree`, `parents`, `scope`, `host`, `secs`, `at`, and a discriminated `auth` object (`stamp | ed25519 | oidc`):

```text
Ci-Proof: {"at":1798236615,"auth":{"kind":"stamp","val":"ec65bff1237f8104c738661b7a77296e"},"cmd":"soldr lint","domains":{"guards":"9f1a4c8e2b7d0134a56f8901bcde2345","python":"7c0291ab44ef120987654321fedcba98","rust":"4e8b1029cdef567890123456789abcde"},"host":"linux-x86_64","parents":["3383281ae79e1fb1a9945f5c7a50f0056e270db2"],"scope":"forge-ci/soldr","secs":12,"surface":"soldr-lint","tree":"242bfa9514d09b4bb8861299d91726c7e3af09fd","v":3}
```

- **Discriminated `auth` variants:**
  - `{"kind":"stamp","val":"<32-hex>"}`: `sha256("ci-proof-v3\n" + tree + "\n" + ",".join(parents) + "\n" + canonical_json_without_auth)[:32]`. Accepted only for same-repo `GATE-008` trusted writers (`OWNER`/`MEMBER`/`COLLABORATOR`) on `stage: lint` surfaces, subject to audit sampling.
  - `{"kind":"ed25519","kid":"<16-hex>","val":"<86-char-b64url>"}`: worker-signed receipt verified against `remote.worker-keys` pinned in base `ci-attestations.yml`.
  - `{"kind":"oidc","bundle":"<64-hex-sha256>"}`: content-addressed GitHub Actions OIDC + Sigstore DSSE in-toto bundle (`predicateType: https://forge-ci.com/prooft/proof/v3`), where Fulcio `notBefore` is authoritative.
- **Bounded Git-DAG compositional walking (`max_depth=32`, `max_nodes=64`):** `ci_lint.proof_v3.resolve_proofs` walks commit ancestry `HEAD -> ... -> merge_base(base_sha, HEAD)` and combines domain-level proofs across stacked commits and clean merges. A domain proof at ancestor `A` satisfies `HEAD` only when:
  1. live-recomputed `compute_domain_digest(HEAD, d)` equals `compute_domain_digest(A, d)` using `base_sha`'s fail-closed domain classifier (including `Cargo.toml`, `build.rs`, `dylints/**`, `_vender/**`, and `GATE-022` `include_str!`/`include_bytes!` embedded targets);
  2. `git diff --name-only --no-renames A HEAD` touches zero files matching domain `d`'s inputs and zero `OWNER_FIXED_SURFACES` (`ci-attestations.yml`, `local-gate.toml`) or blocking trust surfaces;
  3. no PR commit above `merge_base` carries a malformed or tampered trailer (fail closed) and no 2-parent merge introduces evil-merge edits outside its parent diffs.
- **Protected-branch base anchors (`forge-ci/soldr#5557`):** when `merge_base` sits on a squash-merged default branch whose rewritten tree invalidated pre-squash trailers, hosted CI verifies `merge_base` via EITHER a signed OIDC `signed-lint` bundle OR a decisive green `push`/`merge_group` CI run (`AnchorKind.OIDC_SIGNED_LINT` / `AnchorKind.GREEN_MAIN_CI`), letting untouched domains compose cleanly across `origin/main`.

### 3. External contributor 2-stage PR-time attestation (`pr-attest` + `workflow_run` OIDC, `SEC-002` compliant)

Local `stamp` trailers remain strictly restricted to same-repo trusted writers. External contributors and fork PRs earn the exact same compositional re-push and `merge_group` reuse without exposing repo secrets, self-hosted runners, or `pull_request_target` fork execution:

1. **Stage 1 (`pr-attest` on `pull_request`):** runs on ephemeral GitHub-hosted `ubuntu-24.04` ONLY with `permissions: {contents: read}`, zero secrets, and read-only base cache (`CACHE-003`). Checks out base-owned policy scripts, runs the declared lint surface (e.g. `soldr lint`), and exits `0` only on full pass.
2. **Stage 2 (`workflow_run` OIDC signing on `main`):** runs reviewed default-branch workflow code with `permissions: {contents: read, actions: read, id-token: write}` and **zero fork checkout**. Verifies via GitHub API that `pr-attest` in `.github/workflows/ci.yml` concluded `success` on `head_sha`, derives `head_tree` strictly from `GET /repos/{r}/git/commits/{head_sha}` (never trusting tree/SHA fields inside fork-produced artifacts), recomputes base-policy domain digests, and signs a `Ci-Proof:` v3 OIDC Sigstore DSSE receipt bound to `{repo_slug, workflow_path, head_sha, head_tree, domains}`.

### `remote:` (optional, prooft)

`prooft remote` stamps Rust lint gates from a remote worker's signed result. It accepts only workers pinned here:

```yaml
remote:
  repository: owner/repo
  worker-keys: [<64 lowercase hex digits of a worker's Ed25519 public key>]
```

`ci-lint` validates the section as strictly as `prooft` does (`GATE-010`: both keys required, no others) and otherwise ignores it. It does not read `Ci-Remote-Attestation` trailers, so a remote marker skips no `ci-lint` job ([#691](https://github.com/forge-ci/ci.yml/issues/691)). A `ci-lint` pin older than this section rejects `remote` as an unknown key, so move the pin before adding it.

## Attestation Transports

### 1. Optional client-side commit trailers (`./push` / `prooft --push`)

`./push` is an **optional client-side accelerator** (`GATE-014`, PR #609). Plain `git push` and GitHub Web UI edits are always allowed. When a repository ships `./push`, it is a thin Python delegate (`<= 25` LOC) that execs `prooft --push` from the repository's single pin without running `git push`, `gh pr`, or `--no-lint` directly.

`prooft --push` runs the declared lint-stage lanes (locally or offloaded via paired Dell workers with `SOLDR_REMOTE_BUILD=1`), amends the commit message (never the tree) with one compact JSON `Ci-Attestation:` trailer per passed gate, and pushes with `--force-with-lease`:

```text
Ci-Attestation: {"at":1796200000,"gate":"rust/all/lint","host":"linux-x86_64","lane":"rust","parents":["6f6b886c..."],"secs":14,"stamp":"3b0e...","tree":"5a60710e...","v":1,"via":"run"}
```

- **Omission means not run:** a missing gate simply runs in CI (`GATE-003`).
- **Tamper-evident stamp:** `sha256(tree \n parents \n canonical-json-without-stamp)[:32]`. Editing the JSON, changing source content, or rebasing onto new parents invalidates the stamp (`bad-stamp`, `wrong-tree`, `wrong-parents`). Malformed, duplicate, or bad-stamp trailers **fail closed**.
- **Freshness:** hosted verification enforces each lane's `max-age-hours` from the PR base (default 24 hours) and rejects timestamps more than 60 seconds in the future.
- **Local developer guard (`GATE-017`):** `prooft` records local lint passes against the working tree so `prooft check-build` can optionally warn/block unlinted local builds without ever blocking `git push` or PR CI.

### 2. OIDC Sigstore signed CI attestations (`prooft#29`)

When a PR arrives without client-side trailers (plain `git push`, Web UI edit, external contributor, or WIP branch), the warm CI attestation engine runs `soldr lint` (and `GATE-020` Python checks) on Dell/Forge CI runners and can sign the passing gate receipt using GitHub Actions OIDC (`permissions: id-token: write` declared in `[allow].permissions`, explicitly permitted by `SEC-002` and `GATE-012` per PR #609) and Sigstore.

Downstream `verify` jobs and `merge_group` runs verify signed CI attestations with `prooft verify-signed` (`prooft#29`), binding the signature cryptographically to the exact commit tree SHA, workflow identity, and repository.

## In CI

### Standalone `ci-attestations.yml` (zero `local-gate.toml` boilerplate)

Repositories do **not** need `local-gate.toml`, `[gate.trust]`, or legacy `Local-Gate: v1` commit trailers to verify `Ci-Attestation:` trailers and skip attested lint jobs in CI ([#613](https://github.com/forge-ci/ci.yml/issues/613)). When `local-gate.toml` / `[local.gate]` is absent on the PR base, `ci-lint local-gate verify --trust --github-output` reads `ci-attestations.yml` directly from `base_sha`:

- **Skippable jobs:** derived from `jobs:` in base `ci-attestations.yml` (`skip_<job>` outputs).
- **Pure `Ci-Attestation:` acceptance:** any commit with valid, fresh, tree-and-parent-matching `Ci-Attestation:` trailer(s) (e.g. stamped by `./push` / `prooft --push`) is accepted as attested without a `Local-Gate: v1` trailer (both in standalone repos and in repos that still carry `local-gate.toml`).
- **Built-in standalone trust defaults:** `mode = "enforce"` (skips validly attested jobs; **never** fails unattested heads), `audit-rate = 20` (1-in-20 deterministic remote audit), `full-labels = ["ci-full", "full-ci"]`, per-lane `max-age-hours` from `ci-attestations.yml` (default 24h), and automatic trust surfaces (`ci-attestations.yml`, `.github/workflows/**`, `Cargo.toml`, `ci.toml`, `local-gate.toml`, plus any workflow files referenced by `jobs:`).
- **Write access:** when `author_association` is not OWNER, MEMBER or COLLABORATOR, a same-repository PR by a `User` account is looked up at `GET /repos/{repo}/collaborators/{login}/permission`; `admin` or `write` is trusted. Pass `GITHUB_TOKEN` to the verify and CI summary steps (`Metadata: read` is enough).
- **Loud rejection:** a head whose tree carries a proof but still lints gets a `::warning` and a job summary line with the reason, association, permission and fix; audit sample, full label, surface edit and fork get a plain line, as does a writer's head with no proof. Reporting never changes a verdict or an exit code.
- **Trusted owners:** `[lint] trusted-owners` in the base `ci.toml` lets the listed logins keep attested skips when their PR edits a trust surface other than `ci-attestations.yml` or `local-gate.toml` ([policy](policy-general.md#attested-skip-of-remote-lint-jobs-gate-008), item 7).
- **Fail-closed guarantees:** forks, untrusted authors, `ci-full`/`full-ci` labels, trust-surface edits, audit-sampled heads, `push` events, and `ACT=true` replays emit `skip_<job>=false` with exit `0`; malformed or bad-stamp `Ci-Attestation:` trailers exit `1` with `skip_<job>=false`.

```yaml
jobs:
  verify:
    runs-on: ubuntu-24.04
    outputs:
      attested: ${{ steps.v.outputs.attested }}
      trusted: ${{ steps.v.outputs.trusted }}
      skip_lint: ${{ steps.v.outputs.skip_lint }}
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - id: v
        run: ci-lint local-gate verify --repo . --trust --github-output

  lint:
    needs: [verify]
    if: ${{ !cancelled() && needs.verify.outputs.skip_lint != 'true' }}
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@v4
      - run: soldr lint
```

### Verification Lifecycle

1. **Base-owned `verify` job (`GATE-002` / `GATE-008`):** reads `ci-attestations.yml` (and `[gate.trust]` where declared) from the PR **base** (`base_sha`), evaluates head-level trust rules (same-repo PR or single-PR tree-identical `merge_group`, no `ci-full`/`full-ci` label, no trust-surface edits, not in the 1-in-N audit sample), and checks valid `Ci-Attestation:` commit trailers or OIDC Sigstore signed CI attestations (`prooft verify-signed`).
   - Emits `skip_<job>=true` only when every lint gate mapped to `<job>` is validly attested.
   - When attestations are **missing or stale**, emits `attested=false` and `skip_<job>=false` and **exits `0`** (`GATE-003`, PR #609), dispatching the lint job cleanly to the warm CI attestation engine.
   - When a `Ci-Attestation:` trailer is **malformed, duplicate, or has an invalid stamp**, fails closed (non-zero exit).
   - Under opt-in local workflow replay (`ACT=true`), reports `state=local-replay`, `attested=false`, and all `skip_<job>=false`.
   - When `ci-attestations.yml` has any finding, nothing is skipped and `verify` fails (`invalid-base-policy` or `invalid-head-policy`, [#694](https://github.com/forge-ci/ci.yml/issues/694)). The one exception is a head that repairs a broken base file: it passes with a warning (`base-policy-repair`) so the fix can merge, and still skips nothing.
   - A skip job's `if:` needs `!cancelled()`. Without a status function, Actions skips the job when `verify` fails; `GATE-008` reports that as `needs_review`.
2. **Default-branch pushes and releases (`GEN-021`, `REL-007`):** default-branch `push` events never skip on client attestation. **Release workflows always ignore all attestations** (`REL-007`: no tag/release job may invoke `local-gate verify`, `reuse-check`, or `prooft verify|plan|queue|verify-signed`) and recompute validation from scratch on the exact release SHA.

## Commands

| Command | Use |
| --- | --- |
| `./push` (`prooft --push`) | Optional client-side accelerator: runs lint lanes (`soldr lint`, `py-static`), stamps `Ci-Attestation:` trailers on HEAD, and pushes with `--force-with-lease`. |
| `prooft verify-signed` | Verifies first-party OIDC Sigstore signed CI attestations (`prooft#29`) bound to the commit tree and workflow identity. |
| `ci-lint attest verify [--commit X] [--base REV]` | Checks a commit's `Ci-Attestation:` trailers: exits `0` when valid or missing (unattested -> run in CI); fails closed on malformed/tampered trailers. |
| `ci-lint local-gate verify --trust --github-output` | Base-owned PR/`merge_group` verifier emitting `attested`, `trusted`, and per-job `skip_<job>` outputs (exit `0` on missing/stale, fail closed on tampered trailers). |
| `ci-lint local-gate lint` | Static validation of `ci-attestations.yml`, `./push` hygiene (`GATE-014`/`017`/`019`), and `GATE-020` Python toolchain/gates. |

## Retired mechanisms (historical note)

Earlier pilot iterations (`ci.yml#198`, `#202`, `#362`, `soldr#3534`–`#3555`) experimented with several mechanisms that are **retired** as of 2026-11-29 / 2026-12-02 (PR #590, PR #608, PR #609, [#602](https://github.com/forge-ci/ci.yml/issues/602)):

- **`att1-*` Actions cache side entries (`ci-lint attest keys`, `ci-lint attest resolve`, `--promote-merged-pr`) and `m<n>` vs `setup-soldr` ancestor-key lineage hydration:** retired in PR #590; admission reads commit trailers or OIDC Sigstore attestations directly, and `ci_lint`'s janitor now reclaims dead `att1-*` entries (PR #608).
- **Local test attestation (`.../test` gates, `winvm` / `dockur/windows` / KVM macOS / Wine / Darling `fidelity: vm|emulation` lanes, `GATE-011`, and `.gate-nonce` `GATE-009`):** retired and superseded by `GATE-019` (all tests run on the self-hosted CI pool).
- **Mandatory push-blocking `mode = "enforce"`, mandatory `Local-Gate:` trailers, and `ci-lint local-gate push`:** retired in PR #609 (`GATE-003`); client-side attestation is strictly optional.
