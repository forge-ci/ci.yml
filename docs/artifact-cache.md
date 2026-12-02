# Streaming Cut-Through Artifact Cache (`artifacts.forge-ci.com`)

**Verdict:** Handing cross-compiled artifacts through `artifacts.forge-ci.com` cuts cross-build upload stalls from **469–1,217 s** down to **1–38 s** and speeds up downstream target-run fetches **25–40×** (`15–27 s` vs `498–618 s`), while failing open to GitHub Actions Artifacts whenever the relay or tokens are unavailable.

This document specifies the architecture, measured Gold-Test results, copy-pasteable fail-open workflow wiring, cross-Dell peer `.zip` sharing, and policy boundaries for `CACHE-041` ([policy-general.md](policy-general.md#streaming-cut-through-artifact-handoffs-cache-041)) and `RUST-033` ([policy-rust.md](policy-rust.md#nextest-archive-size-budget-and-metric-gated-adoption-candidate-rust-033)). Source issues: [forge-ci/ci.yml#595](https://github.com/forge-ci/ci.yml/issues/595), [forge-ci/ci.yml#600](https://github.com/forge-ci/ci.yml/issues/600), [forge-ci/forge-ci.com#64](https://github.com/forge-ci/forge-ci.com/issues/64), [forge-ci/gh-runner#568](https://github.com/forge-ci/gh-runner/issues/568), and [forge-ci/gh-runner#543](https://github.com/forge-ci/gh-runner/issues/543).

## Measured Gold-Test results

In the [forge-ci/soldr#4519](https://github.com/forge-ci/soldr/issues/4519) baseline (Full CI run [`46592312841`](https://github.com/forge-ci/soldr/actions/runs/46592312841)), 9 cross-build lanes spent **7,810 s (2.17 job-hours)** inside `Upload artifact` (`469–1,217 s` per lane), holding self-hosted x86_64 Linux Dell runners idle on slow WAN uploads before native target runners could start.

Live Gold-Test comparison on `forge-ci/soldr` Full CI — fallback run [`46867308100`](https://github.com/forge-ci/soldr/actions/runs/46867308100) (GitHub Actions Artifacts) vs live `artifacts.forge-ci.com` run [`46910562704`](https://github.com/forge-ci/soldr/actions/runs/46910562704) (evidence in [forge-ci/forge-ci.com#64](https://github.com/forge-ci/forge-ci.com/issues/64)):

| Cross-build lane | Payload size | GitHub `Upload artifact` | `artifacts.forge-ci.com` handoff | Speedup | Downstream `target-run` fetch |
| --- | --- | --- | --- | --- | --- |
| `aarch64-pc-windows-msvc` | packaged bundle + tests | `477 s+` | **`1 s`** (`Upload artifact` skipped) | **477×** | All 3 native Windows ARM64 shards streamed live before R2 commit finished (`83–85 s`) and passed (`completed/success`). |
| `x86_64-pc-windows-msvc` | packaged bundle + tests | — | **`1 s`** (`Upload artifact` skipped) | — | Handed off locally via `forge-artifact daemon`. |
| `x86_64-unknown-linux-musl` | `307 MB` | `637 s` | **`11 s`** | **58×** | 5/6 target-run shards fetched in **`15–27 s`** vs `498–618 s` GitHub download (**25–40× faster**). |
| `aarch64-unknown-linux-musl` | `290 MB` | `525 s+` | **`17 s`** | **31×+** | Streamed / R2-served directly. |
| `x86_64-pc-windows-gnu` | `837 MB` | `613 s+` | **`38 s`** | **16×+** | Streamed / R2-served directly. |

Pre-compressing staging directories and recompressing nextest archives at `zstd -9` ([forge-ci/soldr#4533](https://github.com/forge-ci/soldr/pull/4533)) cut total Full CI artifact volume from **~4.4–4.5 GiB** down to **~2.3–2.4 GiB** (~2.0–2.1 GiB saved per run) before handoff.

Live `v0.3.0` chunked cut-through proofs on both Dell hosts ([forge-ci/forge-ci.com#64](https://github.com/forge-ci/forge-ci.com/issues/64), [forge-ci/gh-runner#583](https://github.com/forge-ci/gh-runner/pull/583)):

- `dell-jw22zc3` (`40 MiB`, 10× `4 MiB` chunks from an isolated `ubuntu:24.04` container on `docker0`): `608 ms` local handoff, `18.96 s` live remote `stream_lease` with byte-exact SHA-256 and `+x` bit preserved, post-commit `r2_direct` verified, clean zero-spool teardown.
- `dell-fsx3mn2` (`12 MiB`, 3× `4 MiB` chunks from an isolated `ubuntu:24.04` container on `docker0`): `744 ms` local handoff, live remote `stream_lease` byte-exact SHA-256 verified, clean zero-spool teardown.

## End-to-end architecture

```text
+-----------------------------------+   PUT /v1/handoff/{*key}    +----------------------------------------+
| Self-hosted Runner Container      |  (docker0 172.17.0.1:7891)  | Per-Runner Async Uploader Daemon       |
| /usr/local/bin/forge-artifact RO  | --------------------------> | forge-artifact daemon v0.3.0 (Dell)    |
| (cross-build job exits in 1-38 s) |                             | NVMe spool + bounded uplink queue      |
+-----------------------------------+                             +-------------------+--------------------+
                                                                                      |
                                                                                      | 4 MiB chunked streaming upload
                                                                                      | POST /v1/upload-chunk/{*key}
                                                                                      | POST /v1/upload-complete/{*key}
                                                                                      v
+-----------------------------------+  1. stream_lease (HTTP/1.1  +----------------------------------------+
| Native Target Runner              |     stalled stream + Range) | artifacts.forge-ci.com (v0.3.0)        |
| (macOS / Windows / ARM64 / Linux) | <-------------------------- | Rust Axum relay on Render              |
| forge-artifact fetch --extract    |  2. 302 Found presigned R2  | 10 GB persistent spool + RAII leases   |
+-----------------+-----------------+     (once Ready)            | + aggressive TTL/budget/orphan janitor |
                  |                                               +-------------------+--------------------+
                  | direct $0-egress download                                         |
                  | once committed                                                    | S3 SigV4 streaming multipart PUT
                  v                                                                   | + janitor sweeps
+-----------------------------------+                                                 |
| Cloudflare R2                     | <-----------------------------------------------+
| bucket: forge-ci-artifacts        |
| $0 egress, 3-day lifecycle backstop|        Observability: https://forge-ci.com (forge-ci.com#65)
+-----------------------------------+        polls /v1/admin/summary -> SLO alerts + /v2/operator janitor

Cross-Dell .zip peer cache (gh-runner#543, soldr#4528 — transparent for standard Actions .zip artifacts):
[Runner container] -> 172.17.0.1:7883 (soldr proxy) --mTLS tailscale0:7878--> [Peer Dell soldr proxy]
                      (GetSignedArtifactURL cache; 100.64.0.0/10 blocked from runner containers)
```

### Component breakdown

| Component | Implementation & PRs | Mechanics & hardening |
| --- | --- | --- |
| **Per-runner async uploader daemon** | `forge-artifact daemon` `v0.3.0` on Dell hosts; `modules/artifact-uploader.nix` ([gh-runner#571](https://github.com/forge-ci/gh-runner/pull/571), [#577](https://github.com/forge-ci/gh-runner/pull/577), [#583](https://github.com/forge-ci/gh-runner/pull/583)) | Mounts pinned static musl `/usr/local/bin/forge-artifact` read-only into runner containers (`exposeClientToRunners = true`) and exports `FORGE_ARTIFACT_UPLOADER_URL=http://172.17.0.1:7891`. Accepts container-to-host streaming handoffs via `PUT /v1/handoff/{*key}` exclusively on `docker0` (`172.17.0.1:7891`); `POST /handoff` (`src_path`) is hardened to return `403` (`--allow-path-handoff false`) on non-loopback binds. Stores the upload token outside `/nix/store` (`/var/lib/forge-artifact-uploader/token`, loaded via systemd `LoadCredential`) and sets `restartIfChanged = false` so `nixos-rebuild switch` never aborts in-flight uploads. |
| **Cut-through streaming relay** | `https://artifacts.forge-ci.com` (`forge-ci/artifacts.forge-ci.com` `v0.3.0`, Rust Axum on Render, 10 GB persistent spool disk) | Uses 4 MiB multi-request chunked streaming upload (`POST /v1/upload-chunk/{*key}` + `POST /v1/upload-complete/{*key}` with per-chunk retry and 900 s pending timeout) to bypass Render's 180 s single-PUT edge proxy buffer. Holds disk-spooled uploads with RAII `SpoolLeaseGuard` and cancellation-safe `UploadSessionGuard`, so fast downloaders stream bytes live over HTTP/1.1 with `Range` byte resume as chunks arrive without buffering whole artifacts in RAM, and uploader aborts or checksum mismatches propagate as stream errors instead of silent truncated EOF. |
| **Cloudflare R2 backing & janitor** | Bucket `forge-ci-artifacts` (`$0` egress) | Relay streams uploaded artifacts to R2 via S3 SigV4 multipart upload. Once an artifact reaches `Ready`, downloaders receive a direct `302 Found` presigned GET redirect to R2 (zero Render egress). An aggressive janitor unlinks Render spool files immediately once committed to R2 with `active_leases == 0`, enforces TTL and R2 storage budgets, sweeps orphans, and pairs with a 3-day native R2 lifecycle backstop. |
| **Cross-Dell peer `.zip` sharing** | `soldr proxy` `GetSignedArtifactURL` ([gh-runner#543](https://github.com/forge-ci/gh-runner/issues/543), [#555](https://github.com/forge-ci/gh-runner/pull/555), [#556](https://github.com/forge-ci/gh-runner/pull/556), [#560](https://github.com/forge-ci/gh-runner/pull/560), [#564](https://github.com/forge-ci/gh-runner/pull/564); [soldr#4528](https://github.com/forge-ci/soldr/pull/4528)) | Intercepts standard GitHub Actions `.zip` artifact downloads on Dell runners through the local runner gateway (`172.17.0.1:7883`), caching house-org `.zip` artifacts on NVMe and sharing hits/streams across Dell peers over mutual-TLS `/_soldr/actions-peer/v1` on the Headscale tailnet (`tailscale0:7878`). Runner containers are firewall-blocked from `100.64.0.0/10` so only the host proxy speaks to peers. Paired with `ACTIONS_ARTIFACT_UPLOAD_CONCURRENCY=16` injected by `hook/job-started.sh`. Requires zero workflow YAML changes. |
| **Dashboard observability** | `https://forge-ci.com` ([forge-ci/forge-ci.com#65](https://github.com/forge-ci/forge-ci.com/pull/65)) | Polls `/v1/admin/summary` (10 s TTL cache, falling back to `/healthz`) via `GET /api/artifacts/status`, displaying relay status (`online` / `degraded`), active stream leases, Render 10 GB spool utilization, R2 budget utilization, cut-through stream vs R2 redirect ratio, and active SLO alerts. Parses `[forge-artifact]` job-log telemetry lines into Run Explorer transfer chips (`stream-spool`, `redirect-r2`, `fallback`) and exposes Dry-Run / Run Janitor Sweep controls on `/v2/operator` (`POST /api/operator/artifacts/janitor`). |

## Fail-open workflow wiring

### Repository configuration

- **Repository variable:** `FORGE_ARTIFACT_CACHE_URL=https://artifacts.forge-ci.com` (leave unset to disable).
- **Repository secrets:** `FORGE_ARTIFACT_UPLOAD_TOKEN` and `FORGE_ARTIFACT_DOWNLOAD_TOKEN`. Forward each secret only to the producer or consumer jobs that need it. On fork PRs GitHub omits secrets, so the workflow automatically takes the fail-open fallback path.
- **Packaging (`zstd -9`):** Compress staging directories with `soldr archive --stage-dir <dir> --zstd-level 9` (or `tar | zstd -9 -T0`) and recompress `cargo nextest archive` outputs from level 3 to `zstd -9 -T0` ([forge-ci/soldr#4533](https://github.com/forge-ci/soldr/pull/4533)). Set `compression-level: 0` on fallback `actions/upload-artifact@v4` steps so Node.js does not re-compress `.tar.zst` files.

### Producer job (handoff with fail-open fallback)

Use the mounted `/usr/local/bin/forge-artifact` binary on Dell runners (`FORGE_ARTIFACT_UPLOADER_URL=http://172.17.0.1:7891` is pre-injected by the host), or a thin Python helper (as in `forge-ci/soldr`'s `.github/scripts/forge_artifact_transfer.py`, [soldr#4529](https://github.com/forge-ci/soldr/pull/4529), [soldr#4541](https://github.com/forge-ci/soldr/pull/4541)) that delegates to `forge-artifact` when present and falls back to direct streaming when absent. Pass `--path` values relative to `--base-dir` to avoid double-joining (`soldr#4541`).

```yaml
      - name: Handoff artifact to Forge artifact cache
        id: forge_artifact_handoff
        if: vars.FORGE_ARTIFACT_CACHE_URL != '' && secrets.FORGE_ARTIFACT_UPLOAD_TOKEN != ''
        shell: bash
        env:
          FORGE_ARTIFACT_CACHE_URL: ${{ vars.FORGE_ARTIFACT_CACHE_URL }}
          FORGE_ARTIFACT_UPLOAD_TOKEN: ${{ secrets.FORGE_ARTIFACT_UPLOAD_TOKEN }}
        run: |
          set -euo pipefail
          key="${GITHUB_REPOSITORY#*/}/${GITHUB_RUN_ID}/${GITHUB_RUN_ATTEMPT}/${{ inputs.artifact_name }}.tar"
          if command -v forge-artifact >/dev/null 2>&1 \
            && forge-artifact handoff \
              --key "$key" \
              --cache-url "$FORGE_ARTIFACT_CACHE_URL" \
              --base-dir dist \
              --path package.tar.zst \
              --path "${{ inputs.artifact_name }}-tests.tar.zst" \
              --token "$FORGE_ARTIFACT_UPLOAD_TOKEN" \
              --fallback-direct; then
            echo "uploaded=true" >> "$GITHUB_OUTPUT"
          else
            echo "::warning::Forge artifact cache handoff failed for $key; falling back to actions/upload-artifact"
            echo "uploaded=false" >> "$GITHUB_OUTPUT"
          fi

      - name: Upload artifact (fail-open fallback)
        if: steps.forge_artifact_handoff.outputs.uploaded != 'true'
        uses: actions/upload-artifact@v4
        env:
          ACTIONS_ARTIFACT_UPLOAD_CONCURRENCY: "16"
        with:
          name: ${{ inputs.artifact_name }}
          path: |
            dist/package.tar.zst
            dist/${{ inputs.artifact_name }}-tests.tar.zst
          if-no-files-found: error
          retention-days: 1
          compression-level: 0
```

> [!NOTE]
> Pin `actions/upload-artifact@v4` and `actions/download-artifact@v4` to full 40-hex commit SHAs in production workflows to satisfy `SEC-004`.

### Consumer job (cut-through stream / R2 redirect with fail-open fallback)

```yaml
      - name: Fetch artifact from Forge artifact cache
        id: forge_artifact_fetch
        if: vars.FORGE_ARTIFACT_CACHE_URL != '' && secrets.FORGE_ARTIFACT_DOWNLOAD_TOKEN != ''
        shell: bash
        env:
          FORGE_ARTIFACT_CACHE_URL: ${{ vars.FORGE_ARTIFACT_CACHE_URL }}
          FORGE_ARTIFACT_DOWNLOAD_TOKEN: ${{ secrets.FORGE_ARTIFACT_DOWNLOAD_TOKEN }}
        run: |
          set -euo pipefail
          key="${GITHUB_REPOSITORY#*/}/${GITHUB_RUN_ID}/${GITHUB_RUN_ATTEMPT}/${{ inputs.artifact_name }}.tar"
          if command -v forge-artifact >/dev/null 2>&1 \
            && forge-artifact fetch \
              --key "$key" \
              --cache-url "$FORGE_ARTIFACT_CACHE_URL" \
              --token "$FORGE_ARTIFACT_DOWNLOAD_TOKEN" \
              --out artifact \
              --wait-secs 600 \
              --extract; then
            echo "fetched=true" >> "$GITHUB_OUTPUT"
          else
            echo "::warning::Forge artifact cache fetch failed for $key; falling back to actions/download-artifact"
            echo "fetched=false" >> "$GITHUB_OUTPUT"
          fi

      - name: Download artifact (fail-open fallback)
        if: steps.forge_artifact_fetch.outputs.fetched != 'true'
        uses: actions/download-artifact@v4
        with:
          name: ${{ inputs.artifact_name }}
          path: artifact
```

On native hosted runners (macOS, Windows, ARM64) where `/usr/local/bin/forge-artifact` is not pre-mounted, invoke a zero-dependency Python wrapper (such as `forge-ci/soldr`'s `.github/scripts/forge_artifact_transfer.py`) that speaks the same HTTP lease/stream/redirect protocol, verifies SHA-256, preserves executable bits, and rejects path traversal.

### Structured telemetry for `forge-ci.com`

Emit one structured log line per transfer so the `forge-ci.com` Run Explorer ([forge-ci/forge-ci.com#65](https://github.com/forge-ci/forge-ci.com/pull/65)) attaches transfer chips automatically:

```text
[forge-artifact] action=handoff mode=daemon key=soldr/46910562704/1/linux-musl.tar handoff_ms=11200 bytes=321912832 sha256_ok=true
[forge-artifact] action=fetch mode=stream-spool key=soldr/46910562704/1/linux-musl.tar fetch_ms=15400 bytes=321912832 sha256_ok=true
```

## Policy boundaries

- **Artifacts, never Actions Caches (`CACHE-007`):** Inter-job build bundles, linked test binaries, and nextest archives remain per-run artifacts. Never place them in `[cache.family]` or `actions/cache`.
- **Fail-open is mandatory (`CACHE-041`):** Every workflow wired to `artifacts.forge-ci.com` must retain a tested fallback to `actions/upload-artifact@v4` / `actions/download-artifact@v4` (`retention-days: 1` and at most `3`) so fork PRs, external runners, and relay outages still complete green.
- **Not a release store (`REL-007`):** `artifacts.forge-ci.com` is an ephemeral inter-job handoff layer with short TTLs, aggressive spool/budget eviction, and a 3-day R2 backstop. Release workflows still recompute validation from scratch inside the release run (`REL-007`) and publish final binaries, wheels, checksums, and debug-symbol sidecars (`REL-009`) to durable release storage.
