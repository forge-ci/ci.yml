# pool-select

Sends a job to the shared Dell runner pool or to GitHub-hosted runners. A repository
can use the pool after it is onboarded in an organization the pool serves
(obs-rust, FastLED, forge-ci, talos-hq). It generalizes obs-rust/obs-studio's `ci/select_mq_runner.py`.

A selector job runs the action and publishes `runs-on`, a JSON value. The
real job reads it with `runs-on: ${{ fromJSON(needs.pool.outputs.runs-on) }}`.
The selector itself runs on `forge-quick`, the self-hosted class for short
administrative jobs, so the routing decision does not wait in the
organization's hosted-runner queue; unset `FORGE_QUICK_LABELS` and it runs
hosted again.

## Signal routing

Omit `source` for Dell-first routing in FastLED, forge-ci, obs-rust and
talos-hq. Use labels that identify one Signal lane and grant the selector
job `id-token: write`.

**One reservation is one runner for one job.** A step reserves only when
`lease-job` names the one job that will run on its output (same for
`source: lease`); give each such job its own step and name. Without `lease-job`
nothing is reserved: the step selects the pool's own `labels` when Signal
reports room (else `fallback`), so any number of jobs, or a matrix, can use the
output and none waits for a runner that will not come. `GEN-040` reports a
named reservation that feeds several jobs or a matrix (forge-ci/ci.yml#705).
Pass the repository's configured `vars.FORGE_POOL_LABELS` as
`onboarded-labels`. The requested label set must match it. Keep `ci-full` and
hosted macOS on hosted runners. If a selector supplies their outputs, pass the actual downstream ID (`ci-full`) or the hosted
macOS label as `fallback`. Fork PRs and `pull_request_target` stay hosted
without calling Signal.

The action sends the repository, ref, event, labels and job key to Signal's
`POST /v2/route`. Signal checks admission and returns the runner labels and
reason code, which appears in the job summary along with a link to Signal's
decision history (operator access).

Each network call has a timeout of at most three seconds. If Signal reports
`runner_starting` with a pending reservation, the selector retries for up to
75 seconds, shared by every pool-select step of the job, so a two-minute job
limit is enough (forge-ci/ci.yml#707). A cancelled step releases its pending
reservation. If the runner is still starting, the selector
releases the lease and reports `runner_start_timeout`. Missing credentials,
request errors and invalid responses also select the configured hosted fallback.
The selector requires a positive reservation TTL that outlasts the grant request.

An explicit `source` wins. Use `route` to opt in elsewhere or `auto` to retain
the previous capacity-probe behavior. Drop `min-idle`, `mode`, `count-room`
and `lease-class` when switching to routing. The expiring bypass still applies.
Bump the action SHA in each consumer before adopting the default. For
`forge-quick` selectors, coordinate the pin with the runner image and both
copies of the action allowlist.

## Darling and KVM capability lanes (`forge-darling`, `forge-kvm`)

Tier 1 (`forge-darling` / `forge-macos-darling`: fast pure `x86_64-apple-darwin`
unit tests under Darling with no Docker/VM overhead) and Tier 2 (`forge-kvm`:
scoped `/dev/kvm` + disk-backed scratch for Darwin kernel-surface tests such as
`zackees/docker-mac-x64`) are **trusted-ref-only** capability lanes on the
Intel Xeon Dell fleet (`TEST-006`):

- Only trusted ref events (`push`, `merge_group`, `workflow_dispatch`,
  `schedule`) may route to `forge-darling` or `forge-kvm`. All `pull_request`
  events (both fork and same-repository), `pull_request_target`, and untrusted
  events skip Signal and fail open directly to hosted `ubuntu-24.04` (even if
  `trusted-only: false` is set).
- When Signal has no free capacity, rejects the class, or is unreachable, the
  selector fails open to hosted `ubuntu-24.04` (normalizing default
  `ubuntu-latest` or any `self-hosted` fallback to `ubuntu-24.04`).
- Pass `labels: '["forge-darling"]'` (or `'["forge-kvm"]'`) alongside matching
  `onboarded-labels` (for example a repo variable kill switch) and
  `fallback: ubuntu-24.04`.

## Merge-queue priority

Onboarded forge-ci repositories can use `source: merge-queue` for jobs
that would otherwise use the shared Dell labels. Pass the configured
`vars.FORGE_POOL_LABELS` as both `labels` and `onboarded-labels`. Pass the
existing routing result as `fallback`.
A merge group, a push to `main`, or a same-repository pull request with
auto-merge enabled requests `["self-hosted","forge-pool-mq"]` when a fresh
Signal dispatcher report advertises the lane. The dispatcher can start the
priority runner even when regular capacity is full. Only the dispatcher report
decides this: each host report must be at most 180 s old, while an aged runner
list does not disqualify the lane (the legacy probes still require a fresh
one). An organization entry in error still selects the fallback. Other events use the
supplied fallback, and fork PRs stay hosted. The selector summary records
the event that qualified for priority or the fallback reason.

## Legacy sources

With `source: lease`, configure the requested labels in `vars.FORGE_POOL_LABELS`.
The selector authenticates to the DigitalOcean broker
using GitHub OIDC. Set `lease-class` for the build and grant the selector job
`id-token: write`. The broker reserves capacity, then delegates the runner
start to an eligible host. The selector returns the unique lease label after
GitHub reports the runner online. It falls back immediately when capacity is
unavailable or the reservation TTL is stale. If the broker is starting a runner, the selector waits up to 75
seconds, then releases the reservation and selects the hosted fallback.

### Legacy capacity decisions

The action picks the pool only when all of these hold. Otherwise it picks
`fallback`.

1. `labels` is a nonempty JSON array. An empty value (or `[]`) means hosted,
   which makes an unset repository variable the per-repo kill switch.
2. With `trusted-only: true` (the default), the event is `push`,
   `merge_group`, `workflow_dispatch`, `schedule`, or a `pull_request` whose
   head repository is the base repository. A fork PR, any
   `pull_request_target`, and any other event run hosted, without an API call.
3. The capacity source shows at least `min-idle` runners that are online,
   not busy, and carry every label in `labels`. Label matching ignores case.
   With `mode: prefer`, one matching online runner is enough even if it is
   busy; the job then queues for it. The source is chosen by `source`:
   - `signal`, the default when `token` is empty: `GET
     https://signal.forge-ci.com/v1/pool?org={github.repository_owner}` (3 s
     timeout), with no token and no Authorization header. The droplet answers
     from the forge-quick-runners App, so no repository or organization holds
     a credential. It lists the org's online runners as label sets with online
     and busy counts, cached for 10 s (schema `forge-ci.pool-status` version 1,
     forge-ci/signal.forge-ci.com `docs/droplet.md`). The action sums every
     label set that carries all of `labels`. It runs hosted when the response
     isn't HTTP 200, has another schema or version, has no `ok` entry for the
     org, or has data older than 30 s (or the server's `max_age_s`). It ignores
     fields it doesn't know.

     With `count-room: true` (the default), the signal source also counts
     the Dell dispatchers' room to start a runner (forge-ci/gh-runner#67).
     For every entry in the org's `dispatcher.hosts` whose lane `labels`
     carry all of `labels` and whose report is at most 180 s old, it adds
     that lane's `spare`: room the dispatcher has (lane max, host cap, no
     refill hold) that queued jobs have not already claimed. A lane at floor
     0 has no idle runner, but with spare room it is still selectable. The
     job queues, signal's demand poller sees it within about 20 s, and the
     host's dispatcher starts a runner for it on its next pass. A missing,
     null or malformed `dispatcher`, a stale report, or a host taken out of
     CI (cap 0, which signal leaves out) adds no room. That is never an
     error, and idle runners still count. `count-room: false` counts idle
     runners only.
   - `github`, the default when `token` is set (the original behaviour):
     `GET /orgs/{github.repository_owner}/actions/runners` with the token (at
     most 5 pages of 100, 3 s timeout each). With `source: github` and no
     token, the action warns and runs hosted.

4. For labels that include `forge-pool`, the requested set matches the existing
   `vars.FORGE_POOL_LABELS` onboarding configuration. A GitHub App token with
   organization **Self-hosted runners: read** must also confirm matching
   capacity in runner groups visible to the repository and unrestricted by
   workflow. Public repositories require a group that allows public access.
   The tokenless status reports organization-wide capacity but cannot confirm
   group access on its own. For tokenless Dell selection or a lane that needs
   a runner to start from zero, use OIDC-backed Signal routing.

Legacy probes do not reserve capacity, so concurrent jobs can select the
same idle runner.

Two inputs are policy and fail the step instead of falling back
(forge-ci/ci.yml#575, ci-lint rule `GEN-034`):

- `min-idle` above `max-min-idle` (default `4`; an input, so fleet policy can
  raise it later). A value that high would send every job to hosted runners.
- A malformed bypass. `bypass-reason` and `bypass-until` (RFC 3339 with an
  offset, such as `2026-12-01T00:00:00Z`) together select `fallback` without
  probing until the expiry. Either one alone, a blank reason or an unparsable
  expiry is an error. After the expiry the bypass is ignored and reported, and
  the normal decision applies. The step summary shows the reason and expiry.

Any failure picks the fallback and adds a `::warning::`: an API error, a
timeout, malformed data, an invalid input, or a selector that could not start
(uv setup failed). A pool outage never blocks CI. The action prints fixed
diagnostics and counts only, never API text, exception messages or the token.
It writes a short step summary of the decision.

Pool runners carry `self-hosted`, `forge-pool` and `<host>`, plus lane labels
(`obs-ubuntu-2604`, `clud-linux-x64`, `ubuntu-2404`, ...). The count covers the
whole organization, so name labels that only runners in a group your
repository can use carry, such as a lane label. Otherwise idle runners in
another group can win the selection and the job then waits for a runner it
cannot get. They run the Ubuntu 26.04 runner image, not `ubuntu-latest`;
onboard one job at a time (see gh-runner `docs/pool.md`).

## Configuration faults, and private repositories

A fault is something only a workflow edit can fix: `onboarded-labels` missing or
unequal to `labels`, `forge-pool` probed with no token (so `source: signal`
without one can never select it), no OIDC identity for Signal routing or a
lease, or a lease with no capacity class. The step writes a
`::warning::pool-select: configuration fault: ...` naming the line to add, and
sets the `fault` and `reason` outputs. Forks are not told to add an identity.

A private repository never runs on a hosted runner (forge-ci/ci.yml#703):

| Would have been hosted because | Private repository |
|---|---|
| capacity, outage, timeout, stale status, a declined reservation | queues on the given self-hosted `labels` |
| configuration fault, fork or untrusted event, bypass | the step fails |
| no self-hosted `labels`, or a lane nothing serves | the step fails |

A refused selection sets `runs-on` to
`["self-hosted","pool-select-refused"]`, a label nothing carries, so a caller's
`outputs.runs-on || 'ubuntu-latest'` cannot put a dependent job on hosted.

A self-hosted `fallback` is used as before. A public repository is unchanged: it
falls back to hosted, quietly when the only reason is capacity. Visibility comes
from the event, else from the API with the job's `github.token`; an unanswered
question counts as private.

## Inputs and outputs

| Input | Default | Meaning |
| --- | --- | --- |
| `labels` | `""` | JSON array of pool labels, e.g. `["self-hosted","forge-pool"]`. Empty means hosted. |
| `fallback` | `ubuntu-latest` | Hosted `runs-on`: a label, or a JSON array of labels. |
| `token` | `""` | Token that can list the owner's organization runners. Not needed with the signal source. |
| `source` | `""` | `""`/`auto`: `github` with a token, else `signal`. `signal`: tokenless pool status. `github`: the org runners API with `token`. |
| `status-url` | `https://signal.forge-ci.com/v1/pool` | Pool status for `source: signal`; https only; `?org=<owner>` is appended. |
| `min-idle` | `1` | Matching capacity required: idle runners, plus the dispatchers' spare room (signal source, `count-room`). |
| `count-room` | `true` | Count the Dell dispatchers' spare room (`/v1/pool` `dispatcher`) as capacity, so a floor-0 lane with headroom is selectable. |
| `mode` | `""` | `""`/`idle`: require `min-idle` idle runners. `prefer`: any matching online runner. |
| `trusted-only` | `true` | Only `false` turns the event and fork checks off. |

| Output | Meaning |
| --- | --- |
| `runs-on` | JSON value for `fromJSON()`: the labels array, or the fallback. |
| `pool` | `true` when the pool was selected, otherwise `false`. |

## Token (optional)

No token is needed: with none, the action reads the signal. A repository
that wants to probe GitHub itself can still pass a token and get the
original behaviour. Use the GitHub App `obs-rust-mq-runner-probe`, installed on the organization
with the organization permission **Self-hosted runners: read** and nothing
else. Store its app ID in a variable and its private key in a secret, and mint
a token for the repository owner with `actions/create-github-app-token`. Fork
PRs get no secrets, so the token step fails there. That is harmless, because
fork PRs run hosted anyway.

## Usage

```yaml
jobs:
  pool:
    name: Select runner
    # forge-quick through the kill switch (RUN-004); e.g. FORGE_QUICK_LABELS = ["self-hosted","forge-quick"]
    runs-on: ${{ vars.FORGE_QUICK_LABELS != '' && fromJSON(vars.FORGE_QUICK_LABELS) || 'ubuntu-latest' }}
    timeout-minutes: 5
    permissions:
      id-token: write
    outputs:
      runs-on: ${{ steps.select.outputs.runs-on || '"ubuntu-latest"' }}
    steps:
      - name: Select pool or hosted
        id: select
        continue-on-error: true
        # the sha in ci_lint/data/forge_quick_allowlist.toml (below)
        uses: forge-ci/ci.yml/actions/pool-select@<40-hex sha>
        with:
          labels: ${{ vars.FORGE_POOL_LABELS }}   # labels that resolve to one Signal lane
          onboarded-labels: ${{ vars.FORGE_POOL_LABELS }}
          lease-job: build
          fallback: ubuntu-latest

  build:
    needs: pool
    runs-on: ${{ fromJSON(needs.pool.outputs.runs-on) }}
    steps:
      - run: echo "running on ${{ needs.pool.outputs.runs-on }}"
```

`continue-on-error` and the `|| '"ubuntu-latest"'` default keep the job on
hosted runners even if the action itself cannot run. Keep the two fallbacks
the same. Pin the action by commit SHA.

### Running the selector on forge-quick

The action pins `setup-uv` to uv `0.13.7`, the release the forge-quick image seeds in its
tool cache, so the selector downloads nothing and stays inside the 256 MiB budget. Bump it
together with soldrix `image/quick/Dockerfile`.

`ci_lint` rule `RUN-004` holds any job that can land on `forge-quick` to the
class's limits: `timeout-minutes` of 5 or less; every `uses:` in the shared
allowlist at its pinned sha (`ci_lint/data/forge_quick_allowlist.toml`, the
same list the forge-quick image pre-seeds into its action cache, so the job
downloads no action); no `container:` or `services:`; and `runs-on` through
the `vars.FORGE_QUICK_LABELS` kill switch with a hosted fallback, as above.
The example above passes it with the allowlisted sha, today
`82945f807590d469a2833f2a421a0a7861bc37d1` (#564, which counts the Dell
dispatchers' spare room; `a36bc81a` (#550, the first with the signal source)
and `b53af982` are still allowed). A newer pool-select
sha must be added to the allowlist (and the image rebuilt) before a
forge-quick job can use it. `c7ceb022` predates the signal source and the uv
pin: it needs a token, and on forge-quick its uv step is killed by memguard.
The forge-quick network can reach the droplet's Caddy on 443 and nothing
else on the host, which is enough for the signal source. The forge-quick image
also limits each job at run time (wall clock and memory; forge-ci/soldrix
`image/quick/`). Apart from that, it uses only
`astral-sh/setup-uv` (pinned) and a standard-library Python script run with
`uv run`.

Tests: `ci_lint/tests/test_pool_select.py`, part of `python3 -m ci_lint selftest`.
