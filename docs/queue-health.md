# `ci-lint queue-health`: CI run health against a rolling baseline

Candidate rule `GEN-038` ([#668](https://github.com/forge-ci/ci.yml/issues/668)). Nothing enforces it: no repository turns red for not calling it.

```sh
ci-lint queue-health --repo OWNER/REPO --event merge_group \
  --window 24h --baseline 14d --regress-pct 25 --wait-p90-max 60s \
  [--open-issue --issue-label ci-health] [--strict] [--json]
```

The output is a Markdown report, or JSON with `--json`. The exit status is 0, or 2 for bad arguments or a bad `[health]` table. With `--strict` it is 1 when the verdict is `regressed` or `incomplete`, or an issue write failed. Call it from a step in a scheduled workflow the repository already has; it needs `actions: read` and `GH_TOKEN`, plus `issues: write` for `--open-issue`.

## What it measures

- **Run wall time**, median and p90: `created_at` to `updated_at` of completed `success`, `failure` and `timed_out` runs. Cancelled and skipped runs are left out, and so are reruns (`run_attempt` above 1), because a rerun keeps the first attempt's `created_at`.
- **Runner wait**, p90 and share over the limit: a job's `started_at - created_at`. Skipped and cancelled jobs and jobs without `started_at` are left out and counted. GitHub creates the record of a `needs:`-gated job when its dependencies resolve, so dependency time is not counted as runner wait. Such jobs are kept, since they also queue for runners; the run's creation time is never used for a job.
- **Slowest jobs**: median duration of successful jobs by name, against the baseline.
- **Cancelled share** (`--event push` only, default branch): completed runs that ended `cancelled`.

The baseline is the same time-of-day window on each of the previous days in `--baseline` (whole-day steps for windows longer than a day). Slices overlapping a window recorded as flagged in the tracking issue are left out, as is the preceding window when it breaches.

## Verdicts

| Verdict | Meaning |
| --- | --- |
| `regressed` | Wall median or p90 more than `regress-pct` over baseline, wait p90 over `wait-p90-max`, a job over its budget, or the push cancelled share over its limit. |
| `healthy` | No breach, complete data, at least `min-runs` measured runs in both the window and the baseline, and at least one wait sample. |
| `insufficient-data` | Too few runs, including an empty window. No issue action. |
| `incomplete` | A read failed, was rate limited, or a listing hit GitHub's 1000-run cap. Never reported as healthy, and never changes the issue. |

## Cost

Run listings are bounded by `created=` (one or more pages per slice). Jobs are read for at most `--max-runs` runs (default 200): half for the window, a quarter for the preceding window, the rest spread over the baseline, each sampled evenly by run id. The report states how many were read. Finished runs' jobs are cached in `~/.cache/ci-lint/queue-health` (`--cache-dir`, `--no-cache`). Reads use `gh api` when `gh` is installed (on a fleet machine that is the ghd gateway, `GHAPI-001`), otherwise `GITHUB_TOKEN`/`GH_TOKEN`. Reading stops when less than 10% of the rate limit remains.

## The tracking issue

Off unless `--open-issue`. There is one issue per repository and event, titled `ci-health: <repo> <event> regressed`, identified by the exact first body line `<!-- ci-lint-queue-health: repo=<owner/name> event=<event> -->` plus the label. No other issue is edited, commented on or closed. It is created only for a confirmed regression (two windows in a row, or a breach more than twice over the threshold), updated and commented on while the regression lasts, and closed after 3 healthy windows. A repeated call over nearly the same window does not count twice.

## `ci.toml`

All keys are optional; command-line flags override them. The file is read from `--config-root` (default: the current directory). A repository whose pinned `linter` predates this command rejects `[health]` as unknown, so move the pin first.

```toml
[health]
window = "24h"
baseline = "14d"
regress-pct = 25
wait-p90-max = "60s"
min-runs = 8
slowest-jobs = 5
push-cancelled-max-pct = 30   # unset: the share is reported, never a breach

[health.job-budgets]          # median duration per job name
"Lint" = "15m"
```
