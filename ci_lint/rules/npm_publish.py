"""REL-013: npm publishes from a GitHub-hosted side job with OIDC.

forge-ci/ci.yml#665/#666, from the soldr v0.9.68 release. Two npm rules
make an npm publish impossible on a forge-ci (self-hosted) runner:

- npm derives the trusted-publishing id-token audience (`npm:<registry
  host>`) and the exchange URL from its `registry` setting, so a proxied
  `npm_config_registry` fails with ENEEDAUTH;
- npm rejects provenance from self-hosted runners (`E422 ... Only
  "github-hosted" runners are supported when publishing with provenance`,
  forge-ci/soldr run 50151104205), and trusted publishing always attaches
  provenance.

Separately, `actions/setup-node` with `registry-url` and no token writes a
placeholder `NODE_AUTH_TOKEN` that npm sends instead of using OIDC (E404).

A job is a *publishing job* when a step `run:` contains `npm publish`,
`pnpm publish` or `yarn npm publish` (a `--dry-run` publish is not), or a
step `uses:` `JS-DevTools/npm-publish` or `forge-ci/ci.yml/actions/npm-publish`
at any ref. Clauses, each reported under the REL-013 rule ID:

- REL-013a (violation): `runs-on` is a literal GitHub-hosted label
  (`ubuntu-*`, `windows-*`, `macos-*`). Expressions, lists, `self-hosted`,
  `forge-pool`, `FORGE_*_LABELS` and pool-select outputs are flagged. A
  same-line `# ci-lint: allow REL-013 <reason>` on the job header or the
  `runs-on:` line excuses this clause.
- REL-013b (violation): the job, or its workflow when the job declares no
  `permissions:`, grants `id-token: write`.
- REL-013c (violation): no `actions/setup-node` step with `registry-url`.
- REL-013d (report-only, `needs_review`): `secrets.NPM_TOKEN` or
  `NODE_AUTH_TOKEN` in the job. A long-lived token should be replaced by
  trusted publishing; bootstrapping a package's first publish is the only
  legitimate use.

REL-013 is the documented exception to the forge-first routing rules
(RUN-007, forge-ci/ci.yml#626): only the publish step moves to a hosted
runner, and it `needs:` the forge build.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from pathlib import Path

from ci_lint.finding import Finding, Status
from ci_lint.rules.forge_quick import _job_lines
from ci_lint.rules.test_invocations import allowed
from ci_lint.workflow_scan import as_dict, jobs_of, load_workflows, steps_of
from ci_lint.yaml_io import LoadStatus, YamlValue

RULE = "REL-013"
POLICY = "docs/policy-general.md#npm-publishes-from-a-github-hosted-side-job-rel-013"
SHARED_ACTION = "forge-ci/ci.yml/actions/npm-publish"

_PUBLISH_RE = re.compile(r"\b(?:npm|pnpm)\s+publish\b|\byarn\s+npm\s+publish\b")
_DRY_RUN_RE = re.compile(r"--dry-run\b")
_PUBLISH_ACTIONS = ("js-devtools/npm-publish", SHARED_ACTION.lower())
_HOSTED_LABEL_RE = re.compile(r"^(?:ubuntu|windows|macos)-[A-Za-z0-9.-]+$")
_SHELL_COMMENT_RE = re.compile(r"(^|\s)#.*$")
_TOKEN_RE = re.compile(r"secrets\.NPM_TOKEN\b|\bNODE_AUTH_TOKEN\b")


def _publish_in_run(run: str) -> bool:
    for raw in run.splitlines():
        line = _SHELL_COMMENT_RE.sub("", raw)
        if _PUBLISH_RE.search(line) and not _DRY_RUN_RE.search(line):
            return True
    return False


def _uses_name(step: dict[str, YamlValue]) -> str:
    uses = step.get("uses")
    return uses.strip().partition("@")[0].lower() if isinstance(uses, str) else ""


def is_publishing_job(job: dict[str, YamlValue]) -> bool:
    for step in steps_of(job):
        if _uses_name(step) in _PUBLISH_ACTIONS:
            return True
        run = step.get("run")
        if isinstance(run, str) and _publish_in_run(run):
            return True
    return False


def is_hosted_label(runs_on: YamlValue) -> bool:
    return isinstance(runs_on, str) and "${{" not in runs_on and _HOSTED_LABEL_RE.match(runs_on.strip()) is not None


def _grants_id_token(permissions: YamlValue) -> bool:
    if isinstance(permissions, str):
        return permissions.strip() == "write-all"
    return as_dict(permissions).get("id-token") == "write"


def has_id_token(doc: dict[str, YamlValue], job: dict[str, YamlValue]) -> bool:
    """A job-level `permissions:` replaces the workflow's, so it decides alone."""

    if "permissions" in job:
        return _grants_id_token(job.get("permissions"))
    return _grants_id_token(doc.get("permissions"))


def _registry_url_steps(job: dict[str, YamlValue]) -> bool:
    for step in steps_of(job):
        if _uses_name(step) == "actions/setup-node" and as_dict(step.get("with")).get("registry-url") not in (None, ""):
            return True
    return False


def _strings(node: YamlValue) -> Iterator[str]:
    if isinstance(node, str):
        yield node
    elif isinstance(node, dict):
        for key, value in node.items():
            yield str(key)
            yield from _strings(value)
    elif isinstance(node, list):
        for item in node:
            yield from _strings(item)


def _uses_token(job: dict[str, YamlValue]) -> bool:
    return any(_TOKEN_RE.search(text) for text in _strings(job))


def _job_findings(
    path: str, text: str, doc: dict[str, YamlValue], job_id: str, job: dict[str, YamlValue]
) -> list[Finding]:
    loc = _job_lines(text, job_id)
    header = loc.header_line
    findings: list[Finding] = []
    runs_on = job.get("runs-on")
    if not is_hosted_label(runs_on) and not (allowed(loc.header_raw, RULE) or allowed(loc.runs_on_raw, RULE)):
        findings.append(
            Finding(
                rule=RULE,
                path=path,
                line=loc.runs_on_line or header,
                message=f"REL-013a: npm publishing job '{job_id}' has `runs-on: {runs_on!r}`, not a literal GitHub-hosted "
                "label; npm rejects provenance from self-hosted runners (E422) and the OIDC audience follows a "
                "proxied registry (ENEEDAUTH)",
                fix=f"keep the build on forge and move only the publish into a side job with `needs:` on the build and a "
                f"literal `runs-on: ubuntu-24.04`, using `{SHARED_ACTION}` (or excuse a deliberate exception with a "
                f"same-line `# ci-lint: allow {RULE} <reason>` on the job header or `runs-on:` line) ({POLICY})",
            )
        )
    if not has_id_token(doc, job):
        findings.append(
            Finding(
                rule=RULE,
                path=path,
                line=header,
                message=f"REL-013b: npm publishing job '{job_id}' is not granted `id-token: write`, so npm trusted "
                "publishing cannot mint its OIDC token",
                fix=f"add `permissions: {{contents: read, id-token: write}}` to job '{job_id}' ({POLICY})",
            )
        )
    if _registry_url_steps(job):
        findings.append(
            Finding(
                rule=RULE,
                path=path,
                line=header,
                message=f"REL-013c: npm publishing job '{job_id}' runs `actions/setup-node` with `registry-url`; with no "
                "token it writes a placeholder NODE_AUTH_TOKEN that npm sends instead of OIDC (E404)",
                fix=f"drop `registry-url` from setup-node and pass `--registry https://registry.npmjs.org/` to npm, or use "
                f"`{SHARED_ACTION}`, which does both ({POLICY})",
            )
        )
    if _uses_token(job):
        findings.append(
            Finding(
                rule=RULE,
                path=path,
                line=header,
                status=Status.NEEDS_REVIEW,
                message=f"REL-013d: npm publishing job '{job_id}' references `secrets.NPM_TOKEN`/`NODE_AUTH_TOKEN`; a "
                "long-lived npm token is only legitimate to bootstrap a package's first publish",
                fix="configure the package's trusted publisher on npmjs.com (repository, workflow filename, environment), "
                f"then delete the token reference and the secret ({POLICY})",
            )
        )
    return findings


def check_rel_013(repo_root: Path) -> list[Finding]:
    findings: list[Finding] = []
    for wf in load_workflows(repo_root):
        if wf.status != LoadStatus.OK:
            continue
        doc = as_dict(wf.document)
        jobs = {job_id: job for job_id, job in jobs_of(doc).items() if is_publishing_job(job)}
        if not jobs:
            continue
        try:
            text = (repo_root / wf.path).read_text(encoding="utf-8")
        except OSError:
            text = ""
        for job_id, job in jobs.items():
            findings.extend(_job_findings(wf.path, text, doc, job_id, job))
    return findings
