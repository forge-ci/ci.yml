"""GEN-040 (static, forge-ci/ci.yml#703): a pool-select step that can never
select the pool it asks for.

`actions/pool-select` answers these with a hosted runner and a warning (in a
private repository it fails the job). This rule reports them in the pull
request that writes or re-pins the step:

- `onboarded-labels` missing, or literally unequal to `labels`, where the
  selection requires it: Signal routing (an empty `source` in a house
  organization), `route`, `lease`, `merge-queue`, `forge-pool` or a privileged
  lane;
- `forge-pool` probed with no `token:` (`source: signal`, `auto` or `github`):
  runner-group eligibility cannot be checked, so the pool is never selected;
- Signal routing or a lease in a job whose `permissions` withhold
  `id-token: write`, and a lease with no `lease-class`.

Expressions (`${{ ... }}`) are not evaluated: nothing that depends on one is
reported. A reusable workflow or composite action inherits permissions from its
caller, so it is only reported when it declares them itself. A same-line
`# ci-lint: allow GEN-040 <reason>` on the `uses:` line excuses a step.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path

from ci_lint.finding import Finding, Status
from ci_lint.proc import run_captured
from ci_lint.rules.test_invocations import allowed
from ci_lint.rules.workflows import _POOL_SELECT_ACTION_RE
from ci_lint.workflow_scan import (
    ParsedYamlFile,
    as_dict,
    get_on_section,
    jobs_of,
    load_composite_actions,
    load_workflows,
    steps_of,
)
from ci_lint.yaml_io import LoadStatus, YamlValue

RULE = "GEN-040"
POLICY = "docs/policy-general.md#a-pool-select-step-must-be-able-to-select-the-pool-gen-040"
# actions/pool-select HOUSE_OWNERS and the labels that need an explicit opt-in.
HOUSE_OWNERS = frozenset({"fastled", "forge-ci", "obs-rust", "talos-hq"})
GATED_LABELS = frozenset({"forge-pool", "forge-darling", "forge-macos-darling", "forge-kvm"})
_ORIGIN_OWNER = re.compile(r"github\.com[:/]+([^/]+)/")


@dataclass(frozen=True)
class Step:
    inputs: dict[str, YamlValue]
    permissions: YamlValue  # the job's, else the workflow's; None when neither declares any
    inherits: bool  # permissions may come from a caller
    house: bool

    def text(self, name: str) -> str:
        value = self.inputs.get(name)
        return "" if value is None else str(value).strip()


@dataclass(frozen=True)
class UsesLine:
    number: int
    raw: str


def origin_is_house(repo_root: Path) -> bool:
    """Whether an empty `source` means Signal routing here; unknown means no."""
    url = run_captured(["git", "-C", str(repo_root), "remote", "get-url", "origin"]).stdout
    match = _ORIGIN_OWNER.search(url)
    return match is not None and match.group(1).casefold() in HOUSE_OWNERS


def _labels(raw: str) -> frozenset[str] | None:
    """The literal label set; None for an expression or anything unreadable."""
    if "${{" in raw:
        return None
    try:
        value: YamlValue = json.loads(raw)
    except ValueError:
        return None
    if not isinstance(value, list):
        return None
    return frozenset(str(item).strip().casefold() for item in value)


def _identity_withheld(step: Step) -> bool:
    if step.permissions is None:
        return not step.inherits
    if isinstance(step.permissions, str):
        return step.permissions != "write-all"
    return as_dict(step.permissions).get("id-token") != "write"


def _problems(step: Step) -> list[str]:
    raw, source = step.text("labels"), step.text("source").casefold()
    if not raw or "${{" in source:
        return []
    labels = _labels(raw)
    pool = "forge-pool" in (labels if labels is not None else raw.casefold())
    route = source == "route" or (not source and step.house)
    found: list[str] = []
    gated = route or source in {"lease", "merge-queue"} or pool or bool(labels and labels & GATED_LABELS)
    onboarded = step.text("onboarded-labels")
    if gated and not onboarded:
        found.append(f"has no `onboarded-labels`: add `onboarded-labels: {raw!r}`")
    elif gated and labels is not None and "${{" not in onboarded and _labels(onboarded) != labels:
        found.append(f"has `onboarded-labels` unequal to `labels`: set `onboarded-labels: {raw!r}`")
    if source == "lease" and not step.text("lease-class"):
        found.append("reserves a lease with no `lease-class`")
    if (route or source == "lease") and _identity_withheld(step):
        found.append("has no OIDC identity: grant the job `permissions: id-token: write`")
    elif not route and source in {"", "auto", "signal", "github"} and pool and not step.text("token"):
        found.append(
            "probes `forge-pool` with no `token:`, so eligibility cannot be checked and the pool is never "
            "selected: remove `source:` and grant `permissions: id-token: write`, or pass `token:`"
        )
    return found


def _uses_lines(text: str) -> list[UsesLine]:
    return [
        UsesLine(number, raw)
        for number, raw in enumerate(text.splitlines(), 1)
        if not raw.lstrip().startswith("#") and "uses:" in raw and _POOL_SELECT_ACTION_RE.search(raw)
    ]


def _file_steps(wf: ParsedYamlFile, house: bool) -> list[Step]:
    doc = as_dict(wf.document)
    on = get_on_section(doc)
    reusable = on == "workflow_call" or (isinstance(on, dict | list) and "workflow_call" in on)
    jobs = list(jobs_of(doc).values()) or [as_dict(doc.get("runs"))]
    steps: list[Step] = []
    for job in jobs:
        declared = job.get("permissions", doc.get("permissions"))
        for step in steps_of(job):
            uses = step.get("uses")
            if isinstance(uses, str) and _POOL_SELECT_ACTION_RE.search(uses):
                composite = "runs" in doc
                steps.append(Step(as_dict(step.get("with")), declared, reusable or composite, house))
    return steps


def check_gen_040(repo_root: Path) -> list[Finding]:
    findings: list[Finding] = []
    house: bool | None = None
    for wf in (*load_workflows(repo_root), *load_composite_actions(repo_root)):
        if wf.status != LoadStatus.OK:
            continue
        try:
            lines = _uses_lines((repo_root / wf.path).read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError):
            continue
        if not lines:
            continue
        if house is None:
            house = origin_is_house(repo_root)
        for uses, step in zip(lines, _file_steps(wf, house)):
            if allowed(uses.raw, RULE):
                continue
            findings.extend(
                Finding(
                    rule=RULE,
                    path=wf.path,
                    line=uses.number,
                    status=Status.VIOLATION,
                    message=f"pool-select step {problem}",
                    fix=f"fix the step ({POLICY}; an exception takes `# ci-lint: allow {RULE} <reason>` on `uses:`)",
                )
                for problem in _problems(step)
            )
    return findings
