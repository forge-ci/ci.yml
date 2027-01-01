"""WF-005 and WF-006: a wait on a network store ends, and says so.

A fallback starts only after the first attempt gives up. Measured 2027-01-01
(soldr run 53125980816): an artifact fetch with an `actions/download-artifact`
fallback waited ten minutes on a half-uploaded key, and its own retries would
have run for up to 30 minutes, with nothing but a running step to see.

The rule is narrow so that it is provable from the YAML. A step is a finding
when all of these hold:

1. it uses the network artifact or cache store (`_STORE_USES`, `_STORE_RUN`);
2. it has somewhere else to go: a later step of the same job runs
   `if: steps.<id>.outputs.<name> != 'true'` (or `== 'false'`, or on its
   `outcome`), or the step sets `continue-on-error`;
3. it has no deadline of at most `MAX_DEADLINE_MINUTES`.

A deadline is a literal step `timeout-minutes` (workflows only: composite
action steps do not support the key), or `timeout <duration>` in front of
every store command in the script. A step whose deadline lives somewhere the
checker cannot read, such as inside the transfer script, carries
`# ci-lint: allow WF-005 <reason>` on one of its lines; `[[exceptions]]` in
ci.toml, with its issue and expiry date, works as for any other rule.

Job `timeout-minutes` is `WF-001`'s, not this rule's. Findings are
`needs_review`.

WF-006: the step that sends a job down the slow path says why, with a
`::warning::`, an `::error::` or a line in `$GITHUB_STEP_SUMMARY`. A fallback
nobody is told about looks like ordinary CI and stays for weeks. It covers a
store step whose output a later step tests as its way around, and only what
the script itself writes: `<name>=false` must be announced in the same shell
branch; `<name>=$var`, or only `<name>=true`, needs an announcement somewhere
in the script. An output written by a program the script calls is not
provable and is left alone. The GATE-008 report already does this for a
rejected lint proof, and `actions/pool-select` for a hosted fallback.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, replace
from pathlib import Path

from ci_lint.finding import Finding, Status
from ci_lint.workflow_scan import ParsedYamlFile, as_dict, as_list, jobs_of
from ci_lint.yaml_io import LoadStatus, YamlValue

WF_005 = "WF-005"
WF_006 = "WF-006"
MAX_DEADLINE_MINUTES = 5

# A workflow command or the step summary.
_ANNOUNCE = re.compile(r"::(?:warning|error)\b|GITHUB_STEP_SUMMARY")
# The lines that open and close one shell (or PowerShell) branch.
_OPENS = re.compile(r"^\s*(?:if|elif|else|case)\b|\bthen\s*$|\{\s*$|^\s*[^()\s]+\)\s*$")
_CLOSES = re.compile(r"^\s*(?:fi|else|elif|esac)\b|^\s*\}|;;\s*$")

# GitHub's artifact store. `actions/cache*` is left out on purpose: `cache-hit != 'true'` is the
# ordinary miss path, not a way around a stalled store, and the action bounds its own download.
_STORE_USES = re.compile(r"^actions/(?:upload-artifact|download-artifact|upload-pages-artifact)@")
_STORE_RUN = re.compile(
    r"forge_artifact_transfer\.py[\"']?\s+(?:fetch|handoff|upload|download)\b"
    r"|\bforge-artifact\s+(?:fetch|upload|download|handoff)\b"
    r"|\bgh\s+(?:run|release)\s+download\b"
    r"|\b(?:curl|wget)\b[^\n;|&]*(?:artifacts\.forge-ci\.com|FORGE_ARTIFACT_CACHE_URL)"
)
# `timeout [options] <n>[smh] <command>`, with nothing that ends the command in between.
_TIMEOUT_WRAP = re.compile(
    r"(?:^|[\s;&|(!])timeout\s+(?:(?:-[ks]\s+\S+|--?[A-Za-z][\w=-]*)\s+)*(\d+(?:\.\d+)?)([smh]?)\s+[^;&|]*$"
)
_CURL_MAX_TIME = re.compile(r"(?:--max-time|\s-m)[=\s]+(\d+)\b")
_UNIT_SECONDS = {"": 1.0, "s": 1.0, "m": 60.0, "h": 3600.0}
_NOT_TOLERATED = re.compile(r"(?i:false)?")
_COMPOSITE = re.compile(r"composite")
_CONTINUATION = re.compile(r"\\\r?\n\s*")
_ALLOW = re.compile(r"#\s*ci-lint:\s*allow\s+(WF-\d{3})[ \t]+\S")
_STEPS_KEY = re.compile(r"^(\s*)(?:-\s+)?steps:\s*(?:#.*)?$")
_ITEM = re.compile(r"^(\s*)-(?:\s|$)")


@dataclass(frozen=True)
class _Step:
    step_id: str | None
    label: str
    uses: str
    script: str  # `run:`, continuation lines joined
    condition: str
    continues: bool
    timeout_minutes: float | None


@dataclass(frozen=True)
class _StepText:
    """Where one step sits in its file, and the rules its comments waive."""

    line: int
    allows: frozenset[str]


@dataclass(frozen=True)
class _StepList:
    """The `steps:` of one job (or of a composite action), with where it is."""

    path: str
    where: str
    composite: bool
    steps: tuple[_Step, ...]
    texts: tuple[_StepText, ...]

    def text(self, index: int) -> _StepText:
        return self.texts[index] if index < len(self.texts) else _StepText(0, frozenset())


@dataclass(frozen=True)
class _Fallback:
    """Why a step has somewhere else to go."""

    output: str | None  # the output a later step tests, when it is an output
    why: str


def _step_texts(source: str) -> list[tuple[_StepText, ...]]:
    """The items of every `steps:` block, in file order.

    Comments directly above an item belong to it. Text is read without a YAML
    parser so that a finding has a line, and an allow comment a step, on every
    backend `yaml_io` supports.
    """

    lines = source.splitlines()
    blocks: list[tuple[_StepText, ...]] = []
    index = 0
    while index < len(lines):
        header = _STEPS_KEY.match(lines[index])
        index += 1
        if header is None:
            continue
        outer = lines[index - 1].index("steps:")
        item_indent: int | None = None
        starts: list[int] = []
        end = index
        while end < len(lines):
            body = lines[end].strip()
            if not body or body.startswith("#"):
                end += 1
                continue
            indent = len(lines[end]) - len(lines[end].lstrip())
            item = _ITEM.match(lines[end])
            if item and item_indent is None and indent >= outer:
                item_indent = indent
            if indent < outer or (indent == outer and item is None) or item_indent is None:
                break
            if item and indent == item_indent:
                starts.append(end)
            end += 1
        blocks.append(_texts_of(lines, index, starts, end))
        index = end
    return blocks


def _texts_of(lines: list[str], first: int, starts: list[int], end: int) -> tuple[_StepText, ...]:
    heads: list[int] = []
    for start in starts:
        head = start
        while head > first and lines[head - 1].strip().startswith("#"):
            head -= 1
        heads.append(head)
    out: list[_StepText] = []
    for position, start in enumerate(starts):
        stop = heads[position + 1] if position + 1 < len(heads) else end
        block = "\n".join(lines[heads[position] : stop])
        out.append(_StepText(start + 1, frozenset(_ALLOW.findall(block))))
    return tuple(out)


def parse_step(value: YamlValue, index: int) -> _Step:
    raw = as_dict(value)
    step_id = str(raw.get("id") or "") or None
    uses = str(raw.get("uses") or "")
    minutes = raw.get("timeout-minutes")
    return _Step(
        step_id=step_id,
        label=str(raw.get("name") or "") or step_id or uses or f"steps[{index}]",
        uses=uses,
        script=_CONTINUATION.sub(" ", str(raw.get("run") or "")),
        condition=str(raw.get("if") or ""),
        continues=not _NOT_TOLERATED.fullmatch(str(raw.get("continue-on-error") or "").strip()),
        timeout_minutes=float(minutes) if isinstance(minutes, int | float) and not isinstance(minutes, bool) else None,
    )


def parse_step_lists(parsed: ParsedYamlFile, composite: bool) -> list[_StepList]:
    """The step lists of one file, before their lines are known."""

    doc = as_dict(parsed.document)
    if composite:
        runs = as_dict(doc.get("runs"))
        groups = [("runs", runs)] if _COMPOSITE.fullmatch(str(runs.get("using"))) else []
    else:
        groups = [(f"jobs.{job_id}", job) for job_id, job in jobs_of(doc).items()]
    return [
        _StepList(parsed.path, where, composite, steps, ())
        for where, group in groups
        if (steps := tuple(parse_step(step, i) for i, step in enumerate(as_list(group.get("steps")))))
    ]


def _step_lists(repo_root: Path, files: list[ParsedYamlFile], *, composite: bool) -> list[_StepList]:
    out: list[_StepList] = []
    for parsed in files:
        if parsed.status != LoadStatus.OK:
            continue
        try:
            texts = _step_texts((repo_root / parsed.path).read_text(encoding="utf-8", errors="replace"))
        except OSError:
            texts = []
        # A block that yields a different number of steps was not read right: give no line.
        for position, group in enumerate(parse_step_lists(parsed, composite)):
            if position < len(texts) and len(texts[position]) == len(group.steps):
                group = replace(group, texts=texts[position])
            out.append(group)
    return out


def _command_lines(script: str) -> list[str]:
    return [line for line in script.splitlines() if not line.lstrip().startswith("#")]


def _uses_store(step: _Step) -> bool:
    if _STORE_USES.match(step.uses):
        return True
    return any(_STORE_RUN.search(line) for line in _command_lines(step.script))


def _fallback_of(steps: tuple[_Step, ...], index: int) -> _Fallback | None:
    step = steps[index]
    if step.step_id is not None:
        ident = re.escape(step.step_id)
        tested = re.compile(
            rf"steps\.{ident}\.outputs\.([\w-]+)\s*(?:!=\s*'true'|==\s*'false')"
            rf"|steps\.{ident}\.(?:outcome|conclusion)\s*(?:!=\s*'success'|==\s*'failure')"
        )
        for later in steps[index + 1 :]:
            match = tested.search(later.condition)
            if match:
                return _Fallback(match.group(1), f"'{later.label}' runs only if it did not succeed")
    if step.continues:
        return _Fallback(None, "it sets continue-on-error")
    return None


def _has_deadline(step: _Step, *, composite: bool) -> bool:
    minutes = step.timeout_minutes
    if not composite and minutes is not None and 0 < minutes <= MAX_DEADLINE_MINUTES:
        return True
    commands = [line for line in _command_lines(step.script) if _STORE_RUN.search(line)]
    return bool(commands) and all(_command_is_bounded(line) for line in commands)


def _command_is_bounded(line: str) -> bool:
    limit = MAX_DEADLINE_MINUTES * 60
    for match in _STORE_RUN.finditer(line):
        wrap = _TIMEOUT_WRAP.search(line[: match.start()])
        if wrap and float(wrap.group(1)) * _UNIT_SECONDS[wrap.group(2)] <= limit:
            continue
        curl = _CURL_MAX_TIME.search(line[match.start() :]) if match.group(0).startswith(("curl", "wget")) else None
        if curl and int(curl.group(1)) <= limit:
            continue
        return False
    return True


def check_wf_005(repo_root: Path, workflows: list[ParsedYamlFile], actions: list[ParsedYamlFile]) -> list[Finding]:
    findings: list[Finding] = []
    lists = _step_lists(repo_root, workflows, composite=False) + _step_lists(repo_root, actions, composite=True)
    for group in lists:
        for index, step in enumerate(group.steps):
            text = group.text(index)
            if WF_005 in text.allows or not _uses_store(step):
                continue
            fallback = _fallback_of(group.steps, index)
            if fallback is None or _has_deadline(step, composite=group.composite):
                continue
            bound = f"`timeout {MAX_DEADLINE_MINUTES * 60}` (or less) in front of each store command"
            if not group.composite:
                bound += f", or `timeout-minutes: {MAX_DEADLINE_MINUTES}` (or less) on the step"
            findings.append(
                Finding(
                    rule=WF_005,
                    path=group.path,
                    line=text.line or None,
                    status=Status.NEEDS_REVIEW,
                    message=(
                        f"{group.where} step '{step.label}' waits on a network store with no "
                        f"deadline of {MAX_DEADLINE_MINUTES} minutes or less; {fallback.why}, so a stalled "
                        "transfer holds the fallback back"
                    ),
                    fix=(
                        f"put {bound}. Prefer the command form: it lets the script choose the fallback, while "
                        "`timeout-minutes` fails the step, and a fallback without `!cancelled()` or `failure()` "
                        "is then skipped. macOS may have no `timeout` command: for a step that also runs there, "
                        "bound the transfer inside the script. A deadline the checker cannot read takes "
                        f"`# ci-lint: allow {WF_005} <reason>` on the step"
                    ),
                )
            )
    return findings


def _branch_of(lines: list[str], at: int) -> str:
    """The shell branch around line `at`: from its opener to its closer."""

    start = at
    while start > 0 and not _OPENS.search(lines[start]):
        start -= 1
    end = at
    while end + 1 < len(lines) and not _CLOSES.search(lines[end]) and not _CLOSES.search(lines[end + 1]):
        end += 1
    return "\n".join(lines[start : end + 1])


def _silent_write(script: str, output: str) -> bool:
    """Whether the script can send the job to the slow path without saying so."""

    lines = _command_lines(script)
    name = re.escape(output)
    written = [i for i, line in enumerate(lines) if "GITHUB_OUTPUT" in line and re.search(rf"\b{name}=", line)]
    if not written:
        return False  # written elsewhere, by a program the script calls
    failing = [i for i in written if re.search(rf"\b{name}=false\b", lines[i])]
    if failing:
        return not all(_ANNOUNCE.search(_branch_of(lines, i)) for i in failing)
    # `name=$var`, or only `name=true` with the failure left unset.
    return not any(map(_ANNOUNCE.search, lines))


def check_wf_006(repo_root: Path, workflows: list[ParsedYamlFile], actions: list[ParsedYamlFile]) -> list[Finding]:
    findings: list[Finding] = []
    lists = _step_lists(repo_root, workflows, composite=False) + _step_lists(repo_root, actions, composite=True)
    for group in lists:
        for index, step in enumerate(group.steps):
            text = group.text(index)
            if WF_006 in text.allows or not _uses_store(step):
                continue
            fallback = _fallback_of(group.steps, index)
            if fallback is None or fallback.output is None or not _silent_write(step.script, fallback.output):
                continue
            findings.append(
                Finding(
                    rule=WF_006,
                    path=group.path,
                    line=text.line or None,
                    status=Status.NEEDS_REVIEW,
                    message=(
                        f"{group.where} step '{step.label}' can send the job to its slower path without a word: "
                        f"{fallback.why}, and the script writes '{fallback.output}' without announcing the reason"
                    ),
                    fix=(
                        'in the branch that fails, `echo "::warning::<what failed and why>; falling back to '
                        '<what>"` (or append that line to `$GITHUB_STEP_SUMMARY`). A fallback that is reported '
                        f"elsewhere takes `# ci-lint: allow {WF_006} <reason>` on the step"
                    ),
                )
            )
    return findings
