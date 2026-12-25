"""GEN-034 (static, forge-ci/ci.yml#575): a pool-select step with an unbounded
`min-idle` or a bypass with no expiry.

`actions/pool-select` fails a step whose `min-idle` is above `max-min-idle`
(default 4) or whose `bypass-reason`/`bypass-until` pair is incomplete or
malformed. This rule reports the same mistakes statically, in the workflow
that passes them, before a run fails on them:

- a literal `min-idle` above the bound (the step's literal `max-min-idle`,
  else `DEFAULT_MAX_MIN_IDLE`): it would route every job to hosted runners;
- a `bypass-reason` without `bypass-until`, or `bypass-until` without
  `bypass-reason`: a bypass needs both an owner-readable reason and an expiry;
- a literal `bypass-until` that is not an RFC 3339 timestamp with an offset.

Expressions (`${{ ... }}`) are not evaluated and never reported. Line scan,
no YAML tooling. A same-line `# ci-lint: allow GEN-034 <reason>` excuses a line.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from ci_lint.finding import Finding, Status
from ci_lint.rules.test_invocations import allowed
from ci_lint.workflow_scan import discover_composite_actions, discover_workflow_files

RULE = "GEN-034"
DEFAULT_MAX_MIN_IDLE = 4  # actions/pool-select DEFAULT_MAX_MIN_IDLE
POLICY = "docs/policy-general.md#pool-select-bounds-min-idle-and-bypasses-expire-gen-034"

_USES = re.compile(r"""^(?P<lead>\s*(?:-\s+)?)uses:\s*["']?[^\s"'#]*actions/pool-select(?:@|["'\s#]|$)""")
_KEY = re.compile(r"^(?P<indent>\s*)(?P<key>min-idle|max-min-idle|bypass-reason|bypass-until)\s*:\s*(?P<value>.*)$")
_RFC3339 = re.compile(r"^\d{4}-\d\d-\d\d[Tt]\d\d:\d\d(:\d\d(\.\d+)?)?([Zz]|[+-]\d\d:\d\d)$")


@dataclass(frozen=True)
class Entry:
    line: int
    raw: str
    value: str  # unquoted literal; "" when empty


def _literal(value: str) -> str:
    text = re.sub(r"(^|\s)#.*$", "", value).strip()
    if len(text) >= 2 and text[0] == text[-1] and text[0] in "\"'":
        text = text[1:-1]
    return text.strip()


def _indent(line: str) -> int:
    return len(line) - len(line.lstrip())


def _step_lines(lines: list[str], at: int, key_indent: int) -> range:
    start = at
    while start > 0:
        previous = lines[start - 1]
        if previous.strip() and _indent(previous) < key_indent:
            if previous.lstrip().startswith("- ") and _indent(previous) == key_indent - 2:
                start -= 1
            break
        start -= 1
    end = at + 1
    while end < len(lines) and (not lines[end].strip() or _indent(lines[end]) >= key_indent):
        end += 1
    return range(start, end)


def scan_text(text: str, rel_path: str) -> list[Finding]:
    lines = text.splitlines()
    findings: list[Finding] = []
    for at, raw in enumerate(lines):
        match = _USES.match(raw)
        if match is None or raw.lstrip().startswith("#"):
            continue
        key_indent = len(match.group("lead"))
        entries: dict[str, Entry] = {}
        for index in _step_lines(lines, at, key_indent):
            key = _KEY.match(lines[index])
            if key is not None and not lines[index].lstrip().startswith("#"):
                entries[key.group("key")] = Entry(index + 1, lines[index], _literal(key.group("value")))
        findings.extend(_check_step(entries, rel_path, at + 1))
    return findings


def _violation(rel_path: str, line: int, message: str, fix: str) -> Finding:
    return Finding(
        rule=RULE,
        path=rel_path,
        line=line,
        status=Status.VIOLATION,
        message=message,
        fix=f"{fix} ({POLICY}; a deliberate exception takes a same-line `# ci-lint: allow {RULE} <reason>`)",
    )


def _is_expression(value: str) -> bool:
    return "${{" in value


def _check_step(entries: dict[str, Entry], rel_path: str, uses_line: int) -> list[Finding]:
    found: list[Finding] = []
    bound = DEFAULT_MAX_MIN_IDLE
    maximum = entries.get("max-min-idle")
    if maximum is not None and maximum.value.isdecimal():
        bound = int(maximum.value)
    elif maximum is not None and not _is_expression(maximum.value):
        bound = -1
    minimum = entries.get("min-idle")
    if (
        minimum is not None
        and minimum.value.isdecimal()
        and bound >= 1
        and int(minimum.value) > bound
        and not allowed(minimum.raw, RULE)
    ):
        found.append(
            _violation(
                rel_path,
                minimum.line,
                f"pool-select `min-idle: {minimum.value}` is above the bound {bound}: the step fails (a value that high "
                "would route every job to hosted runners)",
                f"lower `min-idle` to at most {bound}, or use `bypass-reason` and `bypass-until` for a deliberate bypass",
            )
        )
    reason, until = entries.get("bypass-reason"), entries.get("bypass-until")
    if (reason is None) != (until is None) or (reason and until and bool(reason.value) != bool(until.value)):
        anchor = reason or until
        assert anchor is not None
        if not allowed(anchor.raw, RULE):
            missing = "bypass-until (an expiry)" if until is None or not until.value else "bypass-reason"
            found.append(
                _violation(
                    rel_path,
                    anchor.line,
                    f"pool-select bypass has no {missing}: a bypass needs both a reason and an expiry, and the step fails",
                    "set `bypass-reason` and `bypass-until` (RFC 3339, e.g. 2026-12-01T00:00:00Z) together, or remove both",
                )
            )
    if (
        until is not None
        and until.value
        and not _is_expression(until.value)
        and not _RFC3339.match(until.value)
        and not allowed(until.raw, RULE)
    ):
        found.append(
            _violation(
                rel_path,
                until.line,
                f"pool-select `bypass-until: {until.value}` is not an RFC 3339 timestamp with an offset: the step fails",
                "use e.g. `2026-12-01T00:00:00Z`",
            )
        )
    return found


def check_gen_034(repo_root: Path) -> list[Finding]:
    findings: list[Finding] = []
    for path in [*discover_workflow_files(repo_root), *discover_composite_actions(repo_root)]:
        try:
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        findings.extend(scan_text(text, path.relative_to(repo_root).as_posix()))
    return findings
