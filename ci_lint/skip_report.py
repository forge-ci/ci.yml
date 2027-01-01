"""GATE-008/010: say why an attested pull request still lints.

A rejected proof never fails the run and never skips a job; it lints. Without
a visible reason that looks like ordinary CI, so a head whose tree carries a
proof gets a warning, unless the reason is one the policy intends. This module
only reports: it decides nothing.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import TYPE_CHECKING

from ci_lint.attestations import parse_trailers
from ci_lint.author_access import NOT_CHECKED, LookupProblem, is_pull_request
from ci_lint.proof_v3 import git_output

if TYPE_CHECKING:
    from ci_lint.attestations import JobDecision
    from ci_lint.gate_trust import TrustDecision, TrustInput


class _Reason(Enum):
    """The GATE-008 reason codes this report treats specially."""

    LOCAL_REPLAY = "local-replay"
    AUTHOR = "author-not-trusted"
    LANES = "lanes-missing"
    BASE = "base-unavailable"
    NOT_ATTESTED = "head-not-attested"


# Reasons the policy intends: one plain line, no warning.
EXPECTED_REASONS: frozenset[str] = frozenset({"audit-sample", "full-label", "surface-changed", "fork", "shadow"})
_LOCAL_GATE_TREE = re.compile(r"^Local-Gate: .*?\btree=([0-9a-f]{40,64})\b", re.MULTILINE)
_ATTACH = "run `./push` (or `prooft --push`) on the committed head"


@dataclass(frozen=True)
class SkipNote:
    warning: bool
    text: str


def _has_proof_for_tree(repo: Path, head_sha: str) -> bool:
    from ci_lint.local_gate import GitError, tree_of  # noqa: PLC0415 -- local_gate imports gate_trust

    try:
        tree = tree_of(repo, head_sha)
    except GitError:
        return False
    message = git_output(repo, "log", "-1", "--format=%B", head_sha) or ""
    if tree in _LOCAL_GATE_TREE.findall(message):
        return True
    return any(p.attestation is not None and p.attestation.tree == tree for p in parse_trailers(message))


def _action(reason: str, inp: TrustInput) -> str:
    access = inp.access
    if reason == _Reason.AUTHOR.value and access is not None:
        if access.problem is LookupProblem.NO_TOKEN:
            return "set `GITHUB_TOKEN: ${{ github.token }}` in the env of the verify and CI summary steps"
        if access.problem is LookupProblem.FAILED:
            return "re-run the job; if the lookup keeps failing, add the author as a direct collaborator"
        return "give the author write access to this repository (bots and unknown accounts stay untrusted)"
    actions = {
        _Reason.LANES: f"{_ATTACH} so that every lane is attested",
        _Reason.BASE: "check out with `fetch-depth: 0` so the base commit is available",
        _Reason.NOT_ATTESTED: f"{_ATTACH} again; the attached proof is expired or does not verify",
    }
    return next((text for key, text in actions.items() if reason == key.value), "read the GATE-008 line for the detail")


def skip_note(repo: Path, inp: TrustInput, decision: TrustDecision, jobs: tuple[JobDecision, ...]) -> SkipNote | None:
    """The one line this run owes the author, or None when nothing ran that a proof covers."""

    from ci_lint.gate_trust import TRUSTED_ASSOCIATIONS  # noqa: PLC0415

    if not is_pull_request(inp.event) or decision.reason == _Reason.LOCAL_REPLAY.value:
        return None
    ran = tuple(job for job in jobs if not job.skip)
    if decision.trusted and not ran:
        return None
    if decision.reason in EXPECTED_REASONS:
        return SkipNote(False, f"lint ran as intended ({decision.reason}): {decision.detail}")
    if not _has_proof_for_tree(repo, inp.head_sha):
        if (inp.author_association or "") not in TRUSTED_ASSOCIATIONS:
            return None
        return SkipNote(False, f"lint ran because no proof is attached to this head's tree; to skip it, {_ATTACH}")
    reason, detail = decision.reason, ""
    if decision.trusted:
        # The head passed, but some job did not: its lanes are not all proved.
        missing = tuple(job for job in ran if not job.reason.startswith("remote-only"))
        if not missing:
            return None
        reason, detail = _Reason.LANES.value, f" ({missing[0].job}: {missing[0].reason})"
    access = inp.access
    association = access.association if access is not None else (inp.author_association or "unknown")
    permission = access.permission if access is not None else NOT_CHECKED
    problem = ""
    if access is not None and access.problem is not None:
        problem = f" ({access.problem.value}{': ' + access.detail if access.detail else ''})"
    text = (
        f"this head has a proof but still lints: reason={reason}{detail} association={association} "
        + f"permission={permission}{problem}. Fix: {_action(reason, inp)}"
    )
    return SkipNote(True, text)


def workflow_warning(text: str) -> str:
    escaped = text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
    return f"::warning title=Attested head still lints::{escaped}"
