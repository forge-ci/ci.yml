# pyright: strict
"""RUST-045: static `setup-soldr` action pin uniformity & poisoned-SHA denylist
(forge-ci/soldr#5798, PRs #5800/#5803).

Hermetic, zero-network static check enforcing three invariants across every
active workflow (`.github/workflows/*.y*ml`) and composite action
(`.github/actions/**/action.y*ml`) calling `forge-ci/setup-soldr` or
`zackees/setup-soldr` (including sub-actions `/cleanup`, `/cook`, `/s3-save`):

1. **Poisoned / retired SHA denylist (`violation`, unwaivable by inline comment):**
   Rejects known-poisoned or retired `setup-soldr` commits — notably
   `e8afda6905e71b904237ee6e71befdc4ee178e7e` (`PATCHED_SOLDR 0.9.67+patch`),
   which silently caused `[plugin_sha_drift]`, ~0.5% zccache hit rates, and
   ~500s PR compile wall times in `forge-ci/soldr#5798`.
2. **Valid ref shape (`violation`):**
   Every active `*/setup-soldr[/<subaction>]@<ref>` must be either a full
   40-hex commit SHA (`^[0-9a-f]{40}$`) or the fleet's one sanctioned floating
   major tag `@v0` (reconciling `SEC-004` + `RUST-013`). Callers in
   SHA-pinning-required repositories may pass `require_sha=True` / `--require-sha`
   to reject `@v0` as well.
3. **Uniform single pin across all active call sites (`violation`):**
   Every non-exempt active `setup-soldr` call site across workflows, composite
   actions, and sub-actions (`/cleanup`, `/cook`, `/s3-save`) must share ONE
   uniform ref — no split SHAs across workflows or sub-actions, and no mixing
   `@v0` with a 40-hex SHA.

Live upstream `@v0` freshness checks remain out-of-band in `RUST-014`
(`ci-lint audit`) and repo-level scheduled pin verifiers so unrelated PRs never
flake on network calls or upstream tag moves (`forge-ci/soldr#2013`).

A same-line `# ci-lint: allow RUST-045 <reason>` comment (non-empty reason
required) excuses a deliberate isolated experiment call site from Clauses 2 & 3,
never from Clause 1's poisoned-SHA denylist.
"""

from __future__ import annotations

import argparse
import re
from dataclasses import dataclass
from enum import Enum
from pathlib import Path

from ci_lint import repo_identity
from ci_lint.finding import Finding, Status
from ci_lint.workflow_scan import as_dict, jobs_of, load_composite_actions, load_workflows, steps_of
from ci_lint.yaml_io import LoadStatus, YamlValue

RULE = "RUST-045"
SANCTIONED_FLOAT_REF = "v0"

_SETUP_SOLDR_USE_RE = re.compile(
    rf"^(?P<action>{repo_identity.SETUP_SOLDR_RE}(?:/[A-Za-z0-9_.-]+)?)@(?P<ref>.+)$",
    re.IGNORECASE,
)
_SHA40_RE = re.compile(r"^[0-9a-f]{40}$", re.IGNORECASE)
_ALLOW_RE = re.compile(rf"#\s*ci-lint:\s*allow\s+{RULE}\s+(?P<reason>.*)")


class PinRefKind(Enum):
    """Classification of a `setup-soldr@<ref>` reference."""

    SHA40 = "sha40"
    FLOAT_V0 = "float-v0"
    INVALID = "invalid"


@dataclass(frozen=True)
class PoisonedSetupSoldrSha:
    """One known-poisoned or retired `setup-soldr` commit SHA."""

    sha: str
    label: str
    reason: str
    issue: str


@dataclass(frozen=True)
class SetupSoldrPinSite:
    """One parsed `uses:` call site referencing `setup-soldr` (or a sub-action)."""

    path: str
    loc: str
    line: int | None
    uses_repo: str
    ref: str
    ref_kind: PinRefKind
    normalized_ref: str
    allowed: bool


POISONED_SETUP_SOLDR_SHAS: tuple[PoisonedSetupSoldrSha, ...] = (
    PoisonedSetupSoldrSha(
        sha="e8afda6905e71b904237ee6e71befdc4ee178e7e",
        label="PATCHED_SOLDR 0.9.67+patch.16ff74832166",
        reason=(
            "forces patched soldr 0.9.67+patch, causing [plugin_sha_drift], ~0.5% zccache "
            "hit rates, and ~500s PR compile wall times"
        ),
        issue="forge-ci/soldr#5798",
    ),
    PoisonedSetupSoldrSha(
        sha="5f1f68dcb8377818413c28ce52214261ae8ff771",
        label="pre-setup-soldr#502",
        reason="resolves `-symbols` debug sidecar archive as the soldr binary for soldr >= 0.9.12",
        issue="zackees/setup-soldr#502",
    ),
    PoisonedSetupSoldrSha(
        sha="850244f88d111f6cc5dfe9c1018c20fdd9493ecb",
        label="pre-setup-soldr#504",
        reason="performs unauthenticated GitHub readiness API lookups that rate-limit CI runners",
        issue="forge-ci/soldr#3101",
    ),
    PoisonedSetupSoldrSha(
        sha="4df8db93438594f50505574d9dc8117505d33362",
        label="v0.9.80",
        reason="silently fails to save Dylint caches",
        issue="zackees/setup-soldr#539",
    ),
)

_POISONED_BY_SHA: dict[str, PoisonedSetupSoldrSha] = {entry.sha.lower(): entry for entry in POISONED_SETUP_SOLDR_SHAS}


@dataclass(frozen=True)
class _ClassifiedRef:
    kind: PinRefKind
    normalized: str


@dataclass(frozen=True)
class _UsesLineMatch:
    line: int | None
    raw_line: str
    next_cursor: int


def _classify_ref(ref: str) -> _ClassifiedRef:
    stripped = ref.strip()
    if _SHA40_RE.fullmatch(stripped):
        return _ClassifiedRef(PinRefKind.SHA40, stripped.lower())
    if stripped == SANCTIONED_FLOAT_REF:
        return _ClassifiedRef(PinRefKind.FLOAT_V0, SANCTIONED_FLOAT_REF)
    return _ClassifiedRef(PinRefKind.INVALID, stripped)


def _has_allow_comment(raw_line: str) -> bool:
    return any(re.search(r"\w", match.group("reason")) for match in _ALLOW_RE.finditer(raw_line))


def _find_uses_line(lines: list[str], uses: str, start_idx: int) -> _UsesLineMatch:
    for idx in range(start_idx, len(lines)):
        raw = lines[idx]
        if raw.lstrip().startswith("#"):
            continue
        if uses in raw:
            return _UsesLineMatch(idx + 1, raw, idx + 1)
    return _UsesLineMatch(None, "", start_idx)


@dataclass(frozen=True)
class _ParsedUsesEntry:
    loc: str
    uses: str


@dataclass(frozen=True)
class _LoadedUsesFile:
    path: str
    entries: tuple[_ParsedUsesEntry, ...]


def _parse_step_uses(steps: list[dict[str, YamlValue]], prefix: str) -> list[_ParsedUsesEntry]:
    entries: list[_ParsedUsesEntry] = []
    for idx, step in enumerate(steps):
        uses = step.get("uses")
        if isinstance(uses, str) and uses.strip():
            entries.append(_ParsedUsesEntry(f"{prefix}[{idx}]", uses.strip()))
    return entries


def _parse_uses_entries(doc: dict[str, YamlValue], *, is_composite: bool) -> tuple[_ParsedUsesEntry, ...]:
    if is_composite:
        runs = as_dict(doc.get("runs"))
        return tuple(_parse_step_uses(steps_of(runs), "runs.steps"))
    entries: list[_ParsedUsesEntry] = []
    for job_id, job in jobs_of(doc).items():
        job_uses = job.get("uses")
        if isinstance(job_uses, str) and job_uses.strip():
            entries.append(_ParsedUsesEntry(f"jobs.{job_id}", job_uses.strip()))
        entries.extend(_parse_step_uses(steps_of(job), f"jobs.{job_id}.steps"))
    return tuple(entries)


def _load_uses_files(repo_root: Path) -> tuple[_LoadedUsesFile, ...]:
    files: list[_LoadedUsesFile] = []
    for wf in load_workflows(repo_root):
        if wf.status is LoadStatus.OK:
            files.append(_LoadedUsesFile(wf.path, _parse_uses_entries(as_dict(wf.document), is_composite=False)))
    for act in load_composite_actions(repo_root):
        if act.status is LoadStatus.OK:
            files.append(_LoadedUsesFile(act.path, _parse_uses_entries(as_dict(act.document), is_composite=True)))
    return tuple(files)


def collect_setup_soldr_pins(repo_root: Path) -> tuple[SetupSoldrPinSite, ...]:
    """Collect every executable `setup-soldr` (and sub-action) `uses:` site."""
    sites: list[SetupSoldrPinSite] = []
    for loaded in _load_uses_files(repo_root):
        try:
            raw_lines = (repo_root / loaded.path).read_text(encoding="utf-8").splitlines()
        except OSError:
            raw_lines = []
        cursor = 0
        for use_entry in loaded.entries:
            match = _SETUP_SOLDR_USE_RE.fullmatch(use_entry.uses)
            if match is None:
                continue
            located = _find_uses_line(raw_lines, use_entry.uses, cursor)
            cursor = located.next_cursor
            ref = match.group("ref").strip()
            classified = _classify_ref(ref)
            sites.append(
                SetupSoldrPinSite(
                    path=loaded.path,
                    loc=use_entry.loc,
                    line=located.line,
                    uses_repo=match.group("action"),
                    ref=ref,
                    ref_kind=classified.kind,
                    normalized_ref=classified.normalized,
                    allowed=_has_allow_comment(located.raw_line),
                )
            )
    return tuple(sites)


def _format_site(site: SetupSoldrPinSite) -> str:
    line_part = f":{site.line}" if site.line is not None else ""
    return f"{site.path}{line_part} ({site.uses_repo}@{site.ref})"


def _check_poisoned_shas(sites: tuple[SetupSoldrPinSite, ...]) -> list[Finding]:
    findings: list[Finding] = []
    for site in sites:
        if site.ref_kind is not PinRefKind.SHA40:
            continue
        poisoned = _POISONED_BY_SHA.get(site.normalized_ref)
        if poisoned is None:
            continue
        findings.append(
            Finding(
                rule=RULE,
                status=Status.VIOLATION,
                path=site.path,
                line=site.line,
                message=(
                    f"{site.loc}: `{site.uses_repo}@{site.ref}` pins denylisted/poisoned commit "
                    f"({poisoned.label}, {poisoned.issue}): {poisoned.reason}"
                ),
                fix=(
                    "bump every active `setup-soldr` (and `/cleanup`, `/cook`, `/s3-save`) call site "
                    "to current `forge-ci/setup-soldr@v0` or its current 40-hex commit SHA"
                ),
            )
        )
    return findings


def _check_ref_shapes(sites: tuple[SetupSoldrPinSite, ...], *, require_sha: bool) -> list[Finding]:
    findings: list[Finding] = []
    for site in sites:
        if site.allowed:
            continue
        if site.ref_kind is PinRefKind.INVALID:
            findings.append(
                Finding(
                    rule=RULE,
                    status=Status.VIOLATION,
                    path=site.path,
                    line=site.line,
                    message=(
                        f"{site.loc}: `{site.uses_repo}@{site.ref}` is neither a full 40-hex commit SHA "
                        f"nor the sanctioned `@{SANCTIONED_FLOAT_REF}` float"
                    ),
                    fix=(
                        f"pin `{site.uses_repo}` to a full 40-hex commit SHA matching the rest of the "
                        f"repository, or float uniformly on `@{SANCTIONED_FLOAT_REF}` where allowed"
                    ),
                )
            )
        elif require_sha and site.ref_kind is PinRefKind.FLOAT_V0:
            findings.append(
                Finding(
                    rule=RULE,
                    status=Status.VIOLATION,
                    path=site.path,
                    line=site.line,
                    message=(
                        f"{site.loc}: `{site.uses_repo}@{site.ref}` uses floating `@{SANCTIONED_FLOAT_REF}` "
                        "where a full 40-hex commit SHA is required"
                    ),
                    fix=f"pin `{site.uses_repo}` to the current 40-hex commit SHA of `forge-ci/setup-soldr@v0`",
                )
            )
    return findings


def _check_uniformity(sites: tuple[SetupSoldrPinSite, ...]) -> list[Finding]:
    grouped: dict[str, list[SetupSoldrPinSite]] = {}
    for site in sites:
        if site.allowed or site.ref_kind is PinRefKind.INVALID:
            continue
        grouped.setdefault(site.normalized_ref, []).append(site)
    if len(grouped) <= 1:
        return []

    summary_parts: list[str] = []
    for ref, group in sorted(grouped.items()):
        short = ref[:12] if len(ref) == 40 else ref
        sample = ", ".join(_format_site(item) for item in group[:3])
        extra = f" (+{len(group) - 3} more)" if len(group) > 3 else ""
        summary_parts.append(f"{short} ({len(group)}x: {sample}{extra})")

    first_site = next(iter(grouped.values()))[0]
    return [
        Finding(
            rule=RULE,
            status=Status.VIOLATION,
            path=first_site.path,
            line=first_site.line,
            message=(
                "split `setup-soldr` action refs across workflows/actions — every active call site "
                "(including `/cleanup`, `/cook`, `/s3-save`) must share one uniform ref: " + "; ".join(summary_parts)
            ),
            fix=(
                "align every active `setup-soldr` call site (including sub-actions) on one single "
                "40-hex commit SHA (or uniformly on `@v0` when SHA pinning is not required), or mark a "
                "deliberate isolated experiment line with `# ci-lint: allow RUST-045 <reason>`"
            ),
        )
    ]


def check_rust_045(repo_root: Path, *, require_sha: bool = False) -> list[Finding]:
    """RUST-045: verify `setup-soldr` pins are non-poisoned, well-formed, and uniform."""
    sites = collect_setup_soldr_pins(repo_root)
    if not sites:
        return []
    findings: list[Finding] = []
    findings.extend(_check_poisoned_shas(sites))
    findings.extend(_check_ref_shapes(sites, require_sha=require_sha))
    findings.extend(_check_uniformity(sites))
    return findings


# --- `ci-lint setup-soldr-pins` -----------------------------------------------


def _cmd_setup_soldr_pins(args: argparse.Namespace) -> int:
    findings = check_rust_045(Path(args.repo).resolve(), require_sha=bool(args.require_sha))
    for finding in findings:
        print(finding.render())
    violations = sum(1 for f in findings if f.status == Status.VIOLATION)
    print(f"ci-lint setup-soldr-pins: {violations} violation(s), {len(findings) - violations} other")
    return 1 if violations else 0


def register(sub: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:  # pyright: ignore[reportPrivateUsage]
    parser = sub.add_parser(
        "setup-soldr-pins",
        help="RUST-045: verify setup-soldr action pin uniformity & poisoned-SHA denylist",
    )
    parser.add_argument("--repo", default=".", help="repository root (default: .)")
    parser.add_argument(
        "--require-sha",
        action="store_true",
        help="require full 40-hex commit SHAs everywhere (reject floating @v0)",
    )
    parser.set_defaults(func=_cmd_setup_soldr_pins)
