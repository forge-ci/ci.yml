# pyright: strict
"""RUST-035 and RUST-036 (POL-TOOLCHAIN-STRICT-Q1-2027, expires: 2027-03-31):
fleet Rust toolchain and strict pre-compiled toolchain conformance policy.

RUST-035 (one compiler, forge-ci/soldr#5952):
Every fleet Rust repository builds, tests, runs Clippy and runs Dylint with
`FLEET_RUST_TOOLCHAIN` and Dylint `FLEET_DYLINT_VERSION`, named in
`rust-toolchain.toml`; with one compiler, Clippy and Dylint share compiled
dependencies. Any other channel is warn-only (`needs_review`) until every
repository is converted (forge-ci/soldr#5344).

RUST-036 (`POL-TOOLCHAIN-STRICT-Q1-2027`, effective 2026-12-26, expires 2027-03-31):
Time-boxed 3-month operational policy (forge-ci/soldr#5468, #5469) banning
`conformance = "allow-unblessed"` or ad-hoc auto-caching toolchain fallback
workarounds in `[workspace|package].metadata.soldr.toolchain` or `soldr.toml`
without BOTH a linked tracking issue comment (`#<num>` / `issues/<num>`) and an
explicit expiry date (`YYYY-MM-DD`). Every finding is clearly tagged with
`POL-TOOLCHAIN-STRICT-Q1-2027 (expires 2027-03-31)` for end-of-March review.
"""

from __future__ import annotations

import re
import tomllib
from dataclasses import dataclass
from enum import Enum
from pathlib import Path

from ci_lint.cargo_messages import JsonValue
from ci_lint.finding import Finding, Status
from ci_lint.repo_files import read_source_text
from ci_lint.rules.test_invocations import allowed
from ci_lint.toml_cursor import TomlValue

RULE = "RUST-035"
RULE_CONFORMANCE = "RUST-036"
POLICY = "docs/policy-rust.md#RUST-035"
POLICY_CONFORMANCE = "docs/policy-rust.md#POL-TOOLCHAIN-STRICT-Q1-2027"
CONFORMANCE_POLICY_ID = "POL-TOOLCHAIN-STRICT-Q1-2027"
CONFORMANCE_POLICY_EXPIRES = "2027-03-31"
CONFORMANCE_POLICY_TAG = f"{CONFORMANCE_POLICY_ID} (expires {CONFORMANCE_POLICY_EXPIRES})"

# The one fleet toolchain (owner decision 2026-12-31, forge-ci/soldr#5952).
# Every version the checker states comes from these constants.
FLEET_RUST_TOOLCHAIN = "nightly-2026-11-13"
FLEET_RUSTC_VERSION = "1.102.0-nightly"
FLEET_DYLINT_VERSION = "6.8.0"
# Accepted until every repository has moved to `FLEET_DYLINT_VERSION`; then drop it.
TRANSITION_DYLINT_VERSIONS: frozenset[str] = frozenset({"6.6.0"})
_FLEET_PAIR = f"`{FLEET_RUST_TOOLCHAIN}` (rustc {FLEET_RUSTC_VERSION}) with Dylint {FLEET_DYLINT_VERSION}"
_FLEET_REASON = "with one compiler, Clippy and Dylint share compiled dependencies"

FLOATING_CHANNEL_NAMES: frozenset[str] = frozenset({"floating", "latest", "canary"})
_TRAIN_CHANNEL_RE = re.compile(r"^\d+\.\d+$")
_CONCRETE_PIN_RE = re.compile(r"^(?:\d+\.\d+\.\d+|(?:stable|beta|nightly)-\d{4}-\d{2}-\d{2})$")
_TOML_HEADER_RE = re.compile(r"^\s*\[\s*([^\[\]]+?)\s*\]")
_TRACKING_ISSUE_RE = re.compile(r"(?:#\d+|/issues/\d+)")
_EXPIRY_DATE_RE = re.compile(r"\b20\d{2}-\d{2}-\d{2}\b")
_AD_HOC_AUTO_CACHE_KEYS: frozenset[str] = frozenset({"auto_cache", "auto-cache", "allow_unblessed", "allow-unblessed"})

_FIX_FLEET = (
    f'set `channel = "{FLEET_RUST_TOOLCHAIN}"` in `rust-toolchain.toml`, pin Dylint {FLEET_DYLINT_VERSION}, and '
    "remove any `[workspace.metadata.soldr.toolchain]` table that names another channel, or document an explicit "
    f"exception with `# ci-lint: allow {RULE} <reason>` ({POLICY})"
)
_FIX_CONFORMANCE = (
    'remove `conformance = "allow-unblessed"` / ad-hoc auto-caching and use the prescribed pre-compiled '
    "catalogue toolchain, or link a tracking issue and expiry date in a trailing comment (for example "
    "`# tracking: forge-ci/soldr#5469 expires: 2027-03-31`) under "
    f"{CONFORMANCE_POLICY_TAG} ({POLICY_CONFORMANCE})"
)


class ConformanceDeviationKind(Enum):
    """Forbidden toolchain conformance deviation under `POL-TOOLCHAIN-STRICT-Q1-2027`."""

    ALLOW_UNBLESSED = "allow-unblessed"
    AD_HOC_AUTO_CACHE = "ad-hoc-auto-cache"


@dataclass(frozen=True)
class ToolchainConformanceSite:
    """Eagerly parsed toolchain conformance / auto-caching entry from `Cargo.toml` or `soldr.toml`."""

    path: str
    section: str
    key: str
    value: str
    kind: ConformanceDeviationKind
    line: int | None
    has_tracking_issue: bool
    has_expiry: bool


@dataclass(frozen=True)
class _ParsedField:
    value: str | None
    error: str | None


@dataclass(frozen=True)
class _ToolchainTable:
    source: str
    table: dict[str, TomlValue]


@dataclass(frozen=True)
class _SectionLine:
    lineno: int
    text: str


@dataclass(frozen=True)
class _ChannelLocation:
    path: str
    line: int | None


@dataclass(frozen=True)
class SoldrToolchainPolicy:
    """Parsed `[workspace|package].metadata.soldr.toolchain` table from root `Cargo.toml`."""

    channel: str | None
    pin: str | None
    stable: str | None
    nightly: str | None
    dylint: str | None
    source: str
    is_floating: bool
    effective_pin: str | None
    invalid_reason: str | None = None

    def to_json_dict(self) -> dict[str, JsonValue]:
        """Stable JSON-object representation for lane digest fingerprinting."""

        fields: dict[str, JsonValue] = {"source": self.source}
        if self.channel is not None:
            fields["channel"] = self.channel
        if self.pin is not None:
            fields["pin"] = self.pin
        if self.stable is not None:
            fields["stable"] = self.stable
        if self.nightly is not None:
            fields["nightly"] = self.nightly
        if self.dylint is not None:
            fields["dylint"] = self.dylint
        return fields


def _load_toml(path: Path) -> dict[str, TomlValue] | None:
    try:
        doc: dict[str, TomlValue] = tomllib.loads(path.read_text(encoding="utf-8"))
        return doc
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError):
        return None


def is_floating_channel_name(value: str) -> bool:
    """Return True for recognized floating channel names (`floating`, `latest`, `canary`, `1.101`)."""

    trimmed = value.strip()
    return trimmed in FLOATING_CHANNEL_NAMES or _TRAIN_CHANNEL_RE.fullmatch(trimmed) is not None


def is_concrete_toolchain_pin(value: str) -> bool:
    """Return True for a concrete semver or dated toolchain pin."""

    return _CONCRETE_PIN_RE.fullmatch(value.strip()) is not None


def _opt_str(table: dict[str, TomlValue], key: str) -> _ParsedField:
    if key not in table:
        return _ParsedField(None, None)
    raw = table[key]
    if not isinstance(raw, str):
        return _ParsedField(None, f"`{key}` must be a string")
    trimmed = raw.strip()
    if not trimmed:
        return _ParsedField(None, f"`{key}` cannot be empty")
    return _ParsedField(trimmed, None)


def _toolchain_table(doc: dict[str, TomlValue]) -> _ToolchainTable | None:
    for root_key, source in (
        ("workspace", "workspace.metadata.soldr.toolchain"),
        ("package", "package.metadata.soldr.toolchain"),
    ):
        root_tbl = doc.get(root_key)
        if not isinstance(root_tbl, dict):
            continue
        meta = root_tbl.get("metadata")
        if not isinstance(meta, dict):
            continue
        soldr = meta.get("soldr")
        if not isinstance(soldr, dict):
            continue
        toolchain = soldr.get("toolchain")
        if isinstance(toolchain, dict):
            return _ToolchainTable(source=source, table=toolchain)
    return None


def _validate_policy_fields(
    channel: str | None,
    pin: str | None,
    stable: str | None,
) -> str | None:
    if pin is not None and not is_concrete_toolchain_pin(pin):
        return f"`pin = {pin!r}` must be a concrete Rust version (e.g. `1.101.0`)"
    if stable is not None and stable != "floating" and not is_concrete_toolchain_pin(stable):
        return f'`stable = {stable!r}` must be `"floating"` or a concrete Rust version'
    if channel is not None and not is_floating_channel_name(channel) and not is_concrete_toolchain_pin(channel):
        return (
            f"`channel = {channel!r}` is not a valid floating channel "
            "(`floating`, `latest`, `canary`, or `X.Y`) or concrete Rust version"
        )
    return None


def _effective_pin(channel: str | None, pin: str | None, stable: str | None) -> str | None:
    if pin is not None:
        return pin
    if stable is not None and stable != "floating":
        return stable
    if channel is not None and is_concrete_toolchain_pin(channel):
        return channel
    return None


def parse_soldr_toolchain_policy(repo_root: Path) -> SoldrToolchainPolicy | None:
    """Parse `[workspace|package].metadata.soldr.toolchain` from root `Cargo.toml`."""

    doc = _load_toml(repo_root / "Cargo.toml")
    if doc is None or not ("workspace" in doc or "package" in doc):
        return None
    found = _toolchain_table(doc)
    if found is None:
        return None

    channel = _opt_str(found.table, "channel")
    pin = _opt_str(found.table, "pin")
    stable = _opt_str(found.table, "stable")
    nightly = _opt_str(found.table, "nightly")
    dylint = _opt_str(found.table, "dylint")

    invalid_reason = next(
        (field.error for field in (channel, pin, stable, nightly, dylint) if field.error is not None),
        None,
    )
    if invalid_reason is None:
        invalid_reason = _validate_policy_fields(channel.value, pin.value, stable.value)
    if invalid_reason is not None:
        return SoldrToolchainPolicy(
            channel=channel.value,
            pin=pin.value,
            stable=stable.value,
            nightly=nightly.value,
            dylint=dylint.value,
            source=found.source,
            is_floating=False,
            effective_pin=None,
            invalid_reason=invalid_reason,
        )

    effective_pin = _effective_pin(channel.value, pin.value, stable.value)
    return SoldrToolchainPolicy(
        channel=channel.value,
        pin=pin.value,
        stable=stable.value,
        nightly=nightly.value,
        dylint=dylint.value,
        source=found.source,
        is_floating=effective_pin is None,
        effective_pin=effective_pin,
    )


def read_rust_toolchain_channel(repo_root: Path) -> str | None:
    """Read `channel` from `rust-toolchain.toml` or plain `rust-toolchain`."""

    toml_path = repo_root / "rust-toolchain.toml"
    if toml_path.is_file():
        data = _load_toml(toml_path)
        if data is None:
            return None
        tc = data.get("toolchain")
        channel = tc.get("channel") if isinstance(tc, dict) else None
        return channel.strip() if isinstance(channel, str) and channel.strip() else None
    plain = repo_root / "rust-toolchain"
    if plain.is_file():
        try:
            text = plain.read_text(encoding="utf-8").strip()
        except OSError:
            return None
        return text or None
    return None


def _table_section_lines(text: str, header_name: str) -> list[_SectionLine]:
    """Return section lines belonging to `[<header_name>]` (or top-level lines when header_name is empty)."""

    if not header_name:
        top: list[_SectionLine] = []
        for lineno, line in enumerate(text.splitlines(), start=1):
            if _TOML_HEADER_RE.match(line) is not None:
                break
            top.append(_SectionLine(lineno=lineno, text=line))
        return top
    in_section = False
    out: list[_SectionLine] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        match = _TOML_HEADER_RE.match(line)
        if match is not None:
            current = match.group(1).strip()
            in_section = current == header_name
            if in_section:
                out.append(_SectionLine(lineno=lineno, text=line))
            continue
        if in_section:
            out.append(_SectionLine(lineno=lineno, text=line))
    return out


def _section_allowed(text: str, header_name: str) -> bool:
    return any(allowed(entry.text, RULE) for entry in _table_section_lines(text, header_name))


def section_line(text: str, header_name: str) -> int | None:
    lines = _table_section_lines(text, header_name)
    return lines[0].lineno if lines else None


def _rust_toolchain_allowed(repo_root: Path) -> bool:
    for rel in ("rust-toolchain.toml", "rust-toolchain"):
        text = read_source_text(repo_root / rel)
        if text is None:
            continue
        if any(allowed(line, RULE) for line in text.splitlines()):
            return True
    return False


def _rust_toolchain_channel_line(repo_root: Path) -> _ChannelLocation:
    toml_path = repo_root / "rust-toolchain.toml"
    if toml_path.is_file():
        text = read_source_text(toml_path) or ""
        for lineno, line in enumerate(text.splitlines(), start=1):
            if line.lstrip().startswith("channel"):
                return _ChannelLocation(path="rust-toolchain.toml", line=lineno)
        return _ChannelLocation(path="rust-toolchain.toml", line=1)
    return _ChannelLocation(path="rust-toolchain", line=1)


def _warning(path: str, line: int | None, problem: str) -> Finding:
    return Finding(
        rule=RULE,
        path=path,
        line=line,
        status=Status.NEEDS_REVIEW,
        message=f"warn-only: {problem}; the fleet compiler is {_FLEET_PAIR}, because {_FLEET_REASON}",
        fix=_FIX_FLEET,
    )


def _table_problem(policy: SoldrToolchainPolicy) -> str | None:
    """Why a `soldr.toolchain` table selects something other than the fleet pair, if it does."""

    if policy.effective_pin is None:
        named = policy.channel if policy.channel is not None else "floating"
        return f"[{policy.source}] follows the floating channel {named!r}, which overrides `rust-toolchain.toml`"
    if policy.effective_pin != FLEET_RUST_TOOLCHAIN:
        return f"[{policy.source}] pins Rust to {policy.effective_pin!r}"
    if policy.nightly not in (None, FLEET_RUST_TOOLCHAIN):
        return f"[{policy.source}] sets `nightly = {policy.nightly!r}`"
    if policy.dylint not in (None, FLEET_DYLINT_VERSION, *TRANSITION_DYLINT_VERSIONS):
        return f"[{policy.source}] sets `dylint = {policy.dylint!r}`"
    return None


def uses_fleet_pair(repo_root: Path) -> bool:
    """The repository names the fleet compiler, and no Dylint other than the current one."""

    policy = parse_soldr_toolchain_policy(repo_root)
    return read_rust_toolchain_channel(repo_root) == FLEET_RUST_TOOLCHAIN and (
        policy is None or (_table_problem(policy) is None and policy.dylint in (None, FLEET_DYLINT_VERSION))
    )


def check_rust_035(repo_root: Path) -> list[Finding]:
    """Check RUST-035: one fleet compiler in `rust-toolchain.toml` and any `soldr.toolchain` table."""

    doc = _load_toml(repo_root / "Cargo.toml")
    if doc is None or not ("workspace" in doc or "package" in doc):
        return []

    findings: list[Finding] = []
    tc_channel = read_rust_toolchain_channel(repo_root)
    if tc_channel is not None and tc_channel in FLOATING_CHANNEL_NAMES:
        loc = _rust_toolchain_channel_line(repo_root)
        findings.append(
            Finding(
                rule=RULE,
                path=loc.path,
                line=loc.line,
                status=Status.VIOLATION,
                message=(
                    f"`{loc.path}` sets `channel = {tc_channel!r}`, which is not a valid rustup toolchain; "
                    "`rust-toolchain.toml` must name a real toolchain"
                ),
                fix=_FIX_FLEET,
            )
        )

    policy = parse_soldr_toolchain_policy(repo_root)
    cargo_text = read_source_text(repo_root / "Cargo.toml") or ""

    if policy is not None:
        line = section_line(cargo_text, policy.source)
        if policy.invalid_reason is not None:
            findings.append(
                Finding(
                    rule=RULE,
                    path="Cargo.toml",
                    line=line,
                    status=Status.VIOLATION,
                    message=f"[{policy.source}] {policy.invalid_reason}",
                    fix=_FIX_FLEET,
                )
            )
            return findings
        problem = _table_problem(policy)
        if problem is not None:
            if not _section_allowed(cargo_text, policy.source):
                findings.append(_warning("Cargo.toml", line, problem))
            return findings

    # A floating name in the file is already reported above.
    if (
        tc_channel is not None
        and tc_channel != FLEET_RUST_TOOLCHAIN
        and tc_channel not in FLOATING_CHANNEL_NAMES
        and not _rust_toolchain_allowed(repo_root)
    ):
        loc = _rust_toolchain_channel_line(repo_root)
        findings.append(_warning(loc.path, loc.line, f"`{loc.path}` pins Rust to {tc_channel!r}"))

    return findings


# ── RUST-036: POL-TOOLCHAIN-STRICT-Q1-2027 (expires 2027-03-31) ─────────────


@dataclass(frozen=True)
class _KeyLineMeta:
    line: int | None
    has_tracking_issue: bool
    has_expiry: bool


def _comment_metadata(lines: list[_SectionLine], key: str) -> _KeyLineMeta:
    key_pattern = re.compile(rf"^\s*{re.escape(key)}\s*=")
    target_line: _SectionLine | None = None
    header_comment = ""
    if lines and _TOML_HEADER_RE.match(lines[0].text):
        header_comment = lines[0].text.partition("#")[2]
    for idx, entry in enumerate(lines):
        if key_pattern.match(entry.text):
            target_line = entry
            prev_comment = (
                lines[idx - 1].text.partition("#")[2]
                if idx > 0 and lines[idx - 1].text.lstrip().startswith("#")
                else ""
            )
            inline_comment = entry.text.partition("#")[2]
            combined = f"{header_comment}\n{prev_comment}\n{inline_comment}"
            return _KeyLineMeta(
                line=entry.lineno,
                has_tracking_issue=_TRACKING_ISSUE_RE.search(combined) is not None,
                has_expiry=_EXPIRY_DATE_RE.search(combined) is not None,
            )
    fallback_line = target_line.lineno if target_line else (lines[0].lineno if lines else None)
    return _KeyLineMeta(
        line=fallback_line,
        has_tracking_issue=_TRACKING_ISSUE_RE.search(header_comment) is not None,
        has_expiry=_EXPIRY_DATE_RE.search(header_comment) is not None,
    )


def _extract_conformance_sites(
    rel_path: str,
    section: str,
    table: dict[str, TomlValue],
    raw_text: str,
) -> list[ToolchainConformanceSite]:
    section_lines = _table_section_lines(raw_text, section)
    sites: list[ToolchainConformanceSite] = []

    conformance = table.get("conformance")
    if isinstance(conformance, str) and conformance.strip().lower() == "allow-unblessed":
        meta = _comment_metadata(section_lines, "conformance")
        sites.append(
            ToolchainConformanceSite(
                path=rel_path,
                section=section or "(top-level)",
                key="conformance",
                value=conformance.strip(),
                kind=ConformanceDeviationKind.ALLOW_UNBLESSED,
                line=meta.line,
                has_tracking_issue=meta.has_tracking_issue,
                has_expiry=meta.has_expiry,
            )
        )

    for key in sorted(_AD_HOC_AUTO_CACHE_KEYS):
        if key not in table:
            continue
        raw_val = table[key]
        if raw_val is True or (isinstance(raw_val, str) and raw_val.strip().lower() in ("true", "auto", "on")):
            meta = _comment_metadata(section_lines, key)
            sites.append(
                ToolchainConformanceSite(
                    path=rel_path,
                    section=section or "(top-level)",
                    key=key,
                    value=str(raw_val),
                    kind=ConformanceDeviationKind.AD_HOC_AUTO_CACHE,
                    line=meta.line,
                    has_tracking_issue=meta.has_tracking_issue,
                    has_expiry=meta.has_expiry,
                )
            )
    return sites


def scan_toolchain_conformance_sites(repo_root: Path) -> tuple[ToolchainConformanceSite, ...]:
    """Eagerly parse conformance / auto-caching settings from `Cargo.toml` and `soldr.toml`."""

    sites: list[ToolchainConformanceSite] = []
    cargo_doc = _load_toml(repo_root / "Cargo.toml")
    if cargo_doc is not None:
        found = _toolchain_table(cargo_doc)
        if found is not None:
            cargo_text = read_source_text(repo_root / "Cargo.toml") or ""
            sites.extend(_extract_conformance_sites("Cargo.toml", found.source, found.table, cargo_text))

    soldr_toml = repo_root / "soldr.toml"
    soldr_doc = _load_toml(soldr_toml)
    if soldr_doc is not None:
        soldr_text = read_source_text(soldr_toml) or ""
        sites.extend(_extract_conformance_sites("soldr.toml", "", soldr_doc, soldr_text))
        tc = soldr_doc.get("toolchain")
        if isinstance(tc, dict):
            sites.extend(_extract_conformance_sites("soldr.toml", "toolchain", tc, soldr_text))
        soldr_tbl = soldr_doc.get("soldr")
        if isinstance(soldr_tbl, dict):
            nested = soldr_tbl.get("toolchain")
            if isinstance(nested, dict):
                sites.extend(_extract_conformance_sites("soldr.toml", "soldr.toolchain", nested, soldr_text))

    return tuple(sites)


def evaluate_toolchain_conformance(sites: tuple[ToolchainConformanceSite, ...]) -> tuple[Finding, ...]:
    """Pure decision logic for RUST-036 (`POL-TOOLCHAIN-STRICT-Q1-2027`, expires `2027-03-31`)."""

    findings: list[Finding] = []
    for site in sites:
        if site.has_tracking_issue and site.has_expiry:
            continue
        missing: list[str] = []
        if not site.has_tracking_issue:
            missing.append("a linked tracking issue (`#<id>`)")
        if not site.has_expiry:
            missing.append("an expiry date (`YYYY-MM-DD`)")
        findings.append(
            Finding(
                rule=RULE_CONFORMANCE,
                path=site.path,
                line=site.line,
                status=Status.VIOLATION,
                message=(
                    f"[{CONFORMANCE_POLICY_TAG}] [{site.section}] sets `{site.key} = {site.value!r}` "
                    f"({site.kind.value}) without {' and '.join(missing)}; prescribed pre-compiled "
                    "toolchains are strictly enforced through 2027-03-31"
                ),
                fix=_FIX_CONFORMANCE,
            )
        )
    return tuple(findings)


def check_rust_036_toolchain_conformance(repo_root: Path) -> list[Finding]:
    """RUST-036 (`POL-TOOLCHAIN-STRICT-Q1-2027`, expires `2027-03-31`): ban unlinked `allow-unblessed` / ad-hoc auto-caching."""

    return list(evaluate_toolchain_conformance(scan_toolchain_conformance_sites(repo_root)))
