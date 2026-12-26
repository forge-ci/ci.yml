"""RUST-035: fleet floating Rust toolchain policy (`[workspace.metadata.soldr.toolchain]`).

Every fleet Rust repository opts into the floating toolchain channel via
`[workspace.metadata.soldr.toolchain]` (or `[package.metadata.soldr.toolchain]`)
in root `Cargo.toml` (`channel = "floating"`, or a valid named floating channel
such as `"latest"`, `"canary"`, or a minor train like `"1.101"`), while keeping
`rust-toolchain.toml` pinned to a concrete MSRV floor so standard `cargo`,
`rustup`, and `rust-analyzer` always work without `soldr`
(forge-ci/soldr#5423).

Explicit opt-in version pins (`pin = "1.100.1"`, `stable = "1.100.1"`,
`channel = "1.100.1"`, or a concrete `rust-toolchain.toml` without a floating
`[workspace.metadata.soldr.toolchain]` block) require a documented reason via
`# ci-lint: allow RUST-035 <reason>` (or `[[exceptions]]` in `ci.toml`).
"""

from __future__ import annotations

import re
import tomllib
from dataclasses import dataclass
from pathlib import Path

from ci_lint.cargo_messages import JsonValue
from ci_lint.finding import Finding, Status
from ci_lint.repo_files import read_source_text
from ci_lint.rules.rust_async_guards import _load_toml
from ci_lint.rules.test_invocations import allowed
from ci_lint.toml_cursor import TomlValue

RULE = "RUST-035"
POLICY = "docs/policy-rust.md#RUST-035"

FLOATING_CHANNEL_NAMES: frozenset[str] = frozenset({"floating", "latest", "canary"})
_TRAIN_CHANNEL_RE = re.compile(r"^\d+\.\d+$")
_CONCRETE_PIN_RE = re.compile(r"^(?:\d+\.\d+\.\d+|(?:stable|beta|nightly)-\d{4}-\d{2}-\d{2})$")
_TOML_HEADER_RE = re.compile(r"^\s*\[\s*([^\[\]]+?)\s*\]")
_FIX_FLOATING = (
    'add `[workspace.metadata.soldr.toolchain]` with `channel = "floating"` to root `Cargo.toml` '
    "while keeping `rust-toolchain.toml` as a concrete MSRV floor, or document an explicit opt-in pin "
    f"with `# ci-lint: allow {RULE} <reason>` ({POLICY})"
)
_FIX_FLOOR = (
    'keep `rust-toolchain.toml` on a concrete semver MSRV floor (for example `channel = "1.100.1"`) '
    'so standard `cargo`, `rustup`, and `rust-analyzer` work, and declare `channel = "floating"` '
    f"in root `Cargo.toml` under `[workspace.metadata.soldr.toolchain]` ({POLICY})"
)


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
        try:
            data = tomllib.loads(toml_path.read_text(encoding="utf-8"))
        except (OSError, tomllib.TOMLDecodeError):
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
    """Return section lines belonging to `[<header_name>]`."""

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


def _section_line(text: str, header_name: str) -> int | None:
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


def check_rust_035(repo_root: Path) -> list[Finding]:
    """Check RUST-035 floating toolchain policy in root `Cargo.toml` and `rust-toolchain.toml`."""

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
                    "`rust-toolchain.toml` must stay a concrete MSRV floor"
                ),
                fix=_FIX_FLOOR,
            )
        )

    policy = parse_soldr_toolchain_policy(repo_root)
    cargo_text = read_source_text(repo_root / "Cargo.toml") or ""

    if policy is not None:
        line = _section_line(cargo_text, policy.source)
        if policy.invalid_reason is not None:
            findings.append(
                Finding(
                    rule=RULE,
                    path="Cargo.toml",
                    line=line,
                    status=Status.VIOLATION,
                    message=f"[{policy.source}] {policy.invalid_reason}",
                    fix=_FIX_FLOATING,
                )
            )
            return findings
        if policy.is_floating:
            return findings
        if _section_allowed(cargo_text, policy.source):
            return findings
        findings.append(
            Finding(
                rule=RULE,
                path="Cargo.toml",
                line=line,
                status=Status.NEEDS_REVIEW,
                message=(
                    f"warn-only: [{policy.source}] pins Rust to {policy.effective_pin!r} without a documented "
                    'exemption; fleet repos float on `channel = "floating"`'
                ),
                fix=_FIX_FLOATING,
            )
        )
        return findings

    if tc_channel is not None and is_concrete_toolchain_pin(tc_channel) and not _rust_toolchain_allowed(repo_root):
        loc = _rust_toolchain_channel_line(repo_root)
        findings.append(
            Finding(
                rule=RULE,
                path=loc.path,
                line=loc.line,
                status=Status.NEEDS_REVIEW,
                message=(
                    f"warn-only: `{loc.path}` pins Rust to {tc_channel!r} without "
                    '`[workspace.metadata.soldr.toolchain]` `channel = "floating"` in root `Cargo.toml`'
                ),
                fix=_FIX_FLOATING,
            )
        )

    return findings
