# pyright: strict
"""Evolved Attestation v3: compact command-surface `Ci-Proof:` trailers,
bounded Git-DAG compositional walking, protected-base anchors, and safe
external-contributor 2-stage OIDC PR receipt verification (forge-ci/soldr#5579).

Dual-read / dual-verify alongside legacy `Ci-Attestation:` (v1/v2) and
`Local-Gate: v1` without colliding with pre-v3 `ci-lint` pins.
"""

from __future__ import annotations

import hashlib
import json
import platform
import re
import subprocess
import tempfile
import time
from collections import deque
from collections.abc import Callable, Sequence
from dataclasses import dataclass, replace
from enum import Enum
from pathlib import Path, PurePosixPath
from typing import TYPE_CHECKING

from ci_lint.cargo_messages import JsonValue
from ci_lint.freshness import DEFAULT_MAX_AGE_HOURS, fresh
from ci_lint.globs import glob_to_regex
from ci_lint.proc import run_captured
from ci_lint.yaml_io import YamlValue

if TYPE_CHECKING:
    from ci_lint.attestations import Definition
    from ci_lint.github_api import FetchStatusFn

PROOF_TRAILER_KEY = "Ci-Proof"
PROOF_VERSION = 3
DIGEST_HEX = 32
STAMP_HEX = 32
BUNDLE_SHA256_HEX = 64
ED25519_KID_HEX = 16
DEFAULT_MAX_DEPTH = 32
DEFAULT_MAX_NODES = 64
OIDC_PREDICATE_TYPE = "https://forge-ci.com/prooft/proof/v3"

_API = "https://api.github.com"
_SHA40 = re.compile(r"^[0-9a-f]{40}$")
_HEX32 = re.compile(r"^[0-9a-f]{32}$")
_HEX16 = re.compile(r"^[0-9a-f]{16}$")
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_B64URL_SIG = re.compile(r"^[A-Za-z0-9_-]{86}$")
_JOB_REF = re.compile(r"^[^/:]+:[^:]+$")
_PROOF_LINE = re.compile(rf"^{PROOF_TRAILER_KEY}:(?P<rest>.*)$", re.MULTILINE)
_NO_SIGNAL_CONCLUSIONS: frozenset[str] = frozenset({"cancelled", "skipped", "stale"})

OWNER_FIXED_SURFACES: frozenset[str] = frozenset({"ci-attestations.yml", "local-gate.toml"})

MANDATORY_RUST_INPUTS: frozenset[str] = frozenset(
    {
        "Cargo.toml",
        "Cargo.lock",
        "rust-toolchain.toml",
        "rust-toolchain",
        "clippy.toml",
        ".clippy.toml",
        "rustfmt.toml",
        ".rustfmt.toml",
        "dylint.toml",
        "deny.toml",
        "soldr.toml",
        "build.rs",
    }
)
MANDATORY_RUST_PREFIXES: tuple[str, ...] = (".cargo/", "dylints/", "_vender/")

MANDATORY_PYTHON_INPUTS: frozenset[str] = frozenset(
    {
        "pyproject.toml",
        "uv.lock",
        "poetry.lock",
        ".python-version",
        "ruff.toml",
        ".ruff.toml",
        "pyrightconfig.json",
        ".pyrighter/baseline.json",
        ".basedpyright/baseline.json",
        "ci/py-lint-baseline.json",
        "ci/py_lint_baseline.json",
        "ci/python-stringly-baseline.json",
    }
)


class AuthKind(Enum):
    """Discriminated authentication kind for a `Ci-Proof:` v3 trailer."""

    STAMP = "stamp"
    ED25519 = "ed25519"
    OIDC = "oidc"


class ProofState(Enum):
    """Verification outcome for a single `Ci-Proof:` v3 trailer."""

    VALID = "valid"
    MISSING = "missing"
    UNDECLARED_SURFACE = "undeclared-surface"
    CMD_MISMATCH = "cmd-mismatch"
    BAD_STAMP = "bad-stamp"
    BAD_SIGNATURE = "bad-signature"
    UNTRUSTED_AUTH = "untrusted-auth"
    WRONG_TREE = "wrong-tree"
    WRONG_PARENTS = "wrong-parents"
    WRONG_SCOPE = "wrong-scope"
    DOMAIN_MISMATCH = "domain-mismatch"
    DUPLICATE = "duplicate"
    STALE = "stale"
    MALFORMED = "malformed"


class AnchorKind(Enum):
    """How a protected default-branch base anchor was verified."""

    OIDC_SIGNED_LINT = "oidc-signed-lint"
    GREEN_MAIN_CI = "green-main-ci"
    LOCAL_ORIGIN_BASE = "local-origin-base"


class EvidenceSource(Enum):
    """Origin of a domain proof during Git-DAG composition."""

    CI_PROOF_V3 = "ci-proof-v3"
    LEGACY_CI_ATTESTATION = "legacy-ci-attestation"
    OIDC_PR_RECEIPT = "oidc-pr-receipt"
    PROTECTED_BASE_ANCHOR = "protected-base-anchor"


class DomainClassifier(Enum):
    """Built-in fail-closed domain input classifiers declared in base `ci-attestations.yml`."""

    RUST_WORKSPACE = "rust-workspace"
    PYTHON_STATIC = "python-static"
    REPO_ALL = "repo-all"
    DOCS = "docs"
    WORKFLOWS = "workflows"
    CUSTOM = "custom"


@dataclass(frozen=True)
class DomainDigest:
    """One 32-hex SHA-256 input digest for a declared domain."""

    domain: str
    digest: str


@dataclass(frozen=True)
class ProofAuth:
    """Strictly typed discriminated auth payload for `Ci-Proof:` v3."""

    kind: AuthKind
    val: str = ""
    kid: str = ""
    bundle: str = ""

    def to_json(self) -> dict[str, JsonValue]:
        if self.kind is AuthKind.STAMP:
            return {"kind": self.kind.value, "val": self.val}
        if self.kind is AuthKind.ED25519:
            return {"kind": self.kind.value, "kid": self.kid, "val": self.val}
        return {"kind": self.kind.value, "bundle": self.bundle}


@dataclass(frozen=True)
class CiProof:
    """Compact command-surface `Ci-Proof:` v3 trailer record."""

    v: int
    surface: str
    cmd: str
    domains: tuple[DomainDigest, ...]
    tree: str
    parents: tuple[str, ...]
    scope: str
    host: str
    secs: int | None
    at: int
    auth: ProofAuth

    def body_without_auth(self) -> dict[str, JsonValue]:
        domains_obj: dict[str, JsonValue] = {
            item.domain: item.digest for item in sorted(self.domains, key=lambda d: d.domain)
        }
        return {
            "v": self.v,
            "surface": self.surface,
            "cmd": self.cmd,
            "domains": domains_obj,
            "tree": self.tree,
            "parents": list(self.parents),
            "scope": self.scope,
            "host": self.host,
            "secs": self.secs,
            "at": self.at,
        }

    def compute_stamp(self) -> str:
        canonical = json.dumps(self.body_without_auth(), sort_keys=True, separators=(",", ":"))
        payload = f"ci-proof-v3\n{self.tree}\n{','.join(self.parents)}\n{canonical}"
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:STAMP_HEX]

    def stamped(self) -> CiProof:
        return replace(self, auth=ProofAuth(kind=AuthKind.STAMP, val=self.compute_stamp()))

    def compact(self) -> str:
        body = self.body_without_auth()
        body["auth"] = self.auth.to_json()
        return json.dumps(body, sort_keys=True, separators=(",", ":"))

    def trailer(self) -> str:
        return f"{PROOF_TRAILER_KEY}: {self.compact()}"

    def domain_digest(self, domain: str) -> str | None:
        for item in self.domains:
            if item.domain == domain:
                return item.digest
        return None

    def domain_names(self) -> frozenset[str]:
        return frozenset(item.domain for item in self.domains)


@dataclass(frozen=True)
class ParsedProofTrailer:
    """Result of parsing one `Ci-Proof:` line from a commit message."""

    proof: CiProof | None
    error: str | None


@dataclass(frozen=True)
class DomainDef:
    """One domain declaration under `domains:` in base `ci-attestations.yml`."""

    name: str
    include_mandatory: DomainClassifier
    inputs: tuple[str, ...] = ()


@dataclass(frozen=True)
class SurfaceDef:
    """One command-surface declaration under `surfaces:` in base `ci-attestations.yml`."""

    name: str
    cmd: tuple[str, ...]
    stage: str
    proves_domains: tuple[str, ...]
    proves_jobs: tuple[str, ...] = ()
    proves_gates: tuple[str, ...] = ()

    @property
    def canonical_cmd(self) -> str:
        return " ".join(self.cmd)


@dataclass(frozen=True)
class ProofPolicy:
    """Additive `domains:` + `surfaces:` policy parsed from base `ci-attestations.yml`."""

    domains: tuple[DomainDef, ...]
    surfaces: tuple[SurfaceDef, ...]
    worker_keys: tuple[str, ...] = ()
    repository: str = ""

    def domain(self, name: str) -> DomainDef | None:
        for item in self.domains:
            if item.name == name:
                return item
        return None

    def surface(self, name: str) -> SurfaceDef | None:
        for item in self.surfaces:
            if item.name == name:
                return item
        return None

    def jobs(self) -> tuple[str, ...]:
        seen: list[str] = []
        for surf in self.surfaces:
            for job in surf.proves_jobs:
                if job not in seen:
                    seen.append(job)
        return tuple(seen)

    def required_domains_for_job(self, job: str) -> tuple[str, ...]:
        domains: list[str] = []
        for surf in self.surfaces:
            if job in surf.proves_jobs:
                for dom in surf.proves_domains:
                    if dom not in domains:
                        domains.append(dom)
        return tuple(domains)


@dataclass(frozen=True)
class ExternalPrReceipt:
    """Verified 2-stage external-PR receipt (`pr-attest` + base `workflow_run` OIDC)."""

    repo_slug: str
    head_sha: str
    head_tree: str
    workflow_path: str
    job_name: str
    surface: str
    domains: tuple[DomainDigest, ...]
    signed_at: int
    bundle_sha256: str
    issuer: str
    source: EvidenceSource = EvidenceSource.OIDC_PR_RECEIPT

    def domain_digest(self, domain: str) -> str | None:
        for item in self.domains:
            if item.domain == domain:
                return item.digest
        return None


@dataclass(frozen=True)
class BaseAnchor:
    """Verified protected-branch base anchor (`merge_base` on `origin/main`)."""

    sha: str
    kind: AnchorKind
    verified_at: int
    detail: str
    domains: tuple[str, ...] = ()


@dataclass(frozen=True)
class ProofStatus:
    """Verification status of one `Ci-Proof:` trailer on a commit."""

    surface: str
    state: ProofState
    detail: str
    domains: tuple[str, ...] = ()


@dataclass(frozen=True)
class CommitProofs:
    """Single-commit `Ci-Proof:` v3 verification summary."""

    sha: str
    statuses: tuple[ProofStatus, ...]
    malformed: tuple[str, ...]

    @property
    def valid_domains(self) -> tuple[str, ...]:
        if self.malformed:
            return ()
        seen: list[str] = []
        for status in self.statuses:
            if status.state is ProofState.VALID:
                for dom in status.domains:
                    if dom not in seen:
                        seen.append(dom)
        return tuple(seen)

    @property
    def errors(self) -> tuple[ProofStatus, ...]:
        return tuple(s for s in self.statuses if s.state not in (ProofState.VALID, ProofState.MISSING))


@dataclass(frozen=True)
class DomainResolution:
    """Resolution result for a single required domain at `head_sha`."""

    domain: str
    satisfied: bool
    source: EvidenceSource | None
    anchor_sha: str | None
    head_digest: str
    detail: str


@dataclass(frozen=True)
class DagResolution:
    """Bounded Git-DAG compositional resolution result."""

    head_sha: str
    base_sha: str
    merge_base: str
    domains: tuple[DomainResolution, ...]
    satisfied_jobs: tuple[str, ...]
    malformed: tuple[str, ...]
    errors: tuple[ProofStatus, ...]
    visited_nodes: int
    max_depth_reached: int
    rejected_reason: str | None = None
    rejected_detail: str = ""

    def domain_satisfied(self, domain: str) -> bool:
        if self.rejected_reason is not None or self.malformed:
            return False
        for item in self.domains:
            if item.domain == domain:
                return item.satisfied
        return False

    @property
    def satisfied_domains(self) -> tuple[str, ...]:
        if self.rejected_reason is not None or self.malformed:
            return ()
        return tuple(item.domain for item in self.domains if item.satisfied)


@dataclass(frozen=True)
class ExternalReceiptCheck:
    """Result of verifying an external-PR `pr-attest` + `workflow_run` OIDC receipt."""

    ok: bool
    receipt: ExternalPrReceipt | None
    reason: str
    detail: str


@dataclass(frozen=True)
class OidcBundleCheck:
    """Result of an OIDC Sigstore DSSE bundle verification callback."""

    ok: bool
    not_before: int
    detail: str


@dataclass(frozen=True)
class _TreeBlob:
    mode: str
    blob_sha: str
    path: str


@dataclass(frozen=True)
class _CapturedBytes:
    returncode: int
    stdout: bytes
    stderr: bytes


@dataclass(frozen=True)
class _BatchBlob:
    sha: str
    content: bytes


@dataclass(frozen=True)
class _QueueNode:
    sha: str
    depth: int


@dataclass(frozen=True)
class _PolicyParseResult:
    policy: ProofPolicy | None
    problems: tuple[str, ...]


@dataclass(frozen=True)
class _RepoRevKey:
    repo: Path
    rev: str


@dataclass(frozen=True)
class _EmbeddedCacheKey:
    repo: Path
    rev: str
    tree_digest: str


@dataclass(frozen=True)
class _RepoBlobKey:
    repo: Path
    blob_sha: str


@dataclass(frozen=True)
class _PathBlobKey:
    repo: Path
    path: str
    blob_sha: str


@dataclass(frozen=True)
class _DomainDigestKey:
    repo: Path
    rev: str
    domain_def: DomainDef


class _RustScanCaches:
    """Process-local bounded caches for git tree listings, Rust `include_str!` scans, and domain digests."""

    def __init__(self) -> None:
        self.ls_tree: dict[_RepoRevKey, tuple[_TreeBlob, ...]] = {}
        self.embedded_by_rev: dict[_EmbeddedCacheKey, frozenset[str]] = {}
        self.no_include_blobs: set[_RepoBlobKey] = set()
        self.path_blob_includes: dict[_PathBlobKey, tuple[str, ...]] = {}
        self.domain_digests: dict[_DomainDigestKey, str] = {}

    def clear(self) -> None:
        self.ls_tree.clear()
        self.embedded_by_rev.clear()
        self.no_include_blobs.clear()
        self.path_blob_includes.clear()
        self.domain_digests.clear()


_MAX_SCAN_CACHE_ENTRIES = 4096
_MAX_BLOB_CACHE_ENTRIES = 65536
_INCREMENTAL_CAT_LIMIT = 64
_PROMISOR_CONFIG_REGEX = r"^(extensions\.partialclone|remote\.[^.]+\.promisor)$"
_PROMISOR_TRUTHY: frozenset[str] = frozenset({"true", "1", "yes", "on"})
_SCAN_CACHES = _RustScanCaches()


def clear_proof_v3_caches() -> None:
    """Clear process-local git tree and Rust embedded-include caches."""
    _SCAN_CACHES.clear()


OidcVerifierFn = Callable[[str, str, str, str, tuple[DomainDigest, ...]], OidcBundleCheck]
Ed25519VerifierFn = Callable[[CiProof, str], bool]


# ── Serialization & strict parsing ───────────────────────────────────────────


def host_label() -> str:
    return f"{platform.system().lower()}-{platform.machine().lower()}"


def make_proof(
    surface: str,
    *,
    cmd: str,
    domains: tuple[DomainDigest, ...],
    tree: str,
    parents: tuple[str, ...],
    scope: str,
    secs: int | None,
    host: str | None = None,
    at: int | None = None,
    auth: ProofAuth | None = None,
) -> CiProof:
    """Create a canonical `Ci-Proof:` v3 record (stamped by default)."""
    ordered = tuple(sorted(domains, key=lambda d: d.domain))
    base = CiProof(
        v=PROOF_VERSION,
        surface=surface,
        cmd=cmd,
        domains=ordered,
        tree=tree,
        parents=parents,
        scope=scope,
        host=host_label() if host is None else host,
        secs=secs,
        at=int(time.time()) if at is None else at,
        auth=ProofAuth(kind=AuthKind.STAMP) if auth is None else auth,
    )
    return base.stamped() if auth is None else base


def strip_proof_trailers(message: str) -> str:
    return "\n".join(line for line in message.splitlines() if not line.startswith(f"{PROOF_TRAILER_KEY}:")) + "\n"


def _parse_stamp_auth(raw_auth: dict[str, JsonValue]) -> ProofAuth:
    if set(raw_auth) != {"kind", "val"}:
        raise ValueError("`auth` with kind='stamp' requires exact keys {kind, val}")
    val = raw_auth.get("val")
    if not isinstance(val, str) or not _HEX32.fullmatch(val):
        raise ValueError("`auth.val` for stamp must be 32 lowercase hex chars")
    return ProofAuth(kind=AuthKind.STAMP, val=val)


def _parse_ed25519_auth(raw_auth: dict[str, JsonValue]) -> ProofAuth:
    if set(raw_auth) != {"kind", "kid", "val"}:
        raise ValueError("`auth` with kind='ed25519' requires exact keys {kind, kid, val}")
    kid, val = raw_auth.get("kid"), raw_auth.get("val")
    if not isinstance(kid, str) or not _HEX16.fullmatch(kid):
        raise ValueError("`auth.kid` for ed25519 must be 16 lowercase hex chars")
    if not isinstance(val, str) or not _B64URL_SIG.fullmatch(val):
        raise ValueError("`auth.val` for ed25519 must be an 86-char base64url signature")
    return ProofAuth(kind=AuthKind.ED25519, kid=kid, val=val)


def _parse_oidc_auth(raw_auth: dict[str, JsonValue]) -> ProofAuth:
    if set(raw_auth) != {"kind", "bundle"}:
        raise ValueError("`auth` with kind='oidc' requires exact keys {kind, bundle}")
    bundle = raw_auth.get("bundle")
    if not isinstance(bundle, str) or not _HEX64.fullmatch(bundle):
        raise ValueError("`auth.bundle` for oidc must be 64 lowercase hex chars")
    return ProofAuth(kind=AuthKind.OIDC, bundle=bundle)


def _parse_auth(raw_auth: JsonValue) -> ProofAuth:
    if not isinstance(raw_auth, dict):
        raise ValueError("`auth` must be a JSON object")
    raw_kind = raw_auth.get("kind")
    if not isinstance(raw_kind, str):
        raise ValueError("`auth.kind` must be a string")
    try:
        kind = AuthKind(raw_kind)
    except ValueError as exc:
        raise ValueError(f"unknown `auth.kind` {raw_kind!r}") from exc
    if kind is AuthKind.STAMP:
        return _parse_stamp_auth(raw_auth)
    if kind is AuthKind.ED25519:
        return _parse_ed25519_auth(raw_auth)
    return _parse_oidc_auth(raw_auth)


def _parse_domains(raw_domains: JsonValue) -> tuple[DomainDigest, ...]:
    if not isinstance(raw_domains, dict) or not raw_domains:
        raise ValueError("`domains` must be a non-empty JSON object")
    items: list[DomainDigest] = []
    for name in sorted(raw_domains):
        digest = raw_domains[name]
        if not name or not isinstance(digest, str) or not _HEX32.fullmatch(digest):
            raise ValueError(f"`domains[{name!r}]` must be a 32-hex lowercase SHA-256 prefix")
        items.append(DomainDigest(domain=name, digest=digest))
    return tuple(items)


def _parse_proof_object(raw: dict[str, JsonValue]) -> CiProof:
    expected_keys = {"v", "surface", "cmd", "domains", "tree", "parents", "scope", "host", "secs", "at", "auth"}
    extra = sorted(set(raw) - expected_keys)
    if extra:
        raise ValueError(f"unknown key(s): {', '.join(extra)}")
    v = raw.get("v")
    if type(v) is not int or v != PROOF_VERSION:
        raise ValueError(f"`v` must be integer {PROOF_VERSION}")
    surface = raw.get("surface")
    cmd = raw.get("cmd")
    tree = raw.get("tree")
    scope = raw.get("scope")
    host = raw.get("host")
    if not (
        isinstance(surface, str)
        and surface
        and isinstance(cmd, str)
        and cmd
        and isinstance(tree, str)
        and _SHA40.fullmatch(tree)
        and isinstance(scope, str)
        and scope
        and isinstance(host, str)
        and host
    ):
        raise ValueError("missing or invalid string/tree field")
    parents_raw = raw.get("parents")
    if not isinstance(parents_raw, list) or not all(isinstance(p, str) and _SHA40.fullmatch(p) for p in parents_raw):
        raise ValueError("`parents` must be a list of 40-hex commit SHAs")
    secs = raw.get("secs")
    if not (secs is None or (type(secs) is int and secs >= 0)):
        raise ValueError("`secs` must be a non-negative integer or null")
    at = raw.get("at")
    if type(at) is not int:
        raise ValueError("`at` must be an integer Unix timestamp")
    domains = _parse_domains(raw.get("domains"))
    auth = _parse_auth(raw.get("auth"))
    return CiProof(
        v=v,
        surface=surface,
        cmd=cmd,
        domains=domains,
        tree=tree,
        parents=tuple(str(p) for p in parents_raw),
        scope=scope,
        host=host,
        secs=secs,
        at=at,
        auth=auth,
    )


def parse_proof_trailers(message: str) -> tuple[ParsedProofTrailer, ...]:
    """Parse every `Ci-Proof:` line in `message`; any malformed line records an error."""
    out: list[ParsedProofTrailer] = []
    for match in _PROOF_LINE.finditer(message):
        body = match.group("rest").strip()
        if not (body.startswith("{") and body.endswith("}")):
            why = "the record is cut off" if body.startswith("{") else "expected a JSON object"
            out.append(ParsedProofTrailer(None, f"malformed {PROOF_TRAILER_KEY} trailer: {why}"))
            continue
        try:
            raw: JsonValue = json.loads(body)
            if not isinstance(raw, dict):
                raise ValueError("not a JSON object")
            out.append(ParsedProofTrailer(_parse_proof_object(raw), None))
        except (ValueError, json.JSONDecodeError) as exc:
            out.append(ParsedProofTrailer(None, f"malformed {PROOF_TRAILER_KEY} trailer: {exc}"))
    return tuple(out)


def unreadable_proof_records(message: str) -> tuple[str, ...]:
    """Return an error string for every unreadable `Ci-Proof:` line in `message`."""
    return tuple(item.error for item in parse_proof_trailers(message) if item.error is not None)


def tampered_proof_problems(repo: Path, sha: str) -> tuple[str, ...]:
    """Return problems for any unreadable or bad-stamp `Ci-Proof:` record on `sha`."""
    message = _git(repo, "log", "-1", "--format=%B", sha)
    if message is None:
        return ()
    problems: list[str] = list(unreadable_proof_records(message))
    for item in parse_proof_trailers(message):
        proof = item.proof
        if proof is not None and proof.auth.kind is AuthKind.STAMP and proof.compute_stamp() != proof.auth.val:
            problems.append(f"{proof.surface}: bad-stamp: Ci-Proof stamp does not match the record")
    return tuple(problems)


# ── Policy parsing (`domains:` & `surfaces:` in ci-attestations.yml) ─────────


def _yaml_str_tuple(raw: YamlValue) -> tuple[str, ...] | None:
    if not isinstance(raw, list) or not all(isinstance(item, str) and item for item in raw):
        return None
    return tuple(str(item) for item in raw)


def _parse_domain_defs(raw_domains: YamlValue, problems: list[str]) -> tuple[DomainDef, ...]:
    if not isinstance(raw_domains, dict) or not raw_domains:
        problems.append("`domains` must be a non-empty mapping")
        return ()
    out: list[DomainDef] = []
    for name, body in raw_domains.items():
        if not name or not isinstance(body, dict):
            problems.append(f"domain '{name}' must be a mapping")
            continue
        unknown = sorted(set(body) - {"include-mandatory", "inputs"})
        if unknown:
            problems.append(f"domain '{name}' has unknown key(s) {', '.join(unknown)}")
            continue
        raw_cls = body.get("include-mandatory", DomainClassifier.CUSTOM.value)
        if not isinstance(raw_cls, str):
            problems.append(f"domain '{name}' has non-string `include-mandatory`")
            continue
        try:
            classifier = DomainClassifier(raw_cls)
        except ValueError:
            valid = ", ".join(c.value for c in DomainClassifier)
            problems.append(f"domain '{name}' has unknown `include-mandatory` {raw_cls!r} (expected {valid})")
            continue
        raw_inputs = body.get("inputs")
        inputs: tuple[str, ...] = ()
        if raw_inputs is not None:
            parsed_inputs = _yaml_str_tuple(raw_inputs)
            if parsed_inputs is None:
                problems.append(f"domain '{name}' `inputs` must be a list of non-empty glob strings")
                continue
            inputs = parsed_inputs
        if classifier is DomainClassifier.CUSTOM and not inputs:
            problems.append(f"domain '{name}' uses custom classifier without any `inputs` globs")
            continue
        out.append(DomainDef(name=name, include_mandatory=classifier, inputs=inputs))
    return tuple(out)


def _parse_surface_cmd(name: str, raw_cmd: YamlValue, problems: list[str]) -> tuple[str, ...] | None:
    if isinstance(raw_cmd, str) and raw_cmd.strip():
        return tuple(raw_cmd.split())
    parsed = _yaml_str_tuple(raw_cmd)
    if parsed:
        return parsed
    problems.append(f"surface '{name}' must declare a non-empty `cmd`")
    return None


def _parse_surface_defs(
    raw_surfaces: YamlValue, declared_domains: frozenset[str], problems: list[str]
) -> tuple[SurfaceDef, ...]:
    if not isinstance(raw_surfaces, dict) or not raw_surfaces:
        problems.append("`surfaces` must be a non-empty mapping")
        return ()
    out: list[SurfaceDef] = []
    allowed_keys = {"cmd", "stage", "proves-domains", "proves-jobs", "proves-gates"}
    for name, body in raw_surfaces.items():
        if not name or not isinstance(body, dict):
            problems.append(f"surface '{name}' must be a mapping")
            continue
        unknown = sorted(set(body) - allowed_keys)
        if unknown:
            problems.append(f"surface '{name}' has unknown key(s) {', '.join(unknown)}")
            continue
        cmd = _parse_surface_cmd(name, body.get("cmd"), problems)
        stage = body.get("stage", "lint")
        if not isinstance(stage, str) or stage not in ("lint", "test"):
            problems.append(f"surface '{name}' has invalid `stage` {stage!r} (expected 'lint' or 'test')")
            continue
        proves_domains = _yaml_str_tuple(body.get("proves-domains"))
        if not proves_domains:
            problems.append(f"surface '{name}' must list at least one domain in `proves-domains`")
            continue
        missing_doms = [d for d in proves_domains if d not in declared_domains]
        if missing_doms:
            problems.append(f"surface '{name}' references undeclared domain(s) {', '.join(missing_doms)}")
            continue
        proves_jobs = _parse_optional_jobs(name, body.get("proves-jobs"), problems)
        proves_gates = _parse_optional_str_list(name, "proves-gates", body.get("proves-gates"), problems)
        if cmd is None or proves_jobs is None or proves_gates is None:
            continue
        out.append(
            SurfaceDef(
                name=name,
                cmd=cmd,
                stage=stage,
                proves_domains=proves_domains,
                proves_jobs=proves_jobs,
                proves_gates=proves_gates,
            )
        )
    return tuple(out)


def _parse_optional_jobs(name: str, raw: YamlValue, problems: list[str]) -> tuple[str, ...] | None:
    if raw is None:
        return ()
    parsed = _yaml_str_tuple(raw)
    if parsed is None:
        problems.append(f"surface '{name}' `proves-jobs` must be a list of '<workflow>:<job>' strings")
        return None
    bad = [j for j in parsed if not _JOB_REF.match(j)]
    if bad:
        problems.append(f"surface '{name}' `proves-jobs` has invalid job ref(s) {', '.join(bad)}")
        return None
    return parsed


def _parse_optional_str_list(name: str, field: str, raw: YamlValue, problems: list[str]) -> tuple[str, ...] | None:
    if raw is None:
        return ()
    parsed = _yaml_str_tuple(raw)
    if parsed is None:
        problems.append(f"surface '{name}' `{field}` must be a list of non-empty strings")
        return None
    return parsed


def parse_proof_policy(doc: dict[str, YamlValue]) -> _PolicyParseResult:
    """Parse optional `domains:` + `surfaces:` sections from `ci-attestations.yml`."""
    has_domains = "domains" in doc
    has_surfaces = "surfaces" in doc
    if not has_domains and not has_surfaces:
        return _PolicyParseResult(None, ())
    problems: list[str] = []
    if not has_domains or not has_surfaces:
        problems.append("`domains` and `surfaces` must be declared together")
        return _PolicyParseResult(None, tuple(problems))
    domains = _parse_domain_defs(doc.get("domains"), problems)
    surfaces = _parse_surface_defs(doc.get("surfaces"), frozenset(d.name for d in domains), problems)
    worker_keys: tuple[str, ...] = ()
    repository = ""
    raw_remote = doc.get("remote")
    if isinstance(raw_remote, dict):
        raw_repo = raw_remote.get("repository")
        if isinstance(raw_repo, str):
            repository = raw_repo
        raw_keys = raw_remote.get("worker-keys")
        if isinstance(raw_keys, list) and all(isinstance(k, str) and _HEX64.fullmatch(k) for k in raw_keys):
            worker_keys = tuple(str(k) for k in raw_keys)
    return _PolicyParseResult(ProofPolicy(domains, surfaces, worker_keys, repository), tuple(problems))


# ── Git helpers & fail-closed domain digesting (incl. GATE-022 include_str!) ─


def _git(repo: Path, *args: str) -> str | None:
    out = run_captured(["git", "-C", str(repo), *args])
    return out.stdout if out.ok else None


def _run_captured_bytes(argv: Sequence[str], *, input_bytes: bytes | None = None) -> _CapturedBytes:
    """Run `argv` capturing raw stdout/stderr bytes through temporary files (PY-003 compliant)."""
    with (
        tempfile.TemporaryFile() as out,
        tempfile.TemporaryFile() as err,
        tempfile.TemporaryFile() as stdin_file,
    ):
        if input_bytes is not None:
            stdin_file.write(input_bytes)
            stdin_file.seek(0)
            proc = subprocess.run(list(argv), stdin=stdin_file, stdout=out, stderr=err, check=False)
        else:
            proc = subprocess.run(list(argv), stdin=subprocess.DEVNULL, stdout=out, stderr=err, check=False)
        out.seek(0)
        err.seek(0)
        return _CapturedBytes(returncode=proc.returncode, stdout=out.read(), stderr=err.read())


def _entries_fingerprint(entries: tuple[_TreeBlob, ...]) -> str:
    hasher = hashlib.sha256()
    for entry in entries:
        hasher.update(f"{entry.blob_sha} {entry.path}\0".encode("utf-8"))
    return hasher.hexdigest()[:DIGEST_HEX]


def _parse_ls_tree_records(raw: str) -> tuple[_TreeBlob, ...]:
    entries: list[_TreeBlob] = []
    for record in raw.split("\0"):
        if "\t" not in record:
            continue
        meta, path = record.split("\t", 1)
        parts = meta.split()
        if len(parts) < 3:
            continue
        entries.append(_TreeBlob(mode=parts[0], blob_sha=parts[2], path=path))
    return tuple(sorted(entries, key=lambda e: e.path))


def _ls_tree(repo: Path, rev: str) -> tuple[_TreeBlob, ...]:
    repo_key = repo.resolve()
    cache_key = _RepoRevKey(repo_key, rev)
    is_sha = _SHA40.fullmatch(rev) is not None
    if is_sha:
        cached = _SCAN_CACHES.ls_tree.get(cache_key)
        if cached is not None:
            return cached
    raw = _git(repo, "ls-tree", "-r", "-z", rev)
    if raw is None:
        return ()
    result = _parse_ls_tree_records(raw)
    if is_sha:
        if len(_SCAN_CACHES.ls_tree) >= _MAX_SCAN_CACHE_ENTRIES:
            _SCAN_CACHES.ls_tree.clear()
        _SCAN_CACHES.ls_tree[cache_key] = result
    return result


def _parse_promisor_config(stdout: str) -> str | None:
    partial_clone_remote: str | None = None
    promisor_remotes: list[str] = []
    for line in stdout.splitlines():
        parts = line.strip().split(None, 1)
        if len(parts) != 2:
            continue
        raw_key, val = parts[0], parts[1].strip()
        low_key = raw_key.lower()
        if low_key == "extensions.partialclone" and val:
            partial_clone_remote = val
        elif low_key.startswith("remote.") and low_key.endswith(".promisor") and val.lower() in _PROMISOR_TRUTHY:
            remote_name = raw_key[len("remote.") : -len(".promisor")]
            if remote_name:
                promisor_remotes.append(remote_name)
    if partial_clone_remote is not None:
        return partial_clone_remote
    if "origin" in promisor_remotes:
        return "origin"
    return promisor_remotes[0] if promisor_remotes else None


def _promisor_remote(repo: Path) -> str | None:
    """Return the partial-clone promisor remote name (e.g. 'origin'), or None on a full clone."""
    out = run_captured(["git", "-C", str(repo), "config", "--get-regexp", _PROMISOR_CONFIG_REGEX])
    if out.returncode == 1:
        return None
    if out.returncode != 0:
        raise RuntimeError(f"git config promisor check failed (exit {out.returncode}): {out.stderr.strip()}")
    return _parse_promisor_config(out.stdout)


def _parse_missing_batch_check(stdout: bytes, expected_shas: tuple[str, ...]) -> tuple[str, ...]:
    lines = stdout.decode("utf-8", errors="replace").splitlines()
    if len(lines) != len(expected_shas):
        raise RuntimeError(f"unexpected git cat-file --batch-check line count ({len(lines)} != {len(expected_shas)})")
    missing: list[str] = []
    for expected_sha, line in zip(expected_shas, lines):
        parts = line.split()
        if len(parts) < 2 or parts[0] != expected_sha:
            raise RuntimeError(f"unexpected git cat-file --batch-check line for {expected_sha}: {line!r}")
        if parts[1] == "missing":
            missing.append(expected_sha)
    return tuple(missing)


def _find_missing_blob_oids(repo: Path, blob_shas: tuple[str, ...]) -> tuple[str, ...]:
    """Return subset of `blob_shas` not present locally without triggering lazy promisor fetches."""
    if not blob_shas:
        return ()
    stdin_payload = ("\n".join(blob_shas) + "\n").encode("ascii")
    out = _run_captured_bytes(
        ["git", "-C", str(repo), "--no-lazy-fetch", "cat-file", "--batch-check"],
        input_bytes=stdin_payload,
    )
    if out.returncode != 0:
        err = out.stderr.decode("utf-8", errors="replace").strip()
        raise RuntimeError(f"git cat-file --batch-check failed (exit {out.returncode}): {err}")
    return _parse_missing_batch_check(out.stdout, blob_shas)


def _prefetch_missing_blobs(repo: Path, blob_shas: tuple[str, ...]) -> int:
    """On partial clones, batch-prefetch any missing `blob_shas` in one `git fetch --stdin` call."""
    if not blob_shas:
        return 0
    remote = _promisor_remote(repo)
    if remote is None:
        return 0
    missing = _find_missing_blob_oids(repo, blob_shas)
    if not missing:
        return 0
    stdin_payload = ("\n".join(missing) + "\n").encode("ascii")
    out = _run_captured_bytes(
        [
            "git",
            "-C",
            str(repo),
            "-c",
            "core.packedGitWindowSize=1m",
            "-c",
            "core.packedGitLimit=4m",
            "-c",
            "gc.auto=0",
            "-c",
            "maintenance.auto=false",
            "-c",
            "fetch.negotiationAlgorithm=noop",
            "fetch",
            "--no-tags",
            "--no-write-fetch-head",
            remote,
            "--filter=blob:none",
            "--stdin",
        ],
        input_bytes=stdin_payload,
    )
    if out.returncode != 0:
        err = out.stderr.decode("utf-8", errors="replace").strip()
        raise RuntimeError(f"git fetch promisor prefetch failed for {remote!r} (exit {out.returncode}): {err}")
    return len(missing)


def _grep_rust_include_paths(repo: Path, rev: str) -> frozenset[str]:
    """Return tracked `.rs` paths at `rev` containing `include_str!` or `include_bytes!` (fail-closed)."""
    out = run_captured(
        [
            "git",
            "-C",
            str(repo),
            "-c",
            "gc.auto=0",
            "-c",
            "maintenance.auto=false",
            "-c",
            "grep.threads=1",
            "grep",
            "-a",
            "-l",
            "-z",
            "-E",
            r"include_str!|include_bytes!",
            rev,
            "--",
            "*.rs",
        ]
    )
    if out.returncode == 1:
        return frozenset()
    if out.returncode != 0:
        raise RuntimeError(f"git grep failed for {rev} (exit {out.returncode}): {out.stderr.strip()}")
    prefix = f"{rev}:"
    paths: set[str] = set()
    for record in out.stdout.split("\0"):
        if not record:
            continue
        if not record.startswith(prefix):
            raise RuntimeError(f"unexpected git grep -l -z record for {rev}: {record!r}")
        paths.add(record[len(prefix) :])
    return frozenset(paths)


def _parse_cat_file_header(header_bytes: bytes, expected_sha: str) -> int:
    header = header_bytes.decode("utf-8", errors="replace")
    parts = header.split()
    if len(parts) != 3 or parts[0] != expected_sha or parts[1] != "blob":
        raise RuntimeError(f"unexpected git cat-file --batch header for {expected_sha}: {header!r}")
    size_str = parts[2]
    if not (size_str.isascii() and size_str.isdigit()):
        raise RuntimeError(f"invalid blob size in git cat-file --batch header for {expected_sha}: {header!r}")
    return int(size_str)


def _parse_cat_file_batch(raw: bytes, expected_shas: tuple[str, ...]) -> tuple[_BatchBlob, ...]:
    """Parse exact-length blob records from `git cat-file --batch` stdout bytes (fail-closed)."""
    blobs: list[_BatchBlob] = []
    pos = 0
    total = len(raw)
    for expected_sha in expected_shas:
        nl = raw.find(b"\n", pos)
        if nl < 0:
            raise RuntimeError(f"truncated git cat-file --batch header for {expected_sha}")
        size = _parse_cat_file_header(raw[pos:nl], expected_sha)
        body_start = nl + 1
        body_end = body_start + size
        if body_end >= total or raw[body_end : body_end + 1] != b"\n":
            raise RuntimeError(f"truncated git cat-file --batch payload for {expected_sha}")
        blobs.append(_BatchBlob(sha=expected_sha, content=raw[body_start:body_end]))
        pos = body_end + 1
    if pos != total:
        raise RuntimeError(f"unexpected trailing bytes ({total - pos}) in git cat-file --batch output")
    return tuple(blobs)


def _cat_file_batch_blobs(repo: Path, blob_shas: tuple[str, ...]) -> tuple[_BatchBlob, ...]:
    """Fetch all requested git blobs in a single `git cat-file --batch` subprocess (fail-closed)."""
    if not blob_shas:
        return ()
    stdin_payload = ("\n".join(blob_shas) + "\n").encode("ascii")
    out = _run_captured_bytes(["git", "-C", str(repo), "cat-file", "--batch"], input_bytes=stdin_payload)
    if out.returncode != 0:
        err = out.stderr.decode("utf-8", errors="replace").strip()
        raise RuntimeError(f"git cat-file --batch failed (exit {out.returncode}): {err}")
    return _parse_cat_file_batch(out.stdout, blob_shas)


def _bound_blob_caches() -> None:
    if len(_SCAN_CACHES.no_include_blobs) >= _MAX_BLOB_CACHE_ENTRIES:
        _SCAN_CACHES.no_include_blobs.clear()
    if len(_SCAN_CACHES.path_blob_includes) >= _MAX_BLOB_CACHE_ENTRIES:
        _SCAN_CACHES.path_blob_includes.clear()


def _scan_blobs_directly(repo: Path, repo_key: Path, entries: tuple[_TreeBlob, ...]) -> None:
    """Batch-read `entries` via `git cat-file --batch` and populate per-blob include caches."""
    from ci_lint.rust_attestation import extract_embedded_includes  # noqa: PLC0415

    unique_shas = tuple(sorted({e.blob_sha for e in entries}))
    _prefetch_missing_blobs(repo, unique_shas)
    blobs = _cat_file_batch_blobs(repo, unique_shas)
    content_by_sha: dict[str, bytes] = {blob.sha: blob.content for blob in blobs}
    _bound_blob_caches()
    for entry in entries:
        raw = content_by_sha[entry.blob_sha]
        if b"include_str!" not in raw and b"include_bytes!" not in raw:
            _SCAN_CACHES.no_include_blobs.add(_RepoBlobKey(repo_key, entry.blob_sha))
            continue
        text = raw.decode("utf-8", errors="replace")
        resolved = tuple(inc.resolved_path for inc in extract_embedded_includes(entry.path, text))
        _SCAN_CACHES.path_blob_includes[_PathBlobKey(repo_key, entry.path, entry.blob_sha)] = resolved


def _scan_rust_entries_with_grep(
    repo: Path,
    repo_key: Path,
    rev: str,
    rust_entries: tuple[_TreeBlob, ...],
    unknown_entries: tuple[_TreeBlob, ...],
) -> None:
    """Batch-prefetch missing `.rs` blobs (partial clone), run `git grep`, and cache matched blobs."""
    from ci_lint.rust_attestation import extract_embedded_includes  # noqa: PLC0415

    unique_prefetch = tuple(sorted({e.blob_sha for e in unknown_entries}))
    _prefetch_missing_blobs(repo, unique_prefetch)
    matched_paths = _grep_rust_include_paths(repo, rev)
    matched_shas = frozenset(e.blob_sha for e in rust_entries if e.path in matched_paths)
    _bound_blob_caches()
    for entry in rust_entries:
        if entry.blob_sha not in matched_shas:
            _SCAN_CACHES.no_include_blobs.add(_RepoBlobKey(repo_key, entry.blob_sha))
    candidates = tuple(
        e
        for e in rust_entries
        if e.path in matched_paths and _PathBlobKey(repo_key, e.path, e.blob_sha) not in _SCAN_CACHES.path_blob_includes
    )
    if not candidates:
        return
    unique_shas = tuple(sorted({e.blob_sha for e in candidates}))
    blobs = _cat_file_batch_blobs(repo, unique_shas)
    content_by_sha: dict[str, bytes] = {blob.sha: blob.content for blob in blobs}
    for entry in candidates:
        text = content_by_sha[entry.blob_sha].decode("utf-8", errors="replace")
        resolved = tuple(inc.resolved_path for inc in extract_embedded_includes(entry.path, text))
        _SCAN_CACHES.path_blob_includes[_PathBlobKey(repo_key, entry.path, entry.blob_sha)] = resolved


def _collect_cached_embedded(
    repo_key: Path,
    rust_entries: tuple[_TreeBlob, ...],
    tracked: frozenset[str],
) -> frozenset[str]:
    embedded: set[str] = set()
    for entry in rust_entries:
        if _RepoBlobKey(repo_key, entry.blob_sha) in _SCAN_CACHES.no_include_blobs:
            continue
        for resolved in _SCAN_CACHES.path_blob_includes.get(_PathBlobKey(repo_key, entry.path, entry.blob_sha), ()):
            if resolved in tracked:
                embedded.add(resolved)
    return frozenset(embedded)


def _embedded_rust_paths_at(repo: Path, rev: str, entries: tuple[_TreeBlob, ...]) -> frozenset[str]:
    """Scan tracked Rust sources at `rev` for compile-time `include_str!`/`include_bytes!` targets (GATE-022)."""
    rust_entries = tuple(e for e in entries if e.path.endswith(".rs"))
    if not rust_entries:
        return frozenset()
    repo_key = repo.resolve()
    cache_key = _EmbeddedCacheKey(repo_key, rev, _entries_fingerprint(entries))
    cached = _SCAN_CACHES.embedded_by_rev.get(cache_key)
    if cached is not None:
        return cached
    rev_validated = bool(_SHA40.fullmatch(rev) and _SCAN_CACHES.ls_tree.get(_RepoRevKey(repo_key, rev)) == entries)
    unknown = tuple(
        e
        for e in rust_entries
        if _RepoBlobKey(repo_key, e.blob_sha) not in _SCAN_CACHES.no_include_blobs
        and _PathBlobKey(repo_key, e.path, e.blob_sha) not in _SCAN_CACHES.path_blob_includes
    )
    if not rev_validated:
        _scan_rust_entries_with_grep(repo, repo_key, rev, rust_entries, unknown or rust_entries)
    elif unknown:
        if len(unknown) < len(rust_entries) and len(unknown) <= _INCREMENTAL_CAT_LIMIT:
            _scan_blobs_directly(repo, repo_key, unknown)
        else:
            _scan_rust_entries_with_grep(repo, repo_key, rev, rust_entries, unknown)
    result = _collect_cached_embedded(repo_key, rust_entries, frozenset(e.path for e in entries))
    if len(_SCAN_CACHES.embedded_by_rev) >= _MAX_SCAN_CACHE_ENTRIES:
        _SCAN_CACHES.embedded_by_rev.clear()
    _SCAN_CACHES.embedded_by_rev[cache_key] = result
    return result


def _matches_rust_workspace(path: str, embedded: frozenset[str]) -> bool:
    posix = PurePosixPath(path)
    if posix.suffix == ".rs" or posix.name in MANDATORY_RUST_INPUTS:
        return True
    if any(path.startswith(prefix) for prefix in MANDATORY_RUST_PREFIXES):
        return True
    return path in embedded


def _matches_python_static(path: str) -> bool:
    posix = PurePosixPath(path)
    if posix.suffix in (".py", ".pyi"):
        return True
    return path in MANDATORY_PYTHON_INPUTS or posix.name in MANDATORY_PYTHON_INPUTS


def _matches_docs(path: str) -> bool:
    posix = PurePosixPath(path)
    if posix.suffix == ".md" or path.startswith("docs/"):
        return True
    return posix.name.startswith(("README", "LICENSE"))


def _matches_workflows(path: str) -> bool:
    return path.startswith((".github/workflows/", ".github/actions/"))


def path_in_domain(path: str, domain_def: DomainDef, *, embedded_rust: frozenset[str] = frozenset()) -> bool:
    """Fail-closed domain input membership check."""
    if path in OWNER_FIXED_SURFACES:
        return True
    cls = domain_def.include_mandatory
    if cls is DomainClassifier.REPO_ALL:
        return True
    if cls is DomainClassifier.RUST_WORKSPACE and _matches_rust_workspace(path, embedded_rust):
        return True
    if cls is DomainClassifier.PYTHON_STATIC and _matches_python_static(path):
        return True
    if cls is DomainClassifier.DOCS and _matches_docs(path):
        return True
    if cls is DomainClassifier.WORKFLOWS and _matches_workflows(path):
        return True
    return any(path == pat or glob_to_regex(pat).match(path) is not None for pat in domain_def.inputs)


def _digest_domain_entries(entries: tuple[_TreeBlob, ...], domain_def: DomainDef, embedded: frozenset[str]) -> str:
    hasher = hashlib.sha256()
    hasher.update(f"ci-proof-domain-v3\n{domain_def.name}\n".encode("utf-8"))
    for entry in entries:
        if path_in_domain(entry.path, domain_def, embedded_rust=embedded):
            hasher.update(f"{entry.mode} {entry.blob_sha} {entry.path}\n".encode("utf-8"))
    return hasher.hexdigest()[:DIGEST_HEX]


def compute_domain_digest(repo: Path, rev: str, domain_def: DomainDef) -> str:
    """Compute canonical 32-hex SHA-256 digest of all inputs of `domain_def` at `rev`."""
    cache_key = _DomainDigestKey(repo.resolve(), rev, domain_def) if _SHA40.fullmatch(rev) is not None else None
    if cache_key is not None:
        cached = _SCAN_CACHES.domain_digests.get(cache_key)
        if cached is not None:
            return cached
    entries = _ls_tree(repo, rev)
    embedded: frozenset[str] = (
        _embedded_rust_paths_at(repo, rev, entries)
        if domain_def.include_mandatory is DomainClassifier.RUST_WORKSPACE
        else frozenset()
    )
    digest = _digest_domain_entries(entries, domain_def, embedded)
    if cache_key is not None:
        if len(_SCAN_CACHES.domain_digests) >= _MAX_SCAN_CACHE_ENTRIES:
            _SCAN_CACHES.domain_digests.clear()
        _SCAN_CACHES.domain_digests[cache_key] = digest
    return digest


def compute_policy_digests(repo: Path, rev: str, policy: ProofPolicy) -> tuple[DomainDigest, ...]:
    """Compute canonical 32-hex digests for every domain declared in `policy` at `rev`."""
    entries = _ls_tree(repo, rev)
    needs_embedded = any(d.include_mandatory is DomainClassifier.RUST_WORKSPACE for d in policy.domains)
    embedded: frozenset[str] = _embedded_rust_paths_at(repo, rev, entries) if needs_embedded else frozenset()
    empty: frozenset[str] = frozenset()
    return tuple(
        DomainDigest(
            domain=dom.name,
            digest=_digest_domain_entries(
                entries,
                dom,
                embedded if dom.include_mandatory is DomainClassifier.RUST_WORKSPACE else empty,
            ),
        )
        for dom in sorted(policy.domains, key=lambda d: d.name)
    )


def domain_changed(repo: Path, rev_a: str, rev_b: str, domain_def: DomainDef) -> bool:
    """Return True if ANY input of `domain_def` differs between `rev_a` and `rev_b` (fail-closed)."""
    raw_diff = _git(repo, "diff", "--name-only", "-z", "--no-renames", rev_a, rev_b)
    if raw_diff is None:
        return True
    changed = [p for p in raw_diff.split("\0") if p]
    if not changed:
        return False
    if any(path_in_domain(path, domain_def) for path in changed):
        return True
    entries_a = _ls_tree(repo, rev_a)
    entries_b = _ls_tree(repo, rev_b)
    embedded_a: frozenset[str]
    embedded_b: frozenset[str]
    if domain_def.include_mandatory is DomainClassifier.RUST_WORKSPACE:
        embedded_a = _embedded_rust_paths_at(repo, rev_a, entries_a)
        embedded_b = _embedded_rust_paths_at(repo, rev_b, entries_b)
    else:
        embedded_a = frozenset()
        embedded_b = frozenset()
    embedded = embedded_a | embedded_b
    if any(path_in_domain(path, domain_def, embedded_rust=embedded) for path in changed):
        return True
    return _digest_domain_entries(entries_a, domain_def, embedded_a) != _digest_domain_entries(
        entries_b, domain_def, embedded_b
    )


# ── Single-commit `Ci-Proof:` v3 verification ────────────────────────────────


def _verify_stamp_auth(
    proof: CiProof, surface: SurfaceDef, *, allow_stamp: bool, current: float, max_age_seconds: float
) -> ProofStatus | None:
    if proof.compute_stamp() != proof.auth.val:
        return ProofStatus(proof.surface, ProofState.BAD_STAMP, "stamp does not match the record")
    if surface.stage == "test":
        return ProofStatus(
            proof.surface, ProofState.UNTRUSTED_AUTH, "GATE-019: local stamp cannot attest test-stage surfaces"
        )
    if not allow_stamp:
        return ProofStatus(proof.surface, ProofState.UNTRUSTED_AUTH, "local stamp not accepted for this PR trust")
    if not fresh(proof.at, current, max_age_seconds):
        return ProofStatus(proof.surface, ProofState.STALE, "execution timestamp is expired or outside skew bound")
    return None


def _verify_ed25519_auth(
    proof: CiProof,
    policy: ProofPolicy,
    *,
    current: float,
    max_age_seconds: float,
    ed25519_verifier: Ed25519VerifierFn | None,
) -> ProofStatus | None:
    matched_key = next((k for k in policy.worker_keys if k.startswith(proof.auth.kid)), None)
    if matched_key is None or ed25519_verifier is None or not ed25519_verifier(proof, matched_key):
        return ProofStatus(proof.surface, ProofState.BAD_SIGNATURE, "ed25519 worker signature did not verify")
    if not fresh(proof.at, current, max_age_seconds):
        return ProofStatus(proof.surface, ProofState.STALE, "execution timestamp is expired or outside skew bound")
    return None


def _verify_oidc_auth(
    proof: CiProof, *, current: float, max_age_seconds: float, oidc_verifier: OidcVerifierFn | None
) -> ProofStatus | None:
    if oidc_verifier is None:
        return ProofStatus(proof.surface, ProofState.BAD_SIGNATURE, "no OIDC bundle verifier available")
    check = oidc_verifier(proof.auth.bundle, proof.scope, proof.tree, proof.surface, proof.domains)
    if not check.ok:
        return ProofStatus(proof.surface, ProofState.BAD_SIGNATURE, check.detail)
    if not fresh(check.not_before, current, max_age_seconds):
        return ProofStatus(proof.surface, ProofState.STALE, "Fulcio certificate notBefore is expired or skewed")
    return None


def _verify_auth(
    proof: CiProof,
    surface: SurfaceDef,
    policy: ProofPolicy,
    *,
    allow_stamp: bool,
    current: float,
    max_age_seconds: float,
    oidc_verifier: OidcVerifierFn | None,
    ed25519_verifier: Ed25519VerifierFn | None,
) -> ProofStatus | None:
    """Validate `proof.auth` exhaustively over `AuthKind`; return error `ProofStatus` or None."""
    kind = proof.auth.kind
    if kind is AuthKind.STAMP:
        return _verify_stamp_auth(
            proof, surface, allow_stamp=allow_stamp, current=current, max_age_seconds=max_age_seconds
        )
    if kind is AuthKind.ED25519:
        return _verify_ed25519_auth(
            proof, policy, current=current, max_age_seconds=max_age_seconds, ed25519_verifier=ed25519_verifier
        )
    return _verify_oidc_auth(proof, current=current, max_age_seconds=max_age_seconds, oidc_verifier=oidc_verifier)


def _verify_domains_live(repo: Path, sha: str, proof: CiProof, surface: SurfaceDef, policy: ProofPolicy) -> str | None:
    """Recompute every claimed & required domain digest live from git at `sha`."""
    for req_dom in surface.proves_domains:
        if proof.domain_digest(req_dom) is None:
            return f"missing required domain digest '{req_dom}' for surface '{surface.name}'"
    for item in proof.domains:
        dom_def = policy.domain(item.domain)
        if dom_def is None:
            return f"undeclared domain '{item.domain}' in Ci-Proof"
        live = compute_domain_digest(repo, sha, dom_def)
        if live != item.digest:
            return f"domain '{item.domain}' digest mismatch (proof={item.digest[:12]}, live={live[:12]})"
    return None


def _verify_single_proof(
    repo: Path,
    sha: str,
    tree: str,
    parents: tuple[str, ...],
    proof: CiProof,
    policy: ProofPolicy,
    *,
    seen_surfaces: set[str],
    allow_stamp: bool,
    expected_scope: str | None,
    current: float,
    max_age_seconds: float,
    oidc_verifier: OidcVerifierFn | None,
    ed25519_verifier: Ed25519VerifierFn | None,
) -> ProofStatus:
    surface = policy.surface(proof.surface)
    if surface is None:
        return ProofStatus(proof.surface, ProofState.UNDECLARED_SURFACE, "surface not declared in base policy")
    if proof.surface in seen_surfaces:
        return ProofStatus(proof.surface, ProofState.DUPLICATE, "surface attested more than once on commit")
    seen_surfaces.add(proof.surface)
    if proof.cmd != surface.canonical_cmd:
        return ProofStatus(
            proof.surface, ProofState.CMD_MISMATCH, f"cmd {proof.cmd!r} != declared {surface.canonical_cmd!r}"
        )
    if proof.tree != tree:
        return ProofStatus(
            proof.surface, ProofState.WRONG_TREE, f"attests tree {proof.tree[:12]}, commit has {tree[:12]}"
        )
    if proof.parents != parents:
        return ProofStatus(proof.surface, ProofState.WRONG_PARENTS, "attested on other parents")
    if expected_scope and proof.scope.casefold() != expected_scope.casefold():
        return ProofStatus(
            proof.surface, ProofState.WRONG_SCOPE, f"scope {proof.scope!r} != expected {expected_scope!r}"
        )
    auth_err = _verify_auth(
        proof,
        surface,
        policy,
        allow_stamp=allow_stamp,
        current=current,
        max_age_seconds=max_age_seconds,
        oidc_verifier=oidc_verifier,
        ed25519_verifier=ed25519_verifier,
    )
    if auth_err is not None:
        return auth_err
    dom_err = _verify_domains_live(repo, sha, proof, surface, policy)
    if dom_err is not None:
        return ProofStatus(proof.surface, ProofState.DOMAIN_MISMATCH, dom_err)
    return ProofStatus(
        proof.surface,
        ProofState.VALID,
        f"proved via {proof.auth.kind.value} on {proof.host}",
        domains=surface.proves_domains,
    )


def verify_proof_on_commit(
    repo: Path,
    sha: str,
    policy: ProofPolicy,
    *,
    allow_stamp: bool = True,
    expected_scope: str | None = None,
    max_age_hours: float = DEFAULT_MAX_AGE_HOURS,
    now: float | None = None,
    oidc_verifier: OidcVerifierFn | None = None,
    ed25519_verifier: Ed25519VerifierFn | None = None,
) -> CommitProofs:
    """Verify all `Ci-Proof:` v3 trailers directly present on `sha`."""
    current = time.time() if now is None else now
    message = _git(repo, "log", "-1", "--format=%B", sha) or ""
    tree = (_git(repo, "rev-parse", f"{sha}^{{tree}}") or "").strip()
    parents = tuple((_git(repo, "log", "-1", "--format=%P", sha) or "").split())
    parsed = parse_proof_trailers(message)
    malformed = tuple(item.error for item in parsed if item.error is not None)
    seen: set[str] = set()
    statuses: list[ProofStatus] = []
    for item in parsed:
        if item.proof is None:
            continue
        statuses.append(
            _verify_single_proof(
                repo,
                sha,
                tree,
                parents,
                item.proof,
                policy,
                seen_surfaces=seen,
                allow_stamp=allow_stamp,
                expected_scope=expected_scope,
                current=current,
                max_age_seconds=max_age_hours * 3600.0,
                oidc_verifier=oidc_verifier,
                ed25519_verifier=ed25519_verifier,
            )
        )
    return CommitProofs(sha=sha, statuses=tuple(statuses), malformed=malformed)


# ── Bounded Git-DAG compositional walking ────────────────────────────────────


def _diff_name_set(repo: Path, left: str, right: str) -> frozenset[str] | None:
    out = _git(repo, "diff", "--name-only", "--no-renames", left, right)
    if out is None:
        return None
    return frozenset(p for p in out.splitlines() if p)


def _is_evil_merge(repo: Path, commit_sha: str, parents: tuple[str, ...]) -> str | None:
    """Return an error reason if 2-parent merge `commit_sha` introduces edits outside parent diffs."""
    if len(parents) < 2:
        return None
    if len(parents) > 2:
        return f"octopus merge {commit_sha[:12]} ({len(parents)} parents) cannot compose proofs"
    p1, p2 = parents[0], parents[1]
    base = (_git(repo, "merge-base", p1, p2) or "").strip()
    if not base:
        return f"cannot compute merge-base for merge {commit_sha[:12]}"
    d_b_p1 = _diff_name_set(repo, base, p1)
    d_b_p2 = _diff_name_set(repo, base, p2)
    d_p1_m = _diff_name_set(repo, p1, commit_sha)
    d_p2_m = _diff_name_set(repo, p2, commit_sha)
    if d_b_p1 is None or d_b_p2 is None or d_p1_m is None or d_p2_m is None:
        return f"cannot diff merge {commit_sha[:12]}"
    extra_vs_p1 = sorted(d_p1_m - d_b_p2)
    extra_vs_p2 = sorted(d_p2_m - d_b_p1)
    if extra_vs_p1 or extra_vs_p2:
        offender = (extra_vs_p1 or extra_vs_p2)[0]
        return f"evil merge {commit_sha[:12]} modifies {offender} outside parent diffs"
    return None


def _surface_barrier_hit(
    repo: Path,
    ancestor_sha: str,
    head_sha: str,
    trust_surfaces: tuple[str, ...],
    *,
    waive_non_owner_surfaces: bool,
) -> bool:
    if ancestor_sha == head_sha:
        return False
    diff_paths = _diff_name_set(repo, ancestor_sha, head_sha)
    if diff_paths is None:
        return True
    for path in diff_paths:
        if path in OWNER_FIXED_SURFACES:
            return True
        if not waive_non_owner_surfaces and any(
            path == pat or glob_to_regex(pat).match(path) is not None for pat in trust_surfaces
        ):
            return True
    return False


def _legacy_domains_at_commit(
    repo: Path,
    sha: str,
    legacy_definition: Definition | None,
    policy: ProofPolicy,
    *,
    allow_stamp: bool,
    max_age_hours: float,
    now: float,
) -> tuple[str, ...]:
    """Map valid legacy `Ci-Attestation:` gates on `sha` to `policy` domain names."""
    if not allow_stamp or legacy_definition is None:
        return ()
    from ci_lint.attestations import verify_commit as verify_legacy  # noqa: PLC0415

    ages: dict[str, float] = {entry.lane: entry.max_age_hours for entry in legacy_definition.lane_max_ages}
    for gate in legacy_definition.gates:
        ages.setdefault(gate.lane, max_age_hours)
    verdict = verify_legacy(repo, sha, legacy_definition, max_age_hours=ages, now=now)
    if verdict.malformed:
        return ()
    valid_set = frozenset(verdict.valid)
    matched: list[str] = []
    for dom in policy.domains:
        eco = "general" if dom.name == "guards" else dom.name
        eco_gates = [g.path for g in legacy_definition.gates if g.path.startswith(f"{eco}/")]
        if eco_gates and all(g in valid_set for g in eco_gates):
            matched.append(dom.name)
    return tuple(matched)


def _node_tamper_problems(repo: Path, sha: str) -> tuple[str, ...]:
    """Check unreadable or bad-stamp trailers (both `Ci-Proof:` and legacy `Ci-Attestation:`) on `sha`."""
    from ci_lint.attestations import parse_trailers as parse_legacy_trailers  # noqa: PLC0415
    from ci_lint.attestations import unreadable_records  # noqa: PLC0415

    message = _git(repo, "log", "-1", "--format=%B", sha)
    if message is None:
        return ()
    problems: list[str] = list(unreadable_records(message))
    for item in parse_legacy_trailers(message):
        if item.attestation is not None and item.attestation.compute_stamp() != item.attestation.stamp:
            problems.append(f"{item.attestation.gate}: bad-stamp: stamp does not match the record")
    for p_item in parse_proof_trailers(message):
        if (
            p_item.proof is not None
            and p_item.proof.auth.kind is AuthKind.STAMP
            and p_item.proof.compute_stamp() != p_item.proof.auth.val
        ):
            problems.append(f"{p_item.proof.surface}: bad-stamp: Ci-Proof stamp does not match the record")
    return tuple(problems)


def _try_transfer_domain(
    repo: Path,
    ancestor_sha: str,
    head_sha: str,
    dom_def: DomainDef,
    head_digest: str,
    *,
    source: EvidenceSource,
    detail: str,
    claimed_digest: str | None = None,
) -> DomainResolution | None:
    live_ancestor = compute_domain_digest(repo, ancestor_sha, dom_def)
    if claimed_digest is not None and claimed_digest != live_ancestor:
        return None
    if live_ancestor != head_digest:
        return None
    if ancestor_sha != head_sha and domain_changed(repo, ancestor_sha, head_sha, dom_def):
        return None
    return DomainResolution(
        domain=dom_def.name,
        satisfied=True,
        source=source,
        anchor_sha=ancestor_sha,
        head_digest=head_digest,
        detail=detail,
    )


def _apply_external_receipts(
    repo: Path,
    node_sha: str,
    head_sha: str,
    node_tree: str,
    policy: ProofPolicy,
    receipts: tuple[ExternalPrReceipt, ...],
    pending: set[str],
    resolved: dict[str, DomainResolution],
    head_digests: dict[str, str],
    *,
    expected_scope: str | None,
    current: float,
    max_age_seconds: float,
) -> None:
    for receipt in receipts:
        if receipt.head_tree != node_tree:
            continue
        if receipt.head_sha and receipt.head_sha != node_sha:
            continue
        if expected_scope and receipt.repo_slug.casefold() != expected_scope.casefold():
            continue
        if not fresh(receipt.signed_at, current, max_age_seconds):
            continue
        for dom_digest in receipt.domains:
            if dom_digest.domain not in pending:
                continue
            dom_def = policy.domain(dom_digest.domain)
            if dom_def is None:
                continue
            hit = _try_transfer_domain(
                repo,
                node_sha,
                head_sha,
                dom_def,
                head_digests[dom_def.name],
                source=receipt.source,
                detail=f"OIDC PR receipt ({receipt.workflow_path}:{receipt.job_name}) at {node_sha[:12]}",
                claimed_digest=dom_digest.digest,
            )
            if hit is not None:
                resolved[dom_def.name] = hit
                pending.discard(dom_def.name)


def _apply_base_anchor(
    repo: Path,
    node_sha: str,
    head_sha: str,
    policy: ProofPolicy,
    base_anchor: BaseAnchor,
    pending: set[str],
    resolved: dict[str, DomainResolution],
    head_digests: dict[str, str],
) -> None:
    allowed = frozenset(base_anchor.domains) if base_anchor.domains else frozenset(d.name for d in policy.domains)
    for dom_name in sorted(pending):
        if dom_name not in allowed:
            continue
        dom_def = policy.domain(dom_name)
        if dom_def is None:
            continue
        hit = _try_transfer_domain(
            repo,
            node_sha,
            head_sha,
            dom_def,
            head_digests[dom_name],
            source=EvidenceSource.PROTECTED_BASE_ANCHOR,
            detail=f"base anchor ({base_anchor.kind.value}) at {node_sha[:12]}: {base_anchor.detail}",
        )
        if hit is not None:
            resolved[dom_name] = hit
            pending.discard(dom_name)


def _finalize_dag_resolution(
    head_sha: str,
    base_sha: str,
    merge_base: str,
    policy: ProofPolicy,
    target_domains: tuple[str, ...],
    head_digests: dict[str, str],
    resolved: dict[str, DomainResolution],
    malformed: list[str],
    errors: list[ProofStatus],
    visited_count: int,
    max_depth_reached: int,
    rejected_reason: str | None = None,
    rejected_detail: str = "",
) -> DagResolution:
    domain_results = tuple(
        resolved.get(
            dom,
            DomainResolution(
                domain=dom,
                satisfied=False,
                source=None,
                anchor_sha=None,
                head_digest=head_digests.get(dom, ""),
                detail="no valid domain proof found in bounded Git DAG",
            ),
        )
        for dom in target_domains
    )
    satisfied_set: frozenset[str] = (
        frozenset()
        if (rejected_reason is not None or malformed)
        else frozenset(item.domain for item in domain_results if item.satisfied)
    )
    satisfied_jobs = tuple(
        job
        for job in policy.jobs()
        if (reqs := policy.required_domains_for_job(job)) and all(d in satisfied_set for d in reqs)
    )
    return DagResolution(
        head_sha=head_sha,
        base_sha=base_sha,
        merge_base=merge_base,
        domains=domain_results,
        satisfied_jobs=satisfied_jobs,
        malformed=tuple(malformed),
        errors=tuple(errors),
        visited_nodes=visited_count,
        max_depth_reached=max_depth_reached,
        rejected_reason=rejected_reason,
        rejected_detail=rejected_detail,
    )


def resolve_proofs(  # noqa: C901
    repo: Path,
    base_sha: str,
    head_sha: str,
    policy: ProofPolicy,
    *,
    legacy_definition: Definition | None = None,
    required_domains: tuple[str, ...] | None = None,
    allow_stamp: bool = True,
    expected_scope: str | None = None,
    max_age_hours: float = DEFAULT_MAX_AGE_HOURS,
    now: float | None = None,
    max_depth: int = DEFAULT_MAX_DEPTH,
    max_nodes: int = DEFAULT_MAX_NODES,
    base_anchor: BaseAnchor | None = None,
    external_receipts: tuple[ExternalPrReceipt, ...] = (),
    oidc_verifier: OidcVerifierFn | None = None,
    ed25519_verifier: Ed25519VerifierFn | None = None,
    trust_surfaces: tuple[str, ...] = (),
    waive_non_owner_surfaces: bool = False,
) -> DagResolution:
    """Bounded BFS Git-DAG compositional proof resolver (`HEAD -> ... -> merge_base`)."""
    current = time.time() if now is None else now
    target_domains = required_domains if required_domains is not None else tuple(d.name for d in policy.domains)
    merge_base = (_git(repo, "merge-base", base_sha, head_sha) or "").strip()
    if not merge_base:
        return _finalize_dag_resolution(
            head_sha,
            base_sha,
            "",
            policy,
            target_domains,
            {},
            {},
            [],
            [],
            0,
            0,
            rejected_reason="base-unavailable",
            rejected_detail=f"cannot compute merge-base between {base_sha[:12]} and {head_sha[:12]}",
        )
    head_digests: dict[str, str] = {
        dom: compute_domain_digest(repo, head_sha, dom_def)
        for dom in target_domains
        if (dom_def := policy.domain(dom)) is not None
    }
    pending: set[str] = set(head_digests)
    resolved: dict[str, DomainResolution] = {}
    malformed: list[str] = []
    errors: list[ProofStatus] = []
    queue: deque[_QueueNode] = deque([_QueueNode(head_sha, 0)])
    visited: set[str] = {head_sha}
    max_depth_seen = 0
    max_age_seconds = max_age_hours * 3600.0
    anchor_verified_at_base = base_anchor is not None and base_anchor.sha == merge_base

    while queue and pending:
        node = queue.popleft()
        max_depth_seen = max(max_depth_seen, node.depth)
        at_merge_base = node.sha == merge_base
        parents = tuple((_git(repo, "log", "-1", "--format=%P", node.sha) or "").split())

        if not (at_merge_base and anchor_verified_at_base):
            tamper = _node_tamper_problems(repo, node.sha)
            if tamper:
                malformed.extend(tamper)
                return _finalize_dag_resolution(
                    head_sha,
                    base_sha,
                    merge_base,
                    policy,
                    target_domains,
                    head_digests,
                    resolved,
                    malformed,
                    errors,
                    len(visited),
                    max_depth_seen,
                    rejected_reason="tampered",
                    rejected_detail="; ".join(tamper),
                )

        if not at_merge_base and len(parents) >= 2:
            evil = _is_evil_merge(repo, node.sha, parents)
            if evil is not None:
                return _finalize_dag_resolution(
                    head_sha,
                    base_sha,
                    merge_base,
                    policy,
                    target_domains,
                    head_digests,
                    resolved,
                    malformed,
                    errors,
                    len(visited),
                    max_depth_seen,
                    rejected_reason="evil-merge",
                    rejected_detail=evil,
                )

        barrier = _surface_barrier_hit(
            repo,
            node.sha,
            head_sha,
            trust_surfaces,
            waive_non_owner_surfaces=waive_non_owner_surfaces,
        )
        if not barrier:
            node_tree = (_git(repo, "rev-parse", f"{node.sha}^{{tree}}") or "").strip()
            proofs = verify_proof_on_commit(
                repo,
                node.sha,
                policy,
                allow_stamp=allow_stamp,
                expected_scope=expected_scope,
                max_age_hours=max_age_hours,
                now=current,
                oidc_verifier=oidc_verifier,
                ed25519_verifier=ed25519_verifier,
            )
            errors.extend(proofs.errors)
            for dom_name in proofs.valid_domains:
                if dom_name not in pending:
                    continue
                dom_def = policy.domain(dom_name)
                if dom_def is None:
                    continue
                hit = _try_transfer_domain(
                    repo,
                    node.sha,
                    head_sha,
                    dom_def,
                    head_digests[dom_name],
                    source=EvidenceSource.CI_PROOF_V3,
                    detail=f"Ci-Proof v3 at {node.sha[:12]}",
                )
                if hit is not None:
                    resolved[dom_name] = hit
                    pending.discard(dom_name)
            if pending and external_receipts and node_tree:
                _apply_external_receipts(
                    repo,
                    node.sha,
                    head_sha,
                    node_tree,
                    policy,
                    external_receipts,
                    pending,
                    resolved,
                    head_digests,
                    expected_scope=expected_scope,
                    current=current,
                    max_age_seconds=max_age_seconds,
                )
            if pending and legacy_definition is not None and not (at_merge_base and anchor_verified_at_base):
                for dom_name in _legacy_domains_at_commit(
                    repo,
                    node.sha,
                    legacy_definition,
                    policy,
                    allow_stamp=allow_stamp,
                    max_age_hours=max_age_hours,
                    now=current,
                ):
                    if dom_name not in pending:
                        continue
                    dom_def = policy.domain(dom_name)
                    if dom_def is None:
                        continue
                    hit = _try_transfer_domain(
                        repo,
                        node.sha,
                        head_sha,
                        dom_def,
                        head_digests[dom_name],
                        source=EvidenceSource.LEGACY_CI_ATTESTATION,
                        detail=f"legacy Ci-Attestation at {node.sha[:12]}",
                    )
                    if hit is not None:
                        resolved[dom_name] = hit
                        pending.discard(dom_name)
            if pending and at_merge_base and anchor_verified_at_base:
                assert base_anchor is not None
                _apply_base_anchor(repo, node.sha, head_sha, policy, base_anchor, pending, resolved, head_digests)

        if at_merge_base or node.depth >= max_depth:
            continue
        for parent in parents:
            if parent in visited or len(visited) >= max_nodes:
                continue
            visited.add(parent)
            queue.append(_QueueNode(parent, node.depth + 1))

    return _finalize_dag_resolution(
        head_sha,
        base_sha,
        merge_base,
        policy,
        target_domains,
        head_digests,
        resolved,
        malformed,
        errors,
        len(visited),
        max_depth_seen,
    )


# ── External-contributor 2-stage PR OIDC receipt & base anchor verification ──


def _api_get_dict(fetch: FetchStatusFn, token: str, path: str) -> dict[str, JsonValue] | None:
    from ci_lint.github_api import GitHubApiError

    try:
        status, body = fetch(f"{_API}{path}", token)
    except GitHubApiError:
        return None
    if status != 200 or not isinstance(body, dict):
        return None
    return body


def _api_str(obj: JsonValue, *keys: str) -> str | None:
    for key in keys:
        obj = obj.get(key) if isinstance(obj, dict) else None
    return obj if isinstance(obj, str) else None


def _api_int(obj: dict[str, JsonValue], key: str) -> int | None:
    val = obj.get(key)
    return val if isinstance(val, int) and not isinstance(val, bool) else None


def _find_pr_attest_run_id(runs_body: dict[str, JsonValue], head_sha: str, workflow_path: str) -> int | None:
    raw_runs = runs_body.get("workflow_runs")
    if not isinstance(raw_runs, list):
        return None
    best_id: int | None = None
    best_created = ""
    for raw in raw_runs:
        if not isinstance(raw, dict):
            continue
        if (
            raw.get("path") != workflow_path
            or raw.get("head_sha") != head_sha
            or raw.get("event") != "pull_request"
            or raw.get("status") != "completed"
        ):
            continue
        run_id = _api_int(raw, "id")
        created = raw.get("created_at")
        if run_id is None or not isinstance(created, str):
            continue
        if created >= best_created:
            best_created = created
            best_id = run_id
    return best_id


def _job_succeeded(jobs_body: dict[str, JsonValue], job_name: str) -> bool:
    raw_jobs = jobs_body.get("jobs")
    if not isinstance(raw_jobs, list):
        return False
    return any(
        isinstance(job, dict)
        and job.get("name") == job_name
        and job.get("status") == "completed"
        and job.get("conclusion") == "success"
        for job in raw_jobs
    )


def _validate_claimed_receipt_payload(
    bundle_payload: dict[str, JsonValue] | None,
    *,
    api_tree: str,
    head_sha: str,
    live_digests: tuple[DomainDigest, ...],
) -> str | None:
    """Reject any fork-supplied artifact metadata that disagrees with API-derived tree/digests."""
    if bundle_payload is None:
        return None
    claimed_tree = bundle_payload.get("head_tree")
    if claimed_tree is not None and claimed_tree != api_tree:
        return f"claimed head_tree {claimed_tree!r} disagrees with API tree {api_tree[:12]}"
    claimed_sha = bundle_payload.get("head_sha")
    if claimed_sha is not None and claimed_sha != head_sha:
        return f"claimed head_sha {claimed_sha!r} disagrees with {head_sha[:12]}"
    claimed_domains = bundle_payload.get("domains")
    if claimed_domains is not None:
        if not isinstance(claimed_domains, dict):
            return "claimed domains payload is not a mapping"
        live_map = {d.domain: d.digest for d in live_digests}
        for name, digest in claimed_domains.items():
            if name not in live_map or live_map[name] != digest:
                return f"claimed domain '{name}' digest disagrees with base-policy live digest"
    return None


def _verify_pr_attest_api_tree(
    repo: Path,
    slug: str,
    head_sha: str,
    *,
    workflow_path: str,
    job_name: str,
    fetch: FetchStatusFn,
    token: str,
) -> ExternalReceiptCheck:
    runs_body = _api_get_dict(fetch, token, f"/repos/{slug}/actions/runs?head_sha={head_sha}&per_page=100")
    if runs_body is None:
        return ExternalReceiptCheck(False, None, "api-unreadable", "cannot read workflow runs from GitHub API")
    run_id = _find_pr_attest_run_id(runs_body, head_sha, workflow_path)
    if run_id is None:
        return ExternalReceiptCheck(
            False, None, "pr-attest-missing", f"no completed pull_request run of {workflow_path} on {head_sha[:12]}"
        )
    jobs_body = _api_get_dict(fetch, token, f"/repos/{slug}/actions/runs/{run_id}/jobs?per_page=100")
    if jobs_body is None or not _job_succeeded(jobs_body, job_name):
        return ExternalReceiptCheck(
            False, None, "pr-attest-failed", f"job {job_name!r} did not conclude success in run {run_id}"
        )
    commit_body = _api_get_dict(fetch, token, f"/repos/{slug}/git/commits/{head_sha}")
    api_tree = _api_str(commit_body, "tree", "sha") if commit_body is not None else None
    if api_tree is None or not _SHA40.fullmatch(api_tree):
        return ExternalReceiptCheck(False, None, "api-unreadable", "cannot derive head_tree from GitHub API")
    local_tree = (_git(repo, "rev-parse", f"{head_sha}^{{tree}}") or "").strip()
    if local_tree != api_tree:
        return ExternalReceiptCheck(
            False, None, "tree-mismatch", f"local git tree {local_tree[:12]} != API tree {api_tree[:12]}"
        )
    return ExternalReceiptCheck(True, None, str(run_id), api_tree)


def verify_external_pr_receipt_from_api(
    repo: Path,
    slug: str,
    head_sha: str,
    *,
    surface_name: str,
    policy: ProofPolicy,
    fetch: FetchStatusFn,
    token: str,
    workflow_path: str = ".github/workflows/ci.yml",
    job_name: str = "pr-attest",
    bundle_sha256: str = "",
    bundle_payload: dict[str, JsonValue] | None = None,
    oidc_verifier: OidcVerifierFn | None = None,
    max_age_hours: float = DEFAULT_MAX_AGE_HOURS,
    now: float | None = None,
) -> ExternalReceiptCheck:
    """Verify an external-contributor 2-stage PR receipt (`pr-attest` + base `workflow_run` OIDC).

    Derives `head_tree` STRICTLY from GitHub API `GET /repos/{slug}/git/commits/{head_sha}`
    and recomputes domain digests live from base policy — never trusting fork-VM JSON fields.
    """
    current = time.time() if now is None else now
    surface_def = policy.surface(surface_name)
    if surface_def is None:
        return ExternalReceiptCheck(False, None, "undeclared-surface", f"surface {surface_name!r} not in base policy")
    api_check = _verify_pr_attest_api_tree(
        repo, slug, head_sha, workflow_path=workflow_path, job_name=job_name, fetch=fetch, token=token
    )
    if not api_check.ok:
        return api_check
    run_id_str, api_tree = api_check.reason, api_check.detail
    live_digests = tuple(
        DomainDigest(domain=dom, digest=compute_domain_digest(repo, head_sha, dom_def))
        for dom in surface_def.proves_domains
        if (dom_def := policy.domain(dom)) is not None
    )
    tamper_err = _validate_claimed_receipt_payload(
        bundle_payload, api_tree=api_tree, head_sha=head_sha, live_digests=live_digests
    )
    if tamper_err is not None:
        return ExternalReceiptCheck(False, None, "tampered-receipt", tamper_err)
    signed_at = int(current)
    if oidc_verifier is not None:
        if not _HEX64.fullmatch(bundle_sha256):
            return ExternalReceiptCheck(False, None, "bad-signature", "missing or invalid 64-hex OIDC bundle digest")
        oidc_check = oidc_verifier(bundle_sha256, slug, api_tree, surface_name, live_digests)
        if not oidc_check.ok:
            return ExternalReceiptCheck(False, None, "bad-signature", oidc_check.detail)
        if not fresh(oidc_check.not_before, current, max_age_hours * 3600.0):
            return ExternalReceiptCheck(False, None, "stale", "OIDC receipt Fulcio notBefore is expired")
        signed_at = oidc_check.not_before
    receipt = ExternalPrReceipt(
        repo_slug=slug,
        head_sha=head_sha,
        head_tree=api_tree,
        workflow_path=workflow_path,
        job_name=job_name,
        surface=surface_name,
        domains=live_digests,
        signed_at=signed_at,
        bundle_sha256=bundle_sha256,
        issuer=f"https://token.actions.githubusercontent.com:{workflow_path}",
    )
    return ExternalReceiptCheck(
        True,
        receipt,
        "verified",
        f"verified {workflow_path}:{job_name} run {run_id_str} bound to API tree {api_tree[:12]}",
    )


def verify_base_anchor_from_api(
    slug: str,
    merge_base_sha: str,
    workflows: tuple[str, ...],
    *,
    fetch: FetchStatusFn,
    token: str,
    oidc_anchor: BaseAnchor | None = None,
    now: float | None = None,
) -> BaseAnchor | None:
    """Verify a protected default-branch base anchor via OIDC signed-lint or green push/merge_group CI."""
    if (
        oidc_anchor is not None
        and oidc_anchor.sha == merge_base_sha
        and oidc_anchor.kind is AnchorKind.OIDC_SIGNED_LINT
    ):
        return oidc_anchor
    if not workflows:
        return None
    body = _api_get_dict(fetch, token, f"/repos/{slug}/actions/runs?head_sha={merge_base_sha}&per_page=100")
    if body is None:
        return None
    raw_runs = body.get("workflow_runs")
    if not isinstance(raw_runs, list):
        return None
    for wf_path in workflows:
        decisive = _decisive_main_conclusions(raw_runs, slug, merge_base_sha, wf_path)
        if not decisive or any(c != "success" for c in decisive):
            return None
    return BaseAnchor(
        sha=merge_base_sha,
        kind=AnchorKind.GREEN_MAIN_CI,
        verified_at=int(time.time() if now is None else now),
        detail=f"green push/merge_group CI on {merge_base_sha[:12]} for {', '.join(workflows)}",
    )


def _decisive_main_conclusions(raw_runs: list[JsonValue], slug: str, sha: str, wf_path: str) -> tuple[str, ...]:
    best_by_event: dict[str, str] = {}
    best_key: dict[str, str] = {}
    for raw in raw_runs:
        if not isinstance(raw, dict):
            continue
        event = raw.get("event")
        if (
            raw.get("path") != wf_path
            or raw.get("head_sha") != sha
            or event not in ("push", "merge_group")
            or raw.get("status") != "completed"
        ):
            continue
        head_repo = _api_str(raw, "head_repository", "full_name")
        if head_repo is not None and head_repo.casefold() != slug.casefold():
            continue
        conclusion = raw.get("conclusion")
        created_at = raw.get("created_at")
        if (
            not isinstance(conclusion, str)
            or not conclusion
            or conclusion in _NO_SIGNAL_CONCLUSIONS
            or not isinstance(created_at, str)
        ):
            continue
        ev_str = str(event)
        if created_at >= best_key.get(ev_str, ""):
            best_key[ev_str] = created_at
            best_by_event[ev_str] = conclusion
    if "push" in best_by_event:
        return (best_by_event["push"],)
    if "merge_group" in best_by_event:
        return (best_by_event["merge_group"],)
    return ()
