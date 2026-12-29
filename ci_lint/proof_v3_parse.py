# pyright: strict
"""Trailer/policy parsing and auth verification helpers for `ci_lint.proof_v3`."""

from __future__ import annotations

import json
import platform
import re
import time
from pathlib import Path
from typing import TYPE_CHECKING

from ci_lint.cargo_messages import JsonValue
from ci_lint.freshness import fresh
from ci_lint.yaml_io import YamlValue

if TYPE_CHECKING:
    from ci_lint.proof_v3 import (
        CiProof,
        DomainDef,
        DomainDigest,
        Ed25519VerifierFn,
        OidcVerifierFn,
        ParsedProofTrailer,
        PolicyParseResult,
        ProofAuth,
        ProofPolicy,
        ProofStatus,
        SurfaceDef,
    )


_SHA40 = re.compile(r"^[0-9a-f]{40}$")
_HEX32 = re.compile(r"^[0-9a-f]{32}$")
_HEX16 = re.compile(r"^[0-9a-f]{16}$")
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_B64URL_SIG = re.compile(r"^[A-Za-z0-9_-]{86}$")
_JOB_REF = re.compile(r"^[^/:]+:[^:]+$")
_PROOF_LINE = re.compile(r"^Ci-Proof:(?P<rest>.*)$", re.MULTILINE)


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
    from ci_lint import proof_v3 as _p  # noqa: PLC0415

    ordered = tuple(sorted(domains, key=lambda d: d.domain))
    base = _p.CiProof(
        v=_p.PROOF_VERSION,
        surface=surface,
        cmd=cmd,
        domains=ordered,
        tree=tree,
        parents=parents,
        scope=scope,
        host=host_label() if host is None else host,
        secs=secs,
        at=int(time.time()) if at is None else at,
        auth=_p.ProofAuth(kind=_p.AuthKind.STAMP) if auth is None else auth,
    )
    return base.stamped() if auth is None else base


def strip_proof_trailers(message: str) -> str:
    from ci_lint import proof_v3 as _p  # noqa: PLC0415

    return "\n".join(line for line in message.splitlines() if not line.startswith(f"{_p.PROOF_TRAILER_KEY}:")) + "\n"


def _parse_stamp_auth(raw_auth: dict[str, JsonValue]) -> ProofAuth:
    from ci_lint import proof_v3 as _p  # noqa: PLC0415

    if set(raw_auth) != {"kind", "val"}:
        raise ValueError("`auth` with kind='stamp' requires exact keys {kind, val}")
    val = raw_auth.get("val")
    if not isinstance(val, str) or not _HEX32.fullmatch(val):
        raise ValueError("`auth.val` for stamp must be 32 lowercase hex chars")
    return _p.ProofAuth(kind=_p.AuthKind.STAMP, val=val)


def _parse_ed25519_auth(raw_auth: dict[str, JsonValue]) -> ProofAuth:
    from ci_lint import proof_v3 as _p  # noqa: PLC0415

    if set(raw_auth) != {"kind", "kid", "val"}:
        raise ValueError("`auth` with kind='ed25519' requires exact keys {kind, kid, val}")
    kid, val = raw_auth.get("kid"), raw_auth.get("val")
    if not isinstance(kid, str) or not _HEX16.fullmatch(kid):
        raise ValueError("`auth.kid` for ed25519 must be 16 lowercase hex chars")
    if not isinstance(val, str) or not _B64URL_SIG.fullmatch(val):
        raise ValueError("`auth.val` for ed25519 must be an 86-char base64url signature")
    return _p.ProofAuth(kind=_p.AuthKind.ED25519, kid=kid, val=val)


def _parse_oidc_auth(raw_auth: dict[str, JsonValue]) -> ProofAuth:
    from ci_lint import proof_v3 as _p  # noqa: PLC0415

    if set(raw_auth) != {"kind", "bundle"}:
        raise ValueError("`auth` with kind='oidc' requires exact keys {kind, bundle}")
    bundle = raw_auth.get("bundle")
    if not isinstance(bundle, str) or not _HEX64.fullmatch(bundle):
        raise ValueError("`auth.bundle` for oidc must be 64 lowercase hex chars")
    return _p.ProofAuth(kind=_p.AuthKind.OIDC, bundle=bundle)


def _parse_auth(raw_auth: JsonValue) -> ProofAuth:
    from ci_lint import proof_v3 as _p  # noqa: PLC0415

    if not isinstance(raw_auth, dict):
        raise ValueError("`auth` must be a JSON object")
    raw_kind = raw_auth.get("kind")
    if not isinstance(raw_kind, str):
        raise ValueError("`auth.kind` must be a string")
    try:
        kind = _p.AuthKind(raw_kind)
    except ValueError as exc:
        raise ValueError(f"unknown `auth.kind` {raw_kind!r}") from exc
    if kind is _p.AuthKind.STAMP:
        return _parse_stamp_auth(raw_auth)
    if kind is _p.AuthKind.ED25519:
        return _parse_ed25519_auth(raw_auth)
    return _parse_oidc_auth(raw_auth)


def _parse_domains(raw_domains: JsonValue) -> tuple[DomainDigest, ...]:
    from ci_lint import proof_v3 as _p  # noqa: PLC0415

    if not isinstance(raw_domains, dict) or not raw_domains:
        raise ValueError("`domains` must be a non-empty JSON object")
    items: list[_p.DomainDigest] = []
    for name in sorted(raw_domains):
        digest = raw_domains[name]
        if not name or not isinstance(digest, str) or not _HEX32.fullmatch(digest):
            raise ValueError(f"`domains[{name!r}]` must be a 32-hex lowercase SHA-256 prefix")
        items.append(_p.DomainDigest(domain=name, digest=digest))
    return tuple(items)


def _parse_proof_object(raw: dict[str, JsonValue]) -> CiProof:
    from ci_lint import proof_v3 as _p  # noqa: PLC0415

    expected_keys = {"v", "surface", "cmd", "domains", "tree", "parents", "scope", "host", "secs", "at", "auth"}
    extra = sorted(set(raw) - expected_keys)
    if extra:
        raise ValueError(f"unknown key(s): {', '.join(extra)}")
    v = raw.get("v")
    if type(v) is not int or v != _p.PROOF_VERSION:
        raise ValueError(f"`v` must be integer {_p.PROOF_VERSION}")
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
    return _p.CiProof(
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
    from ci_lint import proof_v3 as _p  # noqa: PLC0415

    out: list[_p.ParsedProofTrailer] = []
    for match in _PROOF_LINE.finditer(message):
        body = match.group("rest").strip()
        if not (body.startswith("{") and body.endswith("}")):
            why = "the record is cut off" if body.startswith("{") else "expected a JSON object"
            out.append(_p.ParsedProofTrailer(None, f"malformed {_p.PROOF_TRAILER_KEY} trailer: {why}"))
            continue
        try:
            raw: JsonValue = json.loads(body)
            if not isinstance(raw, dict):
                raise ValueError("not a JSON object")
            out.append(_p.ParsedProofTrailer(_parse_proof_object(raw), None))
        except (ValueError, json.JSONDecodeError) as exc:
            out.append(_p.ParsedProofTrailer(None, f"malformed {_p.PROOF_TRAILER_KEY} trailer: {exc}"))
    return tuple(out)


def unreadable_proof_records(message: str) -> tuple[str, ...]:
    """Return an error string for every unreadable `Ci-Proof:` line in `message`."""
    return tuple(item.error for item in parse_proof_trailers(message) if item.error is not None)


def tampered_proof_problems(repo: Path, sha: str) -> tuple[str, ...]:
    """Return problems for any unreadable or bad-stamp `Ci-Proof:` record on `sha`."""
    from ci_lint import proof_v3 as _p  # noqa: PLC0415

    message = _p.git_output(repo, "log", "-1", "--format=%B", sha)
    if message is None:
        return ()
    problems: list[str] = list(unreadable_proof_records(message))
    for item in parse_proof_trailers(message):
        proof = item.proof
        if proof is not None and proof.auth.kind is _p.AuthKind.STAMP and proof.compute_stamp() != proof.auth.val:
            problems.append(f"{proof.surface}: bad-stamp: Ci-Proof stamp does not match the record")
    return tuple(problems)


def _parse_domain_defs(raw_domains: YamlValue, problems: list[str]) -> tuple[DomainDef, ...]:
    from ci_lint import proof_v3 as _p  # noqa: PLC0415

    if not isinstance(raw_domains, dict) or not raw_domains:
        problems.append("`domains` must be a non-empty mapping")
        return ()
    out: list[_p.DomainDef] = []
    for name, body in raw_domains.items():
        if not name or not isinstance(body, dict):
            problems.append(f"domain '{name}' must be a mapping")
            continue
        unknown = sorted(set(body) - {"include-mandatory", "inputs"})
        if unknown:
            problems.append(f"domain '{name}' has unknown key(s) {', '.join(unknown)}")
            continue
        raw_cls = body.get("include-mandatory", _p.DomainClassifier.CUSTOM.value)
        if not isinstance(raw_cls, str):
            problems.append(f"domain '{name}' has non-string `include-mandatory`")
            continue
        try:
            classifier = _p.DomainClassifier(raw_cls)
        except ValueError:
            valid = ", ".join(c.value for c in _p.DomainClassifier)
            problems.append(f"domain '{name}' has unknown `include-mandatory` {raw_cls!r} (expected {valid})")
            continue
        raw_inputs = body.get("inputs")
        inputs: tuple[str, ...] = ()
        if raw_inputs is not None:
            parsed_inputs = _p.parse_yaml_str_tuple(raw_inputs)
            if parsed_inputs is None:
                problems.append(f"domain '{name}' `inputs` must be a list of non-empty glob strings")
                continue
            inputs = parsed_inputs
        if classifier is _p.DomainClassifier.CUSTOM and not inputs:
            problems.append(f"domain '{name}' uses custom classifier without any `inputs` globs")
            continue
        out.append(_p.DomainDef(name=name, include_mandatory=classifier, inputs=inputs))
    return tuple(out)


def _parse_surface_cmd(name: str, raw_cmd: YamlValue, problems: list[str]) -> tuple[str, ...] | None:
    from ci_lint import proof_v3 as _p  # noqa: PLC0415

    if isinstance(raw_cmd, str) and raw_cmd.strip():
        return tuple(raw_cmd.split())
    parsed = _p.parse_yaml_str_tuple(raw_cmd)
    if parsed:
        return parsed
    problems.append(f"surface '{name}' must declare a non-empty `cmd`")
    return None


def _parse_surface_defs(
    raw_surfaces: YamlValue, declared_domains: frozenset[str], problems: list[str]
) -> tuple[SurfaceDef, ...]:
    from ci_lint import proof_v3 as _p  # noqa: PLC0415

    if not isinstance(raw_surfaces, dict) or not raw_surfaces:
        problems.append("`surfaces` must be a non-empty mapping")
        return ()
    out: list[_p.SurfaceDef] = []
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
        proves_domains = _p.parse_yaml_str_tuple(body.get("proves-domains"))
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
            _p.SurfaceDef(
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
    from ci_lint import proof_v3 as _p  # noqa: PLC0415

    if raw is None:
        return ()
    parsed = _p.parse_yaml_str_tuple(raw)
    if parsed is None:
        problems.append(f"surface '{name}' `proves-jobs` must be a list of '<workflow>:<job>' strings")
        return None
    bad = [j for j in parsed if not _JOB_REF.match(j)]
    if bad:
        problems.append(f"surface '{name}' `proves-jobs` has invalid job ref(s) {', '.join(bad)}")
        return None
    return parsed


def _parse_optional_str_list(name: str, field: str, raw: YamlValue, problems: list[str]) -> tuple[str, ...] | None:
    from ci_lint import proof_v3 as _p  # noqa: PLC0415

    if raw is None:
        return ()
    parsed = _p.parse_yaml_str_tuple(raw)
    if parsed is None:
        problems.append(f"surface '{name}' `{field}` must be a list of non-empty strings")
        return None
    return parsed


def parse_proof_policy(doc: dict[str, YamlValue]) -> PolicyParseResult:
    """Parse optional `domains:` + `surfaces:` sections from `ci-attestations.yml`."""
    from ci_lint import proof_v3 as _p  # noqa: PLC0415

    has_domains = "domains" in doc
    has_surfaces = "surfaces" in doc
    if not has_domains and not has_surfaces:
        return _p.PolicyParseResult(None, ())
    problems: list[str] = []
    if not has_domains or not has_surfaces:
        problems.append("`domains` and `surfaces` must be declared together")
        return _p.PolicyParseResult(None, tuple(problems))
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
    return _p.PolicyParseResult(_p.ProofPolicy(domains, surfaces, worker_keys, repository), tuple(problems))


def _verify_stamp_auth(
    proof: CiProof, surface: SurfaceDef, *, allow_stamp: bool, current: float, max_age_seconds: float
) -> ProofStatus | None:
    from ci_lint import proof_v3 as _p  # noqa: PLC0415

    if proof.compute_stamp() != proof.auth.val:
        return _p.ProofStatus(proof.surface, _p.ProofState.BAD_STAMP, "stamp does not match the record")
    if surface.stage == "test":
        return _p.ProofStatus(
            proof.surface, _p.ProofState.UNTRUSTED_AUTH, "GATE-019: local stamp cannot attest test-stage surfaces"
        )
    if not allow_stamp:
        return _p.ProofStatus(proof.surface, _p.ProofState.UNTRUSTED_AUTH, "local stamp not accepted for this PR trust")
    if not fresh(proof.at, current, max_age_seconds):
        return _p.ProofStatus(
            proof.surface, _p.ProofState.STALE, "execution timestamp is expired or outside skew bound"
        )
    return None


def _verify_ed25519_auth(
    proof: CiProof,
    policy: ProofPolicy,
    *,
    current: float,
    max_age_seconds: float,
    ed25519_verifier: Ed25519VerifierFn | None,
) -> ProofStatus | None:
    from ci_lint import proof_v3 as _p  # noqa: PLC0415

    matched_key = next((k for k in policy.worker_keys if k.startswith(proof.auth.kid)), None)
    if matched_key is None or ed25519_verifier is None or not ed25519_verifier(proof, matched_key):
        return _p.ProofStatus(proof.surface, _p.ProofState.BAD_SIGNATURE, "ed25519 worker signature did not verify")
    if not fresh(proof.at, current, max_age_seconds):
        return _p.ProofStatus(
            proof.surface, _p.ProofState.STALE, "execution timestamp is expired or outside skew bound"
        )
    return None


def _verify_oidc_auth(
    proof: CiProof, *, current: float, max_age_seconds: float, oidc_verifier: OidcVerifierFn | None
) -> ProofStatus | None:
    from ci_lint import proof_v3 as _p  # noqa: PLC0415

    if oidc_verifier is None:
        return _p.ProofStatus(proof.surface, _p.ProofState.BAD_SIGNATURE, "no OIDC bundle verifier available")
    check = oidc_verifier(proof.auth.bundle, proof.scope, proof.tree, proof.surface, proof.domains)
    if not check.ok:
        return _p.ProofStatus(proof.surface, _p.ProofState.BAD_SIGNATURE, check.detail)
    if not fresh(check.not_before, current, max_age_seconds):
        return _p.ProofStatus(proof.surface, _p.ProofState.STALE, "Fulcio certificate notBefore is expired or skewed")
    return None


def verify_auth(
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
    from ci_lint import proof_v3 as _p  # noqa: PLC0415

    kind = proof.auth.kind
    if kind is _p.AuthKind.STAMP:
        return _verify_stamp_auth(
            proof, surface, allow_stamp=allow_stamp, current=current, max_age_seconds=max_age_seconds
        )
    if kind is _p.AuthKind.ED25519:
        return _verify_ed25519_auth(
            proof, policy, current=current, max_age_seconds=max_age_seconds, ed25519_verifier=ed25519_verifier
        )
    return _verify_oidc_auth(proof, current=current, max_age_seconds=max_age_seconds, oidc_verifier=oidc_verifier)


def verify_domains_live(repo: Path, sha: str, proof: CiProof, surface: SurfaceDef, policy: ProofPolicy) -> str | None:
    """Recompute every claimed & required domain digest live from git at `sha`."""
    from ci_lint import proof_v3 as _p  # noqa: PLC0415

    for req_dom in surface.proves_domains:
        if proof.domain_digest(req_dom) is None:
            return f"missing required domain digest '{req_dom}' for surface '{surface.name}'"
    for item in proof.domains:
        dom_def = policy.domain(item.domain)
        if dom_def is None:
            return f"undeclared domain '{item.domain}' in Ci-Proof"
        live = _p.compute_domain_digest(repo, sha, dom_def)
        if live != item.digest:
            return f"domain '{item.domain}' digest mismatch (proof={item.digest[:12]}, live={live[:12]})"
    return None
