"""REL-014 (forge-ci/ci.yml#632): a version `main` names is published, or pending.

The invariant: if `main` names version X, then X is either a published artifact
or explicitly marked pending, with an owner and a date, in
`version-pending.toml`.

`ci.toml [publish.release]` declares where the repository publishes. An empty
`channels` array declares that it does not publish; nothing is inferred.

Two halves:

- `check_rel_014` (static, no network: precheck and `local-gate lint`) covers
  the declaration and the pending marker, including its expiry.
- `check_rel_014_published` (live: `precheck --live` and `ci-lint audit`) asks
  each declared publication source. An answer other than "present" (200) or
  "absent" (404) is *unknown*: `needs_review`, never a pass or a violation.

Report-only (`needs_review`) by default; `mode = "enforce"` makes the
findings about the repository's own state violations.
"""

from __future__ import annotations

import json
import tomllib
import urllib.parse
from dataclasses import dataclass
from datetime import date, datetime, timedelta, timezone
from enum import Enum
from pathlib import Path

from ci_lint.cargo_messages import JsonValue
from ci_lint.finding import Finding, Status
from ci_lint.github_api import FetchStatusFn, GitHubApiError, HttpResult
from ci_lint.schema import ReleaseDecl
from ci_lint.toml_cursor import TomlValue

RULE = "REL-014"
MARKER_FILE = "version-pending.toml"
_GITHUB_API = "https://api.github.com"

_DECLARE_FIX = (
    'declare `[publish.release] channels = [...]` in ci.toml ("github-release", "crates-io", "pypi", "npm"), '
    "or `channels = []` if this repository publishes nothing"
)


def _today() -> date:
    return datetime.now(timezone.utc).date()


# ── Versions named by the checkout ──────────────────────────────────────────


@dataclass(frozen=True)
class Named:
    """A version (and package name) one manifest names."""

    manifest: str
    version: str
    name: str | None


@dataclass(frozen=True)
class Versions:
    cargo: Named | None
    pyproject: Named | None
    package_json: Named | None

    def all(self) -> tuple[Named, ...]:
        return tuple(n for n in (self.cargo, self.pyproject, self.package_json) if n is not None)

    def for_channel(self, channel: str, version_from: str | None) -> Named | None:
        if channel == "crates-io":
            return self.cargo
        if channel == "pypi":
            return self.pyproject
        if channel == "npm":
            return self.package_json
        chosen = {"cargo": self.cargo, "pyproject": self.pyproject, "package-json": self.package_json}
        if version_from is not None:
            return chosen[version_from]
        return next(iter(self.all()), None)


def _read_toml(path: Path) -> dict[str, TomlValue] | None:
    try:
        with path.open("rb") as handle:
            return tomllib.load(handle)
    except (OSError, ValueError):
        return None


def _table(value: TomlValue | JsonValue) -> dict[str, TomlValue]:
    return value if isinstance(value, dict) else {}


def _text(value: object) -> str | None:
    return value if isinstance(value, str) and value else None


def _cargo(repo_root: Path) -> Named | None:
    data = _read_toml(repo_root / "Cargo.toml")
    if data is None:
        return None
    package = _table(data.get("package"))
    # `version.workspace = true` is a table, so `_text` falls through.
    version = _text(package.get("version")) or _text(
        _table(_table(data.get("workspace")).get("package")).get("version")
    )
    return None if version is None else Named("Cargo.toml", version, _text(package.get("name")))


def _pyproject(repo_root: Path, cargo: Named | None) -> Named | None:
    data = _read_toml(repo_root / "pyproject.toml")
    if data is None:
        return None
    project = _table(data.get("project"))
    name = _text(project.get("name"))
    version = _text(project.get("version"))
    if version is None:
        dynamic = project.get("dynamic")
        backend = _text(_table(data.get("build-system")).get("build-backend"))
        # maturin takes a dynamic version from Cargo.toml.
        if cargo is not None and backend == "maturin" and isinstance(dynamic, list) and "version" in dynamic:
            return Named("Cargo.toml", cargo.version, name)
        return None
    return Named("pyproject.toml", version, name)


def _package_json(repo_root: Path) -> Named | None:
    try:
        data = _table(json.loads((repo_root / "package.json").read_text(encoding="utf-8")))
    except (OSError, ValueError):
        return None
    version = _text(data.get("version"))
    return None if version is None else Named("package.json", version, _text(data.get("name")))


def read_versions(repo_root: Path) -> Versions:
    cargo = _cargo(repo_root)
    return Versions(cargo, _pyproject(repo_root, cargo), _package_json(repo_root))


# ── Pending marker ──────────────────────────────────────────────────────────


@dataclass(frozen=True)
class Marker:
    version: str
    owner: str
    date: date


@dataclass(frozen=True)
class MarkerState:
    """`marker` is set only for a usable marker; `problem` says why not."""

    marker: Marker | None = None
    problem: str | None = None


def _parse_marker(repo_root: Path) -> MarkerState:
    path = repo_root / MARKER_FILE
    if not path.is_file():
        return MarkerState()
    data = _read_toml(path)
    if data is None:
        return MarkerState(problem="is not readable TOML")
    unknown = sorted(set(data) - {"version", "owner", "date"})
    if unknown:
        return MarkerState(problem=f"has unknown keys: {', '.join(unknown)}")
    version = _text(data.get("version"))
    owner = (_text(data.get("owner")) or "").strip()
    raw = data.get("date")
    marked: date | None = None
    if isinstance(raw, date) and not isinstance(raw, datetime):
        marked = raw
    elif isinstance(raw, str):
        try:
            marked = date.fromisoformat(raw)
        except ValueError:
            marked = None
    if version is None or not owner or marked is None:
        return MarkerState(problem="needs a non-empty `version`, a non-empty `owner` and a `date` (YYYY-MM-DD)")
    return MarkerState(marker=Marker(version, owner, marked))


def _marker_state(repo_root: Path, release: ReleaseDecl, named: tuple[str, ...], today: date) -> MarkerState:
    state = _parse_marker(repo_root)
    marker = state.marker
    if marker is None:
        return state
    if marker.version not in named:
        current = ", ".join(named) or "none"
        return MarkerState(problem=f"marks version {marker.version}, but the current version is {current}")
    # One day of slack: an author east of UTC may already be on tomorrow.
    if marker.date > today + timedelta(days=1):
        return MarkerState(problem=f"is dated {marker.date}, in the future")
    if today > marker.date + timedelta(days=release.max_pending_days):
        return MarkerState(
            problem=f"expired: {marker.version} has been pending since {marker.date} (owner {marker.owner}), "
            f"longer than {release.max_pending_days} days"
        )
    return state


def _status(release: ReleaseDecl) -> Status:
    return Status.VIOLATION if release.mode == "enforce" else Status.NEEDS_REVIEW


def _declared_versions(versions: Versions, release: ReleaseDecl) -> tuple[str, ...]:
    found = (versions.for_channel(c, release.version_from) for c in release.channels)
    return tuple(dict.fromkeys(n.version for n in found if n is not None))


# ── Static half ─────────────────────────────────────────────────────────────


def check_rel_014(repo_root: Path, release: ReleaseDecl | None, *, today: date | None = None) -> list[Finding]:
    """Declaration and pending-marker checks. No network."""

    today = today or _today()
    versions = read_versions(repo_root)
    if release is None:
        named = versions.all()
        if not named:
            return []
        return [
            Finding(
                rule=RULE,
                path="ci.toml",
                status=Status.NEEDS_REVIEW,
                message=f"{named[0].manifest} names version {named[0].version}, but ci.toml does not declare "
                "whether this repository publishes it",
                fix=_DECLARE_FIX,
            )
        ]

    out: list[Finding] = []

    def report(path: str, message: str, fix: str) -> None:
        out.append(Finding(rule=RULE, path=path, status=_status(release), message=message, fix=fix))

    if not release.channels:
        if (repo_root / MARKER_FILE).is_file():
            report(
                MARKER_FILE,
                "pending marker in a repository that declares it does not publish",
                f"delete {MARKER_FILE}, or declare the publication channels in [publish.release]",
            )
        return out

    for channel in release.channels:
        if versions.for_channel(channel, release.version_from) is None:
            report(
                "ci.toml",
                f"channel '{channel}' is declared but no manifest names a version for it",
                "name a static version in the channel's manifest (Cargo.toml, pyproject.toml, package.json), "
                "or remove the channel",
            )

    problem = _marker_state(repo_root, release, _declared_versions(versions, release), today).problem
    if problem is not None:
        report(
            MARKER_FILE,
            f"pending marker {problem}",
            f"publish the current version and delete {MARKER_FILE}, or rewrite it with the current version, "
            "an owner and today's date",
        )
    return out


# ── Live half ───────────────────────────────────────────────────────────────


class Presence(str, Enum):
    PRESENT = "present"
    ABSENT = "absent"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class Lookup:
    presence: Presence
    detail: str = ""


@dataclass(frozen=True)
class Sources:
    """Where the live half asks. `public` is given an empty token, so the
    GitHub token is never sent to a package registry."""

    github: FetchStatusFn
    public: FetchStatusFn
    repo_slug: str | None
    token: str | None


def _get(fetch: FetchStatusFn, url: str, token: str) -> HttpResult:
    reply = HttpResult(*fetch(url, token))
    if reply.status not in (200, 404):
        raise GitHubApiError(f"GET {url}: HTTP {reply.status}")
    return reply


def _github_release(sources: Sources, version: str) -> Lookup:
    if not sources.repo_slug or not sources.token:
        return Lookup(Presence.UNKNOWN, "GITHUB_TOKEN and GITHUB_REPOSITORY are required")
    repo = f"{_GITHUB_API}/repos/{sources.repo_slug}"
    # A token that cannot see the repository gets 404 for every release in it.
    status, _ = _get(sources.github, repo, sources.token)
    if status != 200:
        return Lookup(Presence.UNKNOWN, f"{sources.repo_slug} is not visible to this token")
    missing = "no published release"
    for tag in (f"v{version}", version):
        quoted = urllib.parse.quote(tag, safe="")
        status, body = _get(sources.github, f"{repo}/releases/tags/{quoted}", sources.token)
        if status != 200 or _table(body).get("draft"):
            continue
        status, _ = _get(sources.github, f"{repo}/git/ref/tags/{quoted}", sources.token)
        if status == 200:
            return Lookup(Presence.PRESENT)
        missing = f"release {tag} has no tag"
    status, latest = _get(sources.github, f"{repo}/releases/latest", sources.token)
    newest = _text(_table(latest).get("tag_name")) if status == 200 else None
    return Lookup(Presence.ABSENT, f"{missing}; newest release is {newest or 'none'}")


def _registry(sources: Sources, channel: str, name: str, version: str) -> Lookup:
    package = urllib.parse.quote(name, safe="@")
    number = urllib.parse.quote(version, safe="")
    url = {
        "crates-io": f"https://crates.io/api/v1/crates/{package}/{number}",
        "pypi": f"https://pypi.org/pypi/{package}/{number}/json",
        "npm": f"https://registry.npmjs.org/{package}/{number}",
    }[channel]
    status, body = _get(sources.public, url, "")
    if status == 404:
        return Lookup(Presence.ABSENT, f"{channel} has no {name} {version}")
    if channel == "pypi" and _table(body).get("urls") == []:
        return Lookup(Presence.ABSENT, f"pypi release {name} {version} has no files")
    return Lookup(Presence.PRESENT)


def _lookup(sources: Sources, release: ReleaseDecl, channel: str, named: Named) -> Lookup:
    try:
        if channel == "github-release":
            return _github_release(sources, named.version)
        declared = {"crates-io": release.crate, "pypi": release.pypi_name, "npm": release.npm_name}[channel]
        name = declared or named.name
        if name is None:
            return Lookup(Presence.UNKNOWN, "no package name; declare it in [publish.release]")
        return _registry(sources, channel, name, named.version)
    except GitHubApiError as exc:
        return Lookup(Presence.UNKNOWN, str(exc))


def check_rel_014_published(
    repo_root: Path, release: ReleaseDecl | None, sources: Sources, *, today: date | None = None
) -> list[Finding]:
    """Ask each declared channel whether the named version exists there."""

    if release is None or not release.channels:
        return []
    today = today or _today()
    versions = read_versions(repo_root)
    marker = _marker_state(repo_root, release, _declared_versions(versions, release), today).marker
    out: list[Finding] = []
    pending_published = True
    for channel in release.channels:
        named = versions.for_channel(channel, release.version_from)
        if named is None:
            continue  # reported by the static half
        result = _lookup(sources, release, channel, named)
        if marker is not None and named.version == marker.version and result.presence is not Presence.PRESENT:
            pending_published = False
        if result.presence is Presence.UNKNOWN:
            out.append(
                Finding(
                    rule=RULE,
                    path=named.manifest,
                    status=Status.NEEDS_REVIEW,
                    message=f"unknown: could not check {named.version} on {channel}: {result.detail}",
                    fix="re-run once the publication source is reachable; this is neither a pass nor a violation",
                )
            )
        elif result.presence is Presence.ABSENT and (marker is None or marker.version != named.version):
            out.append(
                Finding(
                    rule=RULE,
                    path=named.manifest,
                    status=_status(release),
                    message=f"{named.manifest} names {named.version}, which is not published on {channel}: "
                    f"{result.detail}",
                    fix=f"publish {named.version}, or add {MARKER_FILE} with version, owner and date",
                )
            )
    if marker is not None and pending_published:
        out.append(
            Finding(
                rule=RULE,
                path=MARKER_FILE,
                status=Status.NEEDS_REVIEW,
                message=f"{marker.version} is published; the pending marker is stale",
                fix=f"delete {MARKER_FILE}",
            )
        )
    return out
