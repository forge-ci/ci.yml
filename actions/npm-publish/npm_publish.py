#!/usr/bin/env python3
"""Publish one npm package with OIDC trusted publishing (REL-013).

The logic behind `forge-ci/ci.yml/actions/npm-publish`, ported and
generalized from forge-ci/soldr `.github/scripts/publish_npm_package.py`.
Standard library only; every subprocess, HTTP, clock and sleep call goes
through an injectable seam so the unit tests run with no network and no npm.

Why each guard exists (docs/policy-general.md, REL-013):

- npm rejects provenance from self-hosted runners (`E422 ... Only
  "github-hosted" runners are supported when publishing with provenance`),
  and trusted publishing always attaches provenance, so the step fails fast
  unless `RUNNER_ENVIRONMENT` is `github-hosted`.
- The OIDC exchange needs `id-token: write`; without it the runner exposes no
  `ACTIONS_ID_TOKEN_REQUEST_URL` and npm falls back to ENEEDAUTH.
- npm derives the token audience and the exchange URL from its `registry`
  setting, so every npm call pins `--registry https://registry.npmjs.org/`
  and an inherited proxy `npm_config_registry` cannot break the exchange.
- `actions/setup-node` with `registry-url` and no token writes a dummy
  `NODE_AUTH_TOKEN`; npm sends it instead of using OIDC (E404). The dummy
  value is dropped from the publish environment.
- Re-dispatching a release is safe: `name@version` already on the registry
  is a skip, not a failure.
- The registry can take minutes to serve a fresh version, so a successful
  publish is confirmed by polling `registry.npmjs.org/<name>/<version>`.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tarfile
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import quote
from urllib.request import Request, urlopen

RULE = "REL-013"
POLICY = "https://github.com/forge-ci/ci.yml/blob/main/docs/policy-general.md"
REGISTRY = "https://registry.npmjs.org/"
MIN_NPM = (11, 5, 1)
POLL_TIMEOUT_SECONDS = 300.0
POLL_INITIAL_DELAY = 5.0
POLL_MAX_DELAY = 30.0
DUMMY_NODE_AUTH_TOKEN = "XXXXX-XXXXX-XXXXX-XXXXX"
OIDC_FAILURE_MARKERS = ("oidc", "eneedauth", "trusted publish", "e404")
_VERSION_RE = re.compile(r"(\d+)\.(\d+)\.(\d+)")


class PublishError(Exception):
    """A fail-fast condition; the message is printed as the step's error."""


@dataclass(frozen=True)
class CommandResult:
    returncode: int
    output: str


@dataclass(frozen=True)
class PackageInfo:
    name: str
    version: str

    @property
    def spec(self) -> str:
        return f"{self.name}@{self.version}"


@dataclass(frozen=True)
class Options:
    package: Path
    dist_tag: str
    access: str
    environment: str


@dataclass(frozen=True)
class TrustedPublisherIdentity:
    package: str
    organization: str
    repository_name: str
    workflow_filename: str
    environment: str

    def render(self) -> str:
        return (
            "npm trusted publisher settings this job presents (npmjs.com -> "
            f"{self.package} -> Settings -> Trusted publishing -> GitHub Actions):\n"
            f"  package: {self.package}\n"
            f"  organization or user: {self.organization}\n"
            f"  repository: {self.repository_name}\n"
            f"  workflow filename: {self.workflow_filename}\n"
            f"  environment: {self.environment}"
        )


Runner = Callable[[Sequence[str], Mapping[str, str]], CommandResult]
HttpStatus = Callable[[str], int]
Clock = Callable[[], float]
Sleep = Callable[[float], None]


@dataclass(frozen=True)
class Seams:
    run: Runner
    http_status: HttpStatus
    clock: Clock
    sleep: Sleep
    env: Mapping[str, str]


def run_streaming(argv: Sequence[str], env: Mapping[str, str]) -> CommandResult:
    """Run a command, echoing its combined output live and keeping a copy."""

    lines: list[str] = []
    with subprocess.Popen(
        list(argv),
        env=dict(env),
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        encoding="utf-8",
        errors="replace",
    ) as proc:
        assert proc.stdout is not None
        for line in proc.stdout:
            sys.stdout.write(line)
            lines.append(line)
    sys.stdout.flush()
    return CommandResult(proc.returncode, "".join(lines))


def http_status(url: str) -> int:
    """HTTP status of a GET, or 0 when the registry cannot be reached."""

    request = Request(url, headers={"Accept": "application/json"})
    try:
        with urlopen(request, timeout=15) as response:  # noqa: S310 - fixed https registry URL
            return int(response.status)
    except HTTPError as exc:
        return int(exc.code)
    except (URLError, OSError):
        return 0


def npm(seams: Seams, args: Sequence[str], env: Mapping[str, str] | None = None) -> CommandResult:
    """Every npm call pins the public registry (the OIDC audience follows it)."""

    return seams.run(["npm", *args, "--registry", REGISTRY], seams.env if env is None else env)


def version_url(info: PackageInfo) -> str:
    return f"{REGISTRY}{quote(info.name, safe='@')}/{quote(info.version, safe='')}"


def require_hosted_runner(env: Mapping[str, str]) -> None:
    runner_env = env.get("RUNNER_ENVIRONMENT", "")
    if runner_env != "github-hosted":
        raise PublishError(
            f"{RULE}: npm publish must run on a GitHub-hosted runner (RUNNER_ENVIRONMENT="
            f"{runner_env or '<unset>'!r}). npm rejects provenance from self-hosted runners (E422) and "
            "trusted publishing always attaches provenance. Build on forge, then publish from a hosted "
            f"side job with a literal `runs-on: ubuntu-24.04` that `needs:` the build ({POLICY})."
        )


def require_id_token(env: Mapping[str, str]) -> None:
    if not env.get("ACTIONS_ID_TOKEN_REQUEST_URL"):
        raise PublishError(
            f"{RULE}: ACTIONS_ID_TOKEN_REQUEST_URL is unset, so this job cannot mint the OIDC token npm "
            "trusted publishing exchanges. Grant `permissions: id-token: write` on the publishing job "
            f"({POLICY})."
        )


def require_npm_version(seams: Seams) -> None:
    result = npm(seams, ["--version"])
    match = _VERSION_RE.search(result.output)
    if result.returncode != 0 or match is None:
        raise PublishError("could not read `npm --version`; install npm >= 11.5.1 before publishing")
    found = (int(match.group(1)), int(match.group(2)), int(match.group(3)))
    if found < MIN_NPM:
        raise PublishError(
            f"npm {'.'.join(map(str, found))} is too old for trusted publishing; need >= "
            f"{'.'.join(map(str, MIN_NPM))} (set the action's `npm-version` input)"
        )


def _package_info(document: object, source: str) -> PackageInfo:
    if not isinstance(document, dict):
        raise PublishError(f"{source} is not a JSON object")
    name = document.get("name")  # pyright: ignore[reportUnknownMemberType, reportUnknownVariableType]
    version = document.get("version")  # pyright: ignore[reportUnknownMemberType, reportUnknownVariableType]
    if not isinstance(name, str) or not name or not isinstance(version, str) or not version:
        raise PublishError(f"{source} must declare a string `name` and `version`")
    return PackageInfo(name, version)


def _tarball_manifest(path: Path) -> bytes:
    with tarfile.open(path, "r:gz") as archive:
        for member in archive.getmembers():
            parts = member.name.lstrip("./").split("/")
            if member.isfile() and len(parts) == 2 and parts[1] == "package.json":
                handle = archive.extractfile(member)
                if handle is not None:
                    return handle.read()
    raise PublishError(f"{path} contains no top-level <dir>/package.json")


def read_package(path: Path) -> PackageInfo:
    """Name and version from a package directory or a prebuilt `.tgz`."""

    if path.is_dir():
        manifest = path / "package.json"
        if not manifest.is_file():
            raise PublishError(f"{manifest} does not exist")
        return _package_info(json.loads(manifest.read_text(encoding="utf-8")), str(manifest))
    if path.is_file() and path.name.endswith((".tgz", ".tar.gz")):
        return _package_info(json.loads(_tarball_manifest(path).decode("utf-8")), f"{path}:package.json")
    raise PublishError(f"package input {path} is neither a directory nor a .tgz file")


def trusted_publisher_identity(info: PackageInfo, env: Mapping[str, str], environment: str) -> TrustedPublisherIdentity:
    """The claims this job's GitHub OIDC token presents to npm's exchange."""

    repository = env.get("GITHUB_REPOSITORY", "")
    owner, _, repo = repository.partition("/")
    workflow_path = env.get("GITHUB_WORKFLOW_REF", "").split("@", 1)[0].split("/", 2)[-1]
    return TrustedPublisherIdentity(
        package=info.name,
        organization=owner or "<unset GITHUB_REPOSITORY>",
        repository_name=repo or "<unset GITHUB_REPOSITORY>",
        workflow_filename=Path(workflow_path).name or "<unset GITHUB_WORKFLOW_REF>",
        environment=environment or "<none: pass the action's `environment` input if the job uses one>",
    )


def append_step_summary(env: Mapping[str, str], text: str) -> None:
    summary = env.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as handle:
            handle.write(text + "\n")


def publish_env(env: Mapping[str, str]) -> dict[str, str]:
    child = dict(env)
    child["NPM_CONFIG_LOGLEVEL"] = "verbose"
    for key in ("npm_config_registry", "NPM_CONFIG_REGISTRY"):
        child.pop(key, None)
    if child.get("NODE_AUTH_TOKEN") == DUMMY_NODE_AUTH_TOKEN:
        print("Dropping setup-node's placeholder NODE_AUTH_TOKEN so npm uses OIDC trusted publishing.")
        child.pop("NODE_AUTH_TOKEN")
    return child


def is_oidc_failure(output: str) -> bool:
    lowered = output.lower()
    return any(marker in lowered for marker in OIDC_FAILURE_MARKERS)


def wait_until_visible(info: PackageInfo, seams: Seams, timeout: float = POLL_TIMEOUT_SECONDS) -> None:
    """Poll the version URL with a capped exponential backoff until it is 200."""

    url = version_url(info)
    deadline = seams.clock() + timeout
    delay = POLL_INITIAL_DELAY
    while True:
        status = seams.http_status(url)
        if status == 200:
            print(f"{info.spec} is visible at {url}")
            return
        remaining = deadline - seams.clock()
        if remaining <= 0:
            raise PublishError(
                f"npm publish reported success but {url} still returned HTTP {status} after "
                f"{int(timeout)} s; check https://www.npmjs.com/package/{info.name} before re-dispatching"
            )
        print(f"{info.spec} not visible yet (HTTP {status}); retrying in {min(delay, remaining):.0f} s")
        seams.sleep(min(delay, remaining))
        delay = min(delay * 2, POLL_MAX_DELAY)


def publish(options: Options, seams: Seams) -> bool:
    """Publish the package; False when this exact version is already on npm."""

    require_hosted_runner(seams.env)
    require_id_token(seams.env)
    info = read_package(options.package)
    if seams.http_status(version_url(info)) == 200:
        print(f"{info.spec} is already on {REGISTRY}; skipping npm publish.")
        append_step_summary(seams.env, f"### npm publish\n\n`{info.spec}` was already published; skipped.\n")
        return False
    require_npm_version(seams)
    identity = trusted_publisher_identity(info, seams.env, options.environment)
    args = ["publish", str(options.package), "--access", options.access, "--tag", options.dist_tag]
    result = npm(seams, args, publish_env(seams.env))
    if result.returncode != 0:
        message = f"npm publish of {info.spec} failed (exit {result.returncode})"
        if is_oidc_failure(result.output):
            print(identity.render())
            append_step_summary(
                seams.env,
                f"### npm publish failed: OIDC trusted publishing\n\n```\n{identity.render()}\n```\n",
            )
            message += "; the OIDC exchange was rejected -- compare the trusted-publisher settings printed above"
        raise PublishError(message)
    wait_until_visible(info, seams)
    append_step_summary(seams.env, f"### npm publish\n\nPublished `{info.spec}` (dist-tag `{options.dist_tag}`).\n")
    return True


def options_from_env(env: Mapping[str, str]) -> Options:
    package = env.get("NPM_PUBLISH_PACKAGE", "").strip()
    if not package:
        raise PublishError("the `package` input is required (a package directory or a .tgz path)")
    return Options(
        package=Path(package).resolve(),
        dist_tag=env.get("NPM_PUBLISH_DIST_TAG", "").strip() or "latest",
        access=env.get("NPM_PUBLISH_ACCESS", "").strip() or "public",
        environment=env.get("NPM_PUBLISH_ENVIRONMENT", "").strip(),
    )


def main() -> int:
    seams = Seams(run=run_streaming, http_status=http_status, clock=time.monotonic, sleep=time.sleep, env=os.environ)
    try:
        publish(options_from_env(seams.env), seams)
    except (PublishError, OSError, json.JSONDecodeError, tarfile.TarError) as exc:
        print(f"::error::npm-publish: {exc}")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
