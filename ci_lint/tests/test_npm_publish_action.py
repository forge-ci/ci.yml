"""actions/npm-publish/npm_publish.py: hosted-runner OIDC npm publishing (REL-013).

Every npm call, HTTP probe, clock read and sleep goes through fakes: no
network and no real npm.
"""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import sys
import tarfile
import tempfile
import unittest
from collections.abc import Mapping, Sequence
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[2] / "actions" / "npm-publish" / "npm_publish.py"
_SPEC = importlib.util.spec_from_file_location("npm_publish", SCRIPT)
assert _SPEC is not None and _SPEC.loader is not None
npm_publish = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = npm_publish
_SPEC.loader.exec_module(npm_publish)

PKG = "@zackees/soldr"
VERSION = "0.9.69"
VERSION_URL = "https://registry.npmjs.org/@zackees%2Fsoldr/0.9.69"
HOSTED_ENV = {
    "RUNNER_ENVIRONMENT": "github-hosted",
    "ACTIONS_ID_TOKEN_REQUEST_URL": "https://token.actions.example/x",
    "GITHUB_REPOSITORY": "forge-ci/soldr",
    "GITHUB_WORKFLOW_REF": "forge-ci/soldr/.github/workflows/release.yml@refs/tags/v0.9.69",
    "npm_config_registry": "http://172.17.0.1:7879/npm/",
    "NODE_AUTH_TOKEN": "XXXXX-XXXXX-XXXXX-XXXXX",
}


class FakeNpm:
    def __init__(
        self, publish_code: int = 0, publish_output: str = "+ @zackees/soldr@0.9.69\n", version: str = "11.12.1"
    ) -> None:
        self.calls: list[list[str]] = []
        self.envs: list[dict[str, str]] = []
        self.publish_code = publish_code
        self.publish_output = publish_output
        self.version = version

    def __call__(self, argv: Sequence[str], env: Mapping[str, str]) -> object:
        self.calls.append(list(argv))
        self.envs.append(dict(env))
        if "--version" in argv:
            return npm_publish.CommandResult(0, f"{self.version}\n")
        if len(argv) > 1 and argv[1] == "publish":
            return npm_publish.CommandResult(self.publish_code, self.publish_output)
        return npm_publish.CommandResult(1, "unexpected npm call")


class FakeHttp:
    """Returns statuses in order; the last one repeats."""

    def __init__(self, *statuses: int) -> None:
        self.statuses = list(statuses)
        self.urls: list[str] = []

    def __call__(self, url: str) -> int:
        self.urls.append(url)
        return self.statuses.pop(0) if len(self.statuses) > 1 else self.statuses[0]


class FakeClock:
    def __init__(self) -> None:
        self.now = 1000.0
        self.sleeps: list[float] = []

    def clock(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.now += seconds


def _package_dir(root: Path) -> Path:
    pkg = root / "npm"
    pkg.mkdir()
    (pkg / "package.json").write_text(json.dumps({"name": PKG, "version": VERSION}), encoding="utf-8")
    return pkg


def _tarball(root: Path, top: str = "package") -> Path:
    data = json.dumps({"name": PKG, "version": VERSION}).encode()
    path = root / "zackees-soldr-0.9.69.tgz"
    with tarfile.open(path, "w:gz") as archive:
        info = tarfile.TarInfo(f"{top}/package.json")
        info.size = len(data)
        archive.addfile(info, io.BytesIO(data))
    return path


class Harness:
    def __init__(
        self, root: Path, env: Mapping[str, str] | None = None, npm: FakeNpm | None = None, http: FakeHttp | None = None
    ) -> None:
        self.npm = npm or FakeNpm()
        self.http = http or FakeHttp(404, 200)
        self.time = FakeClock()
        self.summary = root / "summary.md"
        merged = dict(HOSTED_ENV if env is None else env)
        merged["GITHUB_STEP_SUMMARY"] = str(self.summary)
        self.seams = npm_publish.Seams(
            run=self.npm, http_status=self.http, clock=self.time.clock, sleep=self.time.sleep, env=merged
        )

    def publish(self, package: Path, environment: str = "release") -> bool:
        options = npm_publish.Options(package=package, dist_tag="latest", access="public", environment=environment)
        with contextlib.redirect_stdout(io.StringIO()) as out:
            try:
                return npm_publish.publish(options, self.seams)
            finally:
                self.stdout = out.getvalue()


class NpmPublishTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_every_npm_call_pins_the_public_registry(self) -> None:
        h = Harness(self.root)
        self.assertTrue(h.publish(_package_dir(self.root)))
        self.assertGreaterEqual(len(h.npm.calls), 2)
        for argv in h.npm.calls:
            self.assertEqual(["--registry", "https://registry.npmjs.org/"], argv[-2:], argv)
        publish = next(c for c in h.npm.calls if c[1] == "publish")
        self.assertEqual(["--access", "public", "--tag", "latest"], publish[3:7])

    def test_publish_env_is_verbose_and_drops_proxy_and_dummy_token(self) -> None:
        h = Harness(self.root)
        h.publish(_package_dir(self.root))
        env = h.npm.envs[[c[1] for c in h.npm.calls].index("publish")]
        self.assertEqual("verbose", env["NPM_CONFIG_LOGLEVEL"])
        self.assertNotIn("npm_config_registry", env)
        self.assertNotIn("NODE_AUTH_TOKEN", env)

    def test_already_published_version_is_skipped(self) -> None:
        h = Harness(self.root, http=FakeHttp(200))
        self.assertFalse(h.publish(_package_dir(self.root)))
        self.assertEqual([], h.npm.calls)
        self.assertEqual([VERSION_URL], h.http.urls)
        self.assertIn("already", h.stdout)

    def test_self_hosted_runner_fails_fast_citing_rel_013(self) -> None:
        env = dict(HOSTED_ENV, RUNNER_ENVIRONMENT="self-hosted")
        h = Harness(self.root, env=env)
        with self.assertRaises(npm_publish.PublishError) as ctx:
            h.publish(_package_dir(self.root))
        self.assertIn("REL-013", str(ctx.exception))
        self.assertEqual([], h.npm.calls)
        self.assertEqual([], h.http.urls)

    def test_missing_runner_environment_fails_fast(self) -> None:
        env = {k: v for k, v in HOSTED_ENV.items() if k != "RUNNER_ENVIRONMENT"}
        with self.assertRaises(npm_publish.PublishError):
            Harness(self.root, env=env).publish(_package_dir(self.root))

    def test_missing_id_token_permission_fails_fast(self) -> None:
        env = {k: v for k, v in HOSTED_ENV.items() if k != "ACTIONS_ID_TOKEN_REQUEST_URL"}
        h = Harness(self.root, env=env)
        with self.assertRaises(npm_publish.PublishError) as ctx:
            h.publish(_package_dir(self.root))
        self.assertIn("id-token: write", str(ctx.exception))
        self.assertEqual([], h.npm.calls)

    def test_old_npm_is_rejected(self) -> None:
        h = Harness(self.root, npm=FakeNpm(version="10.9.2"))
        with self.assertRaises(npm_publish.PublishError) as ctx:
            h.publish(_package_dir(self.root))
        self.assertIn("11.5.1", str(ctx.exception))
        self.assertFalse(any(c[1] == "publish" for c in h.npm.calls))

    def test_oidc_failure_prints_and_summarizes_trusted_publisher_identity(self) -> None:
        npm = FakeNpm(publish_code=1, publish_output="npm error code ENEEDAUTH\nnpm error need auth\n")
        h = Harness(self.root, npm=npm)
        with self.assertRaises(npm_publish.PublishError) as ctx:
            h.publish(_package_dir(self.root))
        self.assertIn("OIDC", str(ctx.exception))
        for text in (h.stdout, h.summary.read_text(encoding="utf-8")):
            self.assertIn(f"package: {PKG}", text)
            self.assertIn("organization or user: forge-ci", text)
            self.assertIn("repository: soldr", text)
            self.assertIn("workflow filename: release.yml", text)
            self.assertIn("environment: release", text)

    def test_non_oidc_failure_has_no_identity_dump(self) -> None:
        npm = FakeNpm(publish_code=1, publish_output="npm error code E403 cannot publish over existing\n")
        h = Harness(self.root, npm=npm)
        with self.assertRaises(npm_publish.PublishError):
            h.publish(_package_dir(self.root))
        self.assertNotIn("workflow filename", h.stdout)

    def test_propagation_poll_succeeds_after_backoff(self) -> None:
        h = Harness(self.root, http=FakeHttp(404, 404, 404, 200))
        self.assertTrue(h.publish(_package_dir(self.root)))
        self.assertEqual([5.0, 10.0], h.time.sleeps)
        self.assertEqual([VERSION_URL] * 4, h.http.urls)

    def test_propagation_poll_times_out_loudly(self) -> None:
        h = Harness(self.root, http=FakeHttp(404))
        with self.assertRaises(npm_publish.PublishError) as ctx:
            h.publish(_package_dir(self.root))
        self.assertIn("300 s", str(ctx.exception))
        self.assertAlmostEqual(300.0, sum(h.time.sleeps))
        self.assertLessEqual(max(h.time.sleeps), npm_publish.POLL_MAX_DELAY)

    def test_tgz_input_reads_manifest_and_publishes_the_tarball(self) -> None:
        tgz = _tarball(self.root)
        h = Harness(self.root)
        self.assertTrue(h.publish(tgz))
        publish = next(c for c in h.npm.calls if c[1] == "publish")
        self.assertEqual(str(tgz), publish[2])

    def test_tgz_with_non_standard_top_directory(self) -> None:
        info = npm_publish.read_package(_tarball(self.root, top="soldr"))
        self.assertEqual(f"{PKG}@{VERSION}", info.spec)

    def test_invalid_package_input_is_an_error(self) -> None:
        with self.assertRaises(npm_publish.PublishError):
            npm_publish.read_package(self.root / "missing.txt")

    def test_options_default_dist_tag_and_access(self) -> None:
        opts = npm_publish.options_from_env({"NPM_PUBLISH_PACKAGE": str(self.root)})
        self.assertEqual(("latest", "public", ""), (opts.dist_tag, opts.access, opts.environment))
        with self.assertRaises(npm_publish.PublishError):
            npm_publish.options_from_env({})


if __name__ == "__main__":
    unittest.main()
