"""REL-009 native release symbols (#573)."""

import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from ci_lint.exceptions import apply_exceptions
from ci_lint.finding import Status
from ci_lint.precheck import run_precheck
from ci_lint.rules.release_symbols import check_rel_009
from ci_lint.schema import load_ci_toml

FIXTURES = Path(__file__).parent / "fixtures"
REL = FIXTURES / "rel_009"
RELEASE = (REL / "linux-release.yaml").read_text(encoding="utf-8")
MANIFEST = (REL / "soldr-Cargo.toml").read_text(encoding="utf-8")
RELEASE_PATH = ".github/workflows/release.yml"
EXAMPLE = Path(__file__).parents[2] / "examples" / "rust-pypi-app" / "ci.toml"


class ReleaseSymbolsTest(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)

    def write(self, path, text):
        dest = self.root / path
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(text, encoding="utf-8")

    def check(self, workflow=RELEASE, manifest=MANIFEST):
        self.write(RELEASE_PATH, workflow)
        if manifest is not None:
            self.write("Cargo.toml", manifest)
        return check_rel_009(self.root)

    def test_soldr_layout(self):
        self.write(
            ".github/scripts/stage_release_binaries.py",
            """
def stage_release_binaries(target, source):
    if target.endswith("windows-msvc"):
        return collect(source / "soldr.pdb")

def stage_debug_symbols(target, binary):
    if target.endswith("apple-darwin"):
        return collect(binary.with_suffix(".dSYM"))
    return run(["objcopy", "--only-keep-debug", binary])
""",
        )
        self.write(
            ".github/scripts/release_manifest.py",
            """
def release_manifest():
    return {"debug_info": collect("soldr.pdb")}
""",
        )
        self.write(
            ".github/scripts/package_release_archive.py",
            """
parser.add_argument("--label")
archive = output / f"soldr-{version}-{target}{suffix}.tar.zst"
""",
        )
        workflow = (REL / "soldr-release.yaml").read_text(encoding="utf-8")
        self.assertEqual(self.check(workflow), [])

    def test_good_linux(self):
        self.assertEqual(self.check(), [])

    def test_cargo_build_settings(self):
        cases = [
            (MANIFEST.replace('"none"', "true"), "strip = True", 3),
            ("[workspace]\n", "debug = None", 1),
            (MANIFEST.replace('"off"', '"packed"'), "split-debuginfo = 'packed'", 4),
        ]
        for manifest, message, line in cases:
            with self.subTest(message=message):
                (finding,) = self.check(manifest=manifest)
                self.assertEqual(finding.status, Status.VIOLATION)
                self.assertIn(message, finding.message)
                self.assertEqual(finding.location(), f"Cargo.toml:{line}")
                self.assertIn("#release-debug-symbol-sidecars", finding.fix)

    def test_named_profile_inherits(self):
        workflow = RELEASE.replace("--release", "--profile=shipping")
        self.assertEqual(self.check(workflow, MANIFEST + '\n[profile.shipping]\ninherits = "release"\n'), [])

    def test_build_env_can_override_profile(self):
        workflow = RELEASE.replace("soldr cargo", "CARGO_PROFILE_RELEASE_STRIP=true soldr cargo")
        (finding,) = self.check(workflow)
        self.assertIn("strip = True", finding.message)

    def test_asset_is_required_despite_packaging(self):
        workflow = RELEASE.removesuffix("            tool-v1-x86_64-unknown-linux-gnu-symbols.tar.zst\n")
        (finding,) = self.check(workflow)
        self.assertIn("no matching symbols asset", finding.message)
        self.assertEqual(finding.location(), f"{RELEASE_PATH}:5")

    def test_release_upload_glob_includes_the_packaged_sidecar(self):
        workflow = RELEASE.replace("tool-v1-", "dist/tool-v1-")
        workflow = workflow.split("          files: |", 1)[0] + '          files: "dist/*"\n'
        self.assertEqual(self.check(workflow), [])

    def test_release_uses_a_local_reusable_workflow(self):
        self.write(".github/workflows/_package.yml", RELEASE.replace("  push:\n    tags: ['v*']", "  workflow_call:"))
        workflow = """on: release
jobs:
  package:
    uses: ./.github/workflows/_package.yml
"""
        (finding,) = self.check(workflow, "[workspace]\n")
        self.assertIn("debug = None", finding.message)

    def test_split_must_precede_packaging(self):
        workflow = RELEASE.replace("          objcopy --only-keep-debug tool tool.debug\n", "")
        workflow = workflow.replace(
            "          tar -caf tool-v1-x86_64-unknown-linux-gnu-symbols",
            "          objcopy --only-keep-debug tool tool.debug\n"
            "          tar -caf tool-v1-x86_64-unknown-linux-gnu-symbols",
        )
        (finding,) = self.check(workflow)
        self.assertIn("no post-link", finding.message)

    def test_matrix_sidecar_for_other_target_does_not_count(self):
        workflow = RELEASE.replace(
            "    runs-on:",
            """    strategy:
      matrix:
        target: [x86_64-unknown-linux-gnu, aarch64-unknown-linux-gnu]
    runs-on:""",
        )
        start = workflow.index("    steps:")
        workflow = workflow[:start] + workflow[start:].replace("x86_64-unknown-linux-gnu", "${{ matrix.target }}")
        workflow = workflow.replace(
            "            tool-v1-${{ matrix.target }}-symbols", "            tool-v1-x86_64-unknown-linux-gnu-symbols"
        )
        (finding,) = self.check(workflow)
        self.assertIn("aarch64-unknown-linux-gnu", finding.message)

    def test_unrelated_workflow_and_pure_python(self):
        self.assertEqual(self.check(RELEASE.replace("  push:\n    tags: ['v*']", "  pull_request:")), [])
        workflow = """on: release
jobs:
  publish:
    runs-on: ubuntu-24.04
    steps:
      - run: uv build
      - run: gh release upload v1 dist/pkg-1-py3-none-any.whl docs.zip
"""
        self.assertEqual(self.check(workflow, None), [])

    def test_internal_non_release_globs_excluded_while_release_uploads_still_checked(self):
        internal_only = """on:
  workflow_dispatch:
jobs:
  build:
    runs-on: ubuntu-24.04
    steps:
      - run: soldr cargo build --release --target x86_64-unknown-linux-gnu
      - uses: actions/upload-artifact@v4
        with:
          name: failure-logs
          path: logs/*
      - uses: actions/upload-artifact@v4
        with:
          name: test-bundle
          path: bundle-archive/*
      - uses: actions/upload-artifact@v4
        with:
          name: debuginfo
          path: dist-debuginfo/*
"""
        self.assertEqual(self.check(internal_only), [])

        for release_path in (
            "candidate/*",
            "dist/*",
            "dist/pkg-1.0.0-cp310-abi3-manylinux_2_17_x86_64.whl",
            "dist/tool-v1-x86_64-unknown-linux-gnu.tar.zst",
        ):
            with self.subTest(release_path=release_path):
                with_release = (
                    internal_only
                    + "      - uses: actions/upload-artifact@v4\n"
                    + "        with:\n"
                    + "          name: release-asset\n"
                    + f"          path: {release_path}\n"
                )
                findings = self.check(with_release)
                self.assertTrue(
                    any(f.rule == "REL-009" and release_path in (f.artifact or "") for f in findings),
                    msg=findings,
                )
                self.assertFalse(
                    any(
                        bad in (f.artifact or "")
                        for f in findings
                        for bad in ("logs/", "bundle-archive/", "dist-debuginfo/")
                    ),
                    msg=findings,
                )

    def test_precheck_and_artifact_exception(self):
        workflow = RELEASE.removesuffix("            tool-v1-x86_64-unknown-linux-gnu-symbols.tar.zst\n")
        (finding,) = self.check(workflow)
        base = EXAMPLE.read_text(encoding="utf-8")
        exception = f'''
[[exceptions]]
rule = "REL-009"
path = "{finding.path}"
artifact = "{finding.artifact}"
reason = "The upstream vendor supplies its own symbol server."
issue = "https://github.com/forge-ci/ci.yml/issues/573"
expires = "2099-12-31"
'''
        self.write("ci.toml", base)
        precheck = run_precheck(self.root, local=True)
        self.assertIn(finding, precheck.findings)
        self.write("ci.toml", base + exception)
        config = load_ci_toml(self.root).ci
        self.assertIsNotNone(config)
        other = replace(finding, artifact="a-different-artifact")
        waived, kept = apply_exceptions(config, [finding, other]).findings
        self.assertEqual(waived.status, Status.APPROVED_EXCEPTION)
        self.assertEqual(kept.status, Status.VIOLATION)
        self.write("ci.toml", base + exception.replace("The upstream vendor supplies its own symbol server.", " "))
        loaded = load_ci_toml(self.root)
        self.assertTrue(any(f.rule == "CT-002" and "written reason" in f.message for f in loaded.findings))
        self.write("ci.toml", base + exception.replace(finding.artifact, "dist/*"))
        loaded = load_ci_toml(self.root)
        self.assertTrue(any(f.rule == "CT-002" and "specific artifact" in f.message for f in loaded.findings))
