"""Tests for PKG-011: self-dogfooding PEP 517 `--no-binary` & nested Cargo workspace sdist includes."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from ci_lint.cli import main as cli_main
from ci_lint.finding import Finding, Status
from ci_lint.precheck import YAML_DEPENDENT_RULES
from ci_lint.rules.pkg_sdist_hygiene import RULE, check_pkg_011
from ci_lint.tests.helpers import requires_yaml_tooling

SELF_DOGFOOD_PYPROJECT = """\
[build-system]
requires = ["soldr>=0.9.22"]
build-backend = "soldr"

[project]
name = "soldr"
version = "0.9.66"
"""

NORMAL_PYPROJECT = """\
[build-system]
requires = ["soldr>=0.9.22"]
build-backend = "soldr"

[project]
name = "other-tool"
version = "0.1.0"
"""

ROOT_CARGO_WITH_NESTED = """\
[workspace]
members = ["crates/app"]
exclude = ["_vender/zccache"]

[workspace.dependencies]
zccache = { path = "_vender/zccache/crates/zccache", version = "=1.15.26" }
"""

NESTED_WORKSPACE_CARGO = """\
[workspace]
members = ["crates/zccache"]

[workspace.package]
version = "1.15.26"
"""


def _write_repo(root: Path, files: dict[str, str]) -> None:
    for rel, content in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")


def _check(files: dict[str, str]) -> list[Finding]:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        _write_repo(root, files)
        return check_pkg_011(root)


class Pkg011Test(unittest.TestCase):
    @requires_yaml_tooling
    def test_self_dogfood_no_binary_in_script_and_workflow_flagged(self) -> None:
        script = (
            "def smoke(python_exe, sdist_path):\n"
            "    return run([\n"
            '        "uv", "pip", "install", "--python", str(python_exe),\n'
            '        "--no-binary", "soldr", str(sdist_path),\n'
            "    ])\n"
        )
        wf = (
            "on: [push]\n"
            "jobs:\n"
            "  smoke:\n"
            "    runs-on: ubuntu-24.04\n"
            "    steps:\n"
            "      - run: |\n"
            "          uv pip install --no-binary :all: dist/soldr-0.9.66.tar.gz\n"
        )
        findings = _check(
            {
                "pyproject.toml": SELF_DOGFOOD_PYPROJECT,
                ".github/scripts/build_release_sdist.py": script,
                ".github/workflows/release.yml": wf,
            }
        )
        self.assertEqual(2, len(findings))
        self.assertTrue(all(f.rule == RULE and f.status == Status.VIOLATION for f in findings))
        paths = {f.path for f in findings}
        self.assertEqual({".github/scripts/build_release_sdist.py", ".github/workflows/release.yml"}, paths)

    @requires_yaml_tooling
    def test_self_dogfood_no_binary_for_other_package_is_clean(self) -> None:
        script = (
            'SOLDR_MATURIN_PACKAGE = "soldr-maturin"\n'
            "def install_maturin():\n"
            '    return ["uv", "pip", "install", "--no-binary", SOLDR_MATURIN_PACKAGE, "soldr-maturin==1.0"]\n'
        )
        findings = _check(
            {
                "pyproject.toml": SELF_DOGFOOD_PYPROJECT,
                ".github/scripts/build_release_wheel.py": script,
            }
        )
        self.assertEqual([], findings)

    @requires_yaml_tooling
    def test_non_self_dogfood_no_binary_is_clean(self) -> None:
        wf = (
            "on: [push]\n"
            "jobs:\n"
            "  smoke:\n"
            "    runs-on: ubuntu-24.04\n"
            "    steps:\n"
            "      - run: uv pip install --no-binary other-tool dist/other_tool-0.1.0.tar.gz\n"
        )
        self.assertEqual([], _check({"pyproject.toml": NORMAL_PYPROJECT, ".github/workflows/ci.yml": wf}))

    @requires_yaml_tooling
    def test_allow_comment_excuses_no_binary(self) -> None:
        script = 'CMD = ["uv", "pip", "install", "--no-binary", "soldr"]  # ci-lint: allow PKG-011 offline mirror\n'
        wf = (
            "on: [push]\n"
            "jobs:\n"
            "  smoke:\n"
            "    runs-on: ubuntu-24.04\n"
            "    steps:\n"
            "      - run: pip install --no-binary=soldr dist/s.tar.gz  # ci-lint: allow PKG-011 offline mirror\n"
        )
        findings = _check(
            {
                "pyproject.toml": SELF_DOGFOOD_PYPROJECT,
                ".github/scripts/smoke.py": script,
                ".github/workflows/ci.yml": wf,
            }
        )
        self.assertEqual([], findings)

    def test_missing_nested_workspace_cargo_toml_in_maturin_include_flagged(self) -> None:
        pyproject = (
            SELF_DOGFOOD_PYPROJECT
            + """
[tool.maturin]
include = [
    { path = "_vender/zccache/crates/**/*", format = "sdist" },
]
"""
        )
        findings = _check(
            {
                "pyproject.toml": pyproject,
                "Cargo.toml": ROOT_CARGO_WITH_NESTED,
                "crates/app/Cargo.toml": '[package]\nname = "app"\nversion = "0.1.0"\n',
                "_vender/zccache/Cargo.toml": NESTED_WORKSPACE_CARGO,
                "_vender/zccache/crates/zccache/Cargo.toml": '[package]\nname = "zccache"\nversion.workspace = true\n',
            }
        )
        self.assertEqual(1, len(findings))
        self.assertEqual(RULE, findings[0].rule)
        self.assertEqual(Status.VIOLATION, findings[0].status)
        self.assertEqual("pyproject.toml", findings[0].path)
        self.assertIn("_vender/zccache/Cargo.toml", findings[0].message)

    def test_wheel_only_format_does_not_satisfy_sdist_include(self) -> None:
        pyproject = (
            SELF_DOGFOOD_PYPROJECT
            + """
[tool.maturin]
include = [
    { path = "_vender/zccache/Cargo.toml", format = "wheel" },
]
"""
        )
        findings = _check(
            {
                "pyproject.toml": pyproject,
                "Cargo.toml": ROOT_CARGO_WITH_NESTED,
                "crates/app/Cargo.toml": '[package]\nname = "app"\nversion = "0.1.0"\n',
                "_vender/zccache/Cargo.toml": NESTED_WORKSPACE_CARGO,
                "_vender/zccache/crates/zccache/Cargo.toml": '[package]\nname = "zccache"\nversion.workspace = true\n',
            }
        )
        self.assertEqual(1, len(findings))

    def test_exact_or_glob_sdist_include_passes(self) -> None:
        for inc_line in (
            '{ path = "_vender/zccache/Cargo.toml", format = "sdist" }',
            '{ path = "_vender/zccache/**/*", format = "sdist" }',
            '"_vender/zccache/Cargo.toml"',
        ):
            pyproject = SELF_DOGFOOD_PYPROJECT + f"\n[tool.maturin]\ninclude = [{inc_line}]\n"
            findings = _check(
                {
                    "pyproject.toml": pyproject,
                    "Cargo.toml": ROOT_CARGO_WITH_NESTED,
                    "crates/app/Cargo.toml": '[package]\nname = "app"\nversion = "0.1.0"\n',
                    "_vender/zccache/Cargo.toml": NESTED_WORKSPACE_CARGO,
                    "_vender/zccache/crates/zccache/Cargo.toml": (
                        '[package]\nname = "zccache"\nversion.workspace = true\n'
                    ),
                }
            )
            self.assertEqual([], findings, inc_line)

    def test_patch_entry_inside_nested_workspace_is_checked(self) -> None:
        cargo = """\
[workspace]
members = ["crates/app"]

[patch.crates-io]
foo = { path = "_vender/nested/crates/foo" }
"""
        pyproject = SELF_DOGFOOD_PYPROJECT + '\n[tool.maturin]\ninclude = [{ path = "LICENSE", format = "sdist" }]\n'
        findings = _check(
            {
                "pyproject.toml": pyproject,
                "Cargo.toml": cargo,
                "crates/app/Cargo.toml": '[package]\nname = "app"\nversion = "0.1.0"\n',
                "_vender/nested/Cargo.toml": '[workspace]\nmembers = ["crates/foo"]\n',
                "_vender/nested/crates/foo/Cargo.toml": '[package]\nname = "foo"\nversion = "0.1.0"\n',
            }
        )
        self.assertEqual(1, len(findings))
        self.assertIn("_vender/nested/Cargo.toml", findings[0].message)

    def test_local_gate_lint_cli_enforces_pkg_011(self) -> None:
        pyproject = SELF_DOGFOOD_PYPROJECT + '\n[tool.maturin]\ninclude = [{ path = "LICENSE", format = "sdist" }]\n'
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_repo(
                root,
                {
                    "local-gate.toml": '[gate]\nrun = ["python3", "-c", "pass"]\n',
                    "pyproject.toml": pyproject,
                    "Cargo.toml": ROOT_CARGO_WITH_NESTED,
                    "crates/app/Cargo.toml": '[package]\nname = "app"\nversion = "0.1.0"\n',
                    "_vender/zccache/Cargo.toml": NESTED_WORKSPACE_CARGO,
                    "_vender/zccache/crates/zccache/Cargo.toml": '[package]\nname = "zccache"\nversion = "1.15.26"\n',
                },
            )
            self.assertEqual(1, cli_main(["local-gate", "lint", "--repo", str(root)]))

    def test_registered_as_yaml_dependent(self) -> None:
        self.assertIn(RULE, YAML_DEPENDENT_RULES)


if __name__ == "__main__":
    unittest.main()
