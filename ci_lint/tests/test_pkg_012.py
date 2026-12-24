"""Unit tests for PKG-012: PyPI PAX-format source distribution enforcement."""

from __future__ import annotations

import gzip
import io
import tarfile
import tempfile
import unittest
from pathlib import Path

from ci_lint.finding import Status
from ci_lint.rules.pkg_sdist_pax import RULE, check_pkg_012, check_sdist_pax_archive
from ci_lint.runtime.wheel import check_wheel
from ci_lint.schema import load_ci_toml


def _write_sdist(path: Path, *, fmt: int, long_name: bool = False, cont_type: bool = False) -> None:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:", format=fmt) as tf:
        payload = b'[build-system]\nrequires = ["soldr>=0.9.65"]\nbuild-backend = "soldr"\n'
        info = tarfile.TarInfo(name="demo-1.0.0/pyproject.toml")
        info.size = len(payload)
        tf.addfile(info, io.BytesIO(payload))
        if long_name:
            deep = "demo-1.0.0/" + "/".join(["segment_dir"] * 12) + "/file.txt"
            li = tarfile.TarInfo(name=deep)
            li.size = 2
            tf.addfile(li, io.BytesIO(b"ok"))
        if cont_type:
            ci = tarfile.TarInfo(name="demo-1.0.0/contig.bin")
            ci.type = tarfile.CONTTYPE
            ci.size = 2
            tf.addfile(ci, io.BytesIO(b"ok"))
    with gzip.open(path, "wb") as gz:
        gz.write(buf.getvalue())


def _write_v7_sdist(path: Path) -> None:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:", format=tarfile.USTAR_FORMAT) as tf:
        info = tarfile.TarInfo(name="demo-1.0.0/README.md")
        info.size = 2
        tf.addfile(info, io.BytesIO(b"hi"))
    raw = bytearray(buf.getvalue())
    # Blank out the POSIX ustar magic+version field to simulate a V7 header and fix checksum.
    raw[257:265] = b"\x00" * 8
    raw[148:156] = b"        "
    checksum = sum(raw[:512])
    raw[148:156] = f"{checksum:06o}\0 ".encode("ascii")
    with gzip.open(path, "wb") as gz:
        gz.write(bytes(raw))


class TestPkg012Static(unittest.TestCase):
    def test_flags_uv_lock_maturin_below_1_14(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "uv.lock").write_text(
                'version = 1\n\n[[package]]\nname = "maturin"\nversion = "1.13.1"\n',
                encoding="utf-8",
            )
            findings = check_pkg_012(root)
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].rule, RULE)
            self.assertEqual(findings[0].status, Status.VIOLATION)
            self.assertEqual(findings[0].path, "uv.lock")
            self.assertEqual(findings[0].line, 5)
            self.assertIn("1.13.1", findings[0].message)

    def test_accepts_uv_lock_maturin_1_14_and_1_15_and_allow_comment(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for ver in ("1.14.0", "1.15.0", "1.17.0"):
                (root / "uv.lock").write_text(
                    f'[[package]]\nname = "maturin"\nversion = "{ver}"\n',
                    encoding="utf-8",
                )
                self.assertEqual(check_pkg_012(root), [])

            (root / "uv.lock").write_text(
                '[[package]]\nname = "maturin"\nversion = "1.13.1"  # ci-lint: allow PKG-012 upgrading in #99\n',
                encoding="utf-8",
            )
            self.assertEqual(check_pkg_012(root), [])

    def test_flags_pyproject_maturin_pinned_or_capped_below_1_14(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "pyproject.toml").write_text(
                '[dependency-groups]\ndev = ["maturin==1.13.1"]\n',
                encoding="utf-8",
            )
            findings = check_pkg_012(root)
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].rule, RULE)
            self.assertEqual(findings[0].path, "pyproject.toml")

            (root / "pyproject.toml").write_text(
                '[dependency-groups]\ndev = ["maturin>=1.15,<2"]\n',
                encoding="utf-8",
            )
            self.assertEqual(check_pkg_012(root), [])

    def test_flags_python_script_using_gnu_or_ustar_format(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ci_dir = root / "ci"
            ci_dir.mkdir()
            (ci_dir / "build_sdist.py").write_text(
                "import tarfile\n"
                "def pack(out: str) -> None:\n"
                '    with tarfile.open("dist/demo.tar.gz", "w:gz", format=tarfile.GNU_FORMAT) as tf:\n'
                "        tf.add('src')\n",
                encoding="utf-8",
            )
            findings = check_pkg_012(root)
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].rule, RULE)
            self.assertIn("GNU_FORMAT", findings[0].message)

            (ci_dir / "build_sdist.py").write_text(
                "import tarfile\n"
                "def pack(out: str) -> None:\n"
                '    with tarfile.open("dist/demo.tar.gz", "w:gz", format=tarfile.PAX_FORMAT) as tf:\n'
                "        tf.add('src')\n",
                encoding="utf-8",
            )
            self.assertEqual(check_pkg_012(root), [])

    def test_flags_workflow_tar_sdist_without_pax_format(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            wf_dir = root / ".github" / "workflows"
            wf_dir.mkdir(parents=True)
            (wf_dir / "release.yml").write_text(
                "name: Release\n"
                "on: workflow_dispatch\n"
                "jobs:\n"
                "  sdist:\n"
                "    runs-on: ubuntu-24.04\n"
                "    steps:\n"
                "      - run: tar -czf dist/demo-1.0.0.tar.gz demo-1.0.0/\n",
                encoding="utf-8",
            )
            findings = check_pkg_012(root)
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].rule, RULE)

            (wf_dir / "release.yml").write_text(
                "name: Release\n"
                "on: workflow_dispatch\n"
                "jobs:\n"
                "  sdist:\n"
                "    runs-on: ubuntu-24.04\n"
                "    steps:\n"
                "      - run: tar --format=pax -czf dist/demo-1.0.0.tar.gz demo-1.0.0/\n",
                encoding="utf-8",
            )
            self.assertEqual(check_pkg_012(root), [])


class TestPkg012RuntimeArchive(unittest.TestCase):
    def test_rejects_gnu_tar_and_longlink_headers(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sdist = Path(tmp) / "demo-1.0.0.tar.gz"
            _write_sdist(sdist, fmt=tarfile.GNU_FORMAT, long_name=True)
            findings = check_sdist_pax_archive(sdist)
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].rule, RULE)
            self.assertEqual(findings[0].status, Status.VIOLATION)
            self.assertIn("GNU-style tar header", findings[0].message)
            self.assertIn("GNU extension block", findings[0].message)

    def test_accepts_pax_tar_including_long_paths(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sdist = Path(tmp) / "demo-1.0.0.tar.gz"
            _write_sdist(sdist, fmt=tarfile.PAX_FORMAT, long_name=True)
            self.assertEqual(check_sdist_pax_archive(sdist), [])

    def test_rejects_v7_and_conttype_members(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            v7 = Path(tmp) / "v7-1.0.0.tar.gz"
            _write_v7_sdist(v7)
            v7_findings = check_sdist_pax_archive(v7)
            self.assertEqual(len(v7_findings), 1)
            self.assertIn("non-PAX/V7", v7_findings[0].message)

            cont = Path(tmp) / "cont-1.0.0.tar.gz"
            _write_sdist(cont, fmt=tarfile.PAX_FORMAT, cont_type=True)
            cont_findings = check_sdist_pax_archive(cont)
            self.assertEqual(len(cont_findings), 1)
            self.assertIn("CONTTYPE", cont_findings[0].message)

    def test_wheel_check_reports_pkg_012_on_gnu_sdist(self) -> None:
        import zipfile

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "ci.toml").write_text(
                'schema = 3\nprofile = "rust-pypi-app"\n'
                'linter = "forge-ci/ci.yml@0123456789abcdef0123456789abcdef01234567"\n'
                '[platforms.linux-x64]\ntarget = "x86_64-unknown-linux-gnu"\n'
                'runs-on = "ubuntu-24.04"\ngroup = "linux"\nwheel = "manylinux_2_17"\n'
                '[suites.unit]\nrun = "pytest"\nrequired = true\n'
                '[flow.pr]\nplatforms = ["linux-x64"]\nsuites = ["unit"]\n'
                '[python]\nabi3 = "cp310"\n[python.cli]\nname = "demo"\ncrate = "demo"\nnative = true\n',
                encoding="utf-8",
            )
            loaded = load_ci_toml(root)
            assert loaded.ci is not None
            wheel = root / "demo-1.0.0-cp310-abi3-manylinux_2_17_x86_64.whl"
            with zipfile.ZipFile(wheel, "w") as zf:
                zf.writestr("demo-1.0.0.dist-info/WHEEL", "Wheel-Version: 1.0\nGenerator: soldr 0.9.65\n")
                zf.writestr("demo/_native.abi3.so", b"\x7fELF")
                zf.writestr(
                    "demo-1.0.0.data/scripts/demo",
                    b"\x7fELF\x02\x01\x01" + b"\x00" * 11 + b"\x3e\x00" + b"\x00" * 44,
                )
            sdist = root / "demo-1.0.0.tar.gz"
            _write_sdist(sdist, fmt=tarfile.GNU_FORMAT)
            report = check_wheel(loaded.ci, wheel, sdist)
            rules = [f.rule for f in report.findings]
            self.assertIn(RULE, rules)


if __name__ == "__main__":
    unittest.main()
