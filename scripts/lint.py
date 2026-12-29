#!/usr/bin/env python3
"""Client-side cached `soldr lint python --check` runner for forge-ci/ci.yml.

Uses `zccache fp` two-layer fingerprinting (`.cache/soldr-lint-fp.json`) so
unchanged trees skip in < 1s while warm lint runs stay well under 120s.
"""

from __future__ import annotations

import os
import shlex
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CACHE_FILE = ROOT / ".cache" / "soldr-lint-fp.json"
FP_EXTENSIONS = ("py", "pyi", "toml", "json")
PYRIGHTER_WHEEL = "https://github.com/forge-ci/pyrighter/releases/download/v0.4.0/pyrighter-0.4.0-py3-none-any.whl"
FP_EXCLUDES = (".cache", ".git", ".venv", "build", "__pycache__", ".pytest_cache", ".ruff_cache")


def _run(cmd: list[str], *, timeout: int) -> int:
    print(f"$ {shlex.join(cmd)}", flush=True)
    return subprocess.run(cmd, cwd=ROOT, timeout=timeout, check=False).returncode


def _fp_check(zccache: str) -> int:
    CACHE_FILE.parent.mkdir(parents=True, exist_ok=True)
    cmd = [zccache, "fp", "--cache-file", str(CACHE_FILE), "check", "--root", str(ROOT)]
    for ext in FP_EXTENSIONS:
        cmd.extend(["--ext", ext])
    for exc in FP_EXCLUDES:
        cmd.extend(["--exclude", exc])
    return subprocess.run(cmd, cwd=ROOT, timeout=30, check=False).returncode


def _fp_mark(zccache: str, ok: bool) -> None:
    verb = "mark-success" if ok else "mark-failure"
    subprocess.run([zccache, "fp", "--cache-file", str(CACHE_FILE), verb], cwd=ROOT, timeout=30, check=False)


def run_soldr_lint(*, use_cache: bool) -> int:
    zccache = shutil.which("zccache") if use_cache else None
    if zccache is not None:
        fp_rc = _fp_check(zccache)
        if fp_rc == 1:
            print("soldr lint python --check: cache hit (zccache fp unchanged)", flush=True)
            return 0
        if fp_rc != 0:
            zccache = None  # fail open if daemon unavailable

    rc = _run(["soldr", "lint", "python", "--check", "--skip", "python: basedpyright"], timeout=120)
    if rc == 0:
        rc = _run(
            [
                "uv",
                "run",
                "--no-project",
                "--with",
                "pyyaml",
                "--with",
                PYRIGHTER_WHEEL,
                "pyrighter",
                "--baselinemode",
                "lock",
            ],
            timeout=120,
        )
    if zccache is not None:
        _fp_mark(zccache, rc == 0)
    return rc


def main(argv: list[str]) -> int:
    no_cache = "--no-cache" in argv or bool(os.environ.get("CI"))
    with_selftest = "--selftest" in argv
    rc = run_soldr_lint(use_cache=not no_cache)
    if rc != 0:
        return rc
    if with_selftest:
        return _run(
            [
                "uv",
                "run",
                "--no-project",
                "--with",
                "pyyaml",
                "--with",
                "ruff==0.16.10",
                "--with",
                PYRIGHTER_WHEEL,
                "python3",
                "-m",
                "ci_lint",
                "selftest",
            ],
            timeout=600,
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
