"""Run ci_lint's full unittest suite, including its real Git fixtures.

Independent cases run in processes, not threads: they change cwd, mocks and
environment variables. Keep shared fixtures together. Use --jobs 1 for the
original serial runner. See docs/ci-toml.md for the measurements (TEST-003).
"""

from __future__ import annotations

import io
import os
import sys
import time
import unittest
from collections.abc import Iterator
from concurrent.futures import ProcessPoolExecutor, as_completed
from dataclasses import dataclass
from pathlib import Path

from ci_lint.yaml_io import yaml_tooling_available

NEEDS_YAML = (
    "ci-lint selftest: PyYAML is not importable and yq is not on PATH, so results would be wrong (#503). "
    "Run: uv run --no-project --with pyyaml --with ruff==0.16.10 python3 -m ci_lint selftest"
)


def worker_count(jobs: int | None) -> int:
    if jobs is not None:
        return min(jobs, 61)  # ProcessPoolExecutor's Windows limit
    available = getattr(os, "process_cpu_count", os.cpu_count)() or 1
    if hasattr(os, "sched_getaffinity"):
        available = min(available, len(os.sched_getaffinity(0)))
    try:
        quota, period = Path("/sys/fs/cgroup/cpu.max").read_text().split()
        if quota != "max":
            available = min(available, max(1, int(quota) // int(period)))
    except (OSError, ValueError, ZeroDivisionError):
        pass  # Not in a cgroup v2 container.
    return min(48, available)


def _cases(suite: unittest.TestSuite) -> Iterator[unittest.TestCase]:
    for test in suite:
        if isinstance(test, unittest.TestSuite):
            yield from _cases(test)
        else:
            yield test


def _fixture_owner(case: unittest.TestCase) -> object:
    cls = type(case)
    module = sys.modules[cls.__module__]
    if hasattr(module, "setUpModule") or hasattr(module, "tearDownModule"):
        return module
    for base in cls.__mro__:
        if base is unittest.TestCase:
            break
        if "setUpClass" in vars(base) or "tearDownClass" in vars(base):
            return cls
    return None


def batches(suite: unittest.TestSuite) -> list[unittest.TestSuite]:
    groups: list[unittest.TestSuite] = []
    previous = None
    for case in _cases(suite):
        owner = _fixture_owner(case)
        if owner is None or owner is not previous:
            groups.append(unittest.TestSuite())
        groups[-1].addTest(case)
        previous = owner
    return groups


@dataclass(frozen=True)
class BatchResult:
    assigned: int
    ran: int
    skipped: int
    expected_failures: int
    successful: bool
    details: str


class _Output(io.StringIO):
    def writeln(self, text: str | None = None, /) -> None:
        self.write((text or "") + "\n")


def run_batch(suite: unittest.TestSuite, verbosity: int) -> BatchResult:
    output = _Output()
    result = unittest.TextTestResult(output, False, verbosity)
    assigned = suite.countTestCases()
    suite.run(result)
    result.printErrors()
    return BatchResult(
        assigned=assigned,
        ran=result.testsRun,
        skipped=len(result.skipped),
        expected_failures=len(result.expectedFailures),
        successful=result.wasSuccessful(),
        details=output.getvalue(),
    )


def summarize(results: list[BatchResult], *, expected: int, elapsed: float) -> int:
    # A skipped setUpModule or setUpClass records a skip without running any
    # cases. Check assignment, not testsRun, to detect dropped work.
    assigned = sum(r.assigned for r in results)
    if assigned != expected:
        print(f"Expected {expected} tests but assigned {assigned}", file=sys.stderr)
    success = assigned == expected and all(r.successful for r in results)
    print(f"Ran {sum(r.ran for r in results)} tests in {elapsed:.3f}s", file=sys.stderr)
    skipped = sum(r.skipped for r in results)
    failures = sum(r.expected_failures for r in results)
    print(f"{'OK' if success else 'FAILED'} (skipped={skipped}, expected failures={failures})", file=sys.stderr)
    return 0 if success else 1


# Modules containing the longest Git scenarios in the December 2026 profile.
# Start them early instead of leaving one busy worker at the end. Stale hints
# affect only ordering: discovery, not this set, determines coverage.
_GIT_HEAVY = {
    "test_duplicate_attestation",
    "test_local_gate_trust",
    "test_proof_v3",
    "test_standalone_ci_attestations",
    "test_unreadable_records",
    "test_untrusted_definition",
}


def _priority(group: unittest.TestSuite) -> bool:
    return type(next(iter(group))).__module__.rsplit(".", 1)[-1] in _GIT_HEAVY


def run_parallel(suite: unittest.TestSuite, *, jobs: int, verbosity: int) -> int:
    started = time.monotonic()
    groups = sorted(batches(suite), key=_priority, reverse=True)
    results: list[BatchResult] = []
    with ProcessPoolExecutor(max_workers=min(jobs, len(groups) or 1)) as pool:
        pending = [pool.submit(run_batch, group, verbosity) for group in groups]
        for completed in as_completed(pending):
            result = completed.result()
            sys.stderr.write(result.details)
            results.append(result)
    return summarize(results, expected=suite.countTestCases(), elapsed=time.monotonic() - started)


def run_selftest(verbosity: int = 2, *, jobs: int | None = None) -> int:
    if not yaml_tooling_available():
        print(NEEDS_YAML, file=sys.stderr)
        return 2
    workers = worker_count(jobs)
    if workers < 1:
        print("ci-lint selftest: --jobs must be positive", file=sys.stderr)
        return 2
    package_root = Path(__file__).resolve().parent
    repo_root = package_root.parent
    loader = unittest.TestLoader()
    suite = loader.discover(start_dir=str(package_root / "tests"), top_level_dir=str(repo_root))
    if workers == 1 or loader.errors:
        result = unittest.TextTestRunner(verbosity=verbosity).run(suite)
        return 0 if result.wasSuccessful() else 1
    return run_parallel(suite, jobs=workers, verbosity=verbosity)
