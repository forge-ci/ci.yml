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

from ci_lint import git2_reader
from ci_lint.git2_reader import GitBackend
from ci_lint.yaml_io import yaml_tooling_available

NEEDS_YAML = (
    "ci-lint selftest: PyYAML is not importable and yq is not on PATH, so results would be wrong (#503). "
    "Run: uv run --no-project --with pyyaml --with ruff==0.16.10 python3 -m ci_lint selftest"
)


def parse_cpu_limit(text: str) -> int | None:
    quota, period = text.split()
    return max(1, int(quota) // int(period)) if quota.isdecimal() else None


def worker_count(jobs: int | None) -> int:
    if jobs is not None:
        return min(jobs, 61)  # ProcessPoolExecutor's Windows limit
    available = getattr(os, "process_cpu_count", os.cpu_count)() or 1
    if hasattr(os, "sched_getaffinity"):
        available = min(available, len(os.sched_getaffinity(0)))
    try:
        limit = parse_cpu_limit(Path("/sys/fs/cgroup/cpu.max").read_text())
        if limit is not None:
            available = min(available, limit)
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
class RunOptions:
    verbosity: int
    jobs: int
    git_backend: GitBackend


@dataclass(frozen=True)
class BatchResult:
    assigned: int
    ran: int
    skipped: int
    expected_failures: int
    successful: bool
    details: str
    git2_reads: int


class _Output(io.StringIO):
    def writeln(self, text: str | None = None, /) -> None:
        self.write((text or "") + "\n")


def run_batch(suite: unittest.TestSuite, verbosity: int, *, git_backend: GitBackend = GitBackend.CLI) -> BatchResult:
    output = _Output()
    result = unittest.TextTestResult(output, False, verbosity)
    assigned = suite.countTestCases()
    with git2_reader.using(git2_reader.select_reader(git_backend)):
        suite.run(result)
        reads = git2_reader.read_count()
    result.printErrors()
    return BatchResult(
        assigned=assigned,
        ran=result.testsRun,
        skipped=len(result.skipped),
        expected_failures=len(result.expectedFailures),
        successful=result.wasSuccessful(),
        details=output.getvalue(),
        git2_reads=reads,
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


# Start the long Git matrices and whole-tree scans early. With git2 enabled
# the typed-record scan otherwise runs last on a single busy worker. Stale
# hints affect only ordering: discovery, not this set, determines coverage.
_SLOW_MODULES = {
    "test_complexity",
    "test_typed_records",
    "test_lane_cache",
    "test_duplicate_attestation",
    "test_local_gate_trust",
    "test_proof_v3",
    "test_standalone_ci_attestations",
    "test_unreadable_records",
    "test_untrusted_definition",
}


def _priority(group: unittest.TestSuite) -> bool:
    return type(next(iter(group))).__module__.rsplit(".", 1)[-1] in _SLOW_MODULES


def run_parallel(suite: unittest.TestSuite, options: RunOptions) -> int:
    started = time.monotonic()
    groups = sorted(batches(suite), key=_priority, reverse=True)
    results: list[BatchResult] = []
    with ProcessPoolExecutor(max_workers=min(options.jobs, len(groups) or 1)) as pool:
        pending = [
            pool.submit(run_batch, group, options.verbosity, git_backend=options.git_backend) for group in groups
        ]
        for completed in as_completed(pending):
            result = completed.result()
            sys.stderr.write(result.details)
            results.append(result)
    if options.git_backend is GitBackend.GIT2:
        print(f"git2: {sum(r.git2_reads for r in results)} in-process reads", file=sys.stderr)
    return summarize(results, expected=suite.countTestCases(), elapsed=time.monotonic() - started)


def run_selftest(verbosity: int = 2, *, jobs: int | None = None, git_backend: GitBackend = GitBackend.AUTO) -> int:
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
    try:
        reader = git2_reader.select_reader(git_backend)
    except RuntimeError as error:
        print(f"ci-lint selftest: {error}", file=sys.stderr)
        return 2
    if workers == 1 or loader.errors:
        with git2_reader.using(reader):
            result = unittest.TextTestRunner(verbosity=verbosity).run(suite)
            if reader:
                print(f"git2: {git2_reader.read_count()} in-process reads", file=sys.stderr)
            return 0 if result.wasSuccessful() else 1
    options = RunOptions(verbosity=verbosity, jobs=workers, git_backend=GitBackend.GIT2 if reader else GitBackend.CLI)
    return run_parallel(suite, options)
