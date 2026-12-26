"""YAML loading with the fallback order the round brief fixes:

    PyYAML if importable -> `yq -o=json` if on PATH -> needs_review.

ci_lint stays standard-library-only: PyYAML and yq are optional accelerants,
never a hard dependency. Callers that cannot get a parsed document must treat
the subject as `needs_review`, never as passing (agent-guide.md: "A parser
that cannot resolve a GitHub expression or script must return needs review,
not pass.").
"""

from __future__ import annotations

import json
import shutil
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Any

from ci_lint.proc import run_captured

# A YAML/JSON document, typed concretely (never Any) per AGENTS.md's
# boundary-dictionary rule. This is the JSON/YAML wire boundary itself.
YamlValue = None | bool | int | float | str | list["YamlValue"] | dict[str, "YamlValue"]


@dataclass(frozen=True)
class _YamlBackend:
    name: str
    loader: object


@dataclass(frozen=True)
class _YamlCacheKey:
    path: str
    mtime_ns: int
    size: int
    backend: _YamlBackend


_YAML_CACHE_MAX = 512
_YAML_FILE_CACHE: dict[_YamlCacheKey, LoadResult] = {}


class LoadStatus(str, Enum):
    OK = "ok"
    NEEDS_REVIEW = "needs_review"


@dataclass(frozen=True)
class LoadResult:
    status: LoadStatus
    document: YamlValue | None
    reason: str | None = None


def _clone_yaml(value: YamlValue) -> YamlValue:
    if isinstance(value, dict):
        return {k: _clone_yaml(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_clone_yaml(v) for v in value]
    return value


def _pyyaml_loader(yaml_mod: Any) -> Any:
    return getattr(yaml_mod, "CSafeLoader", yaml_mod.SafeLoader)


def _active_backend() -> _YamlBackend:
    try:
        import yaml  # type: ignore[import-untyped]
    except ImportError:
        yq = shutil.which("yq")
        return _YamlBackend("yq", yq) if yq is not None else _YamlBackend("none", None)
    return _YamlBackend("pyyaml", _pyyaml_loader(yaml))


def load_yaml_text(text: str) -> LoadResult | None:
    """Parse YAML text with PyYAML (`CSafeLoader` with `SafeLoader` fallback)."""

    try:
        import yaml  # type: ignore[import-untyped]
    except ImportError:
        return None
    try:
        doc = yaml.load(text, Loader=_pyyaml_loader(yaml))
    except Exception as exc:  # noqa: BLE001 - any parse failure is needs_review
        return LoadResult(LoadStatus.NEEDS_REVIEW, None, f"PyYAML parse error: {exc}")
    return LoadResult(LoadStatus.OK, doc, None)


def _try_pyyaml(text: str) -> LoadResult | None:
    return load_yaml_text(text)


def _try_yq(path: Path) -> LoadResult | None:
    yq = shutil.which("yq")
    if yq is None:
        return None
    try:
        proc = run_captured([yq, "-o=json", str(path)], timeout=10)
    except OSError as exc:
        return LoadResult(LoadStatus.NEEDS_REVIEW, None, f"yq invocation failed: {exc}")
    if proc.returncode != 0:
        return LoadResult(LoadStatus.NEEDS_REVIEW, None, f"yq exited {proc.returncode}: {proc.stderr.strip()}")
    try:
        doc = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        return LoadResult(LoadStatus.NEEDS_REVIEW, None, f"yq produced invalid JSON: {exc}")
    return LoadResult(LoadStatus.OK, doc, None)


def clear_yaml_cache() -> None:
    """Clear the in-process YAML parse cache (mainly for tests)."""

    _YAML_FILE_CACHE.clear()


def load_yaml_file(path: Path) -> LoadResult:
    """Load one YAML file, trying PyYAML, then `yq -o=json`, then giving up.

    Results are cached in-process by `(resolved_path, mtime_ns, size, backend)`
    so scanning dozens of rules over the same repository parses each workflow
    once while remaining safe across file edits and test backend mocks.
    """

    try:
        st = path.stat()
    except OSError:
        return LoadResult(LoadStatus.NEEDS_REVIEW, None, f"{path} does not exist")
    if not path.is_file():
        return LoadResult(LoadStatus.NEEDS_REVIEW, None, f"{path} does not exist")

    backend = _active_backend()
    key = _YamlCacheKey(str(path.resolve()), st.st_mtime_ns, st.st_size, backend)
    cached = _YAML_FILE_CACHE.get(key)
    if cached is not None:
        return LoadResult(cached.status, _clone_yaml(cached.document), cached.reason)

    text = path.read_text(encoding="utf-8")

    result = _try_pyyaml(text)
    if result is None:
        result = _try_yq(path)
    if result is None:
        result = LoadResult(
            LoadStatus.NEEDS_REVIEW,
            None,
            "no YAML parser available (PyYAML not importable, yq not on PATH)",
        )

    if len(_YAML_FILE_CACHE) >= _YAML_CACHE_MAX:
        _YAML_FILE_CACHE.clear()
    _YAML_FILE_CACHE[key] = result
    return LoadResult(result.status, _clone_yaml(result.document), result.reason)


def yaml_tooling_available() -> bool:
    """True if this process can actually parse YAML (PyYAML or yq)."""

    try:
        import yaml  # noqa: F401  # type: ignore[import-untyped]

        return True
    except ImportError:
        pass
    return shutil.which("yq") is not None
