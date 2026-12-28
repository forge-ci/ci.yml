"""Typed environment variable access and canonical boolean parsing for ci_lint.

Every environment variable read through this adapter is declared in ``EnvKey``
and mirrored in ``docs/env.json``.
"""

from __future__ import annotations

import os
from collections.abc import Iterator, Mapping
from enum import Enum

_TRUTHY = frozenset({"1", "true", "yes", "on"})
_FALSY = frozenset({"0", "false", "no", "off", ""})


class EnvKey(Enum):
    ACT = "ACT"
    ACTIONS_CACHE_URL = "ACTIONS_CACHE_URL"
    ACTIONS_ID_TOKEN_REQUEST_TOKEN = "ACTIONS_ID_TOKEN_REQUEST_TOKEN"
    ACTIONS_ID_TOKEN_REQUEST_URL = "ACTIONS_ID_TOKEN_REQUEST_URL"
    CI = "CI"
    CI_LINT_GATE_REMOTE = "CI_LINT_GATE_REMOTE"
    CI_LINT_GATE_REMOTE_TOOL = "CI_LINT_GATE_REMOTE_TOOL"
    CI_LINT_GATE_WIP_PUSH = "CI_LINT_GATE_WIP_PUSH"
    GH_REPO_CACHE = "GH_REPO_CACHE"
    GH_TOKEN = "GH_TOKEN"
    GITHUB_ACTIONS = "GITHUB_ACTIONS"
    GITHUB_API_URL = "GITHUB_API_URL"
    GITHUB_EVENT_NAME = "GITHUB_EVENT_NAME"
    GITHUB_EVENT_PATH = "GITHUB_EVENT_PATH"
    GITHUB_JOB = "GITHUB_JOB"
    GITHUB_OUTPUT = "GITHUB_OUTPUT"
    GITHUB_REF = "GITHUB_REF"
    GITHUB_REPOSITORY = "GITHUB_REPOSITORY"
    GITHUB_REPOSITORY_OWNER = "GITHUB_REPOSITORY_OWNER"
    GITHUB_RUN_ATTEMPT = "GITHUB_RUN_ATTEMPT"
    GITHUB_RUN_ID = "GITHUB_RUN_ID"
    GITHUB_SHA = "GITHUB_SHA"
    GITHUB_STEP_SUMMARY = "GITHUB_STEP_SUMMARY"
    GITHUB_TOKEN = "GITHUB_TOKEN"
    GITHUB_WORKSPACE = "GITHUB_WORKSPACE"
    NOTARY_API_KEY_B64 = "NOTARY_API_KEY_B64"
    NOTARY_API_KEY_ID = "NOTARY_API_KEY_ID"
    NOTARY_API_ISSUER_ID = "NOTARY_API_ISSUER_ID"
    NOTARY_APPLE_ID = "NOTARY_APPLE_ID"
    NOTARY_PASSWORD = "NOTARY_PASSWORD"
    NOTARY_TEAM_ID = "NOTARY_TEAM_ID"
    POOL_BYPASS_REASON = "POOL_BYPASS_REASON"
    POOL_BYPASS_UNTIL = "POOL_BYPASS_UNTIL"
    POOL_COUNT_ROOM = "POOL_COUNT_ROOM"
    POOL_FALLBACK = "POOL_FALLBACK"
    POOL_LABELS = "POOL_LABELS"
    POOL_LEASE_CLASS = "POOL_LEASE_CLASS"
    POOL_LEASE_JOB = "POOL_LEASE_JOB"
    POOL_MAX_MIN_IDLE = "POOL_MAX_MIN_IDLE"
    POOL_MIN_IDLE = "POOL_MIN_IDLE"
    POOL_MODE = "POOL_MODE"
    POOL_ONBOARDED_LABELS = "POOL_ONBOARDED_LABELS"
    POOL_PRIVATE_REPOSITORY = "POOL_PRIVATE_REPOSITORY"
    POOL_REPOSITORY_TOKEN = "POOL_REPOSITORY_TOKEN"
    POOL_SOURCE = "POOL_SOURCE"
    POOL_STATUS_URL = "POOL_STATUS_URL"
    POOL_TOKEN = "POOL_TOKEN"
    POOL_TRUSTED_ONLY = "POOL_TRUSTED_ONLY"
    RUNNER_TEMP = "RUNNER_TEMP"
    SIGN_APP_PATH = "SIGN_APP_PATH"
    SIGN_ARTIFACT_PATH = "SIGN_ARTIFACT_PATH"
    SIGN_CERT_P12_B64 = "SIGN_CERT_P12_B64"
    SIGN_CERT_PASSWORD = "SIGN_CERT_PASSWORD"
    SIGN_ENTITLEMENTS = "SIGN_ENTITLEMENTS"
    SIGN_IDENTITY = "SIGN_IDENTITY"
    SIGN_NOTARIZE = "SIGN_NOTARIZE"
    XDG_DATA_HOME = "XDG_DATA_HOME"

    def to_wire(self) -> str:
        return self.value


class EnvMap(Mapping[str, str]):
    """Read-only environment mapping suitable for subprocess and context consumers."""

    __slots__ = ("_data",)

    def __init__(self, data: Mapping[str, str]) -> None:
        self._data = dict(data)

    def __getitem__(self, key: str) -> str:
        return self._data[key]

    def __iter__(self) -> Iterator[str]:
        return iter(self._data)

    def __len__(self) -> int:
        return len(self._data)


def parse_bool(raw: str | None, *, default: bool = False) -> bool:
    """Canonical boolean environment value parser."""
    if raw is None:
        return default
    normalized = raw.strip().lower()
    if normalized in _TRUTHY:
        return True
    if normalized in _FALSY:
        return default if normalized == "" else False
    return False


def get_str(
    key: EnvKey,
    default: str | None = None,
    *,
    env: Mapping[str, str] | None = None,
) -> str | None:
    source = os.environ if env is None else env
    return source.get(key.to_wire(), default)


def get_str_or(
    key: EnvKey,
    default: str = "",
    *,
    env: Mapping[str, str] | None = None,
) -> str:
    source = os.environ if env is None else env
    value = source.get(key.to_wire())
    return default if value is None else value


def get_first(
    *keys: EnvKey,
    env: Mapping[str, str] | None = None,
) -> str | None:
    source = os.environ if env is None else env
    for key in keys:
        value = source.get(key.to_wire())
        if value:
            return value
    return None


def flag(
    key: EnvKey,
    *,
    default: bool = False,
    env: Mapping[str, str] | None = None,
) -> bool:
    return parse_bool(get_str(key, env=env), default=default)


def snapshot() -> EnvMap:
    """Return a read-only snapshot of the current process environment."""
    return EnvMap(os.environ)


def without(
    *keys: EnvKey,
    env: Mapping[str, str] | None = None,
) -> EnvMap:
    """Return an environment snapshot with the specified typed keys omitted."""
    source = os.environ if env is None else env
    drop = {key.to_wire() for key in keys}
    return EnvMap({k: v for k, v in source.items() if k not in drop})


def child_env(
    overrides: Mapping[EnvKey, str],
    *,
    env: Mapping[str, str] | None = None,
) -> EnvMap:
    """Build a child-process environment with typed key overrides."""
    merged = dict(os.environ if env is None else env)
    for key, value in overrides.items():
        merged[key.to_wire()] = value
    return EnvMap(merged)
