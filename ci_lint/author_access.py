"""GATE-008: when `author_association` does not show write access, ask GitHub.

A private organization membership is hidden from a workflow's event payload,
so an organization owner arrives as `CONTRIBUTOR`. The question the gate
means to ask is "can this author push to the repository?", and
`GET /repos/{repo}/collaborators/{login}/permission` answers it with the
`Metadata: read` permission every `GITHUB_TOKEN` already has.

The login, numeric id and account type come from the event's
`pull_request.user`, never from commit metadata. Only a same-repository pull
request by a `User` account is looked up; forks and bots keep the
`author_association` answer. Every error or unexpected answer leaves the
author untrusted.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, replace
from enum import Enum
from typing import TYPE_CHECKING
from urllib.parse import quote

from ci_lint import _env
from ci_lint._env import EnvKey
from ci_lint.cargo_messages import JsonValue
from ci_lint.github_api import FetchStatusFn, GitHubApiError, default_fetch_status

if TYPE_CHECKING:
    from ci_lint.gate_trust import TrustInput

_API = "https://api.github.com"
_SLUG = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+")
# `permission` is GitHub's legacy base role: maintain reports `write`, triage `read`.
WRITE_PERMISSIONS: frozenset[str] = frozenset({"admin", "write"})
_KNOWN_PERMISSIONS: frozenset[str] = WRITE_PERMISSIONS | {"read", "none"}
NOT_CHECKED = "not-checked"


class _Event(Enum):
    PULL_REQUEST = "pull_request"
    PULL_REQUEST_TARGET = "pull_request_target"


class _AccountType(Enum):
    USER = "User"


def is_pull_request(event: str) -> bool:
    return event in {member.value for member in _Event}


class LookupProblem(Enum):
    """Why the lookup proved nothing."""

    NOT_A_USER = "not a user account"
    NO_AUTHOR = "the event names no author"
    NO_TOKEN = "no-token"
    FAILED = "lookup failed"


@dataclass(frozen=True)
class AccessLookup:
    association: str  # as the event reported it
    permission: str  # admin | write | read | none | not-checked
    problem: LookupProblem | None = None  # None when GitHub answered
    detail: str = ""


def author_id(pr: dict[str, JsonValue]) -> int | None:
    """The numeric `pull_request.user.id`; a login can be renamed, an id cannot."""

    user = pr.get("user")
    value = user.get("id") if isinstance(user, dict) else None
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def resolve_write_access(
    inp: TrustInput, *, fetch: FetchStatusFn | None = None, token: str | None = None
) -> TrustInput:
    """`inp`, with `author_association` raised to COLLABORATOR when GitHub says
    the author has write access to the base repository."""

    from ci_lint.gate_trust import TRUSTED_ASSOCIATIONS  # noqa: PLC0415 -- gate_trust imports this module

    if not is_pull_request(inp.event):
        return inp
    if (inp.author_association or "") in TRUSTED_ASSOCIATIONS:
        return inp
    if not inp.head_repo or inp.head_repo != inp.base_repo:
        return inp
    token = token if token is not None else _env.get_first(EnvKey.GITHUB_TOKEN, EnvKey.GH_TOKEN)
    found = _lookup(inp, fetch or default_fetch_status, token)
    access = replace(found, association=inp.author_association or "unknown")
    if access.problem is None and access.permission in WRITE_PERMISSIONS:
        return replace(inp, author_association="COLLABORATOR", access=access)
    return replace(inp, access=access)


def _unproved(problem: LookupProblem, detail: str = "") -> AccessLookup:
    return AccessLookup("", NOT_CHECKED, problem, detail)


def _lookup(inp: TrustInput, fetch: FetchStatusFn, token: str | None) -> AccessLookup:
    if inp.author_type not in {member.value for member in _AccountType}:
        return _unproved(LookupProblem.NOT_A_USER)
    login, author = inp.author_login, inp.author_id
    slug = inp.head_repo or ""
    if not login or author is None or _SLUG.fullmatch(slug) is None:
        return _unproved(LookupProblem.NO_AUTHOR)
    if not token:
        return _unproved(LookupProblem.NO_TOKEN)
    url = f"{_API}/repos/{slug}/collaborators/{quote(login, safe='')}/permission"
    try:
        status, body = fetch(url, token)
    except GitHubApiError as exc:
        return _unproved(LookupProblem.FAILED, str(exc))
    if status != 200 or not isinstance(body, dict):
        return _unproved(LookupProblem.FAILED, f"HTTP {status}")
    permission, user = body.get("permission"), body.get("user")
    if not isinstance(permission, str) or permission not in _KNOWN_PERMISSIONS:
        return _unproved(LookupProblem.FAILED, "unrecognized answer")
    if not isinstance(user, dict) or user.get("id") != author:
        return _unproved(LookupProblem.FAILED, "answer is for a different account")
    return AccessLookup("", permission)
