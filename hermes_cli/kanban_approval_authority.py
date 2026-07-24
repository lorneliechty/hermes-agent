"""Process-local unattended approval authority for dispatched Kanban workers.

The dispatcher transfers one exact task/profile claim over an inherited,
one-shot pipe.  CLI startup consumes and closes that descriptor before agent
code runs, then keeps the validated claim in a ContextVar.  Plain environment
markers are deliberately not authority and child processes cannot inherit the
consumed capability or ContextVar.
"""

from __future__ import annotations

import contextvars
import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

_AUTHORITY_FD_ENV = "HERMES_KANBAN_AUTHORITY_FD"
# Keep the complete payload at or below POSIX PIPE_BUF so the dispatcher can
# write it atomically before the child exists to read it.
_MAX_CLAIM_BYTES = 4096
_VALID_MODES = frozenset({"deny", "trusted_approve"})


@dataclass(frozen=True)
class KanbanApprovalAuthority:
    task_id: str
    profile: str
    hermes_home: str
    mode: str


_current_authority: contextvars.ContextVar[Optional[KanbanApprovalAuthority]] = (
    contextvars.ContextVar("kanban_approval_authority", default=None)
)


def _canonical_home(value: str) -> str:
    return str(Path(value).expanduser().resolve(strict=False))


def set_current_authority(
    *, task_id: str, profile: str, hermes_home: str, mode: str
) -> contextvars.Token:
    """Bind an already-authenticated dispatcher claim to this process context."""
    normalized_mode = mode.strip().lower()
    if normalized_mode not in _VALID_MODES:
        normalized_mode = "deny"
    authority = KanbanApprovalAuthority(
        task_id=str(task_id),
        profile=str(profile),
        hermes_home=_canonical_home(str(hermes_home)),
        mode=normalized_mode,
    )
    return _current_authority.set(authority)


def reset_current_authority(token: contextvars.Token) -> None:
    _current_authority.reset(token)


def get_current_authority() -> Optional[KanbanApprovalAuthority]:
    """Return the claim only while the exact dispatched identity is still active."""
    authority = _current_authority.get()
    if authority is None:
        return None
    if os.environ.get("HERMES_KANBAN_TASK", "") != authority.task_id:
        return None
    if os.environ.get("HERMES_PROFILE", "") != authority.profile:
        return None
    current_home = os.environ.get("HERMES_HOME", "")
    if not current_home or _canonical_home(current_home) != authority.hermes_home:
        return None
    return authority


def consume_inherited_authority() -> bool:
    """Consume a dispatcher pipe claim, validate it, and bind it once.

    Unknown, malformed, mismatched, or non-parent claims fail closed.  The env
    locator is removed and the descriptor is closed on every path.
    """
    raw_fd = os.environ.pop(_AUTHORITY_FD_ENV, "")
    if not raw_fd:
        return False
    try:
        fd = int(raw_fd, 10)
    except (TypeError, ValueError):
        return False
    if fd < 3:
        return False

    chunks: list[bytes] = []
    total = 0
    try:
        while True:
            chunk = os.read(fd, min(4096, _MAX_CLAIM_BYTES + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > _MAX_CLAIM_BYTES:
                return False
    except OSError:
        return False
    finally:
        try:
            os.close(fd)
        except OSError:
            pass

    try:
        claim = json.loads(b"".join(chunks).decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return False
    if not isinstance(claim, dict) or set(claim) != {
        "version",
        "parent_pid",
        "task_id",
        "profile",
        "hermes_home",
        "mode",
    }:
        return False
    if claim.get("version") != 1 or claim.get("parent_pid") != os.getppid():
        return False
    if not all(
        isinstance(claim.get(key), str) and 0 < len(claim[key]) <= 4096
        for key in ("task_id", "profile", "hermes_home", "mode")
    ):
        return False
    if claim["mode"].strip().lower() not in _VALID_MODES:
        return False

    expected_task = os.environ.get("HERMES_KANBAN_TASK", "")
    expected_profile = os.environ.get("HERMES_PROFILE", "")
    expected_home = os.environ.get("HERMES_HOME", "")
    if claim["task_id"] != expected_task or claim["profile"] != expected_profile:
        return False
    if not expected_home or _canonical_home(claim["hermes_home"]) != _canonical_home(expected_home):
        return False

    set_current_authority(
        task_id=claim["task_id"],
        profile=claim["profile"],
        hermes_home=claim["hermes_home"],
        mode=claim["mode"],
    )
    return True


def create_authority_pipe(
    *, task_id: str, profile: str, hermes_home: str, mode: str
) -> int:
    """Return a read descriptor containing a claim for one immediate child."""
    if os.name == "nt":
        raise OSError("inherited Kanban approval capabilities are unavailable on Windows")
    normalized_mode = mode.strip().lower()
    if normalized_mode not in _VALID_MODES:
        normalized_mode = "deny"
    payload = json.dumps(
        {
            "version": 1,
            "parent_pid": os.getpid(),
            "task_id": str(task_id),
            "profile": str(profile),
            "hermes_home": _canonical_home(str(hermes_home)),
            "mode": normalized_mode,
        },
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    if len(payload) > _MAX_CLAIM_BYTES:
        raise ValueError("Kanban approval authority claim is too large")
    read_fd, write_fd = os.pipe()
    try:
        os.set_inheritable(read_fd, True)
        if os.write(write_fd, payload) != len(payload):
            raise OSError("short write while creating Kanban approval authority")
    except BaseException:
        os.close(read_fd)
        raise
    finally:
        os.close(write_fd)
    return read_fd
