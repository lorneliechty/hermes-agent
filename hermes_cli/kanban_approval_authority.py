"""Origin-authenticated unattended approval authority for Kanban workers.

A real dispatch tick transfers both an exact one-shot claim and a duplicate of
its kernel-held board dispatch lease. CLI startup consumes both descriptors
before agent code runs and retains only the validated claim in a ContextVar.
Environment markers, parent PIDs, and self-authored pipe JSON are not authority.
"""

from __future__ import annotations

import contextvars
import json
import os
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

_AUTHORITY_FD_ENV = "HERMES_KANBAN_AUTHORITY_FD"
_ORIGIN_FD_ENV = "HERMES_KANBAN_ORIGIN_FD"
# Keep the complete payload at or below POSIX PIPE_BUF so the dispatcher can
# write it atomically before the child exists to read it.
_MAX_CLAIM_BYTES = 4096
_CLAIM_VERSION = 2
_VALID_MODES = frozenset({"deny", "trusted_approve"})


@dataclass(frozen=True)
class KanbanApprovalAuthority:
    task_id: str
    profile: str
    hermes_home: str
    mode: str
    consumer_pid: int


_current_authority: contextvars.ContextVar[Optional[KanbanApprovalAuthority]] = (
    contextvars.ContextVar("kanban_approval_authority", default=None)
)
_dispatcher_origin: contextvars.ContextVar[Optional[tuple[int, str]]] = (
    contextvars.ContextVar("kanban_dispatcher_origin", default=None)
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
        consumer_pid=os.getpid(),
    )
    return _current_authority.set(authority)


def reset_current_authority(token: contextvars.Token) -> None:
    _current_authority.reset(token)


def get_current_authority() -> Optional[KanbanApprovalAuthority]:
    """Return the claim only while the exact dispatched identity is still active."""
    authority = _current_authority.get()
    if authority is None:
        return None
    if os.getpid() != authority.consumer_pid:
        return None
    if os.environ.get("HERMES_KANBAN_TASK", "") != authority.task_id:
        return None
    if os.environ.get("HERMES_PROFILE", "") != authority.profile:
        return None
    current_home = os.environ.get("HERMES_HOME", "")
    if not current_home or _canonical_home(current_home) != authority.hermes_home:
        return None
    return authority


def _set_dispatcher_origin(fd: int, lock_path: str) -> contextvars.Token:
    """Bind the kernel-held dispatcher lease while a real dispatch tick runs."""
    return _dispatcher_origin.set((fd, _canonical_home(lock_path)))


def _reset_dispatcher_origin(token: contextvars.Token) -> None:
    _dispatcher_origin.reset(token)


def _expected_dispatch_lock_path() -> Optional[str]:
    raw_db = os.environ.get("HERMES_KANBAN_DB", "")
    if not raw_db:
        return None
    db_path = Path(raw_db).expanduser().resolve(strict=False)
    return str(db_path.with_name(db_path.name + ".dispatch.lock"))


def _origin_is_active_dispatcher_lock(
    fd: int, expected_path: Optional[str] = None
) -> bool:
    """Authenticate an inherited fd as the active board dispatcher lease."""
    if os.name == "nt":
        return False
    if expected_path is None:
        expected_path = _expected_dispatch_lock_path()
    if expected_path is None:
        return False
    try:
        inherited = os.fstat(fd)
        expected = os.stat(expected_path)
    except OSError:
        return False
    if not stat.S_ISREG(inherited.st_mode):
        return False
    if (inherited.st_dev, inherited.st_ino) != (expected.st_dev, expected.st_ino):
        return False

    # A dup inherited from _dispatch_tick_lock shares its locked open-file
    # description. A fresh descriptor fabricated by another parent does not:
    # while the inherited lease is alive, this independent open must be unable
    # to take the board's exclusive dispatch lock.
    import fcntl

    try:
        probe_fd = os.open(expected_path, os.O_RDWR | getattr(os, "O_CLOEXEC", 0))
    except OSError:
        return False
    try:
        try:
            fcntl.flock(probe_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except (BlockingIOError, OSError):
            pass
        else:
            fcntl.flock(probe_fd, fcntl.LOCK_UN)
            return False
    finally:
        os.close(probe_fd)

    # The inode is locked, but it could be locked by some other process. Only
    # a descriptor duplicated from the dispatcher's locked open-file
    # description can reassert the exclusive flock without blocking. A fresh
    # descriptor for the same inode must be rejected.
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except (BlockingIOError, OSError):
        return False
    return True


def consume_inherited_authority() -> bool:
    """Consume and authenticate one dispatcher grant, then bind it once.

    Both environment locators and both descriptors are removed on every path.
    Unknown, malformed, mismatched, replayed, or non-dispatcher claims fail
    closed.
    """
    raw_fd = os.environ.pop(_AUTHORITY_FD_ENV, "")
    raw_origin_fd = os.environ.pop(_ORIGIN_FD_ENV, "")

    def _parse_locator(raw: str) -> Optional[int]:
        try:
            parsed = int(raw, 10)
        except (TypeError, ValueError):
            return None
        return parsed if parsed >= 3 else None

    fd = _parse_locator(raw_fd)
    origin_fd = _parse_locator(raw_origin_fd)
    if fd is None or origin_fd is None or fd == origin_fd:
        for candidate in (fd, origin_fd):
            if candidate is None:
                continue
            try:
                os.close(candidate)
            except OSError:
                pass
        return False

    # Authenticate origin before touching an attacker-controlled pipe. This
    # prevents a fabricated parent from stalling bootstrap by retaining its
    # write end and withholding EOF.
    try:
        origin_authenticated = _origin_is_active_dispatcher_lock(origin_fd)
    finally:
        try:
            os.close(origin_fd)
        except OSError:
            pass
    if not origin_authenticated:
        try:
            os.close(fd)
        except OSError:
            pass
        return False

    try:
        payload = os.read(fd, _MAX_CLAIM_BYTES + 1)
    except OSError:
        return False
    finally:
        try:
            os.close(fd)
        except OSError:
            pass
    if len(payload) > _MAX_CLAIM_BYTES:
        return False

    try:
        claim = json.loads(payload.decode("utf-8"))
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
    if claim.get("version") != _CLAIM_VERSION or claim.get("parent_pid") != os.getppid():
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
    *, task_id: str, profile: str, hermes_home: str, mode: str, kanban_db: str
) -> tuple[int, int]:
    """Return claim and dispatcher-origin descriptors for one immediate child."""
    if os.name == "nt":
        raise OSError("inherited Kanban approval capabilities are unavailable on Windows")
    normalized_mode = mode.strip().lower()
    if normalized_mode not in _VALID_MODES:
        normalized_mode = "deny"
    payload = json.dumps(
        {
            "version": _CLAIM_VERSION,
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

    origin = _dispatcher_origin.get()
    if origin is None:
        raise PermissionError("Kanban approval grants require an active dispatcher lease")
    origin_fd, origin_path = origin
    db_path = Path(kanban_db).expanduser().resolve(strict=False)
    expected_path = str(db_path.with_name(db_path.name + ".dispatch.lock"))
    if _canonical_home(expected_path) != origin_path:
        raise PermissionError("Kanban dispatcher lease does not match the active board")
    if not _origin_is_active_dispatcher_lock(origin_fd, expected_path):
        raise PermissionError("Kanban dispatcher lease is not active")

    read_fd, write_fd = os.pipe()
    inherited_origin_fd: Optional[int] = None
    try:
        os.set_inheritable(read_fd, True)
        inherited_origin_fd = os.dup(origin_fd)
        os.set_inheritable(inherited_origin_fd, True)
        if os.write(write_fd, payload) != len(payload):
            raise OSError("short write while creating Kanban approval authority")
    except BaseException:
        os.close(read_fd)
        if inherited_origin_fd is not None:
            os.close(inherited_origin_fd)
        raise
    finally:
        os.close(write_fd)
    assert inherited_origin_fd is not None
    return read_fd, inherited_origin_fd
