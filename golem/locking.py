"""Small cross-process file lock used by JSON-backed durable stores."""

from __future__ import annotations

import os
import threading
import time
from contextlib import contextmanager
from pathlib import Path

from golem.errors import GolemError


_THREAD_LOCKS: dict[str, threading.RLock] = {}
_THREAD_LOCKS_GUARD = threading.Lock()


@contextmanager
def file_lock(path: Path, *, timeout: float = 10):
    resolved = str(path.resolve())
    with _THREAD_LOCKS_GUARD:
        thread_lock = _THREAD_LOCKS.setdefault(resolved, threading.RLock())
    deadline = time.monotonic() + timeout
    if not thread_lock.acquire(timeout=timeout):
        raise GolemError("store_lock_timeout", f"timed out locking {path}")
    handle = None
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        handle = path.open("a+b")
        if handle.tell() == 0:
            handle.write(b"\0")
            handle.flush()
        while True:
            try:
                _lock_handle(handle)
                break
            except (BlockingIOError, OSError):
                if time.monotonic() >= deadline:
                    raise GolemError("store_lock_timeout", f"timed out locking {path}")
                time.sleep(0.05)
        yield
    finally:
        if handle is not None:
            try:
                _unlock_handle(handle)
            finally:
                handle.close()
        thread_lock.release()


def _lock_handle(handle) -> None:
    handle.seek(0)
    if os.name == "nt":
        import msvcrt

        msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
    else:
        import fcntl

        fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)


def _unlock_handle(handle) -> None:
    handle.seek(0)
    if os.name == "nt":
        import msvcrt

        msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
    else:
        import fcntl

        fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
