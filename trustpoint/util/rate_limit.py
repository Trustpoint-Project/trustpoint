# Copyright (c) 2026 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Cross-process locking for shared cache counters and security throttles."""

from __future__ import annotations

import fcntl
import threading
from contextlib import contextmanager
from pathlib import Path
from typing import TYPE_CHECKING, Any

from django.conf import settings
from django.core.cache import cache

if TYPE_CHECKING:
    from collections.abc import Iterator

_THREAD_LOCK = threading.Lock()


def _cache_directory() -> Path:
    """Return the directory containing the shared cache files."""
    location = settings.CACHES.get('default', {}).get('LOCATION')
    if not location:
        location = getattr(settings, 'CACHE_DIR', settings.BASE_DIR / 'var' / 'cache')
    path = Path(str(location))
    path.mkdir(parents=True, exist_ok=True)
    return path


@contextmanager
def cache_operation_lock() -> Iterator[None]:
    """Serialize a read-modify-write cache operation across threads and processes."""
    with _THREAD_LOCK:
        lock_path = _cache_directory() / '.rate-limit.lock'
        with lock_path.open('a+b') as lock_file:
            fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)


def increment_counter_below(
    key: str,
    limit: int,
    *,
    timeout: int = 70,
    cache_backend: Any = cache,
) -> bool:
    """Atomically increment a fixed-window counter and report whether it is within the limit.

    Fails closed when the cache cannot count.
    """
    for _attempt in range(2):
        with cache_operation_lock():
            try:
                count = 1 if cache_backend.add(key, 1, timeout=timeout) else int(cache_backend.incr(key))
            except ValueError:  # key expired between add and incr
                continue
            except Exception:  # noqa: BLE001 - a cache outage must not remove the limit
                return False
            return count <= limit
    return False
