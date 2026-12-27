# Copyright (c) 2025 The Trustpoint Project Authors
# SPDX-License-Identifier: MIT

"""Contains logging utilities for the trustpoint project."""

from __future__ import annotations

import fcntl
import logging
import logging.handlers
import os
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from typing import Any


class LoggerMixin:
    """Mixin that adds log features to the subclass."""

    logger: logging.Logger

    @classmethod
    def __init_subclass__(cls, **kwargs: Any) -> None:
        """Adds an appropriate logger to the subclass and makes it available through cls.logger."""
        super().__init_subclass__(**kwargs)

        cls.logger = logging.getLogger('trustpoint').getChild(cls.__module__).getChild(cls.__name__)


class MultiprocessRotatingFileHandler(logging.handlers.RotatingFileHandler):
    """Rotate one log file safely across worker processes sharing the path."""

    _lock_handle: Any = None
    _lock_pid: int | None = None

    def _reopen_if_rotated(self) -> None:
        """Reopen the current file when another process rotated or removed it."""
        if self.stream is None:
            self.stream = self._open()
            return
        try:
            path_stat = Path(self.baseFilename).stat()
            stream_stat = os.fstat(self.stream.fileno())
        except (OSError, ValueError):
            self.stream.close()
            self.stream = self._open()
            return
        if (path_stat.st_dev, path_stat.st_ino) != (stream_stat.st_dev, stream_stat.st_ino):
            self.stream.close()
            self.stream = self._open()

    def _lock_file(self) -> Any:
        """Return one lock handle per process so forks do not share a lock."""
        pid = os.getpid()
        if self._lock_handle is None or self._lock_handle.closed or self._lock_pid != pid:
            if self._lock_handle is not None and not self._lock_handle.closed:
                self._lock_handle.close()
            self._lock_handle = Path(f'{self.baseFilename}.lock').open('a', encoding='utf-8')  # noqa: SIM115
            self._lock_pid = pid
        return self._lock_handle

    def emit(self, record: logging.LogRecord) -> None:
        """Write and rotate under an interprocess lock."""
        try:
            lock_file = self._lock_file()
            fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX)
            try:
                self._reopen_if_rotated()
                super().emit(record)
            finally:
                fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)
        except OSError:
            self.handleError(record)

    def close(self) -> None:
        """Close the log stream and the cached lock file."""
        super().close()
        if self._lock_handle is not None and not self._lock_handle.closed:
            self._lock_handle.close()
        self._lock_handle = None
