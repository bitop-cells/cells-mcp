"""Single-writer journal for a dedicated directory on trusted local POSIX storage."""

from contextlib import suppress
import fcntl
from functools import wraps
import json
import os
import re
from pathlib import Path
import secrets
import stat
from typing import Optional

from .._stdio import _check_json, _object

_LOCK = ".lock"
_STATE = "state.json"
_LIMIT = 128 * 1024
_UNLOADED = object()


class JournalError(Exception):
    """The journal cannot be safely opened, read or committed."""


def _guard(operation):
    @wraps(operation)
    def guarded(*args, **kwargs):
        try:
            return operation(*args, **kwargs)
        except (OSError, ValueError, TypeError, RuntimeError, OverflowError):
            pass
        # Keep paths and JSON input out of both the message and exception chain.
        raise JournalError("journal unavailable")

    return guarded


def _require(condition):
    if not condition:
        raise ValueError


class Journal:
    """Hold the journal lock for one context. Load before the first save."""

    def __init__(self, path: Path):
        self._path = path
        self._dir: Optional[int] = None
        self._lock: Optional[int] = None
        self._state: Optional[int] = None
        self._data = _UNLOADED

    def _directory(self):
        if self._dir is None or self._pid != os.getpid():
            raise ValueError
        _require(self._path.resolve(strict=True) == self._path)
        info = self._path.lstat()
        _require(os.path.samestat(info, os.fstat(self._dir))
                 and info.st_mode == (stat.S_IFDIR | 0o700) and info.st_uid == os.geteuid())

    def _file(self, name, fd=None):
        info = os.stat(name, dir_fd=self._dir, follow_symlinks=False)
        _require(info.st_mode == (stat.S_IFREG | 0o600) and info.st_uid == os.geteuid()
                 and info.st_nlink == 1)
        if fd is not None:
            _require(os.path.samestat(info, os.fstat(fd)))
        return info

    def _open(self, name, create=False):
        flags = os.O_NOFOLLOW | os.O_NONBLOCK
        flags |= os.O_RDONLY if name == _STATE else os.O_RDWR
        if create:
            return os.open(name, flags | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=self._dir)
        before = self._file(name)
        fd = os.open(name, flags, dir_fd=self._dir)
        try:
            _require(os.path.samestat(before, os.fstat(fd)))
            return fd
        except BaseException:
            os.close(fd)
            raise

    @_guard
    def __enter__(self) -> "Journal":
        _require(self._dir is None and isinstance(self._path, Path) and self._path.is_absolute())
        try:
            self._pid = os.getpid()
            self._dir = os.open(self._path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            self._directory()
            names = set(os.listdir(self._dir))
            _require(names <= {_LOCK, _STATE} or _LOCK in names)
            self._lock = self._open(_LOCK, create=_LOCK not in names)
            if _LOCK not in names:
                os.fchmod(self._lock, 0o600)  # A restrictive umask can remove owner access.
            fcntl.flock(self._lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            # A crash before replace may leave a private draft. Only the
            # installed file is authoritative. Never promote a draft receipt.
            names = set(os.listdir(self._dir))
            drafts = names - {_LOCK, _STATE}
            if drafts:
                _require(len(drafts) == 1 and _STATE in names)
                draft = drafts.pop()
                _require(re.fullmatch(r"\.tmp-[0-9a-f]{32}", draft) is not None)
                self._file(_LOCK, self._lock)
                self._file(_STATE)
                _require(self._file(draft).st_size <= _LIMIT)
                os.unlink(draft, dir_fd=self._dir)
                os.fsync(self._dir)
            if _STATE in names:
                self._state = self._open(_STATE)
            self._check()
            return self
        except BaseException:
            self.__exit__()
            raise

    def __exit__(self, *_: object) -> None:
        for fd in (self._state, self._lock, self._dir):
            if fd is not None:
                with suppress(OSError):
                    os.close(fd)
        self._dir = self._lock = self._state = None
        self._data = _UNLOADED

    def _read(self, name, fd):
        data = os.pread(fd, _LIMIT + 1, 0)
        _require(len(data) <= _LIMIT and len(data) == self._file(name, fd).st_size)
        return data

    def _check(self, temp=None):
        self._directory()
        names = {_LOCK}
        if temp is not None:
            names.add(temp)
        if self._state is not None:
            names.add(_STATE)
            self._file(_STATE, self._state)
        _require(set(os.listdir(self._dir)) == names)
        _require(self._file(_LOCK, self._lock).st_size == 0)

    def _snapshot(self, temp=None):
        self._check(temp)
        data = self._read(_STATE, self._state) if self._state is not None else None
        _require(self._data is _UNLOADED or data == self._data)
        return data

    @_guard
    def load(self) -> Optional[dict]:
        data = self._snapshot()
        state = None
        if data is not None:
            text = data.decode("utf-8").lstrip(" \t\r\n")
            state, end = json.JSONDecoder(object_pairs_hook=_object).raw_decode(text)
            _require(isinstance(state, dict) and end == len(text))
            _check_json(state)
        self._data = data
        return state

    @_guard
    def save(self, state: dict) -> None:
        if self._dir is None:
            raise ValueError
        _require(self._data is not _UNLOADED and isinstance(state, dict))
        self._snapshot()
        _check_json(state)
        data = json.dumps(state, ensure_ascii=False, allow_nan=False,
                          separators=(",", ":")).encode("utf-8")
        _require(len(data) <= _LIMIT)
        temp = ".tmp-" + secrets.token_hex(16)
        fd = self._open(temp, create=True)
        try:
            os.fchmod(fd, 0o600)
            pending = memoryview(data)
            while pending:
                count = os.write(fd, pending)
                _require(0 < count <= len(pending))
                pending = pending[count:]
            os.fsync(fd)
            self._snapshot(temp)
            _require(self._read(temp, fd) == data)
            os.replace(temp, _STATE, src_dir_fd=self._dir, dst_dir_fd=self._dir)
        except BaseException:
            try:
                info = os.stat(temp, dir_fd=self._dir, follow_symlinks=False)
                if os.path.samestat(info, os.fstat(fd)):
                    os.unlink(temp, dir_fd=self._dir)
            finally:
                os.close(fd)
            raise

        # Replacement is already visible. A failed directory sync requires a fresh load.
        old, self._state = self._state, fd
        self._data = _UNLOADED
        try:
            os.fsync(self._dir)
        finally:
            if old is not None:
                os.close(old)
        self._data = data
        self._snapshot()
