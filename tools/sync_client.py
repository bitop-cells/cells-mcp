"""Compact POSIX newline JSON-RPC stdio client for a compute cells-mcp binary."""

from __future__ import annotations

import json
import math
import os
from pathlib import Path
import selectors
import stat
import subprocess as sp
import time
from typing import Any, NoReturn

PROTOCOL_VERSION = "2025-11-25"
ALLOWED_TOOLS = frozenset({"sandbox_status", "upload_chunk", "exec_cell"})
REQUIRED_ENV = (
    "CELLS_API_ADDRESS",
    "CELLS_COMPUTE_DIR",
    "CELLS_RUNNER_DIR",
    "CELLS_RUNNER_PRINCIPAL",
)
REQUEST_TIMEOUT = 30.0
MAX_RESPONSE_BYTES = 256 * 1024
_READ_CHUNK = 65536
_GRACEFUL_WAIT = 0.5
_TERM_WAIT = 0.1


def _reject_constant(_: str) -> Any:
    raise ValueError("invalid json constant")


def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate key")
        obj[key] = value
    return obj


def _validate_binary(binary: Path) -> Path:
    if not isinstance(binary, (str, os.PathLike)):
        raise RuntimeError("invalid binary path")
    raw = os.fspath(binary)
    if (
        not isinstance(raw, str)
        or not raw
        or "\x00" in raw
        or not raw.startswith("/")
        or raw.endswith("/")
        or "//" in raw
    ):
        raise RuntimeError("binary path must be absolute")
    parts = raw.split("/")[1:]
    if not parts or any(part in ("", ".", "..") for part in parts):
        raise RuntimeError("binary path must be canonical")
    path = Path(raw)
    try:
        st = os.lstat(path)
    except OSError:
        st = None
    if st is None:
        raise RuntimeError("binary unavailable")
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise RuntimeError("binary must be a regular file")
    try:
        resolved = path.resolve(strict=True)
    except OSError:
        resolved = None
    if resolved is None:
        raise RuntimeError("binary unavailable")
    if resolved != path:
        raise RuntimeError("binary path must not traverse symlinks")
    if not os.access(path, os.X_OK):
        raise RuntimeError("binary is not executable")
    return path


def _validate_deadline(deadline: float) -> float:
    if isinstance(deadline, bool) or not isinstance(deadline, (int, float)):
        raise RuntimeError("invalid deadline")
    value = float(deadline)
    if not math.isfinite(value):
        raise RuntimeError("invalid deadline")
    return value


def _compute_env() -> dict[str, str]:
    env: dict[str, str] = {}
    for key in REQUIRED_ENV:
        value = os.environ.get(key)
        if not value or "\x00" in value:
            raise RuntimeError("missing compute environment")
        env[key] = value
    return env


def _encode(msg: dict[str, Any]) -> bytes:
    try:
        return (
            json.dumps(msg, separators=(",", ":"), allow_nan=False).encode("utf-8")
            + b"\n"
        )
    except (TypeError, ValueError, RecursionError):
        pass
    raise RuntimeError("invalid request")


class Client:
    """Fail-closed stdio JSON-RPC client for one compute cells-mcp process."""

    def __init__(self, binary: Path, deadline: float) -> None:
        self._binary = binary
        self._deadline = deadline
        self._proc: sp.Popen[bytes] | None = None
        self._stdin_fd: int | None = None
        self._stdout_fd: int | None = None
        self._started = False
        self._open = False
        self._failed = False
        self._next_id = 0

    def __enter__(self) -> Client:
        if self._started:
            raise RuntimeError("client already started")
        self._started = True
        try:
            deadline = _validate_deadline(self._deadline)
            self._deadline = deadline
            if time.monotonic() >= deadline:
                raise RuntimeError("session deadline exceeded")
            path = _validate_binary(self._binary)
            env = _compute_env()
            if time.monotonic() >= deadline:
                raise RuntimeError("session deadline exceeded")
            proc: sp.Popen[bytes] | None = None
            try:
                proc = sp.Popen(
                    [str(path)],
                    executable=str(path),
                    stdin=sp.PIPE,
                    stdout=sp.PIPE,
                    stderr=sp.DEVNULL,
                    cwd="/",
                    env=env,
                    shell=False,
                    bufsize=0,
                    close_fds=True,
                )
            except OSError:
                pass
            if proc is None:
                raise RuntimeError("failed to launch binary")
            self._proc = proc
            if proc.stdin is None or proc.stdout is None:
                self._fail("failed to open stdio")
            configured = False
            try:
                self._stdin_fd = proc.stdin.fileno()
                self._stdout_fd = proc.stdout.fileno()
                os.set_blocking(self._stdin_fd, False)
                os.set_blocking(self._stdout_fd, False)
                configured = True
            except OSError:
                pass
            if not configured:
                self._fail("failed to configure stdio")
            req_deadline = self._request_deadline()
            reply = self._exchange(
                "initialize",
                {
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {},
                    "clientInfo": {"name": "cells-sync", "version": "1"},
                },
                req_deadline,
            )
            if reply.get("protocolVersion") != PROTOCOL_VERSION:
                self._fail("incompatible protocol version")
            self._check_idle_stdout()
            self._write_all(
                _encode(
                    {
                        "jsonrpc": "2.0",
                        "method": "notifications/initialized",
                        "params": {},
                    }
                ),
                req_deadline,
            )
            self._open = True
            return self
        except BaseException:
            self._failed = True
            self._open = False
            self._close(graceful=False)
            raise

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        graceful = exc_type is None and not self._failed
        self._open = False
        self._failed = True
        self._close(graceful=graceful)

    def shorten_deadline(self, deadline: float) -> None:
        """Bound all subsequent pipe operations by the observed guest lease."""
        self._deadline = min(self._deadline, _validate_deadline(deadline))

    def call(self, tool: str, **args: Any) -> dict[str, Any]:
        if self._failed or not self._open or self._proc is None:
            raise RuntimeError("client closed")
        req_deadline = self._request_deadline()
        if not isinstance(tool, str) or tool not in ALLOWED_TOOLS:
            raise RuntimeError("unsupported tool")
        result = self._exchange(
            "tools/call", {"name": tool, "arguments": args}, req_deadline
        )
        is_error = result.get("isError", False)
        if type(is_error) is not bool:
            self._fail("malformed response")
        if is_error:
            self._fail("tool call rejected")
        structured = result.get("structuredContent")
        if not isinstance(structured, dict):
            self._fail("malformed response")
        return structured

    def _request_deadline(self) -> float:
        now = time.monotonic()
        if now >= self._deadline:
            self._fail("session deadline exceeded")
        return min(self._deadline, now + REQUEST_TIMEOUT)

    def _exchange(
        self, method: str, params: dict[str, Any], req_deadline: float
    ) -> dict[str, Any]:
        req_id = self._next_id + 1
        payload = _encode(
            {"jsonrpc": "2.0", "id": req_id, "method": method, "params": params}
        )
        self._check_idle_stdout()
        self._next_id = req_id
        self._write_all(payload, req_deadline)
        return self._parse_reply(self._read_line(req_deadline), req_id)

    def _check_idle_stdout(self) -> None:
        fd = self._stdout_fd
        if fd is None:
            self._fail("client closed")
        with selectors.PollSelector() as sel:
            sel.register(fd, selectors.EVENT_READ)
            while True:
                try:
                    events = sel.select(timeout=0)
                    break
                except InterruptedError:
                    continue
        if not events:
            return
        data: bytes | None = None
        try:
            data = os.read(fd, 1)
        except BlockingIOError:
            return
        except OSError:
            pass
        if not data:
            self._fail("transport closed")
        self._fail("out-of-order response")

    def _write_all(self, payload: bytes, req_deadline: float) -> None:
        fd = self._stdin_fd
        if fd is None:
            self._fail("client closed")
        view = memoryview(payload)
        written = 0
        total = len(payload)
        with selectors.PollSelector() as sel:
            sel.register(fd, selectors.EVENT_WRITE)
            while written < total:
                remaining = req_deadline - time.monotonic()
                if remaining <= 0:
                    self._fail("write timed out")
                try:
                    events = sel.select(timeout=remaining)
                except InterruptedError:
                    continue
                if not events or time.monotonic() >= req_deadline:
                    self._fail("write timed out")
                n: int | None = None
                try:
                    n = os.write(fd, view[written:])
                except InterruptedError:
                    continue
                except BlockingIOError:
                    continue
                except OSError:
                    pass
                if n is None or n <= 0:
                    self._fail("write failed")
                written += n

    def _read_line(self, req_deadline: float) -> bytes:
        fd = self._stdout_fd
        if fd is None:
            self._fail("client closed")
        buf = bytearray()
        limit = MAX_RESPONSE_BYTES + 1
        with selectors.PollSelector() as sel:
            sel.register(fd, selectors.EVENT_READ)
            while True:
                remaining = req_deadline - time.monotonic()
                if remaining <= 0:
                    self._fail("read timed out")
                try:
                    events = sel.select(timeout=remaining)
                except InterruptedError:
                    continue
                if not events:
                    self._fail("read timed out")
                to_read = min(_READ_CHUNK, limit - len(buf))
                chunk: bytes | None = None
                try:
                    chunk = os.read(fd, to_read)
                except InterruptedError:
                    continue
                except BlockingIOError:
                    continue
                except OSError:
                    pass
                if chunk is None:
                    self._fail("read failed")
                if not chunk:
                    self._fail("unexpected eof")
                buf.extend(chunk)
                nl = buf.find(b"\n")
                if nl != -1:
                    if nl + 1 > MAX_RESPONSE_BYTES:
                        self._fail("response too large")
                    if len(buf) > nl + 1:
                        self._fail("unexpected trailing data")
                    return bytes(buf[:nl])
                if len(buf) >= MAX_RESPONSE_BYTES:
                    self._fail("response too large")

    def _parse_reply(self, raw: bytes, expected_id: int) -> dict[str, Any]:
        reply: Any = None
        parsed = False
        try:
            reply = json.loads(
                raw.decode("utf-8"),
                parse_constant=_reject_constant,
                object_pairs_hook=_no_duplicate_keys,
            )
            parsed = True
        except (UnicodeDecodeError, ValueError, RecursionError):
            pass
        if not parsed or not isinstance(reply, dict) or reply.get("jsonrpc") != "2.0":
            self._fail("malformed response")
        if "method" in reply:
            self._fail("out-of-order response")
        reply_id = reply.get("id")
        if type(reply_id) is not int or reply_id != expected_id:
            self._fail("out-of-order response")
        if "error" in reply:
            self._fail("rpc error")
        if set(reply) != {"jsonrpc", "id", "result"}:
            self._fail("malformed response")
        result = reply["result"]
        if not isinstance(result, dict):
            self._fail("malformed response")
        return result

    def _fail(self, reason: str) -> NoReturn:
        self._failed = True
        self._open = False
        self._close(graceful=False)
        raise RuntimeError(reason) from None

    def _close(self, *, graceful: bool) -> None:
        proc = self._proc
        self._proc = None
        self._stdin_fd = None
        self._stdout_fd = None
        if proc is None:
            return
        for stream in (proc.stdin, proc.stdout):
            if stream is not None:
                try:
                    stream.close()
                except OSError:
                    pass
        try:
            if proc.poll() is not None:
                return
            if graceful:
                budget = min(
                    _GRACEFUL_WAIT, max(0.0, self._deadline - time.monotonic())
                )
                if budget > 0:
                    try:
                        proc.wait(timeout=budget)
                        return
                    except sp.TimeoutExpired:
                        pass
            if proc.poll() is None:
                try:
                    proc.terminate()
                except OSError:
                    pass
                try:
                    proc.wait(timeout=_TERM_WAIT)
                    return
                except sp.TimeoutExpired:
                    pass
        finally:
            if proc.poll() is None:
                try:
                    proc.kill()
                except OSError:
                    pass
                while True:
                    try:
                        proc.wait()
                        break
                    except InterruptedError:
                        continue
