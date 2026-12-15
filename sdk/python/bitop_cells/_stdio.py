"""Synchronous, single-request MCP transport for a private POSIX child."""

import json
import math
import os
import selectors
import subprocess
import time
from contextlib import suppress
from typing import Dict

_VERSION = "2025-11-25"
_MAX_REQUEST = 72 * 1024
_MAX_RESPONSE = 512 * 1024


class Failure(Exception):
    def __init__(self, kind: str, sent: bool) -> None:
        super().__init__(kind)
        self.kind = kind
        self.sent = sent


def _object(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError
    return obj


def _check_json(value):
    # json coerces non-string keys and accepts lone surrogates and non-finite floats.
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise ValueError
            key.encode("utf-8")
            _check_json(item)
    elif isinstance(value, list):
        for item in value:
            _check_json(item)
    elif isinstance(value, str):
        value.encode("utf-8")
    elif value is not None and not isinstance(value, int):
        if not isinstance(value, float) or not math.isfinite(value):
            raise ValueError


def _wait(selector, deadline):
    remaining = deadline - time.monotonic()
    if remaining <= 0 or not selector.select(remaining) or time.monotonic() >= deadline:
        raise TimeoutError


def _read_line(selector, fd, deadline):
    selector.register(fd, selectors.EVENT_READ)
    line = bytearray()
    while len(line) < _MAX_RESPONSE:
        _wait(selector, deadline)
        try:
            chunk = os.read(fd, min(65536, _MAX_RESPONSE - len(line)))
        except BlockingIOError:
            continue
        if not chunk:
            if line:
                raise ValueError
            raise OSError
        line.extend(chunk)
        if b"\n" in chunk:
            # No other message is expected with a single request outstanding.
            if chunk.find(b"\n") != len(chunk) - 1:
                raise ValueError
            return line
    raise ValueError


def _result(line, request_id):
    reply = json.loads(line.decode("utf-8"), object_pairs_hook=_object)
    _check_json(reply)
    if (
        not isinstance(reply, dict)
        or reply.get("jsonrpc") != "2.0"
        or type(reply.get("id")) is not int
        or reply["id"] != request_id
        or "method" in reply
        or "params" in reply
        or ("result" in reply) == ("error" in reply)
    ):
        raise ValueError
    if "error" in reply:
        error = reply["error"]
        if (
            not isinstance(error, dict)
            or type(error.get("code")) is not int
            or not isinstance(error.get("message"), str)
        ):
            raise ValueError
        raise Failure("rpc", True)
    if not isinstance(reply["result"], dict):
        raise ValueError
    return reply["result"]


class Transport:
    def __init__(self, executable: str, env: Dict[str, str], timeout: float) -> None:
        self._proc = None
        self._timeout = timeout
        self._id = 0
        try:
            self._proc = subprocess.Popen(
                [executable],
                env=env,
                bufsize=0,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
            )
            if self._proc.stdin is None or self._proc.stdout is None:
                raise OSError
            self._in = self._proc.stdin.fileno()
            self._out = self._proc.stdout.fileno()
            os.set_blocking(self._in, False)
            os.set_blocking(self._out, False)
            result = self._request(
                "initialize",
                {
                    "protocolVersion": _VERSION,
                    "capabilities": {},
                    "clientInfo": {"name": "bitop-cells-python", "version": "0.1.0"},
                },
            )
            capabilities = result.get("capabilities")
            if (result.get("protocolVersion") != _VERSION or not isinstance(capabilities, dict)
                    or not isinstance(capabilities.get("tools"), dict)):
                raise Failure("protocol", True)
            self._request("notifications/initialized", {}, notify=True)
            listing = self._request("tools/list", {})
            if listing.get("nextCursor") is not None:
                raise Failure("protocol", True)
            tools = listing.get("tools")
            if not isinstance(tools, list) or not all(isinstance(t, dict) for t in tools):
                raise Failure("protocol", True)
            self.tools = tools
            return
        except (OSError, ValueError, subprocess.SubprocessError):
            self.close()
        except BaseException:
            self.close()
            raise
        # Raise outside the handler so no executable or environment error escapes.
        raise Failure("transport", False)

    def _request(self, method, params, *, notify=False):
        proc = self._proc
        if proc is None:
            raise Failure("closed", False)
        sent = False
        try:
            deadline = time.monotonic() + self._timeout
            if method == "tools/call":
                name, arguments = params["name"], params["arguments"]
                if not isinstance(name, str) or not isinstance(arguments, dict):
                    raise ValueError
                _check_json(arguments)
            message = {"jsonrpc": "2.0", "method": method, "params": params}
            if not notify:
                self._id += 1
                message["id"] = self._id
            data = json.dumps(
                message, ensure_ascii=False, allow_nan=False, separators=(",", ":")
            ).encode("utf-8") + b"\n"
            if len(data) > _MAX_REQUEST:
                raise Failure("size", False)
            with selectors.DefaultSelector() as selector:
                fd = self._in
                selector.register(fd, selectors.EVENT_WRITE)
                pending = memoryview(data)
                while pending:
                    _wait(selector, deadline)
                    try:
                        # A signal may interrupt us after the kernel has
                        # accepted the write but before Python sees its result.
                        sent = True
                        count = os.write(fd, pending)
                    except BlockingIOError:
                        continue
                    if not count:
                        raise OSError
                    pending = pending[count:]
                result = {}
                if not notify:
                    selector.unregister(fd)
                    line = _read_line(selector, self._out, deadline)
                    result = _result(line, self._id)
            if time.monotonic() >= deadline:
                raise TimeoutError
            return result
        except TimeoutError:
            kind = "timeout"
        except OSError:
            kind = "transport"
        except (ValueError, TypeError, OverflowError, RecursionError):
            kind = "protocol"
        except Failure:
            raise
        except Exception:
            # Preserve the send boundary on exceptions from Python signal
            # handlers. Process-control exceptions still propagate unchanged.
            kind = "interrupted"
        self.close()
        raise Failure(kind, sent)

    def call(self, tool: str, arguments: dict) -> dict:
        try:
            result = self._request("tools/call", {"name": tool, "arguments": arguments})
            failed = result.get("isError", False)
            if failed is True:
                raise Failure("tool", True)
            content = result.get("structuredContent")
            if failed is not False or not isinstance(content, dict):
                self.close()
                raise Failure("protocol", True)
            return content
        except Failure:
            raise
        except BaseException:
            # No stale frame may be consumed by a later request.
            self.close()
            raise

    def close(self) -> None:
        proc, self._proc = self._proc, None
        if proc is None:
            return
        try:
            for stream in (proc.stdin, proc.stdout):
                if stream is not None:
                    with suppress(OSError):
                        stream.close()
            with suppress(OSError, subprocess.TimeoutExpired):
                proc.wait(timeout=0.1)
        finally:
            if proc.returncode is None:
                with suppress(OSError):
                    proc.kill()
                with suppress(OSError, subprocess.TimeoutExpired):
                    proc.wait(timeout=1.0)
