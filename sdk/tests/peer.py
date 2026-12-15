#!/usr/bin/env python3
"""Scripted stdio MCP child for the Node and Python SDK tests."""

import json
import os
from pathlib import Path
import re
import signal
import sys
import time


VERSION = "2025-11-25"
DIAGNOSTIC = "FAKE_PRIVATE_DIAGNOSTIC"
ENV_KEYS = {
    "CELLS_API_ADDRESS", "CELLS_RUNNER_DIR", "CELLS_RUNNER_PRINCIPAL",
    "CELLS_COMPUTE_DIR",
}
# The contract marks required properties with an exclamation point.
TOOLS = {
    "preview_cell": "class! image! ttl!",
    "list_cells": "request_id",
    "create_cell": "request_id! ttl! class image arch network",
    "sandbox_status": "cell_id!",
    "exec_cell": "cell_id! generation! command_id! command!",
    "upload_file": "cell_id! generation! command_id! name! data!",
    "download_file": "cell_id! generation! name!",
    "stop_cell": "cell_id! generation!",
    "start_cell": "cell_id! generation!",
    "delete_cell": "cell_id! generation!",
    "runner_info": "",
}


def require(condition):
    if not condition:
        raise SystemExit(1)


def discover(mode):
    tools = []
    declarations = TOOLS.copy()
    if mode in ("events", "event_string", "event_range"):
        declarations["read_runner_events"] = "after! limit!"
    for name, fields in declarations.items():
        if mode == "missing" and name == "list_cells":
            continue
        if mode == "incompatible" and name == "sandbox_status":
            fields = ""
        schema = {"type": "object", "properties": {}, "required": []}
        if name == "read_runner_events":
            schema["additionalProperties"] = False
        for field in fields.split():
            key = field.rstrip("!")
            kind = "integer" if key == "generation" else "string"
            schema["properties"][key] = {"type": kind}
            if key == "limit" and mode != "event_string":
                schema["properties"][key] = dict(type="integer", minimum=1,
                                                 maximum=33 if mode == "event_range" else 32)
            if field.endswith("!"):
                schema["required"].append(key)
        tools.append({"name": name, "inputSchema": schema})
    return {"tools": tools}


def receive(method, trace):
    signal.alarm(60)  # Bound stalled reads, writes and the partial-frame fault.
    line = sys.stdin.buffer.readline(72 * 1024 + 1)
    if not line:
        raise SystemExit(0)
    require(len(line) <= 72 * 1024 and line.endswith(b"\n"))
    request = json.loads(line.decode("utf-8"))
    require(isinstance(request, dict))
    params = request.get("params", {})
    if request.get("method") == "tools/call":
        # Keep unexpected calls and retries visible, even if the peer exits.
        trace.write(json.dumps(params, separators=(",", ":")) + "\n")
        trace.flush()
    require(request.get("jsonrpc") == "2.0" and request.get("method") == method)
    require(isinstance(params, dict))
    if method == "notifications/initialized":
        require("id" not in request and request.get("params") == {})
    else:
        require(type(request.get("id")) in (int, str))
    return request.get("id"), params


def write(data):
    sys.stdout.buffer.write(data)
    sys.stdout.buffer.flush()


def reply(request_id, result, fault="normal"):
    response = {"jsonrpc": "2.0", "id": request_id}
    if fault == "rpc":
        response["error"] = {"code": -32603, "message": DIAGNOSTIC}
    else:
        response["result"] = result
    encoded = json.dumps(response, ensure_ascii=False, separators=(",", ":"))
    frame = encoded.encode("utf-8") + b"\n"
    if fault == "duplicate":
        frame = b'{"\\u0069d":-1,' + frame[1:]
    if fault == "split":
        # Split a multibyte character in the result when possible. The check
        # mark in content guarantees a split even for an ASCII-only result.
        boundary = next(i + 1 for i, byte in enumerate(frame) if byte >= 128)
        write(frame[:boundary])
        time.sleep(0.02)
        frame = frame[boundary:]
    write(frame)


def handshake(mode, trace):
    request_id, params = receive("initialize", trace)
    require(params.get("protocolVersion") == VERSION)
    require(isinstance(params.get("capabilities"), dict))
    info = params.get("clientInfo")
    require(isinstance(info, dict))
    for key in ("name", "version"):
        require(isinstance(info.get(key), str) and info[key])
    reply(request_id, {
        "protocolVersion": "2024-11-05" if mode == "version" else VERSION,
        "capabilities": {"tools": {"listChanged": False}},
        "serverInfo": {"name": "cells-mcp", "version": "0.0.0-test"},
    })
    receive("notifications/initialized", trace)
    request_id, params = receive("tools/list", trace)
    require(params == {})
    reply(request_id, discover(mode))


def serve(steps, trace):
    steps = iter(steps)
    while True:
        request_id, params = receive("tools/call", trace)
        step = next(steps, None)
        require(isinstance(step, dict) and params.get("name") == step["name"])
        require(isinstance(params.get("arguments"), dict))
        if step["name"] == "read_runner_events":
            require(type(params["arguments"].get("limit")) is int)
        fault = step.get("fault", "normal")
        if fault == "slow":
            time.sleep(1.25)
            fault = "normal"
        if fault == "stubborn":
            signal.signal(signal.SIGTERM, signal.SIG_IGN)
            fault = "partial"
        if fault == "eof":
            return
        if fault in ("partial", "torn"):
            write(b'{"jsonrpc":"2.0","result":')
            if fault == "partial":
                time.sleep(60)
            return
        if fault == "malformed":
            write(b'{"jsonrpc":"2.0","result":}\n')
            continue

        value = step.get("result", {})
        text = {"type": "text", "text": "ok"}
        result = {"structuredContent": value, "content": [text]}
        if fault == "wrong_id":
            request_id = request_id + 1 if isinstance(request_id, int) else request_id + "-wrong"
        elif fault == "tool":
            result["isError"] = True
            text["text"] = DIAGNOSTIC
        elif fault == "oversized":
            text["text"] = "x" * (512 * 1024)
        elif fault == "missing":
            del result["structuredContent"]
            text["text"] = json.dumps(value)
        elif fault == "split":
            text["text"] = "✓"
        else:
            require(fault in ("normal", "rpc", "final", "duplicate"))
        reply(request_id, result, fault)
        if fault == "final":
            return


def main():
    signal.alarm(60)
    print(DIAGNOSTIC, file=sys.stderr, flush=True)
    require(len(sys.argv) == 1)
    require("PATH" in os.environ and "TEST_AMBIENT" not in os.environ)
    directory = Path(os.environ["CELLS_COMPUTE_DIR"])
    require(directory.is_absolute())
    plan = json.loads((directory / "plan.json").read_text(encoding="utf-8"))
    require(isinstance(plan, dict))
    mode = plan.get("mode", "normal")
    steps = plan.get("steps", [])
    events = ("events", "missing_events", "event_string", "event_range")
    require(mode in ("normal", "missing", "incompatible", "version") + events)
    expected = ENV_KEYS
    if mode in events:
        expected = ENV_KEYS | {"CELLS_EVENT_FEED_ID"}
        feed = os.environ["CELLS_EVENT_FEED_ID"]
        require(re.fullmatch("[0-9a-f]{32}", feed) and feed == plan.get("feed", feed))
    require({key for key in os.environ if key.startswith("CELLS_")} == expected)
    require(isinstance(steps, list))
    with (directory / "calls.jsonl").open("a", encoding="utf-8") as trace:
        handshake(mode, trace)
        serve(steps, trace)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        # Never print input, environment values or paths in a traceback.
        raise SystemExit(1)
