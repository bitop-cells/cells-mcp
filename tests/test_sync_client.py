import ast
import json
import os
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest import mock

_MCP_ROOT = Path(__file__).resolve().parents[1]
if str(_MCP_ROOT) not in sys.path:
    sys.path.insert(0, str(_MCP_ROOT))

from tools import sync_client as sc  # noqa: E402

DUMMY_ENV = {
    "CELLS_API_ADDRESS": "127.0.0.1:1",
    "CELLS_COMPUTE_DIR": "/dummy/compute",
    "CELLS_RUNNER_DIR": "/dummy/runner",
    "CELLS_RUNNER_PRINCIPAL": "dummy-runner",
}


def make_fake_binary(directory: Path, name: str, body: str) -> Path:
    path = directory / name
    script = f"#!{sys.executable}\n{body}\n"
    path.write_text(script, encoding="utf-8")
    path.chmod(0o700)
    return path


def assert_reaped(case: unittest.TestCase, pid: int) -> None:
    with case.assertRaises(ChildProcessError):
        os.waitpid(pid, os.WNOHANG)
    with case.assertRaises(ProcessLookupError):
        os.kill(pid, 0)


def read_pid(path: Path) -> int:
    return int(path.read_text(encoding="utf-8").strip())


def assert_sanitized(
    case: unittest.TestCase, exc: BaseException, forbidden: tuple[str, ...]
) -> None:
    case.assertIsInstance(exc, RuntimeError)
    case.assertIsNone(exc.__cause__)
    case.assertIsNone(exc.__context__)
    msg = str(exc)
    case.assertTrue(msg)
    for token in forbidden:
        if token:
            case.assertNotIn(token, msg)


class SyncClientTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.pid_file = self.root / "child.pid"
        self.log_file = self.root / "requests.jsonl"

    def env_patch(self, **extra):
        env = dict(DUMMY_ENV)
        env.update(extra)
        return mock.patch.dict(os.environ, env, clear=True)

    def make_server(self, mode: str = "ok", *, ignore_term: bool = False) -> Path:
        body = f"""
import json, os, signal, sys, time
from pathlib import Path

MODE = {mode!r}
IGNORE_TERM = {ignore_term!r}
PID_FILE = Path({str(self.pid_file)!r})
LOG_FILE = Path({str(self.log_file)!r})

if IGNORE_TERM:
    signal.signal(signal.SIGTERM, signal.SIG_IGN)

PID_FILE.write_text(str(os.getpid()), encoding="utf-8")

def log(raw_line: bytes) -> None:
    with LOG_FILE.open("ab") as f:
        f.write(raw_line)
        f.flush()

def write_bytes(data: bytes) -> None:
    sys.stdout.buffer.write(data)
    sys.stdout.buffer.flush()

def send(obj) -> None:
    write_bytes(json.dumps(obj, separators=(",", ":")).encode("utf-8") + b"\\n")

def read_line() -> bytes:
    return sys.stdin.buffer.readline()

if MODE == "hang_init":
    time.sleep(60)
    sys.exit(0)

if MODE == "stderr_crash_init":
    sys.stderr.write("UNTRUSTED_STDERR_INIT\\n")
    sys.stderr.flush()
    sys.exit(1)

line = read_line()
if not line:
    sys.exit(0)
log(line)
req = json.loads(line.decode("utf-8"))

if MODE == "bad_init_version":
    send({{"jsonrpc": "2.0", "id": req["id"], "result": {{"protocolVersion": "2024-11-05"}}}})
    sys.exit(0)
if MODE == "missing_init_version":
    send({{"jsonrpc": "2.0", "id": req["id"], "result": {{"capabilities": {{}}}}}})
    sys.exit(0)
if MODE == "init_rpc_error":
    send({{"jsonrpc": "2.0", "id": req["id"], "error": {{"code": -32000, "message": "UNTRUSTED_INIT_ERR"}}}})
    sys.exit(0)
if MODE == "init_bool_id":
    send({{"jsonrpc": "2.0", "id": True, "result": {{"protocolVersion": "2025-11-25"}}}})
    sys.exit(0)
if MODE == "init_eof":
    sys.exit(0)
if MODE == "init_malformed":
    write_bytes(b"NOT_JSON UNTRUSTED_INIT_RAW\\n")
    sys.exit(0)
if MODE == "init_oversized":
    write_bytes(b"z" * (256 * 1024))
    time.sleep(60)
    sys.exit(0)

send({{"jsonrpc": "2.0", "id": req["id"], "result": {{"protocolVersion": "2025-11-25", "capabilities": {{"tools": {{}}}}}}}})

notif = read_line()
if not notif:
    sys.exit(0)
log(notif)

if MODE == "stall_write":
    time.sleep(60)
    sys.exit(0)

if MODE == "unsolicited_after_init":
    send({{"jsonrpc": "2.0", "method": "notifications/message", "params": {{}}}})
    time.sleep(5)
    sys.exit(0)

while True:
    raw = read_line()
    if not raw:
        break
    log(raw)
    msg = json.loads(raw.decode("utf-8"))
    rid = msg["id"]
    params = msg["params"]
    tool = params["name"]
    args = params["arguments"]

    if MODE == "ok":
        if tool == "sandbox_status":
            proc_env = None
            if os.path.exists("/proc/self/environ"):
                raw_env = Path("/proc/self/environ").read_bytes().split(b"\\0")
                proc_env = dict(
                    item.decode("utf-8").split("=", 1) for item in raw_env if item
                )
            sc_val = {{
                "cwd": os.getcwd(),
                "argv": sys.argv,
                "env": dict(os.environ),
                "proc_env": proc_env,
                "args": args,
            }}
        elif tool == "upload_chunk":
            sc_val = {{}}
        else:
            sc_val = {{"exit_code": 0, "untrusted_output": "ok", "truncated": False, "args": args}}
        send({{"jsonrpc": "2.0", "id": rid, "result": {{"structuredContent": sc_val, "isError": False}}}})
    elif MODE == "hang_call":
        time.sleep(60)
    elif MODE == "malformed_json":
        write_bytes(b"{{broken UNTRUSTED_RAW_JSON\\n")
    elif MODE == "deep_json":
        write_bytes(b"[" * 3000 + b"]" * 3000 + b"\\n")
    elif MODE == "bad_utf8":
        write_bytes(b"\\xff\\xfe\\xfd\\n")
    elif MODE == "nan_json":
        write_bytes(b'{{"jsonrpc":"2.0","id":' + str(rid).encode() + b',"result":{{"structuredContent":{{"x":NaN}}}}}}\\n')
    elif MODE == "dup_keys":
        write_bytes(b'{{"jsonrpc":"2.0","id":' + str(rid).encode() + b',"id":' + str(rid).encode() + b',"result":{{"structuredContent":{{}}}}}}\\n')
    elif MODE == "wrong_id":
        send({{"jsonrpc": "2.0", "id": rid + 1, "result": {{"structuredContent": {{}}}}}})
    elif MODE == "str_id":
        send({{"jsonrpc": "2.0", "id": str(rid), "result": {{"structuredContent": {{}}}}}})
    elif MODE == "method_reply":
        send({{"jsonrpc": "2.0", "id": rid, "method": "ping", "params": {{}}}})
    elif MODE == "extra_top_key":
        send({{"jsonrpc": "2.0", "id": rid, "result": {{"structuredContent": {{}}}}, "extra": 1}})
    elif MODE == "trailing_line":
        one = json.dumps({{"jsonrpc": "2.0", "id": rid, "result": {{"structuredContent": {{}}}}}}, separators=(",", ":")).encode() + b"\\n"
        write_bytes(one + one)
    elif MODE == "rpc_error":
        send({{"jsonrpc": "2.0", "id": rid, "error": {{"code": -32602, "message": "UNTRUSTED_RPC_ERR"}}}})
    elif MODE == "tool_is_error":
        send({{"jsonrpc": "2.0", "id": rid, "result": {{"isError": True, "content": [{{"type": "text", "text": "UNTRUSTED_TOOL_ERR"}}]}}}})
    elif MODE == "bad_is_error_type":
        send({{"jsonrpc": "2.0", "id": rid, "result": {{"isError": "false", "structuredContent": {{}}}}}})
    elif MODE == "missing_structured":
        send({{"jsonrpc": "2.0", "id": rid, "result": {{"content": [{{"type": "text", "text": "UNTRUSTED_TEXT"}}]}}}})
    elif MODE == "non_dict_structured":
        send({{"jsonrpc": "2.0", "id": rid, "result": {{"structuredContent": ["not-a-dict"]}}}})
    elif MODE == "partial_eof":
        write_bytes(b'{{"jsonrpc":"2.0","id":' + str(rid).encode())
        sys.exit(0)
    elif MODE == "stderr_crash_call":
        sys.stderr.write("UNTRUSTED_STDERR_CALL\\n")
        sys.stderr.flush()
        sys.exit(2)
    elif MODE == "exact_cap":
        prefix = ('{{"jsonrpc":"2.0","id":' + str(rid) + ',"result":{{"structuredContent":{{"p":"').encode()
        suffix = b'"}}}}}}\\n'
        pad = 256 * 1024 - len(prefix) - len(suffix)
        write_bytes(prefix + (b"a" * pad) + suffix)
    elif MODE == "over_cap":
        prefix = ('{{"jsonrpc":"2.0","id":' + str(rid) + ',"result":{{"structuredContent":{{"p":"').encode()
        suffix = b'"}}}}}}\\n'
        pad = 256 * 1024 - len(prefix) - len(suffix) + 1
        write_bytes(prefix + (b"a" * pad) + suffix)
    elif MODE == "over_cap_no_nl":
        write_bytes(b"x" * (256 * 1024))
        time.sleep(60)
    elif MODE == "exit_after_first":
        send({{"jsonrpc": "2.0", "id": rid, "result": {{"structuredContent": {{"step": 1}}}}}})
        sys.exit(0)
    elif MODE == "chunked_io":
        out = json.dumps(
            {{"jsonrpc": "2.0", "id": rid, "result": {{"structuredContent": {{"size": len(args["data"])}}}}}},
            separators=(",", ":"),
        ).encode("utf-8") + b"\\n"
        for i in range(0, len(out), 7):
            write_bytes(out[i : i + 7])
            time.sleep(0.002)
"""
        return make_fake_binary(self.root, f"fake_{mode}", body)

    def test_no_threads_imported(self):
        src = Path(sc.__file__).read_text(encoding="utf-8")
        tree = ast.parse(src)
        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(alias.name.split(".")[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0])
        self.assertNotIn("threading", imported)
        self.assertNotIn("concurrent", imported)
        self.assertEqual(sc.REQUEST_TIMEOUT, 30.0)
        self.assertEqual(sc.MAX_RESPONSE_BYTES, 256 * 1024)
        self.assertEqual(sc.PROTOCOL_VERSION, "2025-11-25")

    def test_happy_path_env_cwd_argv_and_reap(self):
        fake = self.make_server("ok")
        extra_env = {
            "DUMMY_SECRET": "do-not-inherit",
            "PATH": "/usr/bin:/bin",
            "HOME": "/tmp",
            "LC_CTYPE": "BAD_LC_VALUE",
            "LANG": "BAD_LANG",
            "LD_PRELOAD": "/nonexistent.so",
            "CELLS_SANDBOX_DIR": "/bad/sandbox",
            "CELLS_TASK_MODE": "submit",
            "CELLS_PROJECT_DIR": "/bad/project",
            "CELLS_PROBE_DIR": "/bad/probe",
            "CELLS_WORKSPACE_DIR": "/bad/workspace",
        }
        with self.env_patch(**extra_env):
            with sc.Client(fake, time.monotonic() + 5.0) as client:
                status = client.call("sandbox_status", cell_id="c-" + "a" * 32)
                self.assertEqual(status["cwd"], "/")
                self.assertEqual(status["argv"], [str(fake)])
                if status["proc_env"] is not None:
                    self.assertEqual(status["proc_env"], DUMMY_ENV)
                else:
                    env_seen = dict(status["env"])
                    if env_seen.get("LC_CTYPE") == "C.UTF-8":
                        env_seen.pop("LC_CTYPE")
                    # CoreFoundation initializes this process-local setting on macOS.
                    # Check the launcher's actual allowlist independently of the child.
                    if sys.platform == "darwin":
                        env_seen.pop("__CF_USER_TEXT_ENCODING", None)
                    self.assertEqual(sc._compute_env(), DUMMY_ENV)
                    self.assertEqual(env_seen, DUMMY_ENV)
                self.assertEqual(status["args"], {"cell_id": "c-" + "a" * 32})

                uploaded = client.call(
                    "upload_chunk",
                    cell_id="c-" + "a" * 32,
                    generation=1,
                    command_id="up1",
                    name="f.bin",
                    offset=0,
                    size=0,
                    sha256="e" * 64,
                    data="",
                )
                self.assertEqual(uploaded, {})

                ran = client.call(
                    "exec_cell",
                    cell_id="c-" + "a" * 32,
                    generation=1,
                    command_id="cmd1",
                    command="true",
                )
                self.assertEqual(ran["exit_code"], 0)
                self.assertEqual(ran["untrusted_output"], "ok")

        pid = read_pid(self.pid_file)
        assert_reaped(self, pid)

        logged = [
            json.loads(line)
            for line in self.log_file.read_text(encoding="utf-8").splitlines()
        ]
        self.assertEqual(
            [m["method"] for m in logged],
            [
                "initialize",
                "notifications/initialized",
                "tools/call",
                "tools/call",
                "tools/call",
            ],
        )
        self.assertEqual(logged[0]["id"], 1)
        self.assertEqual(logged[0]["params"]["protocolVersion"], "2025-11-25")
        self.assertNotIn("id", logged[1])
        self.assertEqual([m["id"] for m in logged[2:]], [2, 3, 4])

    def test_disallowed_tools_refused_without_writes(self):
        fake = self.make_server("ok")
        with self.env_patch():
            with sc.Client(fake, time.monotonic() + 5.0) as client:
                for bad in (
                    "list_cells",
                    "create_cell",
                    "delete_cell",
                    "preview_cell",
                    "upload_file",
                    "download_file",
                    "stop_cell",
                    "start_cell",
                    "",
                    123,
                ):
                    with self.subTest(tool=bad):
                        with self.assertRaises(RuntimeError) as cm:
                            client.call(bad)
                        assert_sanitized(self, cm.exception, (str(bad),))
                res = client.call("sandbox_status", cell_id="c-" + "b" * 32)
                self.assertEqual(res["args"]["cell_id"], "c-" + "b" * 32)

        logged = [
            json.loads(line)
            for line in self.log_file.read_text(encoding="utf-8").splitlines()
        ]
        self.assertEqual(len(logged), 3)  # init, initialized, sandbox_status only

    def test_refuses_bad_binary_paths_and_symlinks(self):
        real = self.make_server("ok")
        symlink = self.root / "link_bin"
        symlink.symlink_to(real)

        real_dir = self.root / "real_dir"
        real_dir.mkdir()
        inner = make_fake_binary(real_dir, "inner_bin", "import sys; sys.exit(0)")
        link_dir = self.root / "link_dir"
        link_dir.symlink_to(real_dir)

        non_exec = self.root / "non_exec"
        non_exec.write_text("#!/bin/sh\n", encoding="utf-8")
        non_exec.chmod(0o600)

        cases = [
            Path("relative_bin"),
            Path("a/b"),
            Path("/"),
            Path(f"{self.root}/real_dir/../fake_ok"),
            f"{self.root}/./fake_ok",
            f"{self.root}//fake_ok",
            f"{self.root}/fake_ok/",
            f"{self.root}/bad\x00bin",
            symlink,
            link_dir / "inner_bin",
            self.root / "does_not_exist",
            real_dir,
            non_exec,
            123,
        ]
        with self.env_patch():
            for bad in cases:
                with self.subTest(binary=bad):
                    with self.assertRaises(RuntimeError) as cm:
                        with sc.Client(bad, time.monotonic() + 5.0):
                            pass
                    assert_sanitized(self, cm.exception, (str(self.root), "fake_ok"))
        self.assertFalse(self.pid_file.exists())
        self.assertTrue(inner.exists())

    def test_refuses_missing_or_empty_required_env_and_bad_deadlines(self):
        fake = self.make_server("ok")
        for missing in sc.REQUIRED_ENV:
            with self.subTest(missing=missing):
                env = dict(DUMMY_ENV)
                del env[missing]
                with mock.patch.dict(os.environ, env, clear=True):
                    with self.assertRaises(RuntimeError) as cm:
                        with sc.Client(fake, time.monotonic() + 5.0):
                            pass
                    assert_sanitized(self, cm.exception, (missing,))
                env[missing] = ""
                with mock.patch.dict(os.environ, env, clear=True):
                    with self.assertRaises(RuntimeError):
                        with sc.Client(fake, time.monotonic() + 5.0):
                            pass

        with self.env_patch():
            for bad_deadline in (
                float("nan"),
                float("inf"),
                float("-inf"),
                True,
                "5.0",
                time.monotonic() - 1.0,
            ):
                with self.subTest(deadline=bad_deadline):
                    with self.assertRaises(RuntimeError):
                        with sc.Client(fake, bad_deadline):
                            pass
        self.assertFalse(self.pid_file.exists())

    def test_lifecycle_guards(self):
        fake = self.make_server("ok")
        with self.env_patch():
            client = sc.Client(fake, time.monotonic() + 5.0)
            with self.assertRaises(RuntimeError):
                client.call("sandbox_status", cell_id="c-" + "0" * 32)
            with client:
                with self.assertRaises(RuntimeError):
                    client.__enter__()
            with self.assertRaises(RuntimeError):
                client.call("sandbox_status", cell_id="c-" + "0" * 32)
        assert_reaped(self, read_pid(self.pid_file))

    def test_initialization_failures_reap_and_sanitize(self):
        cases = [
            ("hang_init", True, ("UNTRUSTED",)),
            ("bad_init_version", False, ("2024-11-05",)),
            ("missing_init_version", False, ("capabilities",)),
            ("init_rpc_error", False, ("UNTRUSTED_INIT_ERR",)),
            ("init_bool_id", False, ("True",)),
            ("init_eof", False, ()),
            ("init_malformed", False, ("UNTRUSTED_INIT_RAW",)),
            ("init_oversized", True, ("zzzz",)),
            ("stderr_crash_init", False, ("UNTRUSTED_STDERR_INIT",)),
        ]
        for mode, ignore_term, forbidden in cases:
            with self.subTest(mode=mode):
                if self.pid_file.exists():
                    self.pid_file.unlink()
                fake = self.make_server(mode, ignore_term=ignore_term)
                with self.env_patch():
                    start = time.monotonic()
                    with self.assertRaises(RuntimeError) as cm:
                        with sc.Client(fake, start + (0.5 if mode == 'hang_init' else 5.0)):
                            pass
                    elapsed = time.monotonic() - start
                    if mode == "hang_init":
                        self.assertLess(elapsed, 2.0)
                    assert_sanitized(self, cm.exception, forbidden)
                if self.pid_file.exists():
                    assert_reaped(self, read_pid(self.pid_file))

    def test_hung_call_session_deadline_no_writes_after_timeout(self):
        fake = self.make_server("hang_call", ignore_term=True)
        with self.env_patch():
            with sc.Client(fake, time.monotonic() + 5.0) as client:
                start = time.monotonic()
                client.shorten_deadline(start + 0.35)
                with self.assertRaises(RuntimeError) as cm:
                    client.call("exec_cell", command="sleep 60")
                elapsed = time.monotonic() - start
                self.assertLess(elapsed, 2.0)
                assert_sanitized(self, cm.exception, ("sleep 60",))
                # Child is already dead and reaped; subsequent call must fail with zero writes.
                pid = read_pid(self.pid_file)
                assert_reaped(self, pid)
                with self.assertRaises(RuntimeError):
                    client.call("sandbox_status", cell_id="c-" + "a" * 32)

        logged = [
            json.loads(line)
            for line in self.log_file.read_text(encoding="utf-8").splitlines()
        ]
        self.assertEqual(
            [m["method"] for m in logged],
            ["initialize", "notifications/initialized", "tools/call"],
        )
        self.assertEqual(logged[2]["params"]["name"], "exec_cell")

    def test_per_request_timeout_caps_long_session_deadline(self):
        fake = self.make_server("hang_call", ignore_term=True)
        # Exclude interpreter startup from the hung request's time budget.
        with self.env_patch():
            with sc.Client(fake, time.monotonic() + 60) as client:
                start = time.monotonic()
                with mock.patch.object(sc, "REQUEST_TIMEOUT", 0.25), self.assertRaises(RuntimeError):
                    client.call("exec_cell", command="sleep 60")
                elapsed = time.monotonic() - start
                self.assertLess(elapsed, 2.0)
                with self.assertRaises(RuntimeError):
                    client.call("sandbox_status", cell_id="c-" + "a" * 32)
        assert_reaped(self, read_pid(self.pid_file))
        logged = self.log_file.read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(logged), 3)

    def test_no_writes_after_session_deadline_expires_between_calls(self):
        fake = self.make_server("ok")
        with self.env_patch():
            with sc.Client(fake, time.monotonic() + 60) as client:
                client.call("sandbox_status", cell_id="c-" + "1" * 32)
                deadline = time.monotonic() + 0.1
                client.shorten_deadline(deadline)
                client.shorten_deadline(deadline + 60)
                remaining = deadline - time.monotonic()
                if remaining > 0:
                    time.sleep(remaining + 0.05)
                with self.assertRaises(RuntimeError):
                    client.call("exec_cell", command="echo should-not-send")
        assert_reaped(self, read_pid(self.pid_file))
        logged = [
            json.loads(line)
            for line in self.log_file.read_text(encoding="utf-8").splitlines()
        ]
        self.assertEqual(len(logged), 3)
        self.assertEqual(logged[2]["params"]["name"], "sandbox_status")

    def test_nonblocking_bounded_write_timeout(self):
        fake = self.make_server("stall_write", ignore_term=True)
        with self.env_patch():
            with sc.Client(fake, time.monotonic() + 5.0) as client:
                start = time.monotonic()
                client.shorten_deadline(start + 0.35)
                with self.assertRaises(RuntimeError):
                    client.call("upload_chunk", data="A" * (256 * 1024))
                elapsed = time.monotonic() - start
                self.assertLess(elapsed, 2.0)
                assert_reaped(self, read_pid(self.pid_file))
                with self.assertRaises(RuntimeError):
                    client.call("sandbox_status", cell_id="c-" + "a" * 32)
        logged = self.log_file.read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(logged), 2)  # init + initialized only

    def test_malformed_out_of_order_error_and_eof_fail_closed(self):
        cases = [
            ("malformed_json", ("UNTRUSTED_RAW_JSON",)),
            ("deep_json", ()),
            ("bad_utf8", ()),
            ("nan_json", ("NaN",)),
            ("dup_keys", ()),
            ("wrong_id", ()),
            ("str_id", ()),
            ("method_reply", ("ping",)),
            ("extra_top_key", ("extra",)),
            ("trailing_line", ()),
            ("rpc_error", ("UNTRUSTED_RPC_ERR",)),
            ("tool_is_error", ("UNTRUSTED_TOOL_ERR",)),
            ("bad_is_error_type", ()),
            ("missing_structured", ("UNTRUSTED_TEXT",)),
            ("non_dict_structured", ("not-a-dict",)),
            ("partial_eof", ()),
            ("stderr_crash_call", ("UNTRUSTED_STDERR_CALL",)),
        ]
        for mode, forbidden in cases:
            with self.subTest(mode=mode):
                if self.log_file.exists():
                    self.log_file.unlink()
                fake = self.make_server(mode)
                with self.env_patch():
                    with sc.Client(fake, time.monotonic() + 5.0) as client:
                        with self.assertRaises(RuntimeError) as cm:
                            client.call("sandbox_status", cell_id="c-" + "a" * 32)
                        assert_sanitized(self, cm.exception, forbidden)
                        assert_reaped(self, read_pid(self.pid_file))
                        # Must stay closed and never retry or write again.
                        with self.assertRaises(RuntimeError):
                            client.call("sandbox_status", cell_id="c-" + "a" * 32)
                logged = self.log_file.read_text(encoding="utf-8").splitlines()
                self.assertEqual(len(logged), 3)

    def test_unsolicited_data_and_exited_child_rejected_before_write(self):
        for mode in ("unsolicited_after_init",):
            with self.subTest(mode=mode):
                if self.log_file.exists():
                    self.log_file.unlink()
                fake = self.make_server(mode)
                with self.env_patch():
                    with sc.Client(fake, time.monotonic() + 5.0) as client:
                        time.sleep(0.1)
                        with self.assertRaises(RuntimeError):
                            client.call("sandbox_status", cell_id="c-" + "a" * 32)
                assert_reaped(self, read_pid(self.pid_file))
                logged = self.log_file.read_text(encoding="utf-8").splitlines()
                self.assertEqual(len(logged), 2)

        if self.log_file.exists():
            self.log_file.unlink()
        fake = self.make_server("exit_after_first")
        with self.env_patch():
            with sc.Client(fake, time.monotonic() + 5.0) as client:
                self.assertEqual(
                    client.call("sandbox_status", cell_id="c-" + "a" * 32),
                    {"step": 1},
                )
                time.sleep(0.1)
                with self.assertRaises(RuntimeError):
                    client.call("sandbox_status", cell_id="c-" + "a" * 32)
        assert_reaped(self, read_pid(self.pid_file))
        logged = self.log_file.read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(logged), 3)

    def test_256kib_response_cap_exact_and_oversized(self):
        fake_exact = self.make_server("exact_cap")
        with self.env_patch():
            with sc.Client(fake_exact, time.monotonic() + 5.0) as client:
                res = client.call("exec_cell", command="big")
                self.assertGreater(len(res["p"]), 250 * 1024)
        assert_reaped(self, read_pid(self.pid_file))

        for mode, ignore_term in (("over_cap", False), ("over_cap_no_nl", True)):
            with self.subTest(mode=mode):
                fake = self.make_server(mode, ignore_term=ignore_term)
                with self.env_patch():
                    start = time.monotonic()
                    with sc.Client(fake, start + 5.0) as client:
                        with self.assertRaises(RuntimeError) as cm:
                            client.call("exec_cell", command="too-big")
                        self.assertLess(time.monotonic() - start, 2.0)
                        assert_sanitized(self, cm.exception, ("aaaa", "xxxx"))
                assert_reaped(self, read_pid(self.pid_file))

    def test_reaps_child_on_caller_exception(self):
        fake = self.make_server("ok", ignore_term=True)
        with self.env_patch():
            with self.assertRaisesRegex(ValueError, "caller boom"):
                with sc.Client(fake, time.monotonic() + 5.0) as client:
                    client.call("sandbox_status", cell_id="c-" + "a" * 32)
                    raise ValueError("caller boom")
        assert_reaped(self, read_pid(self.pid_file))

    def test_chunked_nonblocking_write_and_read_and_invalid_args(self):
        fake = self.make_server("chunked_io")
        big = "B" * (96 * 1024)
        with self.env_patch():
            with sc.Client(fake, time.monotonic() + 5.0) as client:
                for bad_arg in (float("nan"), object()):
                    with self.assertRaises(RuntimeError) as cm:
                        client.call("upload_chunk", data=bad_arg)
                    assert_sanitized(self, cm.exception, ("nan", "object"))
                res = client.call("upload_chunk", data=big)
                self.assertEqual(res, {"size": len(big)})
        assert_reaped(self, read_pid(self.pid_file))
        logged = self.log_file.read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(logged), 3)


if __name__ == "__main__":
    unittest.main()
