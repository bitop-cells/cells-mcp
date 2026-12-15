"""Offline tests against the installed Python wheel and a real stdio peer."""
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, replace
from hashlib import sha256
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event
import time
import unittest
from unittest.mock import patch

from bitop_cells import Client, CellsError, OutcomeUnknown, request_id, command_id

KEY = "a" * 32
CID = "c-" + "1" * 32
NAME = "sandbox-" + sha256(f"cells/compute/v1/runner/launch/{KEY}".encode()).hexdigest()[:12]
DIAGNOSTIC = "FAKE_PRIVATE_DIAGNOSTIC"
CELL = dict(id=CID, generation=1, image="ubuntu:24.04", network="none", state="running",
            resources=dict(vcpu=1, memory_mib=512, disk_gib=1), max_run_seconds=300)
DELETE = dict(cell_id=CID, disk_removed=True, unit_removed=True)
LISTED = {"cells": [dict(id=CID, name=NAME)]}


def step(name, result=None, fault="normal"):
    return dict(name=name, result={} if result is None else result, fault=fault)


class ClientTest(unittest.TestCase):
    def setUp(self):
        self.temp = TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.journal = Path(self.temp.name)
        self.creds = self.journal / "creds"
        self.creds.mkdir(mode=0o700)
        self.live = dict(CELL, expires_at=int(time.time())+300)
        self.config = dict(executable=Path(__file__).resolve().with_name("peer.py"),
                           runner="runner", address="localhost:7446", journal=self.journal,
                           credentials=self.creds, timeout=2)
        os.environ.update(TEST_AMBIENT="do-not-inherit", CELLS_TASK_MODE="submit")

    def connect(self, *steps, mode="normal", **options):
        (self.journal/"plan.json").write_text(json.dumps(dict(mode=mode, steps=steps)))
        client = Client(**dict(self.config, **options))
        self.addCleanup(client.close)
        return client

    def calls(self):
        return [json.loads(line) for line in (self.journal/"calls.jsonl").read_text().splitlines()]

    def test_every_operation_preserves_the_explicit_identity(self):
        denied = dict(decision="blocked", reasons=["runner_policy"])
        stopped = dict(self.live, state="stopped")
        again = dict(self.live, generation=2)
        text = "test ✓\n"
        digest = sha256(text.encode()).hexdigest()
        steps = [
            step("preview_cell", denied), step("list_cells", {"cells": []}),
            step("create_cell", self.live), step("list_cells", LISTED),
            step("list_cells", LISTED), step("sandbox_status", self.live),
            step("exec_cell", dict(exit_code=42, untrusted_output=text, truncated=False), "split"),
            step("upload_file", dict(bytes=len(text.encode()), sha256=digest)),
            step("download_file", dict(untrusted_text=text, sha256=digest)),
            step("stop_cell", stopped), step("start_cell", again), step("delete_cell", DELETE, "final"),
        ]
        with self.connect(*steps) as c:
            self.assertEqual(c.preview(ttl=3601).reasons, ("runner_policy",))
            self.assertEqual(c.list_cells(), ())
            cell = c.create(KEY, arch="arm64")
            self.assertEqual(c.recover(KEY), cell)
            result = c.exec(cell, "exit 42", command_id="run")
            self.assertEqual((result.exit_code, result.untrusted_output), (42, text))
            self.assertEqual(c.upload(cell, "a.txt", text, command_id="put").sha256, digest)
            self.assertEqual(c.download(cell, "a.txt").untrusted_text, text)
            newer = c.start(c.stop(cell))
            self.assertEqual(newer, replace(cell, generation=2))
            self.assertEqual(asdict(c.delete(newer)), DELETE)
        c.close()
        with self.assertRaises(CellsError):
            c.status(CID)
        calls = self.calls()
        self.assertEqual([row["name"] for row in calls], [s["name"] for s in steps])
        self.assertEqual(calls[2]["arguments"], {"request_id": KEY, "image": "ubuntu", "ttl": 300,
                         "class": "nano", "network": "isolated", "arch": "arm64"})
        self.assertEqual(calls[3]["arguments"], {"request_id": KEY})
        self.assertEqual(calls[-1]["arguments"], {"generation": 2, "cell_id": CID})

    def test_bad_inputs_never_reach_stdio(self):
        with self.connect(step("sandbox_status", self.live)) as c:
            cell = c.status(CID)
            for action in (
                lambda: c.create("A"*32), lambda: c.create(KEY, ttl=True),
                lambda: c.create(KEY, ttl=14), lambda: c.create(KEY, arch="x86"),
                lambda: c.list_cells(""), lambda: c.recover(None),
                lambda: c.status(CID+"\n"), lambda: c.start(cell),
                lambda: c.stop(replace(cell, generation=True)),
                lambda: c.delete(replace(cell, expires_at=int(time.time()))),
                lambda: c.exec(cell, "x", command_id="test-"),
                lambda: c.exec(cell, "🚀"*257, command_id="a"),
                lambda: c.exec(cell, "\0", command_id="a"),
                lambda: c.upload(cell, "../x", "x", command_id="a"),
                lambda: c.upload(cell, "x", "é"*8193, command_id="a"),
            ):
                with self.assertRaises(ValueError):
                    action()
        self.assertEqual(len(self.calls()), 1)
        self.assertRegex(request_id(), "^[a-f0-9]{32}$")
        self.assertRegex(command_id(), "^[a-z][a-f0-9]{30}$")

    def test_discovery_and_private_directories(self):
        for mode in ("missing", "incompatible", "version"):
            with self.assertRaises(CellsError):
                self.connect(mode=mode)
        for opts in (dict(journal=self.creds), dict(journal="relative"), dict(timeout=0),
                     dict(runner="operator"), dict(executable="launcher")):
            with self.assertRaises(ValueError):
                self.connect(**opts)
        self.creds.chmod(0o755)
        with self.assertRaises(ValueError):
            self.connect()
        self.assertFalse(self.calls())

    def test_unconfirmed_launch_never_retries_or_leaks_diagnostics(self):
        faults = ("eof", "tool", "rpc", "partial", "oversized", "malformed", "missing", "wrong_id", "duplicate")
        for i, fault in enumerate(faults, 1):
            with self.subTest(fault=fault), self.connect(
                step("create_cell", self.live, fault), timeout=0.75 if fault == "partial" else 3
            ) as c, self.assertRaises(OutcomeUnknown) as err:
                c.create(KEY)
            self.assertEqual(err.exception.reference, KEY)
            self.assertNotIn(DIAGNOSTIC, str(err.exception))
            self.assertEqual(len(self.calls()), i)
        with self.connect(step("list_cells", {"cells": []})) as c:
            with self.assertRaises(OutcomeUnknown):
                c.recover(KEY)
        self.assertEqual(len(self.calls()), len(faults)+1)

    def test_malformed_results_do_not_confirm_work(self):
        for result in (dict(self.live, network="internet"), dict(self.live, generation=True),
                       dict(self.live, resources=dict(self.live["resources"], memory_mib=640)),
                       dict(self.live, state="stopped"), dict(self.live, unexpected=True),
                       dict(self.live, expires_at=int(time.time())+2), dict(self.live, id="c-"+"e"*32)):
            with self.connect(step("create_cell", result), step("list_cells", LISTED)) as c, \
                    self.assertRaises(OutcomeUnknown):
                c.create(KEY)
        for name, raw, action in (
            ("stop_cell", dict(self.live, state="stopped", expires_at=self.live["expires_at"]-1),
             lambda c, v: c.stop(v)),
            ("delete_cell", dict(DELETE, disk_removed=1), lambda c, v: c.delete(v)),
            ("delete_cell", dict(DELETE, cell_id="c-"+"b"*32), lambda c, v: c.delete(v)),
            ("exec_cell", dict(exit_code=True, untrusted_output="", truncated=False),
             lambda c, v: c.exec(v, "private", command_id="run")),
            ("upload_file", dict(bytes=4, sha256="0"*64),
             lambda c, v: c.upload(v, "file", "data", command_id="put")),
        ):
            with self.connect(step("sandbox_status", self.live), step(name, raw)) as c:
                with self.assertRaises(OutcomeUnknown) as err:
                    action(c, c.status(CID))
                self.assertNotIn("private", str(err.exception))

    def test_corrupt_read_and_unrelated_result(self):
        row = dict(id=CID, name="sandbox-0123456789ab")
        for result in ({"cells": [row]}, {"cells": [row, row]}, {"cells": [[]]}):
            with self.connect(step("list_cells", result)) as c, self.assertRaises(CellsError):
                c.list_cells(KEY)
        with self.connect(step("sandbox_status", self.live),
                          step("download_file", dict(untrusted_text="data", sha256="0"*64))) as c:
            with self.assertRaises(CellsError) as err:
                c.download(c.status(CID), "one")
            self.assertNotIsInstance(err.exception, OutcomeUnknown)

    def test_shared_client_serializes_calls(self):
        with self.connect(*(step("list_cells", {"cells": []}) for _ in range(8))) as c:
            with ThreadPoolExecutor(4) as workers:
                self.assertEqual(list(workers.map(lambda _: c.list_cells(), range(8))), [()]*8)
        self.assertEqual(len(self.calls()), 8)

    def test_launch_lookup_and_recovery_preserve_key_and_profile(self):
        for lookup in (step("list_cells", {"cells": []}), step("list_cells", fault="eof")):
            with self.connect(step("create_cell", self.live), lookup) as c:
                with self.assertRaises(OutcomeUnknown) as error:
                    c.create(KEY)
                self.assertEqual(error.exception.reference, KEY)
        with self.connect(step("create_cell", fault="eof")) as c, self.assertRaises(OutcomeUnknown):
            c.create(KEY)
        reads = [step("list_cells", LISTED), step("sandbox_status", self.live)]
        with self.connect(*reads) as c:
            self.assertEqual(c.recover(KEY).id, CID)
            with self.assertRaises(ValueError):
                c.create(KEY)
        with self.connect(*reads) as c, self.assertRaises(OutcomeUnknown):
            c.recover(KEY, size="micro")
        self.assertEqual([row["name"] for row in self.calls()[4:]],
                         ["create_cell", "list_cells", "sandbox_status", "list_cells", "sandbox_status"])

    def test_local_frame_limit_and_command_labels(self):
        result = dict(exit_code=0, untrusted_output="", truncated=False)
        with self.connect(step("sandbox_status", self.live), step("exec_cell", result),
                          step("exec_cell", result)) as c:
            cell = c.status(CID)
            with self.assertRaisesRegex(ValueError, "72 KiB"):
                c.upload(cell, "test", "\x01"*16384, command_id="run")
            c.exec(cell, "true", command_id="run")
            with self.assertRaises(ValueError):
                c.upload(replace(cell, generation=2), "test", "ok", command_id="run")
            c.exec(replace(cell, id="c-"+"3"*32), "true", command_id="run")
        self.assertEqual(len(self.calls()), 3)

    def test_timeout_immediately_after_a_real_write(self):
        write = os.write

        def interrupted(fd, data):
            write(fd, data)
            raise TimeoutError

        with self.connect(step("create_cell", self.live)) as c:
            with patch("bitop_cells._stdio.os.write", interrupted), self.assertRaises(OutcomeUnknown) as err:
                c.create(KEY)
            self.assertEqual((err.exception.kind, err.exception.reference), ("timeout", KEY))
            with self.assertRaises(CellsError):
                c.create("b"*32)
        self.assertEqual(len(self.calls()), 1)

    def test_unexpected_read_interruption_retires_client(self):
        with self.connect(step("create_cell", self.live)) as c:
            with patch("bitop_cells._stdio._read_line", side_effect=RuntimeError("cancelled")):
                with self.assertRaisesRegex(RuntimeError, "cancelled"):
                    c.create(KEY)
            with self.assertRaises(CellsError):
                c.create("b"*32)
        self.assertEqual(len(self.calls()), 1)

    def test_sent_tool_error_blocks_next_mutation(self):
        with self.connect(step("sandbox_status", self.live), step("exec_cell", fault="tool")) as c:
            cell = c.status(CID)
            with self.assertRaises(OutcomeUnknown):
                c.exec(cell, "true", command_id="run")
            with self.assertRaises(CellsError) as err:
                c.delete(cell)
            self.assertNotIsInstance(err.exception, OutcomeUnknown)
        self.assertEqual(len(self.calls()), 2)

    def test_lease_rechecked_after_waiting_for_the_lock(self):
        with self.connect(step("sandbox_status", self.live)) as c:
            cell = c.status(CID)
            waiting = Event()
            original = c._check_pid

            def check():
                original()
                waiting.set()

            with ThreadPoolExecutor(1) as pool, patch.object(c, "_check_pid", check), \
                    patch("bitop_cells._models.time.time", return_value=cell.expires_at-1) as now:
                with c._lock:
                    result = pool.submit(c.stop, cell)
                    self.assertTrue(waiting.wait(2))
                    now.return_value = cell.expires_at
                with self.assertRaises(ValueError):
                    result.result(timeout=2)
        self.assertEqual(len(self.calls()), 1)

    def test_fork_does_not_share_rpc_or_signals_with_parent(self):
        with self.connect(step("list_cells", LISTED)) as c:
            pid = os.fork()
            if pid == 0:
                try:
                    for call in (c.list_cells, c.close):
                        try:
                            call()
                        except CellsError as err:
                            if err.kind == "inherited after fork":
                                continue
                        os._exit(2)
                    os._exit(0)
                except BaseException:
                    os._exit(3)
            self.assertEqual(os.waitpid(pid, 0)[1], 0)
            self.assertEqual(c.list_cells()[0].id, CID)
        self.assertEqual(len(self.calls()), 1)


if __name__ == "__main__":
    unittest.main()
