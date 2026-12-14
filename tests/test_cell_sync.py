"""RC33 foreground sessions. No network, guest commands or runner directories."""

import base64
import hashlib
import io
import secrets
import tarfile
import time
import unittest
from unittest.mock import Mock, patch

from tools import cell_sync as sync

CELL = "c-" + "1" * 32
ONE = {"src/tool": b"old", "empty": b""}
TWO = dict(ONE, empty=b"next")


class Client:
    def __init__(self):
        self.cell = {
            "id": CELL,
            "generation": 3,
            "state": "running",
            "image": "ubuntu:24.04",
            "expires_at": int(time.time()) + 180,
        }
        self.calls = []
        self.writes = []
        self.blobs = {}
        self.before = lambda *_: None
        self.tamper = {}
        self.shorten_deadline = Mock()

    def call(self, name_of_tool, **args):
        self.calls.append((name_of_tool, args))
        self.before(name_of_tool, args)
        if name_of_tool == "sandbox_status":
            return dict(self.cell)
        self.writes.append((name_of_tool, args))
        if name_of_tool == "exec_cell":
            return dict(
                {"untrusted_output": "ready\n", "exit_code": 0, "truncated": False},
                **self.tamper,
            )
        if name_of_tool != "upload_chunk":
            raise AssertionError(name_of_tool)
        data = base64.b64decode(args["data"], validate=True)
        buf = self.blobs.setdefault(args["name"], bytearray())
        if len(buf) != args["offset"]:
            raise AssertionError("nonsequential upload")
        buf.extend(data)
        result = {
            "offset": args["offset"],
            "bytes": len(data),
            "next_offset": len(buf),
            "size": args["size"],
            "sha256": args["sha256"],
            "chunk_sha256": hashlib.sha256(data).hexdigest(),
            "complete": len(buf) == args["size"],
            "reconciled": False,
        }
        result.update(self.tamper)
        return result


class Foreground(unittest.TestCase):
    def setUp(self):
        self.client = Client()
        self.session = sync.Sync(self.client, CELL, 3, time.monotonic() + 100)

    def test_publications_and_receipts(self):
        files = {"src/large=data": secrets.token_bytes(110000), "empty": b""}
        first = self.session.update(files)
        self.assertEqual(first["files"], 2)
        self.assertEqual(first["bytes"], 110000)
        self.assertRegex(first["path"], r"^/work/sync-[a-f0-9]{16}-0001$")
        self.assertIsNone(self.session.update(dict(reversed(list(files.items())))))
        self.assertEqual(len(self.client.calls), 5)
        second = self.session.update(dict(files, empty=b"changed"))
        self.assertEqual(second["path"], first["path"][:-1] + "2")
        self.assertEqual(self.session.writes, 9)
        self.assertEqual(self.session.sent, 220007)
        self.assertEqual(len(self.client.blobs), 2)
        commands = set()
        uploads = {}
        for tool, args in self.client.writes:
            self.assertEqual(args["cell_id"], CELL)
            self.assertEqual(args["generation"], 3)
            k = args["command_id"]
            self.assertRegex(k, r"^[a-z][a-z0-9]{1,31}$")
            if tool == "exec_cell":
                self.assertNotIn(k, commands)
                commands.add(k)
                self.assertLessEqual(len(args["command"].encode()), 1024)
                self.assertNotIn("src/large=data", args["command"])
            else:
                self.assertEqual(uploads.setdefault(k, args["name"]), args["name"])
                blob = self.client.blobs[args["name"]]
                self.assertEqual(args["sha256"], hashlib.sha256(blob).hexdigest())
        self.assertEqual(len(uploads), 2)
        self.assertFalse(commands.intersection(uploads))
        blob = self.client.blobs[first["path"].split("/")[-1] + ".tgz"]
        with tarfile.open(fileobj=io.BytesIO(blob), mode="r:gz") as archive:
            self.assertEqual(
                {n: archive.extractfile(n).read() for n in archive.getnames()}, files
            )

    def test_no_write_for_invalid_cell_or_deadline(self):
        for bad in (
            {"state": "stopped"},
            {"image": "busybox"},
            {"id": "c-" + "0" * 32},
            {"generation": 4},
            {"generation": 3.0},
            {"expires_at": int(time.time())},
            {"expires_at": True},
            {"expires_at": int(time.time()) + 7200},
        ):
            with (
                self.subTest(bad=bad),
                patch.dict(self.client.cell, bad),
                self.assertRaises(sync.Stopped),
            ):
                self.session.update(ONE)
        for wrong in ("", "c-0", CELL + "\n", CELL + "/.."):
            with self.assertRaises(sync.Stopped):
                sync.Sync(self.client, wrong, 3, time.monotonic() + 10)
        self.session.deadline = time.monotonic() - 1
        with self.assertRaises(sync.Stopped):
            self.session.update(ONE)
        self.assertFalse(self.client.writes)

    def test_stale_generation_and_cold_idle_check(self):
        self.session.update(ONE)
        self.client.cell["generation"] += 1
        self.session.next_check = 0
        with self.assertRaises(sync.Stopped):
            self.session.update(ONE)
        with self.assertRaises(sync.Stopped):
            self.session.update(TWO)
        self.assertEqual(len(self.client.writes), 2)

    def test_cancel_lost_receipt_or_revoked_authority_stops_without_replay(self):
        for error in (
            RuntimeError("runner denied"),
            KeyboardInterrupt(),
            TimeoutError(),
        ):
            client = Client()
            session = sync.Sync(client, CELL, 3, time.monotonic() + 100)

            def cut(tool, args, error=error):
                if tool == "upload_chunk" and args["offset"] > 0:
                    raise error

            client.before = cut
            with self.assertRaises(type(error)):
                session.update({"x": secrets.token_bytes(100000)})
            self.assertEqual(
                [x[0] for x in client.calls],
                ["sandbox_status", "upload_chunk", "upload_chunk"],
            )
            self.assertEqual(len(client.writes), 1)

    def test_lease_or_monotonic_expiry_mid_upload(self):
        for wall in (True, False):
            client = Client()
            session = sync.Sync(client, CELL, 3, time.monotonic() + 100)

            def expire(tool, args, wall=wall, session=session):
                if tool == "upload_chunk":
                    if wall:
                        session.expiry = time.time() - 1
                    else:
                        session.deadline = time.monotonic() - 1

            client.before = expire
            with self.assertRaises(sync.Stopped):
                session.update({"x": secrets.token_bytes(100000)})
            self.assertEqual(len(client.writes), 1)

    def test_indeterminate_upload_never_publishes(self):
        for bad in (
            {"offset": False},
            {"bytes": -1},
            {"complete": 1},
            {"next_offset": 1},
            {"sha256": "a" * 64},
            {"chunk_sha256": "b" * 64},
            {"reconciled": True},
            {"extra": 0},
            {"size": 0},
        ):
            client = Client()
            client.tamper = bad
            session = sync.Sync(client, CELL, 3, time.monotonic() + 20)
            with self.subTest(bad=bad), self.assertRaises(sync.Stopped):
                session.update(ONE)
            self.assertEqual(len(client.writes), 1)
            self.assertIsNone(session.previous)

    def test_guest_conflict_before_next_upload(self):
        first = self.session.update(ONE)
        for invalid in (
            {"exit_code": False},
            {"exit_code": 1},
            {"truncated": True},
            {"untrusted_output": "unverified"},
        ):
            self.client.tamper = invalid
            with self.assertRaises(sync.Stopped):
                self.session.update(TWO)
            self.assertEqual(self.session.versions, 1)
            self.assertEqual(first["path"], "/work/" + self.session.previous.name)
            self.assertEqual(len(self.client.blobs), 1)

    def test_preflight_all_budgets_and_exact_limits(self):
        for field, value in [
            ("writes", sync.MAX_WRITES - 1),
            ("sent", sync.MAX_BYTES - 2),
            ("versions", sync.MAX_VERSIONS),
        ]:
            with (
                patch.object(self.session, field, value),
                self.assertRaises(sync.Stopped),
            ):
                self.session.update(ONE)
        for files in (
            {},
            {str(i): b"" for i in range(65)},
            {"x": b"a" * (sync.ARCHIVE_MAX + 1)},
        ):
            with self.assertRaises(sync.Stopped):
                self.session.update(files)
        self.assertEqual(self.client.calls, [])
        self.session.versions = sync.MAX_VERSIONS - 1
        self.session.writes = sync.MAX_WRITES - 2
        self.session.sent = sync.MAX_BYTES - sync.ARCHIVE_MAX
        selection = {str(i): b"" for i in range(64)}
        selection["0"] = b"z" * sync.ARCHIVE_MAX
        self.session.update(selection)
        self.assertEqual(
            (self.session.versions, self.session.writes, self.session.sent),
            (32, 256, 32 * 1024**2),
        )

    def test_only_stable_edits_publish_and_budgets_stop_cleanly(self):
        selection = Mock()
        selection.scan.side_effect = [ONE, TWO, TWO, TWO]
        with patch.object(sync.time, "sleep"), patch.object(sync, "emit"), patch.object(sync, "MAX_VERSIONS", 1):
            self.assertEqual(sync.watch(self.session, selection), "limit")
        self.assertEqual(self.session.previous.checksum, sync.manifest(TWO))
        self.assertEqual(selection.scan.call_count, 4)
        self.client.shorten_deadline.assert_called_once_with(self.session.deadline)
        selection.scan.side_effect = None
        selection.scan.return_value = ONE
        for field, value in (("sent", sync.MAX_BYTES - 2), ("writes", sync.MAX_WRITES - 1)):
            with patch.object(self.session, field, value), patch.object(sync.time, "sleep"):
                self.assertEqual(sync.watch(self.session, selection), "limit")
        self.assertEqual(len(self.client.writes), 2)

    def test_no_new_version_near_duration_or_lease_end(self):
        self.session.update(ONE)
        selection = Mock()
        selection.scan.return_value = TWO
        for wall, expected in ((False, "duration"), (True, "lease")):
            def slow_status(tool, args):
                if wall:
                    self.session.expiry = self.client.cell["expires_at"] = int(time.time()) + 2
                else:
                    self.session.deadline = time.monotonic() + 1
            self.client.before = slow_status
            self.session.deadline = time.monotonic() + 60
            with patch.object(sync.time, "sleep"):
                self.assertEqual(sync.watch(self.session, selection), expected)
        self.assertEqual(len(self.client.writes), 2)

    def test_watch_stops_on_source_loss(self):
        class Selection:
            calls = 0

            def scan(self):
                self.calls += 1
                if self.calls == 3:
                    raise FileNotFoundError()
                return ONE

        with (
            patch.object(sync, "emit") as emit,
            patch.object(sync.time, "sleep"),
            self.assertRaises(FileNotFoundError),
        ):
            sync.watch(self.session, Selection())
        self.assertEqual(emit.call_count, 1)
        self.assertEqual(self.session.writes, 2)


if __name__ == "__main__":
    unittest.main()
