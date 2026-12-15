"""Offline tests for the private application journal."""

import os
from pathlib import Path
import stat
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from bitop_cells.application._journal import Journal, JournalError


def _write(path, data):
    path.write_bytes(data)
    path.chmod(0o600)


class JournalTest(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()  # macOS may use /var -> /private/var.
        self.path = self.root / "private-journal"
        self.path.mkdir(mode=0o700)
        self.state = self.path / "state.json"
        self.lock = self.path / ".lock"

    def assert_rejected(self, path=None):
        with self.assertRaises(JournalError) as error:
            with Journal(path or self.path) as journal:
                journal.load()
        self.assertNotIn("private-journal", str(error.exception))
        self.assertNotIn("sensitive", str(error.exception))
        self.assertIsNone(error.exception.__context__)

    def test_exclusive_until_exit_and_load_required_each_time(self):
        journal = Journal(self.path)
        with self.assertRaises(JournalError):
            journal.load()
        with journal as j:
            self.assert_rejected()
            with self.assertRaises(JournalError):
                j.save({})
            self.assertIsNone(j.load())
            j.save({"v": 1})
            self.assert_rejected()
        with self.assertRaises(JournalError):
            journal.save({})
        with journal as j:
            with self.assertRaises(JournalError):
                j.save({})
            self.assertEqual(j.load(), {"v": 1})

    def test_durable_replacement_and_reconnect(self):
        events = []
        fsync, replace = os.fsync, os.replace

        def sync(fd):
            events.append("directory" if stat.S_ISDIR(os.fstat(fd).st_mode) else "file")
            fsync(fd)

        def publish(src, dst, *, src_dir_fd, dst_dir_fd):
            self.assertEqual(src_dir_fd, dst_dir_fd)
            self.assertTrue(os.path.samestat(os.fstat(dst_dir_fd), self.path.stat()))
            self.assertEqual(Path(src).name, src)
            self.assertEqual(dst, "state.json")
            self.assertEqual(stat.S_IMODE((self.path / src).stat().st_mode), 0o600)
            events.append("replace")
            replace(src, dst, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd)

        state = {"value": ["✓", None, True, 2.5]}
        with Journal(self.path) as j:
            self.assertIsNone(j.load())
            j.save({})
            previous = self.state.stat()
            with patch.object(os, "fsync", sync), patch.object(os, "replace", publish):
                j.save(state)
            self.assertEqual(events, ["file", "replace", "directory"])
            self.assertFalse(os.path.samestat(previous, self.state.stat()))
            self.assertEqual(j.load(), state)
        self.assertEqual(set(self.path.iterdir()), {self.lock, self.state})
        for path in (self.lock, self.state):
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        with Journal(self.path) as j:
            self.assertEqual(j.load(), state)

    def test_malformed_state_never_counts_as_missing(self):
        for data in (
            b"", b"null", b"[]", b'{"sensitive":', b'{"s":"\xff"}', b'{\0}\0',
            b'{"a":1,"a":2}', b'{"x":[{"a":0,"\\u0061":1}]}', b'{"x":"\\ud800"}',
            b'{"x":NaN}', b'{"x":[Infinity]}', b'{"x":-Infinity}', b'{"x":1e999}',
            b"{}{}", b"{}\n", b"{} ", b"{}\0", b'{"x":' + b"[" * 2000,
        ):
            with self.subTest(data=data):
                _write(self.state, data)
                self.assert_rejected()
                self.assertEqual(self.state.read_bytes(), data)
        with Journal(self.path) as j:
            with self.assertRaises(JournalError):
                j.load()
            with self.assertRaises(JournalError):
                j.save({})

    def test_byte_limit_and_invalid_saves(self):
        limit = 128 * 1024
        value = "é" * ((limit - len(b'{"x":""}')) // 2)
        with Journal(self.path) as j:
            self.assertIsNone(j.load())
            j.save({"x": value})
            self.assertEqual(self.state.stat().st_size, limit)
            for bad in ([], {1: "x"}, {"x": value + "!"}, {"x": float("nan")}, {"x": "\ud800"}):
                with self.assertRaises(JournalError):
                    j.save(bad)
                self.assertEqual(j.load(), {"x": value})
        _write(self.state, b" " * (limit - 1) + b"{}")
        self.assert_rejected()

    def test_only_existing_private_absolute_directories_without_symlinks(self):
        self.assert_rejected(Path(os.path.relpath(self.path)))
        self.assert_rejected(self.root / "absent")
        link = self.root / "link"
        link.symlink_to(self.path)
        self.assert_rejected(link)
        link.unlink()
        link.symlink_to(self.root)
        self.assert_rejected(link / self.path.name)
        with patch.object(os, "geteuid", return_value=os.geteuid() + 1):
            self.assert_rejected()
        for mode in (0o750, 0o711, 0o1700):
            self.path.chmod(mode)
            self.assert_rejected()
        self.assertEqual(list(self.path.iterdir()), [])

    def test_unsafe_files_and_unexpected_entries(self):
        outside = self.root / "outside"
        real_stat = os.stat

        def foreign_owner(name, *args, **kwargs):
            info = real_stat(name, *args, **kwargs)
            if name != path.name:
                return info
            fields = list(info)
            fields[stat.ST_UID] += 1
            return os.stat_result(fields)

        for path in (self.state, self.lock):
            with self.subTest(name=path.name):
                data = b"{}" if path == self.state else b""
                _write(outside, data)
                path.unlink(missing_ok=True)
                path.symlink_to(outside)
                self.assert_rejected()
                path.unlink()
                os.link(outside, path)
                self.assert_rejected()
                path.unlink()
                os.mkfifo(path, 0o600)
                self.assert_rejected()
                path.unlink()
                self.assertEqual(outside.read_bytes(), data)
                _write(path, data)
                with patch.object(os, "stat", foreign_owner):
                    self.assert_rejected()
                path.chmod(0o640)
                self.assert_rejected()
                path.unlink()
        _write(self.lock, b"sensitive")
        self.assert_rejected()
        self.lock.unlink()
        _write(self.path / ".tmp-leftover", b"{}")
        self.assert_rejected()

    def test_swap_between_stat_and_open(self):
        real_open = os.open
        replacement = self.root / "replacement"
        _write(self.state, b"{}")
        _write(replacement, b"{}")

        def swap(name, *args, **kwargs):
            if name == self.state.name:
                replacement.replace(self.state)
            return real_open(name, *args, **kwargs)

        with patch.object(os, "open", swap):
            self.assert_rejected()
        with Journal(self.path) as j:
            self.assertEqual(j.load(), {})

    def test_changed_files_cannot_be_adopted_or_overwritten(self):
        for path in (self.state, self.lock):
            with self.subTest(name=path.name), Journal(self.path) as j:
                j.load()
                j.save({"v": 1})
                replacement = self.root / "replacement"
                _write(replacement, path.read_bytes())
                replacement.replace(path)
                with self.assertRaises(JournalError):
                    j.load()
                with self.assertRaises(JournalError):
                    j.save({})
                self.assertEqual(self.state.read_bytes(), b'{"v":1}')

    def test_unexpected_state_or_in_place_change(self):
        with Journal(self.path) as j:
            self.assertIsNone(j.load())
            _write(self.state, b'{"v":1}')
            with self.assertRaises(JournalError):
                j.save({})
        with Journal(self.path) as j:
            self.assertEqual(j.load(), {"v": 1})
            _write(self.state, b'{"v":2}')
            with self.assertRaises(JournalError):
                j.save({})
            self.state.unlink()
            with self.assertRaises(JournalError):
                j.load()

    def test_replaced_directory(self):
        moved = self.root / "moved"
        with Journal(self.path) as j:
            j.load()
            j.save({})
            self.path.rename(moved)
            self.path.mkdir(mode=0o700)
            with self.assertRaises(JournalError):
                j.save({"v": 2})
        self.assertEqual(list(self.path.iterdir()), [])
        self.assertEqual((moved / self.state.name).read_bytes(), b"{}")

    def test_crash_before_publish_does_not_upgrade_an_intent(self):
        state = {"steps": {"connect": {"receipt": None}}}
        with Journal(self.path) as book:
            self.assertIsNone(book.load())
            book.save(state)
        draft = self.path / (".tmp-" + "a" * 32)
        for raw in (b'{"steps":{"connect":{"receipt":123}}}', b'{"steps":'):
            _write(draft, raw)
            with Journal(self.path) as book:
                self.assertEqual(book.load(), state)
                self.assertFalse(draft.exists())
        os.link(self.state, draft)
        self.assert_rejected()
        self.assertTrue(draft.exists())

    def test_short_writes_and_prepublication_failures(self):
        write = os.write

        def short(fd, data):
            return write(fd, data[:2])

        def interrupted(fd, data):
            if os.fstat(fd).st_size:
                raise OSError("sensitive")
            return short(fd, data)

        with Journal(self.path) as j:
            j.load()
            with patch.object(os, "write", short):
                j.save({"v": 1})
            for op, fault in (("fchmod", OSError("sensitive")),
                              ("write", interrupted), ("write", lambda fd, data: 0),
                              ("write", lambda fd, data: len(data)),
                              ("fsync", OSError("sensitive")), ("replace", OSError("sensitive"))):
                with self.subTest(op=op), patch.object(os, op, side_effect=fault):
                    with self.assertRaises(JournalError) as error:
                        j.save({"v": 2})
                    self.assertNotIn("sensitive", str(error.exception))
                    self.assertIsNone(error.exception.__context__)
                self.assertEqual(set(self.path.iterdir()), {self.lock, self.state})
                self.assertEqual(j.load(), {"v": 1})
        with Journal(self.path) as j:
            self.assertEqual(j.load(), {"v": 1})

    def test_swap_during_staging_is_not_published_or_removed(self):
        fsync = os.fsync
        external = b'{"external":true}'

        def swap(fd):
            fsync(fd)
            temp, = set(self.path.iterdir()) - {self.state, self.lock}
            replacement = self.root / "replacement"
            _write(replacement, external)
            replacement.replace(self.state if swap_state else temp)

        for swap_state in (True, False):
            with self.subTest(swap_state=swap_state), Journal(self.path) as j:
                j.load()
                j.save({})
                with patch.object(os, "fsync", swap), self.assertRaises(JournalError):
                    j.save({"v": 2})
            self.assertEqual(self.state.read_bytes(), external if swap_state else b"{}")
            remaining = set(self.path.iterdir()) - {self.state, self.lock}
            if swap_state:
                self.assertFalse(remaining)
            else:
                self.assertEqual([file.read_bytes() for file in remaining], [external])

    def test_create_only_temp_never_reuses_or_removes_a_collision(self):
        real_open = os.open

        def collide(name, flags, *args, **kwargs):
            self.assertEqual(Path(name).name, name)
            self.assertTrue(os.path.samestat(os.fstat(kwargs["dir_fd"]), self.path.stat()))
            _write(self.path / name, b"sensitive")
            return real_open(name, flags, *args, **kwargs)

        with Journal(self.path) as j:
            self.assertIsNone(j.load())
            with patch.object(os, "open", collide), self.assertRaises(JournalError):
                j.save({})
        self.assertFalse(self.state.exists())
        remaining, = set(self.path.iterdir()) - {self.lock}
        self.assertEqual(remaining.read_bytes(), b"sensitive")

    def test_directory_sync_failure_requires_reload_after_publication(self):
        fsync = os.fsync

        def fail_directory(fd):
            if stat.S_ISDIR(os.fstat(fd).st_mode):
                raise OSError("sensitive")
            fsync(fd)

        with Journal(self.path) as j:
            j.load()
            j.save({})
            with patch.object(os, "fsync", fail_directory), self.assertRaises(JournalError):
                j.save({"v": 2})
            with self.assertRaises(JournalError):
                j.save({})
            self.assertEqual(j.load(), {"v": 2})


if __name__ == "__main__":
    unittest.main()
