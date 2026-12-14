import os
from pathlib import Path
import tempfile
import traceback
import unittest
from unittest.mock import patch

from tools import cell_tree
from tools import sync_selection as selection
from tools.sync_selection import Selected


class Fixture(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        # macOS can give us a temporary directory under the /var symlink.
        self.temp = Path(temp.name).resolve(strict=True)
        self.root = self.temp / "project" / "src"
        self.pkg = self.root / "pkg"
        self.pkg.mkdir(parents=True)
        self.file = self.pkg / "item"
        self.file.write_bytes(b"\0\xffab")
        (self.root / "empty").touch()
        self.runner = self.temp / "runner"
        self.journal = self.temp / "journal"
        self.protected = [self.runner, self.journal]
        for area in self.protected:
            area.mkdir()

    def select(self, *files):
        return Selected(self.root, list(files), self.protected)


class Selection(Fixture):
    def test_only_requested_bytes_and_same_size_edit(self):
        (self.root / ".env").write_bytes(b"unused")
        (self.root / "other").symlink_to(self.runner)
        os.mkfifo(self.root / "pipe")
        files = ["pkg/item", "empty"]
        selected = Selected(self.root, files, self.protected)
        files.clear()
        first = selected.scan()
        self.assertEqual(first, {"pkg/item": b"\0\xffab", "empty": b""})
        self.assertEqual(selected.scan(), first)
        before = self.file.stat()
        self.file.write_bytes(b"\0\xffcd")
        os.utime(self.file, ns=(before.st_atime_ns, before.st_mtime_ns))
        self.assertEqual(selected.scan()["pkg/item"], b"\0\xffcd")
        self.assertEqual(first["pkg/item"], b"\0\xffab")

    def test_editor_save_and_missing_file(self):
        selected = self.select("empty", "pkg/item")
        previous = selected.scan()
        new = self.pkg / ".tmp"
        new.write_bytes(b"new")
        new.replace(self.file)
        self.assertEqual(selected.scan(), {"empty": b"", "pkg/item": b"new"})
        self.file.rename(self.pkg / "renamed")
        with self.assertRaisesRegex(ValueError, "missing"):
            selected.scan()
        self.assertEqual(previous, {"empty": b"", "pkg/item": b"\0\xffab"})
        self.assertFalse(self.file.exists())

    def test_root_must_be_explicit_safe_canonical_directory(self):
        alias = self.temp / "alias"
        alias.symlink_to(self.root.parent)
        link = self.temp / "link"
        link.symlink_to(self.root)
        for name in (".hidden", "secrets", "private.KEY"):
            (self.temp / name / "child").mkdir(parents=True)
        for root in (
            None, Path(), Path("relative"), Path("/"), Path("/" + str(self.root)),
            self.root / ".." / "src", self.file, self.root / "missing", link,
            alias / "src", self.temp / ".hidden" / "child",
            self.temp / "secrets" / "child", self.temp / "private.KEY" / "child",
        ):
            with self.subTest(root=root), self.assertRaises(ValueError):
                Selected(root, ["item"], self.protected)

    def test_exact_names_only(self):
        for name in (
            None, 1, b"bytes", "", ".", "..", "./a", "../a", "a/./b", "a/../b",
            str(self.file), "a//b", "a/", "a\\b", "*.py", "a?", "a\nb", "a\0b",
            "bad name", ".config/a", "a/.hidden", ".env.example", "a/.git/config",
            "id_ed25519.dev", "Secrets.json", "p/credentials.json/x", "id_rsa/a",
            "a" * 256, "a/" * cell_tree.DEPTH_MAX + "b", "/".join(["a" * 220] * 5),
            *cell_tree.SECRET_NAMES,
            *("pkg/test" + s.upper() for s in cell_tree.SECRET_SUFFIXES),
        ):
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.select(name)

    def test_duplicates_case_collisions_and_file_directory_conflicts(self):
        for names in (
            ["a", "a"], ["a", "A"], ["a/b", "A/B"], ["pkg/a", "Pkg/b"],
            ["a", "a/b"], ["a/b", "A"], ["pkg/a/b", "pkg/A"],
        ):
            with self.subTest(names=names), self.assertRaises(ValueError):
                self.select(*names)
        (self.pkg / "other").touch()
        self.assertEqual(len(self.select("pkg/item", "pkg/other").scan()), 2)

    def test_file_count(self):
        names = [f"f{i}" for i in range(64)]
        for name in names:
            (self.root / name).touch()
        self.assertEqual(self.select(*names).scan(), dict.fromkeys(names, b""))
        for files in (None, "file", [], names + ["extra"]):
            with self.subTest(files=files), self.assertRaises(ValueError):
                Selected(self.root, files, self.protected)

    def test_aggregate_byte_limit_including_empty_last_file(self):
        limit = 8 * 1024**2
        large = self.root / "large"
        with large.open("wb") as stream:
            stream.truncate(limit - 4)
        selected = self.select("pkg/item", "large", "empty")
        self.assertEqual(sum(map(len, selected.scan().values())), limit)
        os.truncate(large, limit - 3)
        with self.assertRaises(ValueError):
            selected.scan()
        os.truncate(large, limit + 1)
        with patch("os.fdopen") as read, self.assertRaises(ValueError):
            self.select("large").scan()
        read.assert_not_called()

    def test_links_directories_and_fifo_are_never_read(self):
        selected = self.select("pkg/item")
        os.link(self.file, self.runner / "other")
        with self.assertRaises(ValueError):
            selected.scan()
        self.file.unlink()
        for create in (
            lambda: self.file.symlink_to(self.runner / "other"),
            lambda: os.mkfifo(self.file),
            self.file.mkdir,
        ):
            create()
            with patch("os.fdopen") as read, self.assertRaises(ValueError):
                selected.scan()
            read.assert_not_called()
            if self.file.is_dir():
                self.file.rmdir()
            else:
                self.file.unlink()

    def test_symlink_parent_and_root_ancestor_after_construction(self):
        selected = self.select("pkg/item")
        for path in (self.pkg, self.root, self.root.parent):
            with self.subTest(path=path):
                moved = path.rename(self.temp / "moved")
                path.symlink_to(moved)
                with self.assertRaises(ValueError):
                    selected.scan()
                path.unlink()
                moved.rename(path)

    def test_replaced_root_and_replaced_ancestor_even_with_same_root(self):
        selected = self.select("empty")
        project = self.root.parent
        old = project.rename(self.temp / "old")
        project.mkdir()
        (old / "src").rename(self.root)
        with self.assertRaises(ValueError):
            selected.scan()
        selected = self.select("empty")
        self.root.rename(old / "src")
        self.root.mkdir()
        (self.root / "empty").touch()
        with self.assertRaises(ValueError):
            selected.scan()


class Protection(Fixture):
    def test_protected_roots_must_exist_and_be_directories(self):
        loop = self.temp / "loop"
        loop.symlink_to(loop)
        for paths in (None, [None], [Path("relative")], [self.temp / "missing"],
                      [self.file], [loop]):
            with self.subTest(paths=paths), self.assertRaises(ValueError):
                Selected(self.root, ["empty"], paths)

    def test_protected_source_ancestor_descendant_and_aliases(self):
        for area in self.protected:
            child = area / "child"
            child.mkdir()
            alias = self.temp / (area.name + "-alias")
            alias.symlink_to(area)
            for root, protected in (
                (area, self.protected), (child, self.protected), (self.temp, [area]),
                (area, [alias]), (child, [alias]), (area, [alias / "child"]),
                (self.root, [self.pkg]),
            ):
                with self.subTest(root=root, protected=protected):
                    with self.assertRaises(ValueError):
                        Selected(root, ["item"], protected)
            selected = Selected(self.root, ["empty"], [alias])
            self.assertEqual(selected.scan(), {"empty": b""})
        inside = self.root / "alias"
        inside.symlink_to(self.runner)
        with self.assertRaises(ValueError):
            Selected(self.root, ["empty"], [inside])

    def test_identity_aliases_even_when_resolved_paths_are_unrelated(self):
        # Emulate another spelling of the same directory on a case-insensitive
        # volume, without requiring any particular filesystem or a bind mount.
        private = self.runner / "private"
        private.mkdir()
        self.protected = [private, self.journal]
        identity = selection._identity
        for first, second in (
            (self.root, self.runner),
            (self.root.parent, private),
            (self.pkg, self.journal),
        ):
            a, b = identity(first.stat()), identity(second.stat())

            def alias(st):
                return b if identity(st) == a else identity(st)

            with self.subTest(path=first), patch.object(selection, "_identity", alias):
                with patch("os.fdopen") as read, self.assertRaises(ValueError):
                    self.select("pkg/item").scan()
                read.assert_not_called()

    def test_moved_protected_directory_cannot_be_read(self):
        selected = self.select("new/item")
        self.protected.clear()
        (self.journal / "item").write_bytes(b"private")
        self.journal.rename(self.root / "new")
        self.journal.mkdir()
        with patch("os.fdopen") as read, self.assertRaises(ValueError):
            selected.scan()
        read.assert_not_called()

    def test_errors_do_not_expose_names_data_or_os_diagnostics(self):
        marker = "redaction-marker"
        private = self.temp / marker
        private.mkdir()
        (self.root / marker).write_text(marker)
        calls = (
            lambda: self.select(marker + ".key"),
            lambda: self.select(marker + "/missing").scan(),
            lambda: self.select(marker + "-absent").scan(),
            lambda: Selected(private, ["item"], [private]),
            lambda: Selected(self.root, ["empty"], [private / "missing"]),
            lambda: self.select(marker).scan(),
        )
        with patch("os.fdopen", side_effect=OSError(marker)):
            for call in calls:
                try:
                    call()
                except ValueError as error:
                    self.assertIsNone(error.__context__)
                    self.assertIsNone(error.__cause__)
                    report = "".join(
                        traceback.format_exception(type(error), error, error.__traceback__)
                    )
                    self.assertNotIn(marker, report)
                    self.assertNotIn(str(self.temp), report)
                else:
                    self.fail("Expected a sanitized selection error")


class Races(Fixture):
    def during_read(self, selected, change, at=1):
        # fdopen runs after the descriptor was validated and before reading it.
        original = os.fdopen
        count = 0

        def interrupt(*args, **kwargs):
            nonlocal count
            count += 1
            if count == at:
                change()
            return original(*args, **kwargs)

        with patch("os.fdopen", interrupt), self.assertRaises(ValueError):
            selected.scan()
        self.assertEqual(count, at)

    def test_file_swapped_for_fifo_before_open_is_nonblocking(self):
        original = os.open

        def interrupt(name, flags, *, dir_fd=None):
            self.assertTrue(flags & os.O_NOFOLLOW)
            if name != "/":
                self.assertIsNotNone(dir_fd)
            if name == "item":
                self.assertTrue(flags & os.O_NONBLOCK)
                self.file.unlink()
                os.mkfifo(self.file)
            else:
                self.assertTrue(flags & os.O_DIRECTORY)
            return original(name, flags, dir_fd=dir_fd)

        selected = self.select("pkg/item")
        with patch("os.open", interrupt), patch("os.fdopen") as read:
            with self.assertRaises(ValueError):
                selected.scan()
            read.assert_not_called()
        self.assertTrue(self.file.is_fifo())

    def test_regular_file_substituted_before_open_is_not_read(self):
        original = selection._stat
        new = self.root / "new"
        new.write_bytes(b"edit")

        def interrupt(parent, leaf):
            info = original(parent, leaf)
            new.replace(self.file)
            return info

        with patch.object(selection, "_stat", interrupt), patch("os.fdopen") as read:
            with self.assertRaises(ValueError):
                self.select("pkg/item").scan()
            read.assert_not_called()
        self.assertEqual(self.file.read_bytes(), b"edit")

    def test_file_content_size_metadata_and_links_change_during_read(self):
        def edit():
            self.file.write_bytes(b"edit")
            os.utime(self.file, (1, 1))

        for change in (
            edit,
            lambda: self.file.write_bytes(b""),
            lambda: self.file.write_bytes(b"grown"),
            lambda: self.file.chmod(0o600),
            lambda: os.link(self.file, self.temp / "hard"),
        ):
            self.file.write_bytes(b"data")
            self.file.chmod(0o644)
            self.during_read(self.select("pkg/item"), change)

    def test_filename_replaced_after_descriptor_check(self):
        selected = self.select("pkg/item")
        replacement = self.root / "replacement"
        replacement.write_bytes(b"edit")
        original = selection._stat

        def interrupt(parent, leaf):
            if interrupt.checked:
                replacement.replace(self.file)
            interrupt.checked = True
            return original(parent, leaf)

        interrupt.checked = False
        with patch.object(selection, "_stat", interrupt), self.assertRaises(ValueError):
            selected.scan()
        self.assertEqual(selected.scan()["pkg/item"], b"edit")

    def test_replaced_parent_with_same_subdirectory_and_file(self):
        sub = self.pkg / "sub"
        sub.mkdir()
        self.file.rename(sub / "item")

        def replace_parent():
            old = self.pkg.rename(self.temp / "moved")
            self.pkg.mkdir()
            (old / "sub").rename(sub)

        self.during_read(self.select("pkg/sub/item"), replace_parent)

    def test_changed_roots_during_read(self):
        for folder in (self.journal, self.root):
            def replace(folder=folder):
                folder.rename(self.temp / ("old-" + folder.name))
                folder.mkdir()

            self.during_read(self.select("pkg/item"), replace)

    def test_earlier_file_is_rechecked_after_reading_later_file(self):
        self.during_read(
            self.select("pkg/item", "empty"),
            lambda: self.file.write_bytes(b"longer"),
            at=2,
        )

    def test_descriptors_closed_on_failure(self):
        opened = []
        original = os.open

        def track(*args, **kwargs):
            fd = original(*args, **kwargs)
            opened.append(fd)
            return fd

        with patch("os.open", track), patch("os.fdopen", side_effect=OSError):
            with self.assertRaises(ValueError):
                self.select("pkg/item").scan()
        self.assertTrue(opened)
        for fd in set(opened):
            with self.assertRaises(OSError):
                os.fstat(fd)


if __name__ == "__main__":
    unittest.main()
