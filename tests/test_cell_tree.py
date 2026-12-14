import gzip
import io
import json
import os
from pathlib import Path
import subprocess as sp
import sys
import tarfile
import tempfile
import unittest

from tools import cell_tree as ct

TOOL = Path(__file__).resolve().parents[1] / "tools" / "cell_tree.py"


def tar_gz(members):
    """members: (TarInfo kwargs dict, bytes or None)."""
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode="w:gz", format=tarfile.PAX_FORMAT) as tar:
        for fields, data in members:
            info = tarfile.TarInfo(fields.pop("name"))
            for key, value in fields.items():
                setattr(info, key, value)
            if data is not None:
                info.size = len(data)
            tar.addfile(info, io.BytesIO(data) if data is not None else None)
    return stream.getvalue()


class Base(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.src = self.root / "src"
        (self.src / "pkg").mkdir(parents=True)
        (self.src / "README.md").write_text("hello\n")
        (self.src / "pkg/run.sh").write_text("echo ok\n")
        (self.src / "pkg/run.sh").chmod(0o755)
        (self.src / ".env.example").write_text("TOKEN=\n")

    def names(self, raw):
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as tar:
            return {m.name: (m.mode, m.mtime, m.uid) for m in tar}

    def rejects(self, message, fn, *args, **kwargs):
        with self.assertRaisesRegex(ValueError, message):
            fn(*args, **kwargs)


class Pack(Base):
    def test_directory_is_deterministic_and_round_trips(self):
        a = ct.pack(self.src, self.root / "a.tar.gz")
        os.utime(self.src / "README.md", (1, 1))
        b = ct.pack(self.src, self.root / "b.tar.gz")
        self.assertEqual(a["sha256"], b["sha256"])
        self.assertEqual(a["files"], 3)
        raw = (self.root / "a.tar.gz").read_bytes()
        self.assertEqual(
            self.names(raw),
            {
                ".env.example": (0o644, 0, 0),
                "README.md": (0o644, 0, 0),
                "pkg/run.sh": (0o755, 0, 0),
            },
        )
        out = self.root / "out"
        self.assertEqual(ct.unpack(raw, out)["files"], 3)
        self.assertEqual((out / "pkg/run.sh").read_text(), "echo ok\n")
        self.assertEqual((out / "pkg/run.sh").stat().st_mode & 0o777, 0o600)

    def test_never_overwrites_output(self):
        (self.root / "a.tar.gz").write_bytes(b"keep")
        with self.assertRaises(FileExistsError):
            ct.pack(self.src, self.root / "a.tar.gz")
        self.assertEqual((self.root / "a.tar.gz").read_bytes(), b"keep")

    def test_rejects_unsafe_directory_entries(self):
        cases = {
            "link": lambda p: p.symlink_to("README.md"),
            "fifo": lambda p: os.mkfifo(p),
            "hard": lambda p: os.link(self.src / "README.md", p),
            ".git": lambda p: (p.mkdir(), (p / "config").write_text("x")),
            ".env": lambda p: p.write_text("TOKEN=1"),
            "id_ed25519": lambda p: p.write_text("k"),
            "server.pem": lambda p: p.write_text("k"),
            "has space": lambda p: p.write_text("x"),
        }
        for name, make in cases.items():
            with self.subTest(name=name):
                path = self.src / name
                make(path)
                try:
                    with self.assertRaises(ValueError):
                        ct.pack(self.src, self.root / f"{name}.tar.gz")
                    self.assertFalse((self.root / f"{name}.tar.gz").exists())
                finally:
                    if path.is_dir() and not path.is_symlink():
                        for child in path.iterdir():
                            child.unlink()
                        path.rmdir()
                    else:
                        path.unlink()

    def test_rejects_root_symlink_and_case_collision(self):
        (self.root / "alias").symlink_to(self.src)
        with self.assertRaises(OSError):
            ct.pack(self.root / "alias", self.root / "x.tar.gz")
        (self.src / "readme.md").write_text("other")
        if (self.src / "README.md").read_text() == "hello\n":  # case-sensitive fs
            self.rejects("Collision", ct.pack, self.src, self.root / "y.tar.gz")

    def test_limits(self):
        old = ct.FILES_MAX, ct.TOTAL_MAX, ct.ENTRIES_MAX, ct.DEPTH_MAX
        self.addCleanup(
            lambda: setattr_all(
                ("FILES_MAX", "TOTAL_MAX", "ENTRIES_MAX", "DEPTH_MAX"), old
            )
        )
        ct.FILES_MAX = 2
        self.rejects("files", ct.pack, self.src, self.root / "a.tar.gz")
        ct.FILES_MAX, ct.TOTAL_MAX = 100, 10
        self.rejects("Too large|bytes", ct.pack, self.src, self.root / "b.tar.gz")
        ct.TOTAL_MAX, ct.ENTRIES_MAX = 1000, 3
        self.rejects("entries", ct.pack, self.src, self.root / "c.tar.gz")
        ct.ENTRIES_MAX, ct.DEPTH_MAX = 100, 2
        deep = self.src / "a/b/c"
        deep.mkdir(parents=True)
        (deep / "f").write_text("x")
        self.rejects("deep", ct.pack, self.src, self.root / "d.tar.gz")

    def test_archive_size_limit(self):
        (self.src / "noise").write_bytes(os.urandom(ct.ARCHIVE_MAX + 1))
        self.rejects("Archive exceeds", ct.pack, self.src, self.root / "a.tar.gz")

    def test_cli(self):
        out = sp.run(
            [sys.executable, "-I", "-B", TOOL, "pack", self.src, self.root / "a"],
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertEqual(json.loads(out.stdout)["files"], 3)
        bad = sp.run(
            [sys.executable, "-I", "-B", TOOL, "unpack", self.root / "a", self.src],
            capture_output=True,
            text=True,
        )
        self.assertEqual(bad.returncode, 1)
        self.assertIn("cell_tree:", bad.stderr)
        sp.run(
            [sys.executable, "-I", "-B", TOOL, "unpack"]
            + [self.root / "a", self.root / "o"],
            check=True,
            capture_output=True,
        )
        self.assertEqual((self.root / "o/README.md").read_text(), "hello\n")


def setattr_all(names, values):
    for name, value in zip(names, values):
        setattr(ct, name, value)


class Git(Base):
    def setUp(self):
        super().setUp()
        self.git = ["git", "-C", str(self.src), "-c", "core.hooksPath=/dev/null"]
        sp.check_call(["git", "init", "-q", self.src])
        (self.src / "untracked.txt").write_text("not included")
        sp.check_call([*self.git, "add", "README.md", "pkg", ".env.example"])
        self.commit()

    def commit(self):
        sp.check_call(
            [
                *self.git, "-c", "user.name=t", "-c", "user.email=t@example.invalid",
                "commit", "--no-gpg-sign", "-qm", "fixture",
            ]  # fmt: skip
        )

    def test_clean_head(self):
        result = ct.pack(self.src, self.root / "a.tar.gz", git=True)
        self.assertEqual(len(result["commit"]), 40)
        raw = (self.root / "a.tar.gz").read_bytes()
        self.assertEqual(
            sorted(self.names(raw)), [".env.example", "README.md", "pkg/run.sh"]
        )
        self.assertEqual(self.names(raw)["pkg/run.sh"][0], 0o755)

    def test_rejects_dirty_subdir_symlink_and_secret(self):
        (self.src / "README.md").write_text("changed")
        self.rejects("differ", ct.pack, self.src, self.root / "a", git=True)
        sp.check_call([*self.git, "checkout", "-q", "README.md"])
        self.rejects("top level", ct.pack, self.src / "pkg", self.root / "b", git=True)
        (self.src / "link").symlink_to("README.md")
        sp.check_call([*self.git, "add", "link"])
        self.commit()
        self.rejects("regular", ct.pack, self.src, self.root / "c", git=True)
        sp.check_call([*self.git, "rm", "-q", "link"])
        (self.src / "secrets.yaml").write_text("x")
        sp.check_call([*self.git, "add", "secrets.yaml"])
        self.commit()
        self.rejects("secret", ct.pack, self.src, self.root / "d", git=True)


class Unpack(Base):
    def test_rejects_unsafe_members(self):
        cases = [
            ({"name": "../escape"}, b"x"),
            ({"name": "/abs"}, b"x"),
            ({"name": "a/../../b"}, b"x"),
            ({"name": ".git/hooks/pre-commit"}, b"x"),
            ({"name": "s", "type": tarfile.SYMTYPE, "linkname": "/etc/passwd"}, None),
            ({"name": "h", "type": tarfile.LNKTYPE, "linkname": "README.md"}, None),
            ({"name": "d", "type": tarfile.CHRTYPE}, None),
            ({"name": "p", "type": tarfile.FIFOTYPE}, None),
        ]
        for fields, data in cases:
            with self.subTest(name=fields["name"]):
                raw = tar_gz([(dict(fields), data)])
                dest = self.root / "out"
                self.rejects("", ct.unpack, raw, dest)
                self.assertFalse(dest.exists())

    def test_rejects_duplicates_and_file_dir_conflicts(self):
        for members in (
            [({"name": "a"}, b"1"), ({"name": "a"}, b"2")],
            [({"name": "a"}, b"1"), ({"name": "A"}, b"2")],
            [({"name": "a"}, b"1"), ({"name": "a/b"}, b"2")],
            [({"name": "a/b"}, b"1"), ({"name": "a"}, b"2")],
        ):
            with self.subTest(members=members):
                self.rejects("Collision", ct.unpack, tar_gz(members), self.root / "o")
                self.assertFalse((self.root / "o").exists())

    def test_existing_destination_untouched(self):
        dest = self.root / "existing"
        dest.mkdir()
        (dest / "keep").write_text("keep")
        with self.assertRaises(FileExistsError):
            ct.unpack(tar_gz([({"name": "keep"}, b"new")]), dest)
        self.assertEqual((dest / "keep").read_text(), "keep")

    def test_mode_and_owner_not_trusted(self):
        raw = tar_gz(
            [
                ({"name": "dir", "type": tarfile.DIRTYPE, "mode": 0o777}, None),
                ({"name": "dir/x", "mode": 0o4777, "uid": 0}, b"data"),
            ]
        )
        ct.unpack(raw, self.root / "o")
        self.assertEqual((self.root / "o/dir/x").stat().st_mode & 0o7777, 0o600)

    def test_bounded_decompression(self):
        bomb = gzip.compress(b"\0" * (ct.STREAM_MAX + 1024 * 1024))
        self.assertLess(len(bomb), ct.ARCHIVE_MAX)
        self.rejects("too large", ct.unpack, bomb, self.root / "o")
        self.rejects(
            "Archive exceeds", ct.unpack, b"\0" * (ct.ARCHIVE_MAX + 1), self.root / "o"
        )
        self.assertFalse((self.root / "o").exists())


if __name__ == "__main__":
    unittest.main()
