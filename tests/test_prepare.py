import json
from pathlib import Path
import subprocess as sp
import sys
import tempfile
import tarfile
import unittest

from tools.prepare_project import prepare


class Snapshot(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.repo = self.root / "repo"
        self.repo.mkdir()
        sp.check_call(["git", "init", "-q", self.repo])
        (self.repo / "test.sh").write_text("echo ok")
        (self.repo / "src").mkdir()
        (self.repo / "src/main").write_text("committed")
        (self.repo / "link").symlink_to("src/main")
        (self.repo / ".env").write_text("private")
        sp.check_call(["git", "-C", self.repo, "add", "-f", "."])
        sp.check_call(
            [
                "git",
                "-C",
                self.repo,
                "-c",
                "user.name=test",
                "-c",
                "user.email=test@example.invalid",
                "-c",
                "core.hooksPath=/dev/null",
                "commit",
                "--no-gpg-sign",
                "-qm",
                "fixture",
            ]
        )
        (self.repo / "src/main").write_text("edited")
        (self.repo / "src/new").write_text("untracked")

    def pack(self, out, selected="src", **options):
        return prepare(
            self.repo,
            "HEAD",
            "builder",
            self.root / out,
            [selected],
            ["test.sh"],
            ["report.txt"],
            **options,
        )

    def test_pinned_regular_files_only(self):
        self.assertEqual(self.pack("one"), self.pack("two"))
        with tarfile.open(self.root / "one/source.tar.gz") as archive:
            self.assertEqual(archive.getnames(), ["src/main", "test.sh"])
            self.assertEqual(archive.extractfile("src/main").read(), b"committed")
        with self.assertRaises(FileExistsError):
            self.pack("one")

    def test_unsafe_or_missing_input(self):
        for path in ["link", ".env", "../src", "missing", "."]:
            with self.subTest(path=path), self.assertRaises(ValueError):
                self.pack("bad", path)
            self.assertFalse((self.root / "bad").exists())

    def test_private_service_opt_in(self):
        regular = self.pack("offline")
        self.assertNotIn("service_port", regular)
        stored = (self.root / "offline/project.json").read_text()
        self.assertNotIn("service_port", stored)
        for port in (1024, 3000, 8080, 65535):
            with self.subTest(port=port):
                name = f"web-{port}"
                manifest = self.pack(name, service_port=port)
                self.assertEqual(manifest, dict(regular, service_port=port))
                self.assertEqual(list(manifest)[-1], "service_port")
                self.assertEqual(
                    (self.root / name / "project.json").read_text(),
                    stored[:-1] + f', "service_port": {port}}}',
                )
        for bad in (-1, 0, 80, 443, 1023, 65536, 70000, True, False, 8080.0, "8080"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                self.pack("invalid", service_port=bad)
            self.assertFalse((self.root / "invalid").exists())

    def test_private_service_cli(self):
        script = Path(__file__).resolve().parents[1] / "tools/prepare_project.py"
        base = [
            sys.executable,
            "-B",
            str(script),
            "--repo",
            str(self.repo),
            "--revision",
            "HEAD",
            "--runner",
            "builder",
            "--include",
            "src",
            "--step",
            "test.sh",
            "--artifact",
            "report.txt",
        ]
        for port in (1024, 65535):
            out = self.root / f"cli-{port}"
            run = sp.run(
                [*base, "--out", str(out), "--service-port", str(port)],
                capture_output=True,
                text=True,
            )
            self.assertEqual(run.returncode, 0, run.stderr)
            self.assertEqual(json.loads(run.stdout)["service_port"], port)
        for extra in (
            ["--service-port", "80"],
            ["--service-port", "1023"],
            ["--service-port", "65536"],
            ["--service-port", "3000", "--max-lease-seconds", "7200"],
        ):
            out = self.root / "cli-bad"
            run = sp.run([*base, "--out", str(out), *extra], capture_output=True, text=True)
            self.assertNotEqual(run.returncode, 0)
            self.assertFalse(out.exists())

    def test_extended_lease_opt_in(self):
        regular = self.pack("offline")
        self.assertNotIn("max_lease_seconds", regular)
        stored = (self.root / "offline/project.json").read_text()
        self.assertNotIn("max_lease_seconds", stored)
        long = self.pack("long", max_lease_seconds=7200)
        self.assertEqual(long, dict(regular, max_lease_seconds=7200))
        self.assertEqual(list(long)[-1], "max_lease_seconds")
        self.assertEqual(
            (self.root / "long/project.json").read_text(),
            stored[:-1] + ', "max_lease_seconds": 7200}',
        )
        for name, options in [
            ("short", dict(max_lease_seconds=3600)),
            ("large", dict(max_lease_seconds=7201)),
            ("both-1024", dict(max_lease_seconds=7200, service_port=1024)),
            ("both-8080", dict(max_lease_seconds=7200, service_port=8080)),
            ("both-65535", dict(max_lease_seconds=7200, service_port=65535)),
        ]:
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.pack(name, **options)
            self.assertFalse((self.root / name).exists())
