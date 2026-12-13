"""No live credentials or execution of the synthetic test binary."""

import base64
import hashlib
import json
import struct
import subprocess as sp
import tarfile
import tempfile
import unittest
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization as ser
from executor_release import KEYS, canonical, sign
from planner_release import INPUTS, check_rebuild, describe, package, read_app
from tools.prepare_project import prepare


class PlannerRelease(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.public = self.root / "public"
        self.public.mkdir()
        self.keys = {}
        for label, (cls, _) in KEYS.items():
            k = self.keys[label] = cls.generate()
            path = self.root / (label + ".key")
            path.write_bytes(
                k.private_bytes(
                    ser.Encoding.DER, ser.PrivateFormat.PKCS8, ser.NoEncryption()
                )
            )
            path.chmod(0o600)
            (self.public / (label + ".pub")).write_bytes(
                k.public_key().public_bytes(
                    ser.Encoding.DER, ser.PublicFormat.SubjectPublicKeyInfo
                )
            )
        self.repo = self.root / "repo"
        self.repo.mkdir()
        git = [
            "git",
            "-C",
            self.repo,
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.invalid",
            "-c",
            "core.hooksPath=/dev/null",
        ]
        sp.check_call([*git, "init", "-q"])
        fixture = self.repo / "tests/planner"
        fixture.mkdir(parents=True)
        for name in INPUTS:
            (fixture / name).write_text("{}")
        (self.repo / "verify-planner.sh").write_text("exit 0")
        (self.repo / "App").write_text("collision")
        sp.check_call([*git, "add", "."])
        sp.check_call([*git, "commit", "--no-gpg-sign", "-qm", "fixture"])
        self.cli = sp.check_output([*git, "rev-parse", "HEAD"], text=True).strip()
        self.core = "1" * 40
        app = bytearray(64 + 2 * 56)
        app[:7] = b"\x7fELF\x02\x01\x01"
        struct.pack_into("<HH", app, 16, 3, 62)
        struct.pack_into("<Q", app, 32, 64)
        struct.pack_into("<HH", app, 54, 56, 2)
        struct.pack_into("<II", app, 64, 1, 5)
        self.app = bytes(app)
        self.release = sign(self.root, describe(self.app, self.cli, self.core))

    def test_pinned_bytes(self):
        (self.repo / "verify-planner.sh").write_text("uncommitted")
        out = self.root / "out"
        manifest = package(
            self.public,
            self.release,
            self.app,
            self.cli,
            self.core,
            self.repo,
            "builder",
            out,
        )
        data = (out / "source.tar.gz").read_bytes()
        self.assertEqual(manifest["sha256"], hashlib.sha256(data).hexdigest())
        self.assertEqual(json.loads((out / "project.json").read_bytes()), manifest)
        with tarfile.open(out / "source.tar.gz") as archive:
            self.assertEqual(len(archive.getmembers()), 7)
            self.assertEqual(archive.getmember("app").mode, 0o755)
            self.assertEqual(archive.extractfile("app").read(), self.app)
            self.assertEqual(archive.extractfile("verify-planner.sh").read(), b"exit 0")
        with self.assertRaisesRegex(ValueError, "Reserved"):
            prepare(
                self.repo,
                self.cli,
                "builder",
                self.root / "bad",
                ["App"],
                ["verify-planner.sh"],
                ["out"],
                app=self.app,
            )

    def test_bad_signature_domain_and_substitution(self):
        out = self.root / "out"
        wrong = b"bitop-cells/executor/v1\0" + canonical(self.release["manifest"])
        for label, k in self.keys.items():
            changed = dict(self.release["signatures"])
            changed[label] = base64.b64encode(k.sign(wrong)).decode()
            with self.assertRaises(InvalidSignature):
                package(
                    self.public,
                    dict(self.release, signatures=changed),
                    self.app,
                    self.cli,
                    self.core,
                    self.repo,
                    "builder",
                    out,
                )
        for args in [
            (self.app + b"x", self.cli, self.core),
            (self.app, "2" * 40, self.core),
            (self.app, self.cli, "3" * 40),
        ]:
            with self.assertRaises(ValueError):
                package(self.public, self.release, *args, self.repo, "builder", out)
        self.assertFalse(out.exists())

    def test_build_inputs_and_repeated_bytes(self):
        first = self.root / "first"
        second = self.root / "second"
        for directory in (first, second):
            directory.mkdir()
            (directory / "cells-ctl").write_bytes(self.app)
            (directory / "commits").write_text(
                f"cells-cli {self.cli}\ncells-core {self.core}\n"
            )
        binary = first / "cells-ctl"
        check_rebuild(binary, self.app, second, self.cli, self.core)
        for other, core in [(first, self.core), (second, "2" * 40)]:
            with self.assertRaises(ValueError):
                check_rebuild(binary, self.app, other, self.cli, core)
        (second / "cells-ctl").write_bytes(self.app + b"x")
        with self.assertRaises(ValueError):
            check_rebuild(binary, self.app, second, self.cli, self.core)

    def test_binary_loader(self):
        path = self.root / "binary"
        path.write_bytes(self.app)
        self.assertEqual(read_app(path), self.app)
        dynamic = bytearray(self.app)
        struct.pack_into("<I", dynamic, 120, 3)
        path.write_bytes(dynamic)
        with self.assertRaisesRegex(ValueError, "dynamic loader"):
            read_app(path)
        path.write_bytes(self.app[:-1])
        with self.assertRaisesRegex(ValueError, "header table"):
            read_app(path)
        link = self.root / "link"
        link.symlink_to(path)
        with self.assertRaises(OSError):
            read_app(link)
        for data in (self.app[:30], self.app.replace(b"\x3e", b"\xb7"), bytes(64)):
            path.write_bytes(data)
            with self.assertRaises(ValueError):
                read_app(path)


if __name__ == "__main__":
    unittest.main()
