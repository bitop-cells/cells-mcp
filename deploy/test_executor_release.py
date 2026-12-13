"""Disposable keys only. Refuse substitutions even with a valid signature pair."""

import tempfile
import unittest
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization as ser
from executor_release import KEYS, describe, sign, verify


class ExecutorRelease(unittest.TestCase):
    def test_release(self):
        with tempfile.TemporaryDirectory() as tmp:
            keys = Path(tmp)
            public = keys / "public"
            public.mkdir()
            for label, (cls, _) in KEYS.items():
                key = cls.generate()
                file = keys / (label + ".key")
                file.write_bytes(
                    key.private_bytes(
                        ser.Encoding.DER, ser.PrivateFormat.PKCS8, ser.NoEncryption()
                    )
                )
                file.chmod(0o600)
                (public / (label + ".pub")).write_bytes(
                    key.public_key().public_bytes(
                        ser.Encoding.DER, ser.PublicFormat.SubjectPublicKeyInfo
                    )
                )
            stage = keys / "stage"
            stage.mkdir()
            binary = stage / "cells-mcp"
            binary.write_bytes(b"test binary")
            args = (
                stage,
                "ghcr.io/ncecere/bitop-cells-executor@sha256:" + "1" * 64,
                "2" * 40,
                "3" * 40,
            )
            expected = describe(*args)
            release = sign(keys, expected)
            verify(public, release, expected)
            for label in KEYS:
                bad = dict(release["signatures"], **{label: "AAAA"})
                with self.assertRaises(InvalidSignature):
                    verify(public, dict(release, signatures=bad), expected)
            with self.assertRaises(ValueError):
                verify(public, release, dict(expected, image=args[1][:-1] + "0"))
            mac = (stage, None, args[2], args[3])
            with self.assertRaises(ValueError):
                describe(*mac)
            binary.write_bytes(bytes.fromhex("cffaedfe0c000001") + b"desktop")
            client = describe(*mac)
            self.assertNotIn("image", client)
            signed = sign(keys, client)
            verify(public, signed, client)
            with self.assertRaises(ValueError):
                verify(public, signed, expected)
            binary.write_text("modified")
            with self.assertRaises(ValueError):
                verify(public, release, describe(*args))
            (stage / "other").symlink_to(binary)
            with self.assertRaises(ValueError):
                describe(*args)


if __name__ == "__main__":
    unittest.main()
