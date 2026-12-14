"""Disposable keys and miniature Git repo only. No live keys, network or builds."""

import base64
import hashlib
import json
from pathlib import Path
import stat
import subprocess as sp
import sys
import tempfile
import unittest
from unittest.mock import patch
import zipfile

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization as ser
from executor_release import KEYS, canonical, payload, sign
from sync_release import (
    MAIN_SOURCE,
    SOURCES,
    ZIP_MODE,
    ZIP_TIME,
    build,
    create_release,
    describe,
    verify_release,
)

SCRIPT = Path(__file__).resolve().parent / "sync_release.py"


class SyncRelease(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.keys_dir = self.root / "keys"
        self.public = self.keys_dir / "public"
        self.public.mkdir(parents=True)
        self.keys = {}
        for label, (cls, _) in KEYS.items():
            key = self.keys[label] = cls.generate()
            path = self.keys_dir / (label + ".key")
            path.write_bytes(
                key.private_bytes(
                    ser.Encoding.DER, ser.PrivateFormat.PKCS8, ser.NoEncryption()
                )
            )
            path.chmod(0o600)
            (self.public / (label + ".pub")).write_bytes(
                key.public_key().public_bytes(
                    ser.Encoding.DER, ser.PublicFormat.SubjectPublicKeyInfo
                )
            )

        self.repo = self.root / "repo"
        self.repo.mkdir()
        self.git = [
            "git",
            "-C",
            str(self.repo),
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.invalid",
            "-c",
            "core.hooksPath=/dev/null",
        ]
        sp.check_call([*self.git, "init", "-q"])
        tools = self.repo / "tools"
        tools.mkdir()
        self.source_bytes = {
            "tools/cell_sync.py": (
                "import json, sys\n"
                "from tools.cell_tree import summarize\n"
                "from tools.sync_client import client_tag\n"
                "from tools.sync_selection import selected_names\n"
                "\n"
                "def main():\n"
                "    if '--fail' in sys.argv[1:]:\n"
                "        return 7\n"
                "    print(json.dumps({\n"
                "        'tree': summarize(),\n"
                "        'client': client_tag(),\n"
                "        'selected': selected_names(),\n"
                "        'args': sys.argv[1:],\n"
                "    }, sort_keys=True))\n"
                "    return 0\n"
            ).encode("ascii"),
            "tools/cell_tree.py": b"def summarize():\n    return 'dummy-tree'\n",
            "tools/sync_selection.py": (
                b"def selected_names():\n    return ['a.txt', 'b.txt']\n"
            ),
            "tools/sync_client.py": b"def client_tag():\n    return 'dummy-client'\n",
        }
        for rel, content in self.source_bytes.items():
            path = self.repo / rel
            path.write_bytes(content)
        # Executable mode on a committed source must still normalize to 0644 in zip.
        (self.repo / "tools/cell_sync.py").chmod(0o755)
        # Decoy files that must NOT be copied into the zipapp.
        (tools / "__init__.py").write_text("raise RuntimeError('decoy init')\n")
        (self.repo / "__main__.py").write_text("raise RuntimeError('decoy main')\n")
        (tools / "extra.py").write_text("SECRET = 'must-not-package'\n")
        (self.repo / "README.md").write_text("decoy readme\n")
        sp.check_call([*self.git, "add", "."])
        sp.check_call([*self.git, "commit", "--no-gpg-sign", "-qm", "initial"])
        self.commit = self._rev_parse("HEAD")

    def _rev_parse(self, spec):
        return sp.check_output([*self.git, "rev-parse", spec], text=True).strip()

    def _run_cli(self, *args):
        return sp.run(
            [sys.executable, "-B", str(SCRIPT), *args],
            capture_output=True,
            text=True,
        )

    def test_cli_sign_verify_determinism_and_isolated_execution(self):
        # Uncommitted edits and untracked files must never leak into the zipapp.
        (self.repo / "tools/cell_sync.py").write_text("raise RuntimeError('dirty')\n")
        (self.repo / "tools/untracked.py").write_text("x = 1\n")

        binary1 = self.root / "cells-sync.pyz"
        release1 = self.root / "cells-sync.json"
        res = self._run_cli(
            "--repo",
            str(self.repo),
            "--mcp",
            self.commit,
            "--binary",
            str(binary1),
            "--release",
            str(release1),
            "--sign-with",
            str(self.keys_dir),
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        archive_bytes = binary1.read_bytes()
        expected_sha = hashlib.sha256(archive_bytes).hexdigest()
        self.assertEqual(res.stdout.strip(), expected_sha)
        self.assertEqual(stat.S_IMODE(binary1.lstat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(release1.lstat().st_mode), 0o600)

        release_doc = json.loads(release1.read_bytes())
        self.assertEqual(
            release_doc["manifest"],
            {
                "kind": "compute-sync",
                "platform": "python3",
                "commits": {"mcp": self.commit},
                "sha256": {"cells-sync.pyz": expected_sha},
            },
        )
        self.assertEqual(set(release_doc["signatures"]), set(KEYS))
        self.assertTrue(
            payload(release_doc["manifest"]).startswith(b"bitop-cells/compute-sync/v1\0")
        )

        # Inspect zipapp entries, compression, timestamps, modes and contents.
        with zipfile.ZipFile(binary1, "r") as zf:
            expected_names = ["__main__.py", "tools/__init__.py", *SOURCES]
            self.assertEqual(zf.namelist(), expected_names)
            for info in zf.infolist():
                self.assertEqual(info.compress_type, zipfile.ZIP_STORED)
                self.assertEqual(info.date_time, ZIP_TIME)
                self.assertEqual(info.create_system, 3)
                self.assertEqual(info.external_attr, ZIP_MODE)
                self.assertEqual(info.extra, b"")
                self.assertEqual(info.comment, b"")
            self.assertEqual(zf.read("__main__.py"), MAIN_SOURCE)
            self.assertEqual(zf.read("tools/__init__.py"), b"")
            for rel, expected_content in self.source_bytes.items():
                self.assertEqual(zf.read(rel), expected_content)

        # Verify CLI succeeds and prints the same SHA-256.
        verify_res = self._run_cli(
            "--repo",
            str(self.repo),
            "--mcp",
            self.commit,
            "--binary",
            str(binary1),
            "--release",
            str(release1),
            "--verify-with",
            str(self.public),
        )
        self.assertEqual(verify_res.returncode, 0, verify_res.stderr)
        self.assertEqual(verify_res.stdout.strip(), expected_sha)

        # Determinism: building again after a newer commit produces identical bytes.
        (self.repo / "tools/cell_tree.py").write_bytes(
            b"def summarize():\n    return 'v2'\n"
        )
        sp.check_call([*self.git, "add", "tools/cell_tree.py"])
        sp.check_call([*self.git, "commit", "--no-gpg-sign", "-qm", "v2"])
        binary2 = self.root / "cells-sync-2.pyz"
        release2 = self.root / "cells-sync-2.json"
        res2 = self._run_cli(
            "--repo",
            str(self.repo),
            "--mcp",
            self.commit,
            "--binary",
            str(binary2),
            "--release",
            str(release2),
            "--sign-with",
            str(self.keys_dir),
        )
        self.assertEqual(res2.returncode, 0, res2.stderr)
        self.assertEqual(binary2.read_bytes(), archive_bytes)

        # Execute the dummy zipapp in isolated Python (-I -B) from self.repo,
        # where conflicting dirty tools/ files exist on disk.
        run_ok = sp.run(
            [sys.executable, "-I", "-B", str(binary1), "--hello", "world"],
            capture_output=True,
            text=True,
            cwd=str(self.repo),
            check=True,
        )
        self.assertEqual(
            json.loads(run_ok.stdout),
            {
                "args": ["--hello", "world"],
                "client": "dummy-client",
                "selected": ["a.txt", "b.txt"],
                "tree": "dummy-tree",
            },
        )
        run_fail = sp.run(
            [sys.executable, "-I", "-B", str(binary1), "--fail"],
            capture_output=True,
            text=True,
            cwd=str(self.repo),
        )
        self.assertEqual(run_fail.returncode, 7)

    def test_failed_writes_preserve_no_partial_release(self):
        binary = self.root / "temp.pyz"
        release = self.root / "temp.json"
        for effects in ([OSError()], [None, OSError()]):
            with patch("sync_release.os.fsync", side_effect=effects), self.assertRaises(OSError):
                create_release(self.repo, self.commit, binary, release, self.keys_dir)
            self.assertFalse(binary.exists())
            self.assertFalse(release.exists())

    def test_create_only_outputs(self):
        existing_bin = self.root / "existing.pyz"
        existing_bin.write_bytes(b"keep-bin")
        new_rel = self.root / "new.json"
        with self.assertRaises(FileExistsError):
            create_release(
                self.repo, self.commit, existing_bin, new_rel, self.keys_dir
            )
        self.assertEqual(existing_bin.read_bytes(), b"keep-bin")
        self.assertFalse(new_rel.exists())

        new_bin = self.root / "new.pyz"
        existing_rel = self.root / "existing.json"
        existing_rel.write_bytes(b"keep-rel")
        with self.assertRaises(FileExistsError):
            create_release(
                self.repo, self.commit, new_bin, existing_rel, self.keys_dir
            )
        self.assertFalse(new_bin.exists())
        self.assertEqual(existing_rel.read_bytes(), b"keep-rel")

        same = self.root / "same"
        with self.assertRaises(FileExistsError):
            create_release(self.repo, self.commit, same, same, self.keys_dir)
        self.assertFalse(same.exists())

        dangling = self.root / "dangling.pyz"
        dangling.symlink_to(self.root / "does-not-exist")
        with self.assertRaises(FileExistsError):
            create_release(
                self.repo, self.commit, dangling, self.root / "r.json", self.keys_dir
            )
        self.assertTrue(dangling.is_symlink())

        # Key validation failure must happen before creating either output file.
        key_path = self.keys_dir / "ed25519.key"
        key_path.chmod(0o644)
        try:
            unwritten_bin = self.root / "unwritten.pyz"
            unwritten_rel = self.root / "unwritten.json"
            with self.assertRaisesRegex(ValueError, "0600"):
                create_release(
                    self.repo, self.commit, unwritten_bin, unwritten_rel, self.keys_dir
                )
            self.assertFalse(unwritten_bin.exists())
            self.assertFalse(unwritten_rel.exists())
        finally:
            key_path.chmod(0o600)

    def test_tamper_domain_separation_and_substitution(self):
        binary = self.root / "cells-sync.pyz"
        release_path = self.root / "cells-sync.json"
        create_release(self.repo, self.commit, binary, release_path, self.keys_dir)
        orig_binary = binary.read_bytes()
        orig_release = json.loads(release_path.read_bytes())

        # Wrong domain separators must fail cryptographic verification.
        for wrong_prefix in (
            b"bitop-cells/executor/v1\0",
            b"bitop-cells/offline-planner/v1\0",
            b"bitop-cells/desktop/v1\0",
        ):
            wrong_payload = wrong_prefix + canonical(orig_release["manifest"])
            for label, key in self.keys.items():
                swapped = dict(orig_release["signatures"])
                swapped[label] = base64.b64encode(key.sign(wrong_payload)).decode(
                    "ascii"
                )
                bad_rel = self.root / "bad-domain.json"
                bad_rel.write_bytes(
                    canonical(dict(orig_release, signatures=swapped)) + b"\n"
                )
                with self.assertRaises(InvalidSignature):
                    verify_release(
                        self.repo, self.commit, binary, bad_rel, self.public
                    )

        # Corrupted signatures fail verification.
        for label in KEYS:
            bad = dict(orig_release["signatures"], **{label: "AAAA"})
            bad_rel = self.root / "bad-sig.json"
            bad_rel.write_bytes(canonical(dict(orig_release, signatures=bad)) + b"\n")
            with self.assertRaises(InvalidSignature):
                verify_release(self.repo, self.commit, binary, bad_rel, self.public)

        # Tampered binary (flipped byte or trailing byte) fails CLI and API verification.
        tampered = self.root / "tampered.pyz"
        flipped = bytearray(orig_binary)
        flipped[-1] ^= 0xFF
        tampered.write_bytes(bytes(flipped))
        with self.assertRaises(ValueError):
            verify_release(
                self.repo, self.commit, tampered, release_path, self.public
            )
        cli_fail = self._run_cli(
            "--repo",
            str(self.repo),
            "--mcp",
            self.commit,
            "--binary",
            str(tampered),
            "--release",
            str(release_path),
            "--verify-with",
            str(self.public),
        )
        self.assertNotEqual(cli_fail.returncode, 0)

        tampered.write_bytes(orig_binary + b"\x00")
        with self.assertRaises(ValueError):
            verify_release(
                self.repo, self.commit, tampered, release_path, self.public
            )

        # Second commit: cross-revision substitution and forged-manifest attacks fail.
        (self.repo / "tools/sync_client.py").write_bytes(
            b"def client_tag():\n    return 'second-commit'\n"
        )
        sp.check_call([*self.git, "add", "tools/sync_client.py"])
        sp.check_call([*self.git, "commit", "--no-gpg-sign", "-qm", "second"])
        commit2 = self._rev_parse("HEAD")

        bin2 = self.root / "cells-sync-2.pyz"
        rel2 = self.root / "cells-sync-2.json"
        create_release(self.repo, commit2, bin2, rel2, self.keys_dir)
        # Valid release for commit2 rejected when expecting commit1.
        with self.assertRaises(ValueError):
            verify_release(self.repo, self.commit, bin2, rel2, self.public)
        # Commit1 binary paired with commit2 release rejected.
        with self.assertRaises(ValueError):
            verify_release(self.repo, self.commit, binary, rel2, self.public)
        # Even if a compromised signer signs commit2 bytes under commit1's SHA,
        # verification against commit1 rebuilds commit1 bytes and rejects it.
        forged_manifest = describe(bin2.read_bytes(), self.commit)
        forged_release = sign(self.keys_dir, forged_manifest)
        forged_rel_path = self.root / "forged.json"
        forged_rel_path.write_bytes(canonical(forged_release) + b"\n")
        with self.assertRaises(ValueError):
            verify_release(
                self.repo, self.commit, bin2, forged_rel_path, self.public
            )

        # Non-canonical zipapp (different timestamp or compression) with the
        # exact same files and valid signatures is rejected against commit1.
        non_canon = self.root / "non-canon.pyz"
        with zipfile.ZipFile(non_canon, "w", compression=zipfile.ZIP_STORED) as zf:
            for name, data in [
                ("__main__.py", MAIN_SOURCE),
                ("tools/__init__.py", b""),
                *[(n, self.source_bytes[n]) for n in SOURCES],
            ]:
                info = zipfile.ZipInfo(name, date_time=(2026, 1, 1, 0, 0, 0))
                info.compress_type = zipfile.ZIP_STORED
                info.create_system = 3
                info.external_attr = ZIP_MODE
                zf.writestr(info, data, compress_type=zipfile.ZIP_STORED)
        non_canon_rel = self.root / "non-canon.json"
        non_canon_rel.write_bytes(
            canonical(sign(self.keys_dir, describe(non_canon.read_bytes(), self.commit)))
            + b"\n"
        )
        with self.assertRaises(ValueError):
            verify_release(
                self.repo, self.commit, non_canon, non_canon_rel, self.public
            )

        # Symlinks and malformed release JSON are rejected on verify.
        bin_link = self.root / "bin-link.pyz"
        bin_link.symlink_to(binary)
        with self.assertRaises(OSError):
            verify_release(
                self.repo, self.commit, bin_link, release_path, self.public
            )
        rel_link = self.root / "rel-link.json"
        rel_link.symlink_to(release_path)
        with self.assertRaises(OSError):
            verify_release(self.repo, self.commit, binary, rel_link, self.public)
        bad_json = self.root / "not-dict.json"
        bad_json.write_text("[]\n")
        with self.assertRaises(ValueError):
            verify_release(self.repo, self.commit, binary, bad_json, self.public)

    def test_strict_sha_and_git_tree_validation(self):
        tree_sha = self._rev_parse(f"{self.commit}^{{tree}}")
        blob_sha = self._rev_parse(f"{self.commit}:tools/cell_sync.py")
        for bad_sha in (
            "HEAD",
            "main",
            self.commit[:12],
            self.commit.upper(),
            "--all",
            f"{self.commit}\n",
        ):
            with self.assertRaises(ValueError):
                build(self.repo, bad_sha)
        for non_commit in (tree_sha, blob_sha, "0" * 40):
            with self.assertRaises(ValueError):
                build(self.repo, non_commit)

        # Commit missing one allowlisted source is rejected.
        sp.check_call([*self.git, "rm", "-q", "tools/sync_client.py"])
        sp.check_call([*self.git, "commit", "--no-gpg-sign", "-qm", "missing"])
        missing_commit = self._rev_parse("HEAD")
        with self.assertRaisesRegex(ValueError, "missing required sync sources"):
            build(self.repo, missing_commit)

        # Commit where an allowlisted source is a Git symlink is rejected.
        (self.repo / "tools/sync_client.py").symlink_to("cell_tree.py")
        sp.check_call([*self.git, "add", "tools/sync_client.py"])
        sp.check_call([*self.git, "commit", "--no-gpg-sign", "-qm", "symlink"])
        symlink_commit = self._rev_parse("HEAD")
        with self.assertRaisesRegex(ValueError, "not a regular file"):
            build(self.repo, symlink_commit)

        # Commit where an allowlisted path is a directory is rejected.
        (self.repo / "tools/sync_client.py").unlink()
        (self.repo / "tools/sync_client.py").mkdir()
        (self.repo / "tools/sync_client.py/nested.py").write_text("x = 1\n")
        sp.check_call([*self.git, "add", "-A"])
        sp.check_call([*self.git, "commit", "--no-gpg-sign", "-qm", "dir"])
        dir_commit = self._rev_parse("HEAD")
        with self.assertRaisesRegex(ValueError, "unexpected source path"):
            build(self.repo, dir_commit)


if __name__ == "__main__":
    unittest.main()
