"""Exercise the exact offline project script in a fresh disposable directory."""

from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


class OfflineProject(unittest.TestCase):
    def test_verified_result_is_write_once(self):
        with tempfile.TemporaryDirectory() as parent:
            root = Path(parent)
            project = root / "project"
            project.mkdir()
            script = Path(__file__).resolve().parents[1] / "verify-offline.sh"
            shutil.copyfile(script, project / script.name)
            command = ["sh", "-e", "./" + script.name]
            subprocess.run(command, cwd=project, check=True, timeout=10)
            artifact = root / "checks.txt"
            self.assertEqual(artifact.read_text(), "SHA-256 and gzip round-trip passed.\n")
            artifact.write_text("retained")
            result = subprocess.run(command, cwd=project, timeout=10)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(artifact.read_text(), "retained")

    def test_observation_refuses_second_start_in_same_directory(self):
        root = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp) / "project"
            work.mkdir()
            result = Path(tmp) / "checks.txt"
            with (work / "sleep").open("w") as mock:
                mock.write('#!/bin/sh\ntest "$1" = 12\n')
            (work / "sleep").chmod(0o700)
            command = ["/bin/sh", "-e", root / "observe-offline.sh"]
            options = dict(cwd=work, env={"PATH": f"{work}:/bin:/usr/bin"}, capture_output=True, text=True, timeout=5)
            first = subprocess.run(command, **options)
            self.assertEqual(first.returncode, 0, first.stderr)
            self.assertEqual(first.stdout, "Observation started\nObservation complete\n")
            self.assertFalse(result.exists())
            repeated = subprocess.run(command, **options)
            self.assertNotEqual(repeated.returncode, 0)
            self.assertEqual(repeated.stdout, "")
