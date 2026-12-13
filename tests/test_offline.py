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
