"""The installed sample pins all workloads before contacting a launcher."""
from hashlib import sha256
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from bitop_cells.application import __main__ as cli
from bitop_cells.application._recipe import Recipe, CHECKS, PROBE, SERVE, QUERY, SEED


class RecipeTest(unittest.TestCase):
    def test_plan_is_local_and_reproducible(self):
        with patch.dict(os.environ, {}, clear=True), patch.object(cli, "Launcher") as launcher:
            plan = cli.run("plan", None)
            self.assertEqual(plan["plan"], Recipe().id)
            self.assertEqual(plan["launch"]["network"], "project")
            self.assertEqual(plan["roles"], ["db", "api", "web"])
            self.assertEqual(set(plan["binary"]), {"api.tgz", "db.tgz"})
            self.assertEqual(set(plan["sha256"]), {"database.sh", "seed.sh", "service.pl"})
            launcher.assert_not_called()

    def test_workload_command_limits(self):
        recipe = Recipe()
        commands = (*CHECKS.values(), SEED, QUERY, recipe.unpack("db"), recipe.unpack("api"))
        for cmd in (*commands, *(x.format(project="demo-0123456789ab")
                                 for x in (PROBE, *SERVE.values()))):
            self.assertLessEqual(len(cmd.encode()), 1024)
        for role in ("api", "db"):
            expected = recipe.plan["binary"][role + ".tgz"]
            self.assertIn(expected["sha256"], recipe.unpack(role))

    def test_up_rejects_missing_payload_before_launcher_or_journal(self):
        with TemporaryDirectory() as folder, patch.dict(os.environ, CELLS_APP_BUNDLE=folder), \
                patch.object(cli, "Launcher") as launcher:
            with self.assertRaises(ValueError):
                cli.run("up", Path(folder))
            launcher.assert_not_called()
            self.assertFalse(list(Path(folder).iterdir()))

    def test_both_payloads_checked_before_use(self):
        with TemporaryDirectory() as folder:
            path = Path(folder)
            recipe = Recipe()
            payloads = {"api.tgz": b"client", "db.tgz": b"server"}
            for name, data in payloads.items():
                (path / name).write_bytes(data)
                recipe.plan["binary"][name] = {"bytes": len(data), "sha256": sha256(data).hexdigest()}
            for bad in (b"Server", b"serve", b"server-extra"):
                (path / "db.tgz").write_bytes(bad)
                with self.assertRaises(ValueError):
                    recipe.prepare(path)
                self.assertFalse(recipe.payloads)
            (path / "db.tgz").write_bytes(b"server")
            (path / "db.tgz").rename(path / "other")
            (path / "db.tgz").symlink_to(path / "other")
            with self.assertRaises(ValueError):
                recipe.prepare(path)
            (path / "db.tgz").unlink()
            (path / "other").rename(path / "db.tgz")
            recipe.prepare(path)
            self.assertEqual(recipe.payloads, payloads)
