"""Offline proof and launch recovery checks against the installed SDK."""
from copy import deepcopy
from hashlib import sha256
from types import SimpleNamespace
from typing import Optional
import unittest
from unittest.mock import patch

from bitop_cells import _models as m
from bitop_cells.application._deploy import Deployment
from bitop_cells.application._recipe import digest
from bitop_cells.application._state import Blocked, State, UP
from bitop_cells.application._wire import Grants, PROFILE, ROLES, RULES, SECONDS

RECIPE = SimpleNamespace(id="proof-test")
RUNNER = "tester"
NOW = 1_700_000_000
IDS = {role: f"c-{i:032x}" for i, role in enumerate(ROLES, 1)}
SEED, CHANGED = "a" * 32, "b" * 32


class MemoryJournal:
    data: Optional[dict] = None
    interrupt_after: Optional[str] = None

    def load(self) -> Optional[dict]:
        return deepcopy(self.data)

    def save(self, data: dict) -> None:
        self.data = deepcopy(data)
        if self.interrupt_after and data["steps"].get(self.interrupt_after, {}).get("receipt"):
            self.interrupt_after = None
            raise InterruptedError


class StubClient:
    _runner = RUNNER

    def __init__(self) -> None:
        self.inventory: dict[Optional[str], m.Assignment] = {}
        self.lookups: list[Optional[str]] = []
        self.groups: dict = {}
        self.links = Grants(NOW)
        self.db = self.web = SEED
        self.revoke_on_web = False
        self.reads: list[tuple[str, str]] = []

    def assignment(self, key: str, cell_id: str) -> m.Assignment:
        public = sha256(f"cells/compute/v1/{self._runner}/launch/{key}".encode()).hexdigest()[:12]
        return m.Assignment(cell_id, "sandbox-" + public)

    def list_cells(self, request_id: Optional[str] = None) -> tuple[m.Assignment, ...]:
        self.lookups.append(request_id)
        if request_id is None:
            return tuple(self.inventory.values())
        return (self.inventory[request_id],) if request_id in self.inventory else ()

    def status(self, cell_id: str) -> m.Cell:
        ttl = PROFILE["ttl"]
        return m.Cell(cell_id, 1, "running", "ubuntu:24.04", "project",
                      NOW + ttl, ttl, m.PROFILES["nano"])

    def projects(self) -> dict:
        return deepcopy(self.groups)

    def grants(self) -> Grants:
        return deepcopy(self.links)

    def exec(self, cell: m.Cell, command: str, *, command_id: str) -> m.Output:
        self.reads.append((cell.id, command_id))
        if cell.id == IDS["web"] and self.revoke_on_web:
            self.links.clear()
        output = {IDS["db"]: self.db, IDS["web"]: "Cells sample " + self.web}
        return m.Output(0, output[cell.id] + "\n", False)

    def launch(self, key: str) -> m.Cell:
        raise AssertionError("Unexpected launch")

    def delete(self, cell: m.Cell) -> m.Deletion:
        raise AssertionError("Unexpected deletion")


class AppProofTest(unittest.TestCase):
    def setUp(self):
        for module in ("_state", "_deploy"):
            clock = patch(f"bitop_cells.application.{module}.time", SimpleNamespace(time=lambda: NOW))
            clock.start()
            self.addCleanup(clock.stop)
        self.journal = MemoryJournal()
        self.client = StubClient()
        self.state = State(self.journal, RECIPE, RUNNER, create=True)

    def restart(self):
        state = State(self.journal, RECIPE, RUNNER, create=False)
        return Deployment(state, RECIPE, self.client)

    def connected(self):
        state, client = self.state, self.client
        for action in UP:
            key = state.begin(action)
            if action.startswith("launch/"):
                cell = client.status(IDS[action.split("/")[1]])
                client.inventory[key] = client.assignment(key, cell.id)
                state.finish(action, dict(id=cell.id, expires_at=cell.expires_at))
            elif action == "seed/db":
                state.finish(action, digest(SEED))
            elif action == "group":
                client.groups[state.name] = (1, state.members)
                state.finish(action, 1)
            elif action == "connect":
                expiry = NOW + SECONDS
                client.links[state.name] = dict(name=state.name, revision=1, rules=RULES,
                                                state="confirmed", expires_at=expiry)
                state.finish(action, expiry)
            else:
                state.finish(action)
        return self.restart()

    def assert_evidence(self, db, web, verified, number=1):
        app = self.restart()
        self.assertEqual(app.s.get("seed/db"), digest(SEED))
        self.assertEqual(app.s.get(f"verify/{number}/db"), digest(db))
        self.assertEqual(app.s.get(f"verify/{number}/web"), digest(web))
        status = app.inspect()
        self.assertEqual(status["verified_checks"], verified)
        self.assertEqual(status["unconfirmed"], [])
        self.assertEqual(self.client.reads, [
            (IDS[role], app.s.steps[f"verify/{i}/{role}"]["key"])
            for i in range(1, number + 1) for role in ("db", "web")
        ])

    def assert_success(self, result, sample, number=1):
        self.assertIs(result["verified"], True)
        self.assertEqual(result["verified_checks"], number)
        self.assertEqual(result["sample_sha256"], digest(sample))
        self.assert_evidence(sample, sample, verified=number, number=number)

    def test_initial_proof(self):
        self.assert_success(self.connected().up(), SEED)

    def test_a_failed_read_needs_explicit_fresh_verification(self):
        initial = self.connected()
        self.client.web = "unavailable"
        with self.assertRaises(Blocked):
            initial.up()
        self.client.web = SEED
        with self.assertRaises(Blocked):
            self.restart().up()
        self.assertEqual(len(self.client.reads), 2)
        result = self.restart().verify()
        self.assertEqual((result["verified_checks"], result["attempts"]), (1, 2))
        self.assertEqual(self.restart().up()["verified_checks"], 1)
        self.assertEqual(len(self.client.reads), 4)

    def test_later_mismatch_does_not_reuse_a_previous_success(self):
        self.connected().up()
        self.client.web = CHANGED
        with self.assertRaises(Blocked):
            self.restart().verify()
        with self.assertRaises(Blocked):
            self.restart().up()
        self.assertEqual(len(self.client.reads), 4)
        self.client.db = CHANGED
        result = self.restart().verify()
        self.assertEqual((result["verified_checks"], result["attempts"]), (2, 3))

    def test_an_ambiguous_read_is_never_replayed(self):
        app = self.connected()
        with patch.object(self.client, "exec", side_effect=TimeoutError) as run:
            with self.assertRaises(TimeoutError):
                app.up()
            with self.assertRaises(Blocked):
                self.restart().verify()
            self.assertEqual(self.restart().inspect()["unconfirmed"], ["verify/1/db"])
            run.assert_called_once()

    def test_initial_seed_mismatch_stays_failed_on_restarted_up(self):
        app = self.connected()
        self.client.db = self.client.web = CHANGED
        with self.assertRaises(Blocked):
            app.up()
        self.assert_evidence(CHANGED, CHANGED, 0)
        self.client.db = self.client.web = SEED  # A fresh proof would now pass.
        with self.assertRaises(Blocked):
            self.restart().up()
        self.assert_evidence(CHANGED, CHANGED, 0)

    def test_browser_disagrees_with_database(self):
        app = self.connected()
        self.client.web = CHANGED
        with self.assertRaises(Blocked):
            app.up()
        self.assert_evidence(SEED, CHANGED, 0)

    def test_resume_after_database_receipt_reads_only_web(self):
        app = self.connected()
        self.journal.interrupt_after = "verify/1/db"
        with self.assertRaises(InterruptedError):
            app.up()
        resumed = self.restart()
        self.assertEqual(resumed.s.get("verify/1/db"), digest(SEED))
        self.assertNotIn("verify/1/web", resumed.s.steps)
        self.assertEqual(self.client.reads, [(IDS["db"], resumed.s.steps["verify/1/db"]["key"])])
        self.assertEqual(resumed.inspect()["verified_checks"], 0)
        self.client.db = CHANGED
        self.assert_success(resumed.up(), SEED)

    def test_grant_lost_before_commit(self):
        app = self.connected()
        self.client.revoke_on_web = True
        with self.assertRaises(Blocked):
            app.up()
        self.assertIsNone(self.restart().inspect()["connection"])
        self.assert_evidence(SEED, SEED, 0)

    def test_explicit_verification_after_row_change(self):
        self.connected().up()
        self.client.db = self.client.web = CHANGED
        self.assertEqual(self.restart().up()["verified_checks"], 1)
        self.assert_success(self.restart().verify(), CHANGED, 2)
        self.assertEqual(self.restart().s.get("verify/1/db"), digest(SEED))

    def test_eight_empty_projects_block_before_launch(self):
        self.client.groups = {f"p{i}": (1, {}) for i in range(8)}
        with self.assertRaises(Blocked):
            self.restart().up()
        self.assertEqual(self.restart().s.steps, {})

    def test_pending_launch_ignores_unrelated_public_name_collision(self):
        key = self.state.begin("launch/db")
        # Only unfiltered inventory contains this other launch with the same public prefix.
        self.client.inventory[None] = self.client.assignment(key, "c-" + "f" * 32)
        status = self.restart().inspect()
        self.assertIn(key, self.client.lookups)
        self.assertEqual(status["cells"], {})
        self.assertEqual(status["unconfirmed"], ["launch/db"])
        with self.assertRaises(Blocked):
            self.restart().up()
        with self.assertRaises(Blocked):
            self.restart().down()
        saved = self.restart().s
        self.assertEqual(saved.members, {})
        self.assertEqual(saved.missing(), ["launch/db"])
        self.assertEqual(saved.steps["launch/db"]["key"], key)


if __name__ == "__main__":
    unittest.main()
