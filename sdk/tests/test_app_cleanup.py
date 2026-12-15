"""Offline cleanup and recovery checks for the three-Cell application."""
from copy import deepcopy
from dataclasses import replace
from types import SimpleNamespace
from typing import Optional
import unittest
from unittest.mock import patch

from bitop_cells import _models as m
from bitop_cells._client import OutcomeUnknown
from bitop_cells.application._deploy import Deployment
from bitop_cells.application._state import Blocked, State, UP
from bitop_cells.application._wire import Grants, ROLES, RULES, SECONDS

NOW = 1_700_000_000
EXPIRY = NOW + SECONDS
REVISION = 7
RECIPE = SimpleNamespace(id="a" * 64)
CELLS = {role: m.Cell(id=f"c-{i:032x}", generation=1, state="running", image="ubuntu:24.04",
                      network="project", expires_at=NOW + 300, max_run_seconds=300,
                      resources=m.PROFILES["nano"])
         for i, role in enumerate(ROLES, 1)}
CLEANUP = ["disconnect", "retire", "delete/web", "delete/api", "delete/db"]


class MemoryJournal:
    data: Optional[dict] = None

    def load(self) -> Optional[dict]:
        return deepcopy(self.data)

    def save(self, data: dict) -> None:
        self.data = deepcopy(data)


class FakeClient:
    def __init__(self, state: State):
        self.journal = state.journal
        self.cells = CELLS.copy()
        self.roles = {cid: role for role, cid in state.members.items()}
        self.keys = {role: state.steps[f"launch/{role}"]["key"] for role in ROLES}
        self.assignments = {self.keys[r]: m.Assignment(c.id, "sandbox-" + c.id[-12:])
                            for r, c in self.cells.items()}
        self.groups = {state.name: (REVISION, state.members)}
        self.grant = dict(name=state.name, revision=REVISION, rules=deepcopy(RULES),
                          state="confirmed", expires_at=state.get("connect") or EXPIRY)
        self.connections = Grants(NOW)
        self.connections[state.name] = self.grant
        self.calls: list[str] = []
        self.retain: Optional[str] = None
        self.lose_reply: Optional[str] = None

    def list_cells(self, request_id: Optional[str] = None) -> tuple[m.Assignment, ...]:
        return tuple(row for key, row in self.assignments.items() if request_id in (None, key))

    def status(self, cell_id: str) -> m.Cell:
        return self.cells[self.roles[cell_id]]

    def projects(self) -> dict:
        return deepcopy(self.groups)

    def grants(self) -> Grants:
        return deepcopy(self.connections)

    def _record(self, action: str, key: Optional[str] = None) -> None:
        self.calls.append(action)
        saved = self.journal.load()
        if not saved or not saved["closing"] or action not in saved["steps"]:
            raise AssertionError(f"Missing durable intent for {action}")
        step = saved["steps"][action]
        if step["receipt"] is not None or (key is not None and key != step["key"]):
            raise AssertionError(f"Unexpected request for {action}")
        if self.lose_reply == action:
            raise OutcomeUnknown(action, "timeout", key)

    def link(self, key: str, name: str, revision: int, *, close: bool) -> int:
        if not close or self.connections[name]["revision"] != revision:
            raise AssertionError("Unexpected connection change")
        del self.connections[name]
        self._record("disconnect", key)
        return 0

    def group(self, key: str, name: str, members: dict, revision: int = 0) -> None:
        if members or name in self.connections or self.groups[name][0] != revision:
            raise AssertionError("Unsafe project retirement")
        del self.groups[name]
        self._record("retire", key)

    def delete(self, cell: m.Cell) -> m.Deletion:
        role = self.roles[cell.id]
        if self.groups or self.connections or self.cells[role] != cell:
            raise AssertionError("Unsafe Cell deletion")
        if role != self.retain:
            del self.assignments[self.keys[role]]
        self._record(f"delete/{role}")
        return m.Deletion(cell.id, True, True)


class AppCleanupTest(unittest.TestCase):
    def setUp(self):
        clock = SimpleNamespace(time=lambda: self.now)
        for module in ("_state", "_deploy"):
            timer = patch(f"bitop_cells.application.{module}.time", clock)
            timer.start()
            self.addCleanup(timer.stop)

    def deployment(self, expiry: Optional[int] = EXPIRY) -> Deployment:
        self.now = NOW
        self.journal = MemoryJournal()
        state = State(self.journal, RECIPE, "runner", create=True)
        receipts: dict = {f"launch/{r}": dict(id=c.id, expires_at=c.expires_at) for r, c in CELLS.items()}
        receipts.update({"seed/db": "b" * 64, "group": REVISION, "connect": expiry})
        for action in UP:
            state.begin(action)
            receipt = receipts.get(action, True)
            if receipt is not None:
                state.finish(action, receipt)
        self.client = FakeClient(state)
        return Deployment(state, RECIPE, self.client)

    def reopen(self) -> Deployment:
        return Deployment(State(self.journal, RECIPE, "runner", create=False), RECIPE, self.client)

    def test_down_with_stopped_member_and_repeated_down(self):
        app = self.deployment()
        self.client.cells["api"] = replace(CELLS["api"], state="stopped")
        self.assertEqual(app.inspect()["cells"]["api"]["state"], "stopped")
        self.assertEqual(self.client.calls, [])
        result = app.down()
        self.assertTrue(result["cleanup_verified"])
        self.assertTrue(result["retired"])
        self.assertEqual(result["withdrawal"], "acknowledged")
        self.assertIsNone(result["connection"])
        self.assertEqual(result["cells"], {})
        self.assertEqual(result["removed"], list(ROLES))
        self.assertEqual(result["unconfirmed"], [])
        self.assertEqual(self.reopen().down(), result)
        self.assertEqual(self.client.calls, CLEANUP)

    def test_pending_connect_becomes_visible_only_at_final_grant_check(self):
        app = self.deployment(expiry=None)
        replies = [Grants(NOW), Grants(NOW), self.client.grants()]
        with patch.object(self.client, "grants", side_effect=replies) as reads:
            with self.assertRaisesRegex(Blocked, "active grant"):
                app.down()
            self.assertEqual(reads.call_count, 3)
        self.assertEqual(app.s.missing(), ["connect"])
        recovered = self.reopen()
        self.assertEqual(recovered.inspect()["connection"], self.client.grant)
        self.assertEqual(recovered.s.get("connect"), EXPIRY)
        self.assertEqual(self.client.calls, [])

    def test_absence_does_not_resolve_pending_connect(self):
        app = self.deployment(expiry=None)
        self.client.connections.clear()
        with self.assertRaisesRegex(Blocked, "connection is unresolved"):
            app.down()
        self.assertEqual(self.reopen().inspect()["unconfirmed"], ["connect"])
        self.assertEqual(self.client.calls, [])

    def test_natural_expiry_allows_cleanup_without_a_withdrawal_receipt(self):
        app = self.deployment()
        self.now = self.client.connections.observed_at = EXPIRY
        self.client.connections.clear()
        result = app.down()
        self.assertTrue(result["cleanup_verified"])
        self.assertIsNone(result["withdrawal"])
        self.assertNotIn("disconnect", self.reopen().s.steps)
        self.assertEqual(self.client.calls, CLEANUP[1:])

    def test_lost_disconnect_requires_server_observation_strictly_before_expiry(self):
        # Keep the local clock on the opposite side of the boundary.
        for expiry, server, local, proof in ((EXPIRY, -1, 1, "absent_before_expiry"),
                                             (EXPIRY, 0, -1, None), (EXPIRY, 1, -1, None),
                                             (None, -1, 1, "absent_before_expiry"), (None, 0, -1, None)):
            with self.subTest(expiry=expiry, server=server):
                app = self.deployment(expiry)
                if expiry is None:
                    self.client.grant["state"] = "unconfirmed"
                self.client.lose_reply = "disconnect"
                with self.assertRaises(OutcomeUnknown):
                    app.disconnect()
                self.now = EXPIRY + local
                self.client.connections.observed_at = EXPIRY + server
                status = self.reopen().inspect()
                self.assertEqual(status["withdrawal"], proof)
                pending = ["connect"] if expiry is None else []
                self.assertEqual(status["unconfirmed"], pending if proof else pending + ["disconnect"])
                self.assertEqual(self.reopen().disconnect()["withdrawal"], proof)
                self.assertEqual(self.client.calls, ["disconnect"])

    def test_unconfirmed_grant_pins_expiry_across_reopen(self):
        app = self.deployment(expiry=None)
        self.client.grant["state"] = "unconfirmed"
        self.assertEqual(app.inspect()["unconfirmed"], ["connect"])
        self.client.grant.update(state="confirmed", expires_at=EXPIRY - 1)
        with self.assertRaisesRegex(Blocked, "grant was replaced"):
            self.reopen().down()
        saved = self.reopen().s
        self.assertEqual(saved.data["observed_expiry"], EXPIRY)
        self.assertIsNone(saved.get("connect"))
        self.assertEqual(self.client.calls, [])

    def test_slow_acknowledged_connect_uses_receipted_expiry(self):
        app = self.deployment(expiry=EXPIRY + 30)
        self.now = self.client.connections.observed_at = NOW + 30
        self.assertEqual(app.inspect()["connection"]["expires_at"], EXPIRY + 30)
        self.assertTrue(app.down()["cleanup_verified"])
        self.assertEqual(self.client.calls, CLEANUP)

    def test_changed_grant_cannot_be_withdrawn(self):
        for change in (dict(revision=REVISION + 1), dict(rules=RULES[:1]), dict(expires_at=EXPIRY - 1)):
            with self.subTest(change=change):
                app = self.deployment()
                self.client.grant.update(change)
                with self.assertRaises(Blocked):
                    app.disconnect()
                self.assertEqual(self.client.calls, [])

    def test_assignment_outweighs_deletion_receipt(self):
        app = self.deployment()
        self.client.retain = "db"
        with self.assertRaisesRegex(Blocked, "still assigned"):
            app.down()
        with self.assertRaisesRegex(Blocked, "still assigned"):
            self.reopen().inspect()
        # Even if the launch-key lookup goes empty, the full inventory still counts.
        row = self.client.assignments.pop(self.client.keys["db"])
        self.client.assignments["f" * 32] = row
        with self.assertRaisesRegex(Blocked, "Cleanup is incomplete"):
            self.reopen().down()
        self.assertEqual(self.client.calls, CLEANUP)

    def test_lost_delete_is_neither_replayed_nor_inferred_from_absence(self):
        for retained in (True, False):
            with self.subTest(retained=retained):
                app = self.deployment()
                self.client.retain = "db" if retained else None
                self.client.lose_reply = "delete/db"
                with self.assertRaises(OutcomeUnknown):
                    app.down()
                status = self.reopen().inspect()
                self.assertEqual(status["unconfirmed"], ["delete/db"])
                self.assertEqual(status["removed"], ["api", "web"])
                self.assertNotIn("cleanup_verified", status)
                self.assertEqual(set(status["cells"]), {"db"} if retained else set())
                with self.assertRaisesRegex(Blocked, "Cleanup is incomplete"):
                    self.reopen().down()
                self.assertEqual(self.reopen().s.missing(), ["delete/db"])
                self.assertEqual(self.client.calls, CLEANUP)

    def test_released_member_allows_withdrawal_but_not_retirement(self):
        app = self.deployment()
        del self.client.groups[app.s.name][1]["api"]
        del self.client.assignments[self.client.keys["api"]]
        status = app.disconnect()
        self.assertEqual(status["withdrawal"], "acknowledged")
        self.assertNotIn("api", status["cells"])
        self.assertEqual(status["removed"], [])
        with self.assertRaisesRegex(Blocked, "membership changed"):
            self.reopen().down()
        self.assertEqual(self.client.calls, ["disconnect"])

    def test_membership_substitution_or_revision_change_blocks_withdrawal(self):
        for revision, changes in ((REVISION, {"api": "c-" + "e" * 32}), (REVISION + 1, {})):
            with self.subTest(revision=revision):
                app = self.deployment()
                self.client.groups[app.s.name] = (revision, dict(app.s.members, **changes))
                with self.assertRaises(Blocked):
                    app.down()
                self.assertEqual(self.client.calls, [])

    def test_lease_or_generation_drift_blocks_deletion(self):
        for change, error in ((dict(expires_at=NOW + 299), Blocked), (dict(generation=2), ValueError)):
            with self.subTest(change=change):
                app = self.deployment()
                self.client.cells["web"] = replace(CELLS["web"], **change)
                with self.assertRaises(error):
                    app.down()
                self.assertEqual(self.client.calls, ["disconnect"])
                self.assertNotIn("retire", self.reopen().s.steps)
