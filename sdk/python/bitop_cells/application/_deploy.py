"""Deploy and remove exactly one reviewed application on one runner."""
from dataclasses import asdict
import time
from typing import Optional

from .. import _models as m
from ._recipe import CHECKS, FILES, PROBE, QUERY, SEED, SERVE, Recipe, digest
from ._state import Blocked, State, expect
from ._wire import Grants, Launcher, ROLES, RULES, SECONDS, _rules, profile


class Deployment:
    def __init__(self, state: State, recipe: Recipe, client: Launcher):
        self.s, self.recipe, self.client = state, recipe, client

    def _find(self, role: str) -> Optional[m.Cell]:
        """The launcher filters by the full original key, even on a fresh connection."""
        action = f"launch/{role}"
        step = self.s.steps[action]
        items = self.client.list_cells(step["key"])
        if not items:
            return None
        m.require(len(items) == 1)
        cell = self.client.status(items[0].id)
        profile(cell, execution=False)
        record = dict(id=cell.id, expires_at=cell.expires_at)
        if step["receipt"] is None:
            expect(cell.id not in self.s.members.values(), "The launch resolved to an existing member.")
            self.s.finish(action, record)
        expect(step["receipt"] == record, "A launch, generation or lease changed.")
        return cell

    def _live(self, role: str) -> m.Cell:
        cell = self._find(role)
        if cell is None or cell.state != "running":
            raise ValueError("No running allocation")
        return cell

    def _members(self, projects: dict, *, allow_release: bool = False) -> None:
        """Check the whole mapping. A release can change it without a revision bump."""
        s = self.s
        group = projects.get(s.name)
        if s.get("retire") or "group" not in s.steps:
            expect(group is None, "The project name is in use.")
            for _, members in projects.values():
                expect(set(members.values()).isdisjoint(s.members.values()),
                       "An application Cell is in another project.")
            return
        if group is None and "retire" in s.steps:
            s.finish("retire")
            return
        if not s.get("group") and group is None:
            return
        if allow_release and s.get("group") and group is not None and group[0] == s.get("group"):
            expect(group[1].items() <= s.members.items(), "Project membership changed.")
            return
        expect(group == (s.get("group") or 1, s.members), "Project revision or membership changed.")
        if not s.get("group"):
            s.finish("group", 1)

    def _connections(self, grants: Grants) -> Optional[dict]:
        s = self.s
        grant = grants.get(s.name)
        if not grant:
            if "disconnect" in s.steps and not s.get("disconnect"):
                # Absence after expiry cannot recover a withdrawal receipt.
                expiry = s.get("connect") or s.data["observed_expiry"]
                if expiry and grants.observed_at < expiry:
                    s.finish("disconnect", "absent_before_expiry")
            return None
        expect("connect" in s.steps and not s.get("disconnect") and not s.get("retire"),
               "A connection appeared outside this deployment.")
        expiry = grant["expires_at"]
        expect(grant["revision"] == s.get("group") and _rules(grant["rules"]) == _rules(RULES)
               and expiry <= min(s.get(f"launch/{role}")["expires_at"] for role in ROLES),
               "Project connections changed.")
        if s.get("connect") is not None:
            expect(s.get("connect") == expiry, "The original grant was replaced.")
        else:
            before = s.steps["connect"]["began"]
            expect(before + SECONDS - 5 <= expiry <= grants.observed_at + SECONDS,
                   "The grant does not match the requested window.")
            s.observe_expiry(expiry)
            if grant["state"] == "confirmed":
                s.finish("connect", expiry)
        return grant

    def inspect(self) -> dict:
        """Reconcile by observation only. Never run guest code or resubmit on status."""
        s = self.s
        live = {}
        for role in ROLES:
            if s.get(f"delete/{role}"):
                expect(not self.client.list_cells(s.steps[f"launch/{role}"]["key"]),
                       "A deleted Cell is still assigned. Preserve the receipt.")
            elif f"launch/{role}" in s.steps:
                cell = self._find(role)
                if cell:
                    live[role] = dict(cell_id=cell.id, state=cell.state, generation=cell.generation,
                                      expires_at=cell.expires_at)
        self._members(self.client.projects(), allow_release=True)
        grant = self._connections(self.client.grants())
        removed = [role for role in ROLES if s.get(f"delete/{role}")]
        return dict(project=s.name, plan=self.recipe.id, revision=s.get("group"),
                    retired=bool(s.get("retire")), closing=s.data["closing"], cells=live,
                    connection=grant, withdrawal=s.get("disconnect"), unconfirmed=s.missing(),
                    removed=removed, verified_checks=len(s.proofs), attempts=s.attempts())

    def _check(self, role: str, cell: m.Cell) -> None:
        action = f"check/{role}"
        if not self.s.get(action):
            label = self.s.begin(action)
            result = self.client.exec(cell, CHECKS[role], command_id=label)
            expect(result.exit_code == 0 and not result.truncated,
                   f"Missing guest prerequisites on {role}. Use down to remove the allocated Cells.")
            self.s.finish(action)

    def _install(self, role: str, cell: m.Cell) -> None:
        if role in ("api", "db"):
            name = role + ".tgz"
            transfer = f"bundle/{role}"
            if not self.s.get(transfer):
                self.client.bundle(cell, self.s.begin(transfer), name, self.recipe.payloads[name])
                self.s.finish(transfer)
            unpack = f"unpack/{role}"
            if not self.s.get(unpack):
                checked = self.client.exec(cell, self.recipe.unpack(role), command_id=self.s.begin(unpack))
                expect(checked.exit_code == 0 and not checked.truncated, "Guest dependency check failed.")
                self.s.finish(unpack)
        for file in FILES[role]:
            action = f"upload/{role}/{file}"
            if not self.s.get(action):
                label = self.s.begin(action)
                receipt = self.client.upload(cell, file, self.recipe.data[file], command_id=label)
                m.require(receipt.sha256 == self.recipe.plan["sha256"][file])
                self.s.finish(action)

    def _serve(self, role: str, cell: m.Cell) -> None:
        action = f"serve/{role}"
        if not self.s.get(action):
            self.client.process(cell, self.s.begin(action), SERVE[role].format(project=self.s.name))
            self.s.finish(action)
        if role == "db" and not self.s.get("seed/db"):
            self._sample("seed/db", cell, SEED, "")

    def _sample(self, action: str, cell: m.Cell, command: str, prefix: str) -> str:
        label = self.s.begin(action)
        result = self.client.exec(cell, command, command_id=label)
        text = result.untrusted_output
        if result.exit_code or result.truncated or not m.matches(prefix + r"[a-f0-9]{32}\n?", text):
            # Only a confirmed, read-only sample may end in a known failure.
            # An ambiguous command and the one-time seed always stay fenced.
            if action.startswith("verify/"):
                self.s.finish(action, "failed")
            raise Blocked("The sample could not be verified. Inspect status before continuing.")
        fingerprint = digest(text[len(prefix):].rstrip("\n"))
        self.s.finish(action, fingerprint)
        return fingerprint

    def up(self) -> dict:
        s = self.s
        expect(not s.data["closing"], "This deployment is closing.")
        snapshot = self.inspect()
        expect(not s.missing(), "A step has no receipt. Inspect status and do not replay it.")
        if s.get("connect"):
            if s.proofs and s.proofs[-1] == s.attempts():
                self._active(snapshot)
                return snapshot
            expect(not s.attempts() or (s.get(f"verify/{s.attempts()}/db") != "failed"
                                        and not s.get(f"verify/{s.attempts()}/web")),
                   "The last proof did not finish. Use verify explicitly.")
            return self.verify()
        expect(set(snapshot["cells"]) == set(s.members), "An application Cell is missing.")
        projects = self.client.projects()
        self._members(projects)
        expect(bool(s.get("group")) or len(projects) < 8, "There is no free project slot.")
        found = self.client.list_cells()
        expect(len(found) + len(ROLES) - len(s.members) <= 8, "Insufficient inventory space.")
        cells = {}
        for role in ROLES:
            action = f"launch/{role}"
            if not s.get(action):
                cell = self.client.launch(s.begin(action))
                expect(cell.id not in s.members.values(), "Duplicate launch result.")
                s.finish(action, dict(id=cell.id, expires_at=cell.expires_at))
            cells[role] = self._live(role)
        for role in ROLES:
            self._check(role, cells[role])
        for role in ROLES:
            self._install(role, cells[role])
        for role in ROLES:
            self._serve(role, cells[role])
        if not s.get("group"):
            self._members(self.client.projects())
            revision = self.client.group(s.begin("group"), s.name, s.members)
            s.finish("group", revision)
        self._members(self.client.projects())
        self._connections(self.client.grants())
        expect(min(cell.expires_at for cell in cells.values()) > time.time() + SECONDS + 5,
               "Too little time remains for both links. Use down.")
        expiry = self.client.link(s.begin("connect"), s.name, s.get("group"), close=False)
        s.finish("connect", expiry)
        return self.verify()

    def _active(self, snapshot: dict) -> None:
        grant = snapshot["connection"]
        expect(not snapshot["closing"] and set(snapshot["cells"]) == set(ROLES)
               and all(row["state"] == "running" for row in snapshot["cells"].values())
               and bool(grant) and grant["state"] == "confirmed" and grant["expires_at"] > time.time()
               and not snapshot["unconfirmed"], "There is no complete confirmed deployment.")
        self._members(self.client.projects())

    def verify(self) -> dict:
        snapshot = self.inspect()
        self._active(snapshot)
        number = self.s.attempts()
        if not number or self.s.get(f"verify/{number}/web") or self.s.get(f"verify/{number}/db") == "failed":
            number += 1
        action = f"verify/{number}/db"
        local = self.s.get(action) or self._sample(action, self._live("db"), QUERY, "")
        remote = self._sample(f"verify/{number}/web", self._live("web"),
                              PROBE.format(project=self.s.name), "Cells sample ")
        expect(remote == local and (bool(self.s.proofs) or local == self.s.get("seed/db")),
               "The frontend and database disagree.")
        result = self.inspect()
        self._active(result)
        self.s.mark_verified(number)
        result.update(verified=True, verified_checks=len(self.s.proofs), sample_sha256=remote)
        return result

    def disconnect(self) -> dict:
        """Withdraw just this grant. This recipe never opens a second one."""
        s = self.s
        self._members(self.client.projects(), allow_release=True)
        grant = self._connections(self.client.grants())
        s.close()
        if grant:
            self.client.link(s.begin("disconnect"), s.name, s.get("group"), close=True)
            s.finish("disconnect", "acknowledged")
        result = self.inspect()
        expect(not result["connection"], "The project still has a grant.")
        return result

    def down(self) -> dict:
        s = self.s
        status = self.disconnect()
        expect(not status["connection"] and s.name not in self.client.grants(),
               "An active grant is still recorded.")
        expect("connect" not in s.steps or bool(s.get("connect")) or bool(s.get("disconnect")),
               "Opening the connection is unresolved.")
        expect("group" not in s.steps or bool(s.get("group")), "Project creation is unresolved.")
        if s.get("group") and not s.get("retire"):
            self._members(self.client.projects())
            self.client.group(s.begin("retire"), s.name, {}, s.get("group"))
            s.finish("retire")
        self._members(self.client.projects())
        for role in reversed(ROLES):
            action = f"delete/{role}"
            if role not in s.members or action in s.steps:
                continue
            cell = self._find(role)
            if cell is None:
                continue
            self._members(self.client.projects())
            # The launcher reserves its own deletion key. This intent only
            # identifies the local step, never a server-side receipt key.
            s.begin(action)
            removed = self.client.delete(cell)
            s.finish(action, asdict(removed))
        result = self.inspect()
        expect(not result["cells"] and set(result["removed"]) == set(s.members)
               and not set(s.members.values()).intersection(item.id for item in self.client.list_cells())
               and not any(a.startswith("launch/") for a in s.missing()),
               "Cleanup is incomplete. Preserve both journals and check status. Never replay deletion.")
        result.update(cleanup_verified=True)
        return result
