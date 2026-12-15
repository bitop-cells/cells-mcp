"""One local intent per explicit action. A missing receipt is never a retry."""
import secrets
import time
from typing import Any

from .. import _models as m
from .._client import command_id, request_id
from ._journal import Journal
from ._recipe import FILES, Recipe
from ._wire import PROFILE, ROLES

UP = ([f"launch/{role}" for role in ROLES] +
      [f"check/{role}" for role in ROLES] +
      [action for role in ROLES for action in
       (([f"bundle/{role}", f"unpack/{role}"] if role in ("db", "api") else [])
        + [f"upload/{role}/{file}" for file in FILES[role]])] +
      ["serve/db", "seed/db", "serve/api", "serve/web", "group", "connect"])
CONTROL = ("group", "connect", "disconnect", "retire")
DOWN = ["disconnect", "retire"] + [f"delete/{role}" for role in reversed(ROLES)]


class Blocked(Exception):
    """Only fixed messages and validated operation names reach the CLI."""


def expect(ok: bool, message: str) -> None:
    if not ok:
        raise Blocked(message)


def _receipt(action: str, value: Any, began: int) -> None:
    if value is None:
        return
    if action.startswith("launch/"):
        m.fields(value, "id expires_at")
        m.require(m.matches(m.CELL_ID, value["id"]))
        m.require(m.number(value["expires_at"], began + PROFILE["ttl"] - 5, 2**53 - 1))
    elif action.startswith("delete/"):
        m.fields(value, "cell_id disk_removed unit_removed")
        m.require(m.matches(m.CELL_ID, value["cell_id"]) and value["disk_removed"] is True
                  and value["unit_removed"] is True)
    elif action in ("group", "connect"):
        m.require(m.number(value, 1, 2**53 - 1))
    elif action == "disconnect":
        m.require(value in ("acknowledged", "absent_before_expiry"))
    elif action == "seed/db" or action.startswith("verify/"):
        m.require(m.matches(r"[0-9a-f]{64}", value)
                  or (action.startswith("verify/") and value == "failed"))
    else:
        m.require(value is True)


class State:
    def __init__(self, journal: Journal, recipe: Recipe, target: str, create: bool):
        self.journal = journal
        data = journal.load()
        if data is None:
            expect(create, "There is no deployment in this directory.")
            data = dict(version=1, plan=recipe.id, target=target, project="demo-" + secrets.token_hex(6),
                        steps={}, closing=False, observed_expiry=None, proofs=[])
            journal.save(data)
        self.data = data
        m.fields(data, "version plan target project steps closing observed_expiry proofs")
        m.require(m.number(data["version"], 1, 1) and type(data["closing"]) is bool)
        m.require(m.matches(r"demo-[0-9a-f]{12}", data["project"]))
        expect(data["plan"] == recipe.id and data["target"] == target,
               "Use the original recipe, runner, controller, launcher and private directories.")
        self.name = data["project"]
        self.steps = data["steps"]
        m.require(type(self.steps) is dict and len(self.steps) <= 128)
        keys, ids = set(), set()
        for action, row in self.steps.items():
            m.require(action in UP + DOWN or m.matches(r"verify/[1-9][0-9]?/(db|web)", action))
            m.fields(row, "key began receipt")
            request = action in CONTROL or action.startswith("launch/")
            key = row["key"]
            m.require(m.matches(m.REQUEST_ID if request else m.LABEL, key) and key not in keys)
            keys.add(key)
            m.require(m.number(row["began"], 1, 2**53 - 1))
            _receipt(action, row["receipt"], row["began"])
        for role, cid in self.members.items():
            m.require(cid not in ids)
            ids.add(cid)
            removed = self.get(f"delete/{role}")
            m.require(not removed or removed["cell_id"] == cid)
        up = [action for action in UP if action in self.steps]
        m.require(up == UP[:len(up)] and all(self.get(a) for a in up[:-1]))
        m.require(self.data["closing"] or not any(action in self.steps for action in DOWN))
        m.require(all(f"launch/{r}" in self.steps for r in ROLES if f"delete/{r}" in self.steps))
        expiry = data["observed_expiry"]
        if expiry is not None:
            m.require(m.number(expiry, 1, 2**53 - 1) and "connect" in self.steps)
            m.require(self.get("connect") in (None, expiry))
        self.proofs = data["proofs"]
        m.require(type(self.proofs) is list)
        prior = 0
        for number in self.proofs:
            m.require(m.number(number, prior + 1, 99))
            db = self.get(f"verify/{number}/db")
            m.require(m.matches(r"[0-9a-f]{64}", db) and db == self.get(f"verify/{number}/web")
                      and bool(self.get("connect")) and (prior > 0 or db == self.get("seed/db")))
            prior = number

    def attempts(self) -> int:
        return max((int(a.split("/")[1]) for a in self.steps if a.startswith("verify/")), default=0)

    def observe_expiry(self, expiry: int) -> None:
        previous = self.data["observed_expiry"]
        expect(previous in (None, expiry), "The original grant was replaced.")
        if previous is None:
            self.data["observed_expiry"] = expiry
            self.journal.save(self.data)

    def mark_verified(self, number: int) -> None:
        self.proofs.append(number)
        self.journal.save(self.data)

    @property
    def members(self) -> dict:
        return {role: row["id"] for role in ROLES if (row := self.get(f"launch/{role}"))}

    def get(self, action: str) -> Any:
        return self.steps.get(action, {}).get("receipt")

    def missing(self) -> list:
        return [name for name in self.steps if self.get(name) is None]

    def close(self) -> None:
        self.data["closing"] = True
        self.journal.save(self.data)

    def begin(self, action: str) -> str:
        expect(action not in self.steps, "Inspect the stored operation. Do not replay it.")
        expect(len(self.steps) < (128 if action in DOWN else 120), "Deployment check limit reached.")
        key = request_id() if action in CONTROL or action.startswith("launch/") else command_id()
        m.require(all(r["key"] != key for r in self.steps.values()))
        self.steps[action] = dict(key=key, began=int(time.time()), receipt=None)
        self.journal.save(self.data)
        return key

    def finish(self, action: str, receipt: Any = True) -> None:
        row = self.steps[action]
        m.require(row["receipt"] is None and receipt is not None)
        _receipt(action, receipt, row["began"])
        row["receipt"] = receipt
        self.journal.save(self.data)
