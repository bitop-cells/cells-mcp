"""Wire checks for one application. Only the launcher handles credentials."""
import base64
from hashlib import sha256
import time
from typing import Optional

from .. import _models as m
from .._client import Client, _target

ROLES = ("db", "api", "web")
PROFILE: dict = {"class": "nano", "arch": "amd64", "image": "ubuntu", "network": "project", "ttl": 300}
RULES = [{"from": "web", "to": "api", "port": 8000},
         {"from": "api", "to": "db", "port": 5432}]
SECONDS = 180
_LABEL = r"[a-z](?:[a-z0-9-]{0,29}[a-z0-9])?"
_SCHEMA = {
    "list_projects": "",
    "set_project": "request_id name revision members delete",
    "list_project_connections": "",
    "connect_project": "request_id name revision seconds rules",
    "disconnect_project": "request_id name revision",
    "start_process": "cell_id generation process_id",
    "upload_chunk": "cell_id generation command_id name offset size sha256 data",
}


def _rows(raw: dict, name: str) -> list:
    rows = raw[name]
    m.require(type(rows) is list and len(rows) <= 8)
    return rows


def _project(row: dict) -> None:
    m.require(m.matches(_LABEL, row["name"]) and m.number(row["revision"], 1, 2**53 - 1))


def _projects(raw: dict) -> dict:
    m.fields(raw, "projects")
    found: dict = {}
    cells: set = set()
    for row in _rows(raw, "projects"):
        m.fields(row, "name revision members")
        _project(row)
        m.require(row["name"] not in found)
        members: dict = {}
        for member in _rows(row, "members"):
            m.fields(member, "name cell_id")
            label, cid = member["name"], member["cell_id"]
            m.require(m.matches(_LABEL, label) and label not in members)
            m.require(m.matches(m.CELL_ID, cid) and cid not in cells)
            cells.add(cid)
            members[label] = cid
        found[row["name"]] = (row["revision"], members)
    m.require(len(cells) <= 8)
    return found


def _rules(raw: list) -> set:
    m.require(type(raw) is list and 1 <= len(raw) <= 32)
    found = set()
    for row in raw:
        m.fields(row, "from to port")
        src, dest, port = row["from"], row["to"], row["port"]
        m.require(m.matches(_LABEL, src) and m.matches(_LABEL, dest) and src != dest)
        m.require(m.number(port, 1024, 65535) and port != 3128)
        found.add((src, dest, port))
    m.require(len(found) == len(raw))
    return found


class Grants(dict):
    def __init__(self, observed_at: int):
        super().__init__()
        self.observed_at = observed_at


def _grants(raw: dict) -> Grants:
    m.fields(raw, "observed_at connections")
    now = int(time.time())
    observed = raw["observed_at"]
    m.require(m.number(observed, now - 5, now + 5))
    grants = Grants(observed)
    for row in _rows(raw, "connections"):
        m.fields(row, "name revision rules expires_at state")
        _project(row)
        _rules(row["rules"])
        m.require(row["name"] not in grants and row["state"] in ("confirmed", "unconfirmed"))
        m.require(m.number(row["expires_at"], observed + 1, observed + 300))
        grants[row["name"]] = row
    return grants


def profile(cell: m.Cell, *, execution: bool = True) -> None:
    m.require(cell.image == "ubuntu:24.04" and cell.network == "project"
              and cell.max_run_seconds == PROFILE["ttl"] and cell.resources == m.PROFILES["nano"]
              and cell.generation == 1 and (cell.state == "running" or not execution), "project Cell")


class Launcher(Client):
    """Keep this example's project permissions separate from Client.create()."""

    def check_tools(self) -> None:
        tools = {tool["name"]: tool["inputSchema"] for tool in self._transport.tools}
        for name, required in _SCHEMA.items():
            schema = tools[name]
            m.require(schema["type"] == "object" and set(schema.get("required", [])) == set(required.split()))
        m.require("command" in tools["start_process"]["properties"])

    def projects(self) -> dict:
        return self._call("list_projects", {}, _projects)

    def grants(self) -> Grants:
        return self._call("list_project_connections", {}, _grants)

    def launch(self, key: str) -> m.Cell:
        def created(raw: dict) -> m.Cell:
            cell = m.decode_cell(raw)
            profile(cell)
            return cell
        return self._call("create_cell", dict(PROFILE, request_id=key), created)

    def process(self, cell: m.Cell, label: str, command: str) -> None:
        def accepted(raw: dict) -> None:
            m.fields(raw, "process_id accepted")
            m.require(raw["process_id"] == label and raw["accepted"] is True)
        self._call("start_process", dict(_target(cell, "running"), process_id=label, command=command),
                   accepted, cell)

    def bundle(self, cell: m.Cell, label: str, name: str, data: bytes) -> None:
        m.require(name in ("api.tgz", "db.tgz") and 0 < len(data) <= 8 << 20)
        digest = sha256(data).hexdigest()
        for offset in range(0, len(data), 49152):
            body = data[offset:offset + 49152]
            end = offset + len(body)
            args = dict(_target(cell, "running"), command_id=label, name=name, offset=offset,
                        size=len(data), sha256=digest, data=base64.b64encode(body).decode("ascii"))

            def check(raw: dict) -> None:
                m.fields(raw, "offset bytes next_offset size complete chunk_sha256 sha256 reconciled")
                for key, value in (("offset", offset), ("bytes", len(body)), ("next_offset", end),
                                   ("size", len(data))):
                    m.require(m.number(raw[key], value, value))
                m.require(raw["complete"] is (end == len(data)) and type(raw["reconciled"]) is bool)
                m.require(raw["chunk_sha256"] == sha256(body).hexdigest() and raw["sha256"] == digest)

            self._call("upload_chunk", args, check, cell)

    def group(self, key: str, name: str, members: dict, revision: int = 0) -> Optional[int]:
        def changed(raw: dict) -> Optional[int]:
            current = _projects(raw).get(name)
            if revision:
                m.require(current is None)
                return None
            if current is None or current[1] != members:
                raise ValueError("Project assignment changed")
            return current[0]
        return self._call("set_project", dict(request_id=key, name=name, revision=revision,
                                              members=[dict(name=n, cell_id=c) for n, c in members.items()],
                                              delete=bool(revision)), changed)

    def link(self, key: str, name: str, revision: int, *, close: bool) -> int:
        begin = int(time.time())

        def checked(raw: dict) -> int:
            m.fields(raw, "name revision rules expires_at")
            _project(raw)
            m.require(raw["name"] == name and raw["revision"] == revision)
            expiry = raw["expires_at"]
            if close:
                m.require(m.number(expiry, 0, 0) and raw["rules"] == [])
            else:
                now = int(time.time())
                m.require(begin <= now and m.number(expiry, max(now + 1, begin + SECONDS - 5),
                                                   now + SECONDS + 5))
                m.require(_rules(raw["rules"]) == _rules(RULES))
            return expiry
        args = dict(request_id=key, name=name, revision=revision)
        if close:
            return self._call("disconnect_project", args, checked)
        return self._call("connect_project", dict(args, seconds=SECONDS, rules=RULES), checked)
