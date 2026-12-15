"""Offline checks for application requests and their launcher replies."""
from dataclasses import asdict, replace
from hashlib import sha256
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from bitop_cells import _models as m
from bitop_cells.application import _wire as wire

NOW = 1_700_000_000
KEY = "a" * 32
CID = "c-" + "1" * 32
CELL = m.Cell(id=CID, generation=1, state="running", image="ubuntu:24.04", network="project",
              expires_at=NOW + 300, max_run_seconds=300, resources=m.Resources(1, 512, 1))
MEMBER = dict(name="api", cell_id=CID)
OTHER_API = dict(name="api", cell_id="c-" + "2" * 32)
PROJECT = dict(name="demo", revision=1, members=[MEMBER])
RULES = [{"from": "web", "to": "api", "port": 8000}, {"from": "api", "to": "db", "port": 5432}]
LINK = dict(name="demo", revision=1, rules=RULES, expires_at=NOW + 180)
TARGET = dict(request_id=KEY, name="demo", revision=1)


class FakeLauncher(wire.Launcher):
    def __init__(self, reply):
        self.reply = reply
        self.calls = []

    def _call(self, tool, args, decode, cell=None):
        self.calls.append((tool, args, cell))
        return decode(self.reply)


class AppWireTest(unittest.TestCase):
    def setUp(self):
        self.clock = Mock(return_value=NOW)
        for module in (wire, m):
            clock = patch.object(module, "time", SimpleNamespace(time=self.clock))
            clock.start()
            self.addCleanup(clock.stop)

    def assert_invalid(self, decode, *replies):
        for raw in replies:
            with self.subTest(reply=raw), self.assertRaises(ValueError):
                decode(raw)

    def check_call(self, invoke, tool, args, reply, expected, *invalid, cell=None):
        client = FakeLauncher(reply)
        result = invoke(client)
        self.assertIs(type(result), type(expected))
        self.assertEqual(result, expected)
        self.assertEqual(client.calls, [(tool, args, cell)])
        for field, value in args.items():  # Dict equality alone accepts 0/1 as False/True.
            self.assertIs(type(client.calls[0][1][field]), type(value), field)
        self.assert_invalid(lambda raw: invoke(FakeLauncher(raw)), *invalid)

    def test_projects(self):
        other = dict(name="p" * 31, revision=2**53 - 1, members=[])
        self.check_call(lambda c: c.projects(), "list_projects", {}, dict(projects=[PROJECT, other]),
                        {"demo": (1, {"api": CID}), other["name"]: (2**53 - 1, {})},
                        dict(projects=[], extra=True), dict(projects=()),
                        dict(projects=[PROJECT, dict(PROJECT, members=[])]),
                        dict(projects=[PROJECT, dict(other, members=[dict(MEMBER, name="db")])]))
        self.assert_invalid(lambda row: wire._projects(dict(projects=[row])),
                            dict(PROJECT, name="a" * 32), dict(PROJECT, extra=True),
                            *(dict(PROJECT, revision=r) for r in (True, 0, 2**53)))
        self.assert_invalid(lambda members: wire._projects(dict(projects=[dict(PROJECT, members=members)])),
                            [MEMBER, OTHER_API], [MEMBER, dict(MEMBER, name="web")],
                            [dict(MEMBER, name="api-")], [dict(MEMBER, cell_id=CID[:-1])],
                            [dict(MEMBER, extra=True)], (MEMBER,))

    def test_project_limits_apply_across_projects(self):
        rows = [dict(name=f"p{i}", revision=1, members=[]) for i in range(9)]
        members = [dict(name=f"m{i}", cell_id=f"c-{i:032x}") for i in range(9)]
        full = dict(PROJECT, members=members[:8])
        self.assertEqual(len(wire._projects(dict(projects=[full] + rows[:7]))), 8)
        self.assert_invalid(wire._projects, dict(projects=rows),
                            dict(projects=[dict(PROJECT, members=members)]),
                            dict(projects=[full, dict(rows[0], members=members[8:])]))

    def test_rules(self):
        rule = RULES[0]
        ports = [*range(1024, 1055), 65535]
        rules = [dict(rule, port=p) for p in ports]
        self.assertEqual(wire._rules([rule]), {("web", "api", 8000)})
        self.assertEqual(wire._rules(rules), {("web", "api", p) for p in ports})
        self.assert_invalid(wire._rules, [], tuple(RULES), rules + [rule], [rule, rule],
                            [dict(rule, to="web")], [dict(rule, to="API")], [dict(rule, extra=True)],
                            [{**rule, "from": "9web"}],
                            *([dict(rule, port=p)] for p in (True, 1023, 3128, 65536, 8000.0)))

    def test_grants(self):
        confirmed = dict(LINK, state="confirmed", expires_at=NOW + 6)
        pending = dict(LINK, name="other", state="unconfirmed", expires_at=NOW + 305)
        raw = dict(observed_at=NOW + 5, connections=[confirmed, pending])
        grants = wire.Grants(NOW + 5)
        grants.update(demo=confirmed, other=pending)
        self.assertEqual(wire._grants(raw).observed_at, NOW + 5)
        self.check_call(lambda c: c.grants(), "list_project_connections", {}, raw,
                        grants, dict(raw, extra=True),
                        dict(raw, connections=[confirmed, confirmed]),
                        dict(raw, connections=[dict(confirmed, name=f"p{i}") for i in range(9)]))
        self.assertEqual(wire._grants(dict(observed_at=NOW - 5, connections=[])), {})
        self.assert_invalid(wire._grants, *(dict(observed_at=t, connections=[])
                                           for t in (True, NOW - 6, NOW + 6)))
        self.assert_invalid(lambda row: wire._grants(dict(raw, connections=[row])),
                            dict(confirmed, state="pending"), dict(confirmed, rules=[]),
                            dict(confirmed, revision=True), dict(confirmed, extra=True),
                            *(dict(confirmed, expires_at=t) for t in (True, NOW + 5, NOW + 306)))

    def test_profile_and_launch(self):
        self.assertIsNone(wire.profile(CELL))
        self.assert_invalid(wire.profile, replace(CELL, image="busybox"), replace(CELL, network="none"),
                            replace(CELL, max_run_seconds=299), replace(CELL, resources=m.PROFILES["micro"]),
                            replace(CELL, generation=2), replace(CELL, state="stopped"))
        raw = asdict(CELL)
        self.check_call(lambda c: c.launch(KEY), "create_cell",
                        {"request_id": KEY, "class": "nano", "arch": "amd64", "image": "ubuntu",
                         "network": "project", "ttl": 300}, raw, CELL,
                        dict(raw, network="none"), dict(raw, generation=True), dict(raw, extra=True))

    def test_group_requires_exact_membership_or_removal(self):
        listed = dict(projects=[dict(PROJECT, revision=7)])
        empty = dict(projects=[])
        self.check_call(lambda c: c.group(KEY, "demo", {"api": CID}), "set_project",
                        dict(TARGET, revision=0, members=[MEMBER], delete=False), listed, 7, empty,
                        dict(projects=[dict(PROJECT, members=[OTHER_API])]))
        self.check_call(lambda c: c.group(KEY, "demo", {}, 7), "set_project",
                        dict(TARGET, revision=7, members=[], delete=True), empty, None, listed)

    def test_connect_confirms_identity_rules_and_expiry(self):
        self.check_call(lambda c: c.link(KEY, "demo", 1, close=False), "connect_project",
                        dict(TARGET, seconds=180, rules=RULES), dict(LINK, rules=RULES[::-1]), NOW + 180,
                        dict(LINK, name="other"), dict(LINK, revision=2), dict(LINK, revision=True),
                        dict(LINK, rules=RULES[:1]), dict(LINK, rules=RULES + RULES[:1]),
                        dict(LINK, rules=[dict(RULES[0], port=8001), RULES[1]]),
                        dict(LINK, extra=True), dict(LINK, expires_at=NOW + 174),
                        dict(LINK, expires_at=NOW + 186))

    def test_connect_uses_both_request_and_reply_times(self):
        for elapsed, ttl, valid in ((10, 175, True), (10, 195, True), (180, 180, False), (-1, 180, False)):
            with self.subTest(elapsed=elapsed, ttl=ttl):
                self.clock.side_effect = [NOW, NOW + elapsed]
                client = FakeLauncher(dict(LINK, expires_at=NOW + ttl))
                if valid:
                    self.assertEqual(client.link(KEY, "demo", 1, close=False), NOW + ttl)
                else:
                    with self.assertRaises(ValueError):
                        client.link(KEY, "demo", 1, close=False)

    def test_disconnect_confirms_zero_expiry_and_no_rules(self):
        closed = dict(LINK, expires_at=0, rules=[])
        self.check_call(lambda c: c.link(KEY, "demo", 1, close=True), "disconnect_project",
                        TARGET, closed, 0, dict(closed, expires_at=False), dict(closed, expires_at=1),
                        dict(closed, rules=RULES), dict(closed, name="other"), dict(closed, revision=2),
                        dict(closed, extra=True))

    def test_process_requires_exact_acknowledgement(self):
        cell = replace(CELL, generation=2)
        ack = dict(process_id="serve-api", accepted=True)
        self.check_call(lambda c: c.process(cell, "serve-api", "serve --api"), "start_process",
                        dict(cell_id=CID, generation=2, process_id="serve-api", command="serve --api"),
                        ack, None, dict(ack, process_id="other"), dict(ack, accepted=False),
                        dict(ack, accepted=1), dict(ack, extra=True), dict(process_id="serve-api"),
                        dict(accepted=True), cell=cell)

    def test_exact_binary_chunks(self):
        data = b"x" * 49152 + b"y"
        expected = sha256(data).hexdigest()
        first = dict(offset=0, bytes=49152, next_offset=49152, size=len(data), complete=False,
                     chunk_sha256=sha256(data[:-1]).hexdigest(), sha256=expected, reconciled=False)
        last = dict(first, offset=49152, bytes=1, next_offset=49153, complete=True,
                    chunk_sha256=sha256(data[-1:]).hexdigest())

        def send(tail):
            client = FakeLauncher(None)
            replies = iter((first, tail))
            client._call = lambda tool, args, decode, cell: (
                client.calls.append((tool, args, cell)) or decode(next(replies)))
            client.bundle(CELL, "one", "db.tgz", data)
            self.assertEqual([(t, a["command_id"], a["offset"], a["sha256"])
                              for t, a, _ in client.calls],
                             [("upload_chunk", "one", o, expected) for o in (0, 49152)])

        send(last)
        for change in (dict(chunk_sha256=expected), dict(bytes=True), dict(sha256="a" * 64),
                       dict(complete=False), dict(offset=0), dict(next_offset=len(data) + 1),
                       dict(reconciled=1), dict(extra=True), dict(size=49152)):
            with self.subTest(change=change), self.assertRaises(ValueError):
                send(dict(last, **change))

    def test_tool_schemas(self):
        required = {"list_projects": "", "list_project_connections": "",
                    "set_project": "request_id name revision members delete",
                    "connect_project": "request_id name revision seconds rules",
                    "disconnect_project": "request_id name revision",
                    "start_process": "cell_id generation process_id",
                    "upload_chunk": "cell_id generation command_id name offset size sha256 data"}
        schemas = {k: dict(type="object", required=v.split(), properties={p: {} for p in v.split()})
                   for k, v in required.items()}
        schemas["start_process"]["properties"]["command"] = {}
        client = FakeLauncher(None)
        client._transport = SimpleNamespace(tools=[dict(name=k, inputSchema=v) for k, v in schemas.items()])
        client.check_tools()
        for name, change in (("list_projects", dict(type="array")), ("connect_project", dict(required=[])),
                             ("start_process", dict(properties={}))):
            with self.subTest(tool=name), patch.dict(schemas[name], change), self.assertRaises(ValueError):
                client.check_tools()


if __name__ == "__main__":
    unittest.main()
