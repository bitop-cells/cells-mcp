"""One subscription's ordered, metadata-only operation transitions."""

from dataclasses import dataclass
from typing import Literal, Optional, Tuple

from ._models import CELL_ID, REQUEST_ID, fields, matches, number, require

TOOL = "read_runner_events"
_MAX = 2**53 - 1


@dataclass(frozen=True)
class Event:
    __slots__ = ("cursor", "at", "operation_id", "action", "state", "cell_id")
    cursor: str
    at: int
    operation_id: str
    action: Literal["create", "run", "start", "stop", "delete", "exec", "put", "get"]
    state: Literal["pending", "ok", "refused", "unconfirmed"]
    cell_id: Optional[str]


@dataclass(frozen=True)
class EventPage:
    __slots__ = ("cursor", "events", "more")
    cursor: str
    events: Tuple[Event, ...]
    more: bool


def position(feed: str, cursor: str) -> int:
    require(matches(r"[a-f0-9]{32}[.](?:0|[1-9][0-9]{0,15})", cursor)
            and cursor.startswith(feed + "."), "event cursor")
    n = int(cursor[33:])
    require(n <= _MAX, "event cursor")
    return n


def decode(raw: dict, feed: str, after: int, limit: int) -> EventPage:
    fields(raw, "cursor events more")
    rows, more = raw["events"], raw["more"]
    require(type(rows) is list and len(rows) <= limit and type(more) is bool)
    end = after + len(rows)
    require(position(feed, raw["cursor"]) == end)
    require(not more or (len(rows) == limit and end < _MAX))
    result = []
    for index, row in enumerate(rows, after+1):
        fields(row, "cursor at operation_id action state cell_id")
        require(position(feed, row["cursor"]) == index)
        require(number(row["at"], 1, _MAX) and matches(REQUEST_ID, row["operation_id"]))
        action, state, cid = row["action"], row["state"], row["cell_id"]
        require(action in ("create", "run", "start", "stop", "delete", "exec", "put", "get"))
        require(state in ("pending", "ok", "unconfirmed", "refused"))
        require(state != "refused" or action not in ("exec", "put", "get"))
        if action in ("create", "run") and state in ("pending", "refused"):
            require(cid is None)
        elif cid is None:
            require(action in ("create", "run") and state == "unconfirmed")
        else:
            require(matches(CELL_ID, cid))
        result.append(Event(**row))
    return EventPage(raw["cursor"], tuple(result), more)
