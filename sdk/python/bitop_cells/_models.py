"""Immutable results and strict decoding of the compute launcher's public wire types."""

from dataclasses import dataclass
from hashlib import sha256
import re
import time
from typing import Any, Literal, Optional, Tuple

Size = Literal["nano", "micro"]
Image = Literal["ubuntu", "busybox"]
Arch = Literal["amd64", "arm64"]


@dataclass(frozen=True)
class Resources:
    vcpu: int
    memory_mib: int
    disk_gib: int


@dataclass(frozen=True)
class Cell:
    id: str
    generation: int
    state: Literal["running", "stopped"]
    image: Literal["ubuntu:24.04", "busybox"]
    network: Literal["none", "internet", "project"]
    expires_at: int
    max_run_seconds: int
    resources: Resources


@dataclass(frozen=True)
class Assignment:
    id: str
    name: str


@dataclass(frozen=True)
class Assessment:
    decision: Literal["fits", "blocked", "unknown"]
    reasons: Tuple[str, ...]


@dataclass(frozen=True)
class Output:
    exit_code: int
    untrusted_output: str
    truncated: bool


@dataclass(frozen=True)
class Upload:
    bytes: int
    sha256: str


@dataclass(frozen=True)
class Download:
    untrusted_text: str
    sha256: str


@dataclass(frozen=True)
class Deletion:
    cell_id: str
    disk_removed: Literal[True]
    unit_removed: Literal[True]


PROFILES = {"nano": Resources(1, 512, 1), "micro": Resources(1, 1024, 4)}
IMAGES = {"ubuntu": "ubuntu:24.04", "busybox": "busybox"}
LABEL = r"[a-z](?:[a-z0-9-]{0,30}[a-z0-9])?"
CELL_ID = r"c-[a-f0-9]{32}"
REQUEST_ID = r"[a-f0-9]{32}"
FILENAME = r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}"


def require(ok: bool, name: str = "launcher result") -> None:
    if not ok:
        raise ValueError("Invalid " + name)


def matches(pattern: str, value: Any) -> bool:
    return type(value) is str and re.fullmatch(pattern, value) is not None


def number(value: Any, low: int, high: int) -> bool:
    return type(value) is int and low <= value <= high


def text_size(value: str, limit: int) -> int:
    require(type(value) is str and "\0" not in value and len(value) <= limit, "text")
    try:
        size = len(value.encode("utf-8"))
    except UnicodeError:
        raise ValueError("Invalid UTF-8") from None
    require(size <= limit, "text length")
    return size


def fields(value: Any, names: str) -> None:
    require(type(value) is dict and value.keys() == set(names.split()))


def check_cell(cell: Cell) -> None:
    require(type(cell) is Cell and matches(CELL_ID, cell.id), "Cell")
    require(number(cell.generation, 1, 2**53-1) and cell.state in ("running", "stopped"))
    require(cell.image in IMAGES.values() and cell.network in ("none", "internet", "project"))
    require(cell.network == "none" or cell.image == "ubuntu:24.04")
    now = int(time.time())
    require(number(cell.max_run_seconds, 15, 3600))
    require(number(cell.expires_at, now+1, now+cell.max_run_seconds+5), "lease")
    r = cell.resources
    require(type(r) is Resources and number(r.vcpu, 1, 1))
    require(number(r.memory_mib, 512, 1024) and r.memory_mib % 128 == 0 and number(r.disk_gib, 1, 4))


def same_profile(cell: Cell, size: Size, image: Image, ttl: int) -> bool:
    return (cell.network == "none" and cell.image == IMAGES[image]
            and cell.max_run_seconds == ttl and cell.resources == PROFILES[size])


def decode_cell(raw: dict, expected_id: Optional[str] = None) -> Cell:
    fields(raw, "id generation state image network expires_at max_run_seconds resources")
    fields(raw["resources"], "vcpu memory_mib disk_gib")
    cell = Cell(**{**raw, "resources": Resources(**raw["resources"])})
    check_cell(cell)
    require(expected_id is None or cell.id == expected_id)
    return cell


def assignments(raw: dict, runner: str, request_id: Optional[str]) -> Tuple[Assignment, ...]:
    fields(raw, "cells")
    rows = raw["cells"]
    require(type(rows) is list and len(rows) <= (1 if request_id else 8))
    result = []
    for row in rows:
        fields(row, "id name")
        require(matches(CELL_ID, row["id"]) and matches(r"sandbox-[0-9a-f]{12}", row["name"]))
        if request_id:
            # The launcher filters by the full key. Check the public name too.
            digest = sha256(f"cells/compute/v1/{runner}/launch/{request_id}".encode()).hexdigest()
            require(row["name"] == "sandbox-" + digest[:12])
        result.append(Assignment(**row))
    require(len({r.id for r in result}) == len({r.name for r in result}) == len(result))
    return tuple(result)


def assessment(raw: dict) -> Assessment:
    fields(raw, "decision reasons")
    verdict, reasons = raw["decision"], raw["reasons"]
    require(verdict in ("fits", "blocked", "unknown"))
    require(type(reasons) is list and len(reasons) <= 32)
    require(all(matches(r"[a-z][a-z0-9_]{0,63}", s) for s in reasons))
    require(len(set(reasons)) == len(reasons) and (verdict == "fits") == (len(reasons) == 0))
    return Assessment(verdict, tuple(reasons))


def output(raw: dict) -> Output:
    fields(raw, "exit_code untrusted_output truncated")
    require(number(raw["exit_code"], -(2**31), 2**31-1))
    text = raw["untrusted_output"]
    require(type(text) is str and len(text) <= 4096 and type(raw["truncated"]) is bool)
    text.encode("utf-8")
    require(not raw["truncated"] or len(text) == 4096)
    return Output(**raw)


def download(raw: dict) -> Download:
    fields(raw, "untrusted_text sha256")
    text = raw["untrusted_text"]
    text_size(text, 16384)
    require(raw["sha256"] == sha256(text.encode()).hexdigest())
    return Download(**raw)
