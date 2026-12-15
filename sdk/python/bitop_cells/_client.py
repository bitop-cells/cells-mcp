"""A single dedicated runner connection. No implicit retries or guest teardown."""

from dataclasses import replace
from hashlib import sha256
import math
import os
from pathlib import Path
import secrets
import stat
from threading import Lock
import time
from typing import Callable, Optional, Tuple, TypeVar, Union

from . import _models as m
from ._models import Arch, Assessment, Assignment, Cell, Deletion, Download, Image, Output, Size, Upload
from ._stdio import Failure, Transport

T = TypeVar("T")
PathArg = Union[str, os.PathLike[str]]

# Names shared with the single-sandbox launcher have different input schemas.
_TARGET = "cell_id generation"
_REQUIRED = {
    "preview_cell": "class image ttl",
    "list_cells": "",
    "create_cell": "request_id ttl",
    "sandbox_status": "cell_id",
    "exec_cell": _TARGET + " command_id command",
    "upload_file": _TARGET + " command_id name data",
    "download_file": _TARGET + " name",
    "stop_cell": _TARGET,
    "start_cell": _TARGET,
    "delete_cell": _TARGET,
}
_OPTIONAL = {"list_cells": "request_id", "create_cell": "image arch class network"}
_READS = {"preview_cell", "list_cells", "sandbox_status", "download_file"}


def request_id() -> str:
    """Generate an ID to save before launching a Cell."""
    return secrets.token_hex(16)


def command_id() -> str:
    """Generate a command label to save before executing or uploading."""
    return "c" + secrets.token_hex(15)


class CellsError(Exception):
    """Local connection, discovery or read failure. No remote payload is included."""

    def __init__(self, operation: str, kind: str, reference: Optional[str] = None):
        self.operation = operation
        self.kind = kind
        self.reference = reference
        super().__init__(f"{operation} failed ({kind})")


class OutcomeUnknown(CellsError):
    """Preserve the request and journal. Do not automatically repeat the mutation."""

    def __init__(self, operation: str, kind: str, reference: Optional[str]):
        super().__init__(operation, kind, reference)
        self.args = (f"{operation} outcome unknown ({kind}). Reconcile before further changes.",)


def _check_tools(tools: list) -> None:
    found = {}
    for tool in tools:
        m.require(type(tool) is dict and type(tool.get("name")) is str)
        name = tool["name"]
        m.require(name not in found)
        found[name] = tool.get("inputSchema")
    for tool, required in _REQUIRED.items():
        schema = found.get(tool)
        if type(schema) is not dict or schema.get("type") != "object":
            raise ValueError("Invalid tool schema")
        props, keys = schema.get("properties"), schema.get("required", [])
        names = set(required.split())
        m.require(type(keys) is list and len(keys) == len(names) and set(keys) == names)
        m.require(type(props) is dict and names.union(_OPTIONAL.get(tool, "").split()) <= props.keys())


def _directory(path: Path) -> os.stat_result:
    m.require(path.is_absolute(), "directory")
    info = path.lstat()
    m.require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid()
              and stat.S_IMODE(info.st_mode) == 0o700, "private directory")
    return info


def _profile(size: str, image: str, ttl: int, maximum: int) -> dict:
    m.require(size in ("nano", "micro") and image in ("ubuntu", "busybox"), "profile")
    m.require(m.number(ttl, 15, maximum), "ttl")
    return {"class": size, "image": image, "ttl": ttl}


def _target(cell: Cell, state: Optional[str] = None) -> dict:
    m.check_cell(cell)
    m.require(state is None or cell.state == state, "Cell state")
    return {"cell_id": cell.id, "generation": cell.generation}


class Client:
    """Connect to a local cells-mcp launcher. Use as a context manager."""

    def __init__(self, *, executable: PathArg, address: str, runner: str, credentials: PathArg,
                 journal: PathArg, timeout: float = 180):
        m.require(m.matches(m.LABEL, runner) and runner != "operator", "runner")
        m.require(type(timeout) in (int, float) and 0 < timeout <= 3600 and math.isfinite(timeout),
                  "timeout")
        m.require(m.matches(r"[^\s/\x00]{1,255}:[0-9]{1,5}", address), "controller address")
        exe, bundle, directory = Path(executable), Path(credentials), Path(journal)
        m.require(exe.is_absolute() and "\0" not in str(exe), "executable")
        try:
            m.require(not os.path.samestat(_directory(bundle), _directory(directory)),
                      "journal and credential directory")
        except OSError:
            raise ValueError("Cannot inspect private directories") from None
        env = {"PATH": os.defpath, "CELLS_API_ADDRESS": address,
               "CELLS_RUNNER_PRINCIPAL": runner, "CELLS_RUNNER_DIR": str(bundle),
               "CELLS_COMPUTE_DIR": str(directory)}
        self._runner = runner
        self._pid = os.getpid()
        self._lock = Lock()
        self._used: set[Tuple[str, str]] = set()
        self._closed = False
        try:
            self._transport = Transport(str(exe), env, timeout)
        except Failure as error:
            raise CellsError("connect", error.kind) from None
        try:
            _check_tools(self._transport.tools)
        except (ValueError, TypeError, KeyError):
            self.close()
            raise CellsError("connect", "incompatible launcher") from None

    def __enter__(self) -> "Client":
        self._check_pid()
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def close(self) -> None:
        """Reap the launcher. Leased Cells continue running."""
        self._check_pid()
        with self._lock:
            self._retire()

    def _check_pid(self) -> None:
        if os.getpid() != self._pid:
            raise CellsError("client", "inherited after fork")

    def _retire(self) -> None:
        self._closed = True
        self._transport.close()

    def _call(self, tool: str, args: dict, decode: Callable[[dict], T],
              cell: Optional[Cell] = None) -> T:
        self._check_pid()
        with self._lock:
            return self._invoke(tool, args, decode, cell)

    def _invoke(self, tool: str, args: dict, decode: Callable[[dict], T],
                cell: Optional[Cell] = None) -> T:
        """Called with the client lock held across any follow-up reads."""
        reference = args.get("request_id") or args.get("command_id") or args.get("cell_id")
        if self._closed:
            raise CellsError(tool, "closed", reference)
        if cell is not None:
            m.check_cell(cell)  # The lease could have expired while waiting.
        token = None
        if "command_id" in args:
            token = (args["cell_id"], args["command_id"])
        elif tool == "create_cell":
            token = ("launch", args["request_id"])
        if token is not None:
            m.require(token not in self._used, "reused identifier")
        issued = int(time.time())
        try:
            raw = self._transport.call(tool, args)
        except Failure as error:
            if error.kind == "size" and not error.sent:
                raise ValueError("Encoded request exceeds 72 KiB") from None
            if error.sent and tool not in _READS:
                self._retire()
                raise OutcomeUnknown(tool, error.kind, reference) from None
            raise CellsError(tool, error.kind, reference) from None
        except BaseException:
            self._retire()
            raise
        try:
            decoded = decode(raw)
            if tool == "create_cell":
                # A Cell reply omits the launch ID. Bind it to the runner's
                # full key via the launcher's read-only inventory filter.
                key = args["request_id"]
                inventory = self._transport.call("list_cells", {"request_id": key})
                found = m.assignments(inventory, self._runner, key)
                m.require(len(found) == 1 and raw["id"] == found[0].id)
                now = int(time.time())
                m.require(issued <= now < raw["expires_at"])
                m.require(raw["expires_at"] >= issued + args["ttl"] - 5)
            if token is not None:
                self._used.add(token)
            return decoded
        except Failure:
            self._retire()
            raise OutcomeUnknown(tool, "launch lookup failed", reference) from None
        except (KeyError, TypeError, ValueError, OverflowError):
            self._retire()
            failure = CellsError if tool in _READS else OutcomeUnknown
            raise failure(tool, "invalid reply", reference) from None
        except BaseException:
            self._retire()
            raise

    def preview(self, *, size: Size = "nano", image: Image = "ubuntu", ttl: int = 300) -> Assessment:
        """Check ordinary AMD64 placement without reserving capacity."""
        return self._call("preview_cell", _profile(size, image, ttl, 86400), m.assessment)

    def list_cells(self, request_id: Optional[str] = None) -> Tuple[Assignment, ...]:
        """Read recorded assignments. An empty list does not prove launch failure."""
        if request_id is not None:
            m.require(m.matches(m.REQUEST_ID, request_id), "request_id")
        return self._call("list_cells", {"request_id": request_id} if request_id else {},
                          lambda r: m.assignments(r, self._runner, request_id))

    def status(self, cell_id: str) -> Cell:
        m.require(m.matches(m.CELL_ID, cell_id), "cell_id")
        return self._call("sandbox_status", {"cell_id": cell_id}, lambda r: m.decode_cell(r, cell_id))

    def recover(self, request_id: str, *, size: Size = "nano", image: Image = "ubuntu",
                ttl: int = 300) -> Cell:
        """Find one original launch by its saved request ID, without another launch."""
        m.require(m.matches(m.REQUEST_ID, request_id), "request_id")
        _profile(size, image, ttl, 3600)
        self._check_pid()
        with self._lock:
            found = self._invoke("list_cells", {"request_id": request_id},
                                 lambda r: m.assignments(r, self._runner, request_id))
            if not found:
                raise OutcomeUnknown("create_cell", "no assignment", request_id)
            cid = found[0].id
            cell = self._invoke("sandbox_status", {"cell_id": cid}, lambda r: m.decode_cell(r, cid))
            if not m.same_profile(cell, size, image, ttl):
                raise OutcomeUnknown("create_cell", "profile mismatch", request_id)
            self._used.add(("launch", request_id))
            return cell

    def create(self, request_id: str, *, size: Size = "nano", image: Image = "ubuntu",
               arch: Arch = "amd64", ttl: int = 300) -> Cell:
        """Launch one isolated Cell. Save the request ID before calling."""
        m.require(m.matches(m.REQUEST_ID, request_id), "request_id")
        m.require(arch in ("amd64", "arm64"), "architecture")
        args = dict(_profile(size, image, ttl, 3600), arch=arch, request_id=request_id, network="isolated")

        def created(raw: dict) -> Cell:
            cell = m.decode_cell(raw)
            m.require(cell.generation == 1 and cell.state == "running" and m.same_profile(cell, size, image, ttl))
            return cell
        return self._call("create_cell", args, created)

    def exec(self, cell: Cell, command: str, *, command_id: str) -> Output:
        """A nonzero guest exit is a result. Treat output as untrusted text."""
        m.require(m.matches(m.LABEL, command_id), "command_id")
        m.require(m.text_size(command, 1024) > 0 and bool(command.strip()), "command")
        return self._call("exec_cell", dict(_target(cell, "running"), command_id=command_id,
                                            command=command), m.output, cell)

    def upload(self, cell: Cell, name: str, data: str, *, command_id: str) -> Upload:
        m.require(m.matches(m.LABEL, command_id) and m.matches(m.FILENAME, name), "upload")
        size = m.text_size(data, 16384)

        def uploaded(raw: dict) -> Upload:
            m.fields(raw, "bytes sha256")
            m.require(m.number(raw["bytes"], size, size)
                      and raw["sha256"] == sha256(data.encode()).hexdigest())
            return Upload(**raw)
        return self._call("upload_file", dict(_target(cell, "running"), name=name, data=data,
                                              command_id=command_id), uploaded, cell)

    def download(self, cell: Cell, name: str) -> Download:
        m.require(m.matches(m.FILENAME, name), "filename")
        return self._call("download_file", dict(_target(cell, "running"), name=name), m.download, cell)

    def _transition(self, cell: Cell, start: bool) -> Cell:
        args = _target(cell, "stopped" if start else "running")
        expected = replace(cell, state="running" if start else "stopped",
                           generation=cell.generation + int(start))

        def transitioned(raw: dict) -> Cell:
            current = m.decode_cell(raw)
            m.require(current == expected)
            return current
        return self._call("start_cell" if start else "stop_cell", args, transitioned, cell)

    def stop(self, cell: Cell) -> Cell:
        return self._transition(cell, False)

    def start(self, cell: Cell) -> Cell:
        return self._transition(cell, True)

    def delete(self, cell: Cell) -> Deletion:
        """Require a matching Cell ID and positive disk and unit removal receipts."""
        def removed(raw: dict) -> Deletion:
            m.fields(raw, "cell_id disk_removed unit_removed")
            m.require(raw["cell_id"] == cell.id and raw["unit_removed"] is True
                      and raw["disk_removed"] is True)
            return Deletion(**raw)
        return self._call("delete_cell", _target(cell), removed, cell)
