"""Publish selected local files as successive snapshots in one running Ubuntu Cell."""

import argparse
import base64
import hashlib
import json
import os
import re
import secrets
import signal
import sys
import time
from dataclasses import dataclass
from pathlib import Path

if __name__ == "__main__" and not __package__:
    # Running the checked-out command with python -I omits its source tree.
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from tools.cell_tree import ARCHIVE_MAX, Tree

CHUNK = 49152
MAX_BYTES = 32 * 1024**2
MAX_VERSIONS = 32
MAX_WRITES = 256
POLL = 1
RECHECK = 10
SETTLE = 0.15
RESERVE = 2


class Stopped(Exception):
    """Only fixed, local explanations are safe for the terminal."""


class BudgetReached(Stopped):
    """A new version would exceed the remaining session budget."""


class OutOfTime(Stopped):
    """The remaining time is too short to begin another publication."""


def digest(data):
    return hashlib.sha256(data).hexdigest()


@dataclass(frozen=True)
class Version:
    name: str
    checksum: str
    entries: int

    def verify(self, directory):
        return f"verify {directory} {self.entries} {self.checksum}"


# managed/init runs Ubuntu commands with /bin/bash in /work. The only substitutions are generated tokens,
# counts and hashes. Names selected on the host never enter shell code.
# Validate types and cardinality too, including extra directories and hard links.
VERIFY = r"""set -euo pipefail
export LC_ALL=C
verify() (
  [[ -d $1 && ! -L $1 ]]
  cd -P -- "$1"
  types=$(find . -mindepth 1 \( -type d -o -type f -links 1 \) -printf . -o -printf x)
  [[ ${#types} = "$2" && $types != *x* ]]
  sum=$(find . -type f -print0 | sort -z | xargs -0 -r sha256sum -- | sha256sum)
  [[ ${sum%% *} = "$3" ]]
)
"""


def publication(version, archive_hash, previous):
    # No-clobber mv can report success for a skipped move. Check that the
    # staging directory disappeared. Never remove a guest path on failure.
    prior = previous.verify(previous.name) if previous else ""
    return (
        VERIFY
        + f"""umask 077
d={version.name}
a=$d.tgz
s=.$d
[[ -f $a && ! -L $a ]]
echo "{archive_hash}  $a" | sha256sum --status -c
mkdir -- "$s"
tar --no-same-owner --no-same-permissions -xzf "$a" -C "$s"
{version.verify('"$s"')}
{prior}
mv -Tn -- "$s" "$d"
[[ ! -e $s && ! -L $s ]]
echo ready"""
    )


def manifest(files):
    # Equivalent to the guest's sorted sha256sum lines, even for empty files.
    lines = (f"{digest(data)}  ./{name}\n" for name, data in sorted(files.items()))
    return digest("".join(lines).encode("ascii"))


def receipt(reply, expected):
    return (
        isinstance(reply, dict)
        and reply.keys() == expected.keys()
        and all(
            type(reply[k]) is type(v) and reply[k] == v for k, v in expected.items()
        )
    )


class Sync:
    def __init__(self, client, cell_id, generation, deadline):
        if (
            not re.fullmatch(r"c-[a-f0-9]{32}", cell_id)
            or type(generation) is not int
            or not 1 <= generation < 2**64
        ):
            raise Stopped("Expected a Cell ID and its positive boot generation")
        self.client = client
        self.target = {"cell_id": cell_id, "generation": generation}
        self.deadline = deadline
        self.expiry = None
        self.session = secrets.token_hex(8)
        self.previous = None
        self.versions = self.sent = self.writes = 0
        self.next_check = 0

    def remaining(self):
        left = self.deadline - time.monotonic()
        if self.expiry is not None:
            left = min(left, self.expiry - time.time())
        return left

    def status(self):
        cell = self.client.call("sandbox_status", cell_id=self.target["cell_id"])
        expires = cell.get("expires_at")
        if (
            cell.get("id") != self.target["cell_id"]
            or type(cell.get("generation")) is not int
            or cell["generation"] != self.target["generation"]
            or cell.get("image") != "ubuntu:24.04"
            or cell.get("state") != "running"
            or type(expires) is not int
            or not time.time() < expires <= time.time() + 3605
            or self.expiry is not None
            and self.expiry != expires
        ):
            raise Stopped(
                "The running Ubuntu Cell, generation or lease could not be confirmed"
            )
        self.expiry = expires
        self.deadline = min(self.deadline, time.monotonic() + expires - time.time())
        self.client.shorten_deadline(self.deadline)
        self.next_check = time.monotonic() + RECHECK

    def write(self, tool, **args):
        if self.expiry is None or self.remaining() <= 0 or self.writes >= MAX_WRITES:
            raise Stopped("Time or write limit reached before publication")
        self.writes += 1
        return self.client.call(tool, **self.target, **args)

    def execute(self, command):
        if len(command.encode()) > 1024:
            raise Stopped("Guest verification command exceeds the limit")
        reply = self.write(
            "exec_cell", command_id="e" + secrets.token_hex(12), command=command
        )
        if (
            not isinstance(reply.get("untrusted_output"), str)
            or reply["untrusted_output"].strip() != "ready"
            or reply.get("truncated") is not False
            or type(reply.get("exit_code")) is not int
            or reply["exit_code"] != 0
        ):
            raise Stopped(
                "Guest conflict or verification failure. Inspect /work before starting again"
            )

    def upload(self, name, archive, sha):
        key = "u" + secrets.token_hex(12)
        size = len(archive)
        for offset in range(0, size, CHUNK):
            block = archive[offset : offset + CHUNK]
            end = offset + len(block)
            reply = self.write(
                "upload_chunk",
                command_id=key,
                name=name,
                offset=offset,
                size=size,
                sha256=sha,
                data=base64.b64encode(block).decode("ascii"),
            )
            if not receipt(
                reply,
                {
                    "offset": offset,
                    "bytes": len(block),
                    "next_offset": end,
                    "size": size,
                    "complete": end == size,
                    "chunk_sha256": digest(block),
                    "sha256": sha,
                    "reconciled": False,
                },
            ):
                raise Stopped(
                    "Upload receipt mismatch. Inspect the guest before starting again"
                )

    def update(self, files):
        total = sum(map(len, files.values()))
        if not 1 <= len(files) <= 64 or total > ARCHIVE_MAX:
            raise Stopped("Selection exceeds the file or byte limit")
        checksum = manifest(files)
        if self.previous and self.previous.checksum == checksum:
            if time.monotonic() >= self.next_check:
                self.status()
            return None
        if self.versions >= MAX_VERSIONS or self.sent + total > MAX_BYTES:
            raise BudgetReached("Session version or byte limit reached")
        tree = Tree()
        for name, data in files.items():
            tree.add(name, data)
        archive = tree.archive()
        needed = (
            (len(archive) + CHUNK - 1) // CHUNK + 1 + int(self.previous is not None)
        )
        if self.writes + needed > MAX_WRITES:
            raise BudgetReached("Insufficient write budget for a complete snapshot")
        self.status()
        if self.remaining() < RESERVE:
            raise OutOfTime("Insufficient time for a new snapshot")
        version = Version(
            f"sync-{self.session}-{self.versions + 1:04d}",
            checksum,
            len(files) + len(tree.dirs),
        )
        if self.previous:
            self.execute(
                VERIFY + self.previous.verify(self.previous.name) + "\necho ready"
            )
        sha = digest(archive)
        self.upload(version.name + ".tgz", archive, sha)
        self.execute(publication(version, sha, self.previous))
        self.versions += 1
        self.sent += total
        self.previous = version
        return {
            "event": "published",
            "version": self.versions,
            "path": "/work/" + version.name,
            "files": len(files),
            "bytes": total,
        }


def emit(value):
    print(json.dumps(value, separators=(",", ":")), flush=True)


def watch(sync, selection):
    while sync.remaining() >= RESERVE + SETTLE:
        # Only publish two identical observations. An unsafe or missing
        # source is still terminal, even in the middle of an editor save.
        files = selection.scan()
        if not sync.previous or manifest(files) != sync.previous.checksum:
            time.sleep(SETTLE)
            if files != selection.scan():
                continue
        if sync.remaining() < RESERVE:
            break
        try:
            update = sync.update(files)
        except BudgetReached:
            return "limit"
        except OutOfTime:
            break
        if update:
            emit(update)
        if (
            sync.versions == MAX_VERSIONS
            or sync.sent == MAX_BYTES
            or sync.writes == MAX_WRITES
        ):
            return "limit"
        time.sleep(max(0, min(POLL, sync.remaining())))
    if not sync.versions:
        raise Stopped("No time to publish a first snapshot")
    return "lease" if sync.expiry - time.time() <= RESERVE + SETTLE else "duration"


def interrupt(*_):
    raise KeyboardInterrupt


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument(
        "--mcp", type=Path, required=True, help="trusted absolute cells-mcp binary"
    )
    parser.add_argument(
        "--root", type=Path, required=True, help="absolute source directory"
    )
    parser.add_argument(
        "--file",
        dest="files",
        action="append",
        required=True,
        help="exact relative file name, repeat for each file",
    )
    parser.add_argument("--cell-id", required=True)
    parser.add_argument("--generation", required=True, type=int)
    parser.add_argument(
        "--seconds", required=True, type=int, help="foreground session length, 5–300"
    )
    args = parser.parse_args()
    if not 5 <= args.seconds <= 300:
        parser.error("choose 5–300 seconds")
    from tools.sync_client import Client
    from tools.sync_selection import Selected

    signal.signal(signal.SIGTERM, interrupt)
    signal.signal(signal.SIGHUP, interrupt)
    try:
        env = (
            "CELLS_RUNNER_DIR",
            "CELLS_COMPUTE_DIR",
            "CELLS_RUNNER_PRINCIPAL",
            "CELLS_API_ADDRESS",
        )
        if not all(os.environ.get(k) for k in env):
            raise Stopped("Set the dedicated compute runner environment first")
        protected = [Path(os.environ[k]) for k in env[:2]]
        if not all(p.is_absolute() and p.is_dir() for p in protected):
            raise Stopped("The runner and journal need existing absolute directories")
        selected = Selected(args.root, args.files, protected)
        deadline = time.monotonic() + args.seconds
        with Client(args.mcp, deadline) as client:
            sync = Sync(client, args.cell_id, args.generation, deadline)
            reason = watch(sync, selected)
        emit(
            {
                "event": "stopped",
                "reason": reason,
                "versions": sync.versions,
                "bytes": sync.sent,
            }
        )
        return 0
    except KeyboardInterrupt:
        print(
            "Sync cancelled. Inspect /work for any unfinished upload.", file=sys.stderr
        )
        return 130
    except Stopped as exc:
        print(str(exc), file=sys.stderr)
    except (OSError, ValueError):
        print(
            "Sync stopped. Check the file selection, limits and local paths.",
            file=sys.stderr,
        )
    except RuntimeError:
        print(
            "Launcher request unconfirmed. Inspect the Cell before starting again.",
            file=sys.stderr,
        )
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
