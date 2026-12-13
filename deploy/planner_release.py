"""Sign or verify the offline planner. Only verification can package a project."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import struct
import sys

from executor_release import canonical, sign, verify

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools.prepare_project import prepare

LIMIT = 8 * 1024**2
INPUTS = ("cell.json", "fleet.json", "oversize.json", "expected.json", "blocked.json")


def read_app(path):
    with os.fdopen(
        os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb"
    ) as f:
        if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
            raise ValueError("expected regular binary")
        app = f.read(LIMIT + 1)
    if (
        not 64 <= len(app) <= LIMIT
        or app[:7] != b"\x7fELF\x02\x01\x01"
        or int.from_bytes(app[16:18], "little") not in (2, 3)
        or app[18:20] != b"\x3e\0"
    ):
        raise ValueError("expected bounded Linux x86-64 ELF executable")
    # Managed base images have different dynamic loaders, or none at all.
    offset = struct.unpack_from("<Q", app, 32)[0]
    size, count = struct.unpack_from("<HH", app, 54)
    if (
        offset < 64
        or size != 56
        or not 1 <= count < 65535
        or offset + count * size > len(app)
    ):
        raise ValueError("invalid ELF program header table")
    executable = False
    for pos in range(offset, offset + count * size, size):
        kind, flags = struct.unpack_from("<II", app, pos)
        if kind == 3:  # PT_INTERP
            raise ValueError("guest application requires a dynamic loader")
        if kind == 1 and flags & 1:  # PT_LOAD with PF_X
            executable = True
    if not executable:
        raise ValueError("missing executable segment")
    return app


def describe(app, cli, core):
    if not all(re.fullmatch("[0-9a-f]{40}", rev) for rev in (cli, core)):
        raise ValueError("expected full commit IDs")
    return {
        "kind": "offline-planner",
        "platform": "linux/amd64",
        "commits": {"cli": cli, "core": core},
        "sha256": {"cells-ctl": hashlib.sha256(app).hexdigest()},
    }


def package(public, release, app, cli, core, repo, runner, out):
    # Never reopen the executable between signature verification and packing.
    verify(public, release, describe(app, cli, core))
    return prepare(
        repo,
        cli,
        runner,
        out,
        ["tests/planner/" + name for name in INPUTS],
        ["verify-planner.sh"],
        ["plan.json"],
        app=app,
    )


def check_rebuild(binary, app, rebuilt, cli, core):
    if binary.name != "cells-ctl" or binary.samefile(rebuilt / "cells-ctl"):
        raise ValueError("expected independent planner builds")
    inputs = (binary.parent / "commits").read_text().splitlines()
    if (
        inputs[:2] != [f"cells-cli {cli}", f"cells-core {core}"]
        or inputs != (rebuilt / "commits").read_text().splitlines()
        or app != read_app(rebuilt / "cells-ctl")
    ):
        raise ValueError("build inputs or bytes differ")


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("cli", "core"):
        parser.add_argument("--" + key, required=True)
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--release", type=Path, required=True)
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--sign-with", type=Path)
    action.add_argument("--verify-with", type=Path)
    parser.add_argument("--rebuild", type=Path)
    parser.add_argument("--repo", type=Path)
    parser.add_argument("--runner")
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    options = (args.repo, args.runner, args.out)
    if any(options) and (not all(options) or not args.verify_with):
        parser.error("packaging requires --verify-with, --repo, --runner and --out")
    if bool(args.sign_with) != bool(args.rebuild):
        parser.error("use --rebuild NEW_BUILD_DIRECTORY only and always when signing")
    app = read_app(args.binary)
    expected = describe(app, args.cli, args.core)
    if args.sign_with:
        check_rebuild(args.binary, app, args.rebuild, args.cli, args.core)
        release = sign(args.sign_with, expected)
        with args.release.open("xb") as f:
            f.write(canonical(release) + b"\n")
    else:
        release = json.loads(args.release.read_bytes())
        if args.out:
            print(
                json.dumps(
                    package(
                        args.verify_with, release, app, args.cli, args.core, *options
                    )
                )
            )
            return
        verify(args.verify_with, release, expected)
    print(expected["sha256"]["cells-ctl"])


if __name__ == "__main__":
    main()
