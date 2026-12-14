#!/usr/bin/env python3
"""Deterministic signed distribution for the Cells compute-sync Python zipapp."""

import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import subprocess as sp
import zipfile

from executor_release import canonical, sign, verify

DEFAULT_REPO = Path(__file__).resolve().parents[1]
LIMIT = 2 * 1024**2
RELEASE_LIMIT = 64 * 1024
MAIN_SOURCE = b"from tools.cell_sync import main; raise SystemExit(main())\n"
SOURCES = (
    "tools/cell_sync.py",
    "tools/cell_tree.py",
    "tools/sync_client.py",
    "tools/sync_selection.py",
)
ZIP_TIME = (1980, 1, 1, 0, 0, 0)
ZIP_MODE = 0o100644 << 16


def validate_commit(mcp):
    if not isinstance(mcp, str) or not re.fullmatch(r"[0-9a-f]{40}", mcp):
        raise ValueError("expected full Git commit ID")
    return mcp


def read_sources(repo, mcp):
    commit = validate_commit(mcp)
    git = ["git", "--no-replace-objects", "--literal-pathspecs", "-C", str(repo)]
    rev = sp.run(
        [*git, "rev-parse", "--verify", "--end-of-options", f"{commit}^{{commit}}"],
        capture_output=True,
        text=True,
    )
    if rev.returncode != 0 or rev.stdout.strip() != commit:
        raise ValueError("expected exact MCP commit")
    listed = sp.run(
        [*git, "ls-tree", "-rlz", commit, "--", *SOURCES],
        capture_output=True,
    )
    if listed.returncode != 0:
        raise ValueError("git ls-tree failed")
    tree = listed.stdout
    if tree and not tree.endswith(b"\0"):
        raise ValueError("unexpected git ls-tree output")
    blobs = {}
    total = len(MAIN_SOURCE)
    for entry in tree.split(b"\0")[:-1]:
        flags, raw_name = entry.split(b"\t", 1)
        mode, kind, oid, raw_size = flags.split()
        name = raw_name.decode("utf-8")
        if name not in SOURCES or name in blobs:
            raise ValueError(f"unexpected source path {name!r}")
        if kind != b"blob" or mode not in (b"100644", b"100755"):
            raise ValueError(f"not a regular file {name!r}")
        if not re.fullmatch(rb"[0-9a-f]{40}", oid):
            raise ValueError(f"unexpected Git object ID for {name!r}")
        size = int(raw_size)
        total += size
        if size < 0 or total > LIMIT:
            raise ValueError("sync sources exceed size limit")
        blobs[name] = (oid, size)
    if set(blobs) != set(SOURCES):
        missing = sorted(set(SOURCES) - set(blobs))
        raise ValueError(f"missing required sync sources: {', '.join(missing)}")
    contents = {}
    with sp.Popen(
        [*git, "cat-file", "--batch"], stdin=sp.PIPE, stdout=sp.PIPE
    ) as proc:
        for name in SOURCES:
            oid, size = blobs[name]
            proc.stdin.write(oid + b"\n")
            proc.stdin.flush()
            header = proc.stdout.readline().split()
            if header != [oid, b"blob", str(size).encode("ascii")]:
                raise ValueError(f"unexpected Git object for {name!r}")
            data = proc.stdout.read(size)
            if len(data) != size or proc.stdout.read(1) != b"\n":
                raise ValueError(f"incomplete Git object for {name!r}")
            contents[name] = data
        proc.stdin.close()
        if proc.wait() != 0:
            raise ValueError("git cat-file failed")
    return contents


def build(repo, mcp):
    contents = read_sources(repo, mcp)
    entries = [
        ("__main__.py", MAIN_SOURCE),
        ("tools/__init__.py", b""),
        *[(name, contents[name]) for name in SOURCES],
    ]
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_STORED) as zf:
        for name, data in entries:
            info = zipfile.ZipInfo(name, date_time=ZIP_TIME)
            info.compress_type = zipfile.ZIP_STORED
            info.create_system = 3
            info.create_version = 20
            info.extract_version = 20
            info.external_attr = ZIP_MODE
            info.flag_bits = 0
            info.internal_attr = 0
            info.extra = b""
            info.comment = b""
            zf.writestr(info, data, compress_type=zipfile.ZIP_STORED)
    archive = buf.getvalue()
    if len(archive) > LIMIT:
        raise ValueError("sync zipapp exceeds size limit")
    return archive


def describe(archive, mcp):
    commit = validate_commit(mcp)
    return {
        "kind": "compute-sync",
        "platform": "python3",
        "commits": {"mcp": commit},
        "sha256": {"cells-sync.pyz": hashlib.sha256(archive).hexdigest()},
    }


def read_regular(path, limit):
    with os.fdopen(
        os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb"
    ) as f:
        if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
            raise ValueError(f"expected regular file: {path}")
        data = f.read(limit + 1)
    if len(data) > limit:
        raise ValueError(f"file exceeds size limit: {path}")
    return data


def write_exclusive(path, data):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
    except BaseException:
        path.unlink(missing_ok=True)
        raise


def create_release(repo, mcp, binary, release_path, sign_with):
    binary = Path(binary)
    release_path = Path(release_path)
    archive = build(repo, mcp)
    expected = describe(archive, mcp)
    release = sign(Path(sign_with), expected)
    write_exclusive(binary, archive)
    try:
        write_exclusive(release_path, canonical(release) + b"\n")
    except BaseException:
        binary.unlink(missing_ok=True)
        raise
    return expected


def verify_release(repo, mcp, binary, release_path, verify_with):
    binary_bytes = read_regular(binary, LIMIT)
    release = json.loads(read_regular(release_path, RELEASE_LIMIT))
    if not isinstance(release, dict) or not isinstance(release.get("signatures"), dict):
        raise ValueError("invalid release document")
    expected_bytes = build(repo, mcp)
    if binary_bytes != expected_bytes:
        raise ValueError("sync zipapp bytes do not match expected MCP commit")
    expected = describe(expected_bytes, mcp)
    verify(Path(verify_with), release, expected)
    return expected


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mcp", required=True)
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--release", type=Path, required=True)
    parser.add_argument("--repo", type=Path, default=DEFAULT_REPO)
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--sign-with", type=Path)
    action.add_argument("--verify-with", type=Path)
    args = parser.parse_args()
    if args.sign_with:
        expected = create_release(
            args.repo, args.mcp, args.binary, args.release, args.sign_with
        )
    else:
        expected = verify_release(
            args.repo, args.mcp, args.binary, args.release, args.verify_with
        )
    print(expected["sha256"]["cells-sync.pyz"])


if __name__ == "__main__":
    main()
