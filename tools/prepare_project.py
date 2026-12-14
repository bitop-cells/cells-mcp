"""Trusted launcher utility. Package explicitly selected Git blobs without checkout."""

import argparse
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import subprocess as sp
import tarfile


def check(ok, message):
    if not ok:
        raise ValueError(message)


def safe(path):
    for part in path.split("/"):
        check(
            re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.+-]*", part)
            and part.lower() not in {"credentials", "id_rsa", "id_ed25519", "key.der"}
            and not part.lower().endswith((".pem", ".key", ".p12", ".pfx", ".der")),
            f"Unsafe or sensitive path {path!r}",
        )


def archive(repo, revision, selected, steps, *, app=None):
    git = ["git", "--no-replace-objects", "--literal-pathspecs", "-C", repo]
    commit = sp.check_output(
        [*git, "rev-parse", "--verify", "--end-of-options", revision + "^{commit}"],
        text=True,
    ).strip()
    check(re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", commit), "Invalid commit")
    for path in selected:
        if path != ".":
            safe(path)
    paths = sorted(set(selected + steps))
    tree = sp.check_output([*git, "ls-tree", "-rlz", commit, "--", *paths])
    files = {}
    total = 0 if app is None else len(app)
    for entry in tree.split(b"\0")[:-1]:
        flags, name = entry.split(b"\t", 1)
        mode, kind, oid, size = flags.split()
        name = name.decode()
        safe(name)
        check(
            kind == b"blob" and mode in (b"100644", b"100755"),
            f"Not a regular file {name!r}",
        )
        total += int(size)
        check(
            total <= 32 * 1024**2 and len(files) + int(app is not None) < 4096,
            "Source exceeds 32 MiB or 4096 files",
        )
        files[name] = (oid, int(size), int(mode, 8) & 0o777)
    if app is not None:
        check(
            not any(n.split("/")[0].lower() == "app" for n in files),
            "Reserved app path",
        )
    for path in paths:
        check(
            path in files
            or (
                path not in steps
                and any(path == "." or n.startswith(path + "/") for n in files)
            ),
            f"Missing input {path!r}",
        )
    stream = io.BytesIO()
    with (
        gzip.GzipFile(fileobj=stream, mode="wb", mtime=0) as gz,
        tarfile.open(fileobj=gz, mode="w|", format=tarfile.USTAR_FORMAT) as tar,
    ):
        # Only the offline planner verifier supplies these already verified bytes.
        if app is not None:
            entry = tarfile.TarInfo("app")
            entry.size, entry.mode = len(app), 0o755
            tar.addfile(entry, io.BytesIO(app))
        with sp.Popen(
            [*git, "cat-file", "--batch"], stdin=sp.PIPE, stdout=sp.PIPE
        ) as proc:
            for name, (oid, size, mode) in files.items():
                proc.stdin.write(oid + b"\n")
                proc.stdin.flush()
                check(
                    proc.stdout.readline().split()
                    == [oid, b"blob", str(size).encode()],
                    "Unexpected Git object",
                )
                data = proc.stdout.read(size)
                check(
                    len(data) == size and proc.stdout.read(1) == b"\n",
                    "Incomplete Git object",
                )
                entry = tarfile.TarInfo(name)
                entry.size, entry.mode = size, mode
                tar.addfile(entry, io.BytesIO(data))
            proc.stdin.close()
            check(proc.wait() == 0, "Git read failed")
    check(stream.tell() <= 8 * 1024**2, "Archive exceeds 8 MiB")
    return commit, stream.getvalue()


def prepare(
    repo,
    revision,
    runner,
    out,
    include,
    step,
    artifact,
    *,
    app=None,
    service_port=None,
    max_lease_seconds=None,
):
    check(
        runner != "operator" and re.fullmatch(r"[a-z][a-z0-9-]{0,31}(?<!-)", runner),
        "Invalid runner",
    )
    check(
        1 <= len(step) <= 8 and all(len(s) <= 100 and s.endswith(".sh") for s in step),
        "Expected 1–8 shell scripts",
    )
    check(
        1 <= len(artifact) <= 4
        and len(set(a.lower() for a in artifact)) == len(artifact),
        "Expected 1–4 distinct artifacts",
    )
    for name in step + artifact:
        check(
            re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", name)
            and name not in ("source.tar.gz", "project"),
            "Invalid script or artifact name",
        )
    commit, source = archive(repo, revision, include, step, app=app)
    manifest = dict(
        revision=commit,
        runner=runner,
        sha256=hashlib.sha256(source).hexdigest(),
        steps=step,
        artifacts=artifact,
    )
    if service_port is not None:
        check(
            type(service_port) is int and 1024 <= service_port <= 65535,
            "Service port must be an integer from 1024 to 65535",
        )
        manifest["service_port"] = service_port
    # Appended last and omitted when absent, so earlier plan digests are unchanged.
    if max_lease_seconds is not None:
        check(max_lease_seconds == 7200, "Only a 7200 second lease limit is supported")
        check(service_port is None, "An extended lease excludes a private service")
        manifest["max_lease_seconds"] = max_lease_seconds
    out.mkdir(mode=0o700)
    for name, data in [
        ("source.tar.gz", source),
        ("project.json", json.dumps(manifest).encode()),
    ]:
        with os.fdopen(
            os.open(out / name, os.O_WRONLY | os.O_EXCL | os.O_CREAT, 0o600), "wb"
        ) as f:
            f.write(data)
    return manifest


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("repo", "revision", "runner"):
        parser.add_argument("--" + key, required=True)
    parser.add_argument("--service-port", type=int, metavar="PORT")
    parser.add_argument("--max-lease-seconds", type=int, choices=[7200])
    parser.add_argument("--out", required=True, type=Path)
    for key in ("include", "step", "artifact"):
        parser.add_argument("--" + key, required=True, action="append")
    try:
        print(json.dumps(prepare(**vars(parser.parse_args()))))
    except (ValueError, OSError, sp.CalledProcessError) as exc:
        parser.error(str(exc))
