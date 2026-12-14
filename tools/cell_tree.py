"""Local, offline tree transfer for interactive Cells.

pack:   an explicitly selected directory, or the tracked files of a clean Git
        HEAD, into a deterministic tar.gz no larger than the guest file limit.
unpack: a guest tar.gz into a new directory as ordinary files.

No network, no shell, no credentials. The caller moves the archive itself.
"""

import argparse
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess as sp
import tarfile

ARCHIVE_MAX = 8 * 1024**2  # cells-runtime/src/guest.rs MAX
TOTAL_MAX = 32 * 1024**2  # uncompressed file bytes
STREAM_MAX = TOTAL_MAX + 8 * 1024**2  # decompressed tar, headers included
FILES_MAX = 4096
ENTRIES_MAX = 8192  # files and directories visited while packing
DEPTH_MAX = 32
PATH_MAX = 1024

NAME = re.compile(r"[A-Za-z0-9_.][A-Za-z0-9_.+@=,-]{0,254}")
SECRET_NAMES = {
    ".env", ".netrc", ".npmrc", ".pypirc", ".git-credentials", ".htpasswd",
    ".pgpass", ".dockercfg", "credentials", "credentials.json",
    "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519",
    ".ssh", ".aws", ".gnupg", ".kube", ".docker",
}  # fmt: skip
SECRET_SUFFIXES = (
    ".pem", ".key", ".p12", ".pfx", ".der", ".jks", ".keystore", ".kdbx",
    ".tfstate", ".tfvars",
)  # fmt: skip
EXAMPLE_SUFFIXES = (".example", ".sample", ".template")


def check(ok, message):
    if not ok:
        raise ValueError(message)


def secret(part):
    p = part.lower()
    if p.endswith(EXAMPLE_SUFFIXES):
        return False
    return (
        p in SECRET_NAMES
        or p.startswith((".env.", "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"))
        and not p.endswith(".pub")
        or p.endswith(SECRET_SUFFIXES)
        or p.split(".")[0] in ("secret", "secrets")
    )


def validate(path):
    """Return path split into parts or raise for anything unsafe."""
    parts = path.split("/")
    check(
        0 < len(parts) <= DEPTH_MAX and len(path.encode()) <= PATH_MAX,
        f"Path too long or deep {path!r}",
    )
    for part in parts:
        check(
            NAME.fullmatch(part) and part not in (".", ".."),
            f"Unsafe path {path!r}",
        )
        check(part.lower() != ".git", f"Git internals {path!r}")
        check(not secret(part), f"Likely secret {path!r}")
    return parts


class Tree:
    """Ordered regular files with collision, count and size limits."""

    def __init__(self):
        self.files, self.dirs, self.total = {}, set(), 0

    def add(self, path, data, executable=False):
        parts = validate(path)
        key = path.casefold()
        check(key not in self.files and key not in self.dirs, f"Collision {path!r}")
        for i in range(1, len(parts)):
            parent = "/".join(parts[:i]).casefold()
            check(parent not in self.files, f"Collision {path!r}")
            self.dirs.add(parent)
        self.total += len(data)
        check(len(self.files) < FILES_MAX, f"More than {FILES_MAX} files")
        check(self.total <= TOTAL_MAX, f"More than {TOTAL_MAX} bytes")
        self.files[key] = (path, data, executable)

    def archive(self):
        stream = io.BytesIO()
        with (
            gzip.GzipFile(fileobj=stream, mode="wb", mtime=0) as gz,
            tarfile.open(fileobj=gz, mode="w|", format=tarfile.PAX_FORMAT) as tar,
        ):
            for path, data, executable in sorted(self.files.values()):
                info = tarfile.TarInfo(path)
                info.size, info.mode = len(data), 0o755 if executable else 0o644
                tar.addfile(info, io.BytesIO(data))
        out = stream.getvalue()
        check(len(out) <= ARCHIVE_MAX, f"Archive exceeds {ARCHIVE_MAX} bytes")
        return out


def from_directory(root):
    tree, entries = Tree(), 0
    root_fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)

    def walk(fd, prefix):
        nonlocal entries
        for name in sorted(os.listdir(fd)):
            entries += 1
            check(entries <= ENTRIES_MAX, f"More than {ENTRIES_MAX} entries")
            path = prefix + name
            validate(path)
            st = os.stat(name, dir_fd=fd, follow_symlinks=False)
            if stat.S_ISDIR(st.st_mode):
                check(path.count("/") + 1 < DEPTH_MAX, f"Too deep {path!r}")
                sub = os.open(
                    name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd
                )
                try:
                    walk(sub, path + "/")
                finally:
                    os.close(sub)
                continue
            check(stat.S_ISREG(st.st_mode), f"Not a regular file {path!r}")
            check(st.st_nlink == 1, f"Hard link {path!r}")
            check(st.st_size <= TOTAL_MAX - tree.total, f"Too large {path!r}")
            f = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
            with os.fdopen(f, "rb") as file:
                again = os.fstat(file.fileno())
                check(
                    stat.S_ISREG(again.st_mode) and again.st_nlink == 1
                    and (again.st_dev, again.st_ino) == (st.st_dev, st.st_ino),
                    f"Changed while reading {path!r}",
                )
                data = file.read(TOTAL_MAX - tree.total + 1)
            tree.add(path, data, bool(st.st_mode & 0o111))

    try:
        walk(root_fd, "")
    finally:
        os.close(root_fd)
    check(tree.files, "No files")
    return tree


def from_git(repo):
    git = [
        "git", "--no-replace-objects", "--literal-pathspecs", "-C", str(repo),
        "-c", "core.fsmonitor=false", "-c", "core.untrackedCache=false",
    ]  # fmt: skip
    top = sp.check_output([*git, "rev-parse", "--show-toplevel"], text=True).strip()
    check(Path(top).resolve() == Path(repo).resolve(), "Not a repository top level")
    commit = sp.check_output(
        [*git, "rev-parse", "--verify", "HEAD^{commit}"], text=True
    ).strip()
    dirty = sp.check_output(
        [*git, "status", "--porcelain", "-z", "--untracked-files=no"]
    )
    check(not dirty, "Tracked files differ from HEAD")
    listing = sp.check_output([*git, "ls-tree", "-rlz", commit])
    entries = []
    for entry in listing.split(b"\0")[:-1]:
        flags, name = entry.split(b"\t", 1)
        mode, kind, oid, size = flags.split()
        name = name.decode()
        validate(name)
        check(
            kind == b"blob" and mode in (b"100644", b"100755"),
            f"Not a regular file {name!r}",
        )
        entries.append((name, oid, int(size), mode == b"100755"))
    check(len(entries) <= FILES_MAX, f"More than {FILES_MAX} files")
    check(sum(e[2] for e in entries) <= TOTAL_MAX, f"More than {TOTAL_MAX} bytes")
    tree = Tree()
    with sp.Popen([*git, "cat-file", "--batch"], stdin=sp.PIPE, stdout=sp.PIPE) as p:
        for name, oid, size, executable in entries:
            p.stdin.write(oid + b"\n")
            p.stdin.flush()
            header = p.stdout.readline().split()
            check(header == [oid, b"blob", str(size).encode()], "Unexpected object")
            data = p.stdout.read(size)
            check(len(data) == size and p.stdout.read(1) == b"\n", "Short object")
            tree.add(name, data, executable)
        p.stdin.close()
        check(p.wait() == 0, "Git read failed")
    check(tree.files, "No files")
    return tree, commit


def read_archive(raw):
    """Parse a guest tar.gz with bounded decompression into a Tree."""
    check(len(raw) <= ARCHIVE_MAX, f"Archive exceeds {ARCHIVE_MAX} bytes")
    plain = io.BytesIO()
    with gzip.GzipFile(fileobj=io.BytesIO(raw)) as gz:
        while chunk := gz.read(1 << 16):
            plain.write(chunk)
            check(plain.tell() <= STREAM_MAX, "Decompressed archive too large")
    plain.seek(0)
    tree = Tree()
    with tarfile.open(fileobj=plain, mode="r:") as tar:
        for index, member in enumerate(tar):
            check(index < ENTRIES_MAX, "Too many archive entries")
            check(member.size >= 0 and member.sparse is None, "Invalid archive entry")
            if member.type == tarfile.DIRTYPE:
                validate(member.name.rstrip("/"))  # created implicitly by files
                continue
            check(
                member.type in (tarfile.REGTYPE, tarfile.AREGTYPE),
                f"Not a regular file {member.name!r}",
            )
            check(member.size <= TOTAL_MAX - tree.total, "Too large")
            tree.add(member.name, tar.extractfile(member).read())
    return tree


def unpack(raw, dest):
    tree = read_archive(raw)
    dest = Path(dest)
    check(dest.parent.is_dir(), "Destination parent does not exist")
    dest.mkdir(mode=0o700)  # FileExistsError: never write into an existing path
    try:
        for path, data, _ in sorted(tree.files.values()):
            parts = path.split("/")
            parent = dest.joinpath(*parts[:-1])
            parent.mkdir(mode=0o755, parents=True, exist_ok=True)
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
            with os.fdopen(os.open(parent / parts[-1], flags, 0o600), "wb") as f:
                f.write(data)
    except BaseException:
        shutil.rmtree(dest)
        raise
    return dict(files=len(tree.files), bytes=tree.total, dest=str(dest))


def write_new(path, data):
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
    with os.fdopen(os.open(path, flags, 0o600), "wb") as f:
        f.write(data)


def pack(source, out, *, git=False):
    commit = None
    if git:
        tree, commit = from_git(source)
    else:
        tree = from_directory(source)
    data = tree.archive()
    write_new(out, data)
    summary = dict(
        files=len(tree.files),
        bytes=tree.total,
        archive_bytes=len(data),
        sha256=hashlib.sha256(data).hexdigest(),
        out=str(out),
    )
    if commit:
        summary["commit"] = commit
    return summary


ERRORS = (ValueError, OSError, tarfile.TarError, EOFError, sp.CalledProcessError)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("pack", help="directory or clean Git HEAD to new tar.gz")
    p.add_argument("--git", action="store_true", help="tracked files at HEAD")
    p.add_argument("source", type=Path)
    p.add_argument("out", type=Path)
    u = sub.add_parser("unpack", help="guest tar.gz into a new directory")
    u.add_argument("archive", type=Path)
    u.add_argument("dest", type=Path)
    args = parser.parse_args(argv)
    try:
        if args.command == "pack":
            result = pack(args.source, args.out, git=args.git)
        else:
            with open(args.archive, "rb") as f:
                result = unpack(f.read(ARCHIVE_MAX + 1), args.dest)
    except ERRORS as exc:
        parser.exit(1, f"cell_tree: {exc}\n")
    print(json.dumps(result))


if __name__ == "__main__":
    main()
