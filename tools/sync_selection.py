"""Read an explicit set of local files for one-way sync. No discovery or writes."""

from contextlib import ExitStack, contextmanager
from functools import wraps
import os
from pathlib import Path
import stat

from tools.cell_tree import ARCHIVE_MAX, PATH_MAX, check, secret, validate


FILES_MAX = 64
_READ = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY


def _safe_io(method):
    @wraps(method)
    def guarded(*args, **kwargs):
        try:
            return method(*args, **kwargs)
        except FileNotFoundError:
            message = "Required file or directory is missing"
        except (OSError, UnicodeError, RuntimeError):
            # Path.resolve() reports symlink loops as RuntimeError before 3.13.
            message = "Cannot access the selection safely"
        # Raise outside the handler so __context__ cannot expose the host path.
        raise ValueError(message)

    return guarded


def _selection(files):
    check(
        isinstance(files, list) and 1 <= len(files) <= FILES_MAX,
        "Select 1 to 64 files",
    )
    paths, seen = {}, {}
    for name in files:
        check(isinstance(name, str) and len(name) <= PATH_MAX, "Invalid filename")
        try:
            parts = validate(name)
        except ValueError:
            parts = None  # cell_tree errors include the rejected path.
        check(parts and all(not p.startswith(".") for p in parts), "Unsafe selected path")
        # Only directories with identical spelling may be shared by two paths.
        for i in range(1, len(parts) + 1):
            prefix = "/".join(parts[:i])
            key = prefix.casefold()
            directory = i < len(parts)
            check(
                key not in seen or (directory and seen[key] == prefix),
                "Conflicting selected paths",
            )
            seen[key] = prefix if directory else None
        paths[name] = parts
    return paths


def _identity(st):
    return st.st_dev, st.st_ino


def _version(st):
    return (
        _identity(st), st.st_mode, st.st_nlink, st.st_uid, st.st_gid,
        st.st_size, st.st_mtime_ns, st.st_ctime_ns,
    )


@contextmanager
def _walk(fd, parts, blocked=()):
    """Start at / or an open directory. Never follow a source path component."""
    with ExitStack() as stack:
        parents = []
        for part in parts:
            fd = os.open(part, _READ | os.O_DIRECTORY, dir_fd=fd)
            stack.callback(os.close, fd)
            current = _identity(os.fstat(fd))
            check(current not in blocked, "Protected directory")
            parents.append(current)
        yield fd, tuple(parents)


def _guard(area, source):
    # A launcher path can be an alias. Compare both directions by identity, even
    # on a case-insensitive volume where resolve() may preserve different case.
    check(
        isinstance(area, Path) and area.anchor == "/" and ".." not in area.parts,
        "Expected an absolute protected directory",
    )
    target = area.resolve(strict=True)
    with _walk(None, target.parts) as (_, chain):
        check(_identity(area.stat()) == chain[-1], "Protected directory changed")
        check(
            chain[-1] not in source and source[-1] not in chain,
            "Source overlaps a protected directory",
        )
        if area != target:
            check(
                all(_identity(p.stat()) != source[-1] for p in area.parents),
                "Source contains a protected alias",
            )
        return chain[-1]


def _stat(parent, leaf):
    return os.stat(leaf, dir_fd=parent, follow_symlinks=False)


def _read(parent, leaf, remaining):
    st = _stat(parent, leaf)
    check(stat.S_ISREG(st.st_mode) and st.st_nlink == 1, "Unsafe file type or link")
    check(0 <= st.st_size <= remaining, "Selection exceeds 8 MiB")
    stamp = _version(st)
    fd = os.open(leaf, _READ, dir_fd=parent)
    try:
        check(_version(os.fstat(fd)) == stamp, "File changed before reading")
        with os.fdopen(fd, "rb", closefd=False) as stream:
            data = stream.read(st.st_size + 1)
        check(
            len(data) == st.st_size and _version(os.fstat(fd)) == stamp,
            "File changed during reading",
        )
        check(_version(_stat(parent, leaf)) == stamp, "File replaced during reading")
        return data, stamp
    finally:
        os.close(fd)


class Selected:
    """Pin the source and protected directories, but allow editor saves between scans.

    Pass the runner credential and journal directories as protected. Treat any
    ValueError as terminal for this sync session and keep previous guest copies.
    """

    @_safe_io
    def __init__(self, root: Path, files: list[str], protected: list[Path]):
        check(
            isinstance(root, Path) and root.anchor == "/" and len(root.parts) > 1
            and all(not p.startswith(".") and not secret(p) for p in root.parts[1:]),
            "Expected a safe canonical absolute source directory",
        )
        check(isinstance(protected, list), "Expected protected directories")
        self._paths = _selection(files)
        self._root = root
        with _walk(None, root.parts) as (_, source):
            self._source = source
            self._guards = {area: _guard(area, source) for area in protected}

    @contextmanager
    def _base(self):
        with _walk(None, self._root.parts) as (fd, source):
            check(source == self._source, "Source directory changed")
            for area, pin in self._guards.items():
                check(_guard(area, source) == pin, "Protected directory changed")
            yield fd

    @_safe_io
    def scan(self) -> dict[str, bytes]:
        """Return the complete selection or raise ValueError on any failure."""
        result, checked = {}, []
        remaining = ARCHIVE_MAX
        blocked = self._guards.values()
        with self._base() as base:
            for name, parts in self._paths.items():
                with _walk(base, parts[:-1], blocked) as (parent, chain):
                    data, stamp = _read(parent, parts[-1], remaining)
                    checked.append((parts, chain, stamp))
                    remaining -= len(data)
                    result[name] = data

        # Reopen from / so a renamed ancestor or a change to an earlier file
        # while reading a later one invalidates the entire batch.
        with self._base() as base:
            for parts, chain, stamp in checked:
                with _walk(base, parts[:-1], blocked) as (parent, current):
                    check(current == chain, "Selected parent changed")
                    check(
                        _version(_stat(parent, parts[-1])) == stamp,
                        "File changed during scan",
                    )
        return result
