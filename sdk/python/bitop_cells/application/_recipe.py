"""A closed, offline recipe. No client-supplied commands, paths or networking."""
from hashlib import sha256
from importlib import resources
import json
from pathlib import Path
from typing import Any

from .. import _models as m
from .._stdio import _object
from ._wire import PROFILE, ROLES, RULES, SECONDS

FILES = {"db": ("database.sh", "seed.sh"), "api": ("service.pl",), "web": ("service.pl",)}
_BASE = """set -eu
test "$(uname -m)" = x86_64
test ! -e /work/sample-pg && test ! -L /work/sample-pg || exit 1
for tool in tar gzip bash timeout sha256sum; do command -v "$tool" >/dev/null; done
"""
_HTTP = "perl -MIO::Socket::INET -MPOSIX -e 1"
CHECKS = {
    "db": _BASE + """if [ "$(id -u)" = 0 ]; then
    command -v setpriv >/dev/null
    command -v chown >/dev/null
    id 65534 >/dev/null
fi
test ! -e /work/sample-db && test ! -L /work/sample-db""",
    "api": _BASE + _HTTP,
    "web": "command -v timeout >/dev/null && " + _HTTP,
}
QUERY = "bash /work/seed.sh read"
_UNPACK = """set -eu
umask 022
cd /work
test ! -e sample-pg
test ! -L sample-pg
echo '{sha}  {name}' | sha256sum -c - >/dev/null
tar --no-same-owner -xzf {name}
sample-pg/bin/psql --version >/dev/null"""
# The guest refreshes permitted listeners once per second. Only the sample's
# read-only GET can be polled here. There is a single journaled guest command.
PROBE = """timeout -k 1 7 bash -c '
while true; do
    if body=$(perl /work/service.pl probe {project}); then echo "$body"; exit 0; fi
    sleep 0.2
done'"""
SERVE = {"db": "exec bash /work/database.sh",
         "api": "exec perl /work/service.pl api {project}",
         "web": "exec perl /work/service.pl web {project}"}
SEED = "bash /work/seed.sh"


def digest(value: Any) -> str:
    data = json.dumps(value, sort_keys=True, allow_nan=False, separators=(",", ":"))
    return sha256(data.encode()).hexdigest()


class Recipe:
    def __init__(self) -> None:
        bundle = resources.files("bitop_cells.application")
        self.data = {name: bundle.joinpath(name).read_bytes().decode("utf-8")
                     for files in FILES.values() for name in files}
        for body in self.data.values():
            m.require(m.text_size(body, 16384) > 0)
        hashes = {name: sha256(body.encode()).hexdigest() for name, body in self.data.items()}
        manifest = json.loads(bundle.joinpath("manifest.json").read_bytes(), object_pairs_hook=_object)
        m.fields(manifest, "version sha256 binary")
        binary = manifest["binary"]
        m.fields(binary, "api.tgz db.tgz")
        for entry in binary.values():
            m.fields(entry, "bytes sha256")
            m.require(m.number(entry["bytes"], 1, 8 << 20)
                      and m.matches(r"[0-9a-f]{64}", entry["sha256"]), "dependency manifest")
        m.require(m.number(manifest["version"], 1, 1) and manifest["sha256"] == hashes,
                  "application manifest")
        self.payloads: dict[str, bytes] = {}
        self.plan: dict = dict(version=1, roles=list(ROLES), launch=PROFILE, files=FILES,
                               sha256=hashes, binary=binary, rules=RULES, seconds=SECONDS,
                               workload_sha256=digest([CHECKS, _UNPACK, SERVE, SEED, PROBE, QUERY]))
        self.id = digest(self.plan)

    def prepare(self, path: Path) -> None:
        """Validate both compressed archives before any launcher or allocation."""
        m.require(path.is_absolute() and path.is_dir(), "dependency directory")
        payloads = {}
        for name, entry in self.plan["binary"].items():
            source = path / name
            m.require(source.is_file() and not source.is_symlink(), "dependency")
            with source.open("rb") as stream:
                data = stream.read(entry["bytes"] + 1)
            m.require(len(data) == entry["bytes"] and sha256(data).hexdigest() == entry["sha256"],
                      "dependency digest")
            payloads[name] = data
        self.payloads = payloads

    def unpack(self, role: str) -> str:
        name = role + ".tgz"
        return _UNPACK.format(name=name, sha=self.plan["binary"][name]["sha256"])
