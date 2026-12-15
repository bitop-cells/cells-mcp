"""Build and check the two offline application dependencies on the client."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory
import uuid

HERE = Path(__file__).resolve().parent
BUILDER = "buildpack-deps@sha256:7286017ac31692014459a94b55d8e4278b5dc9a0960ee961a11a44574d82deb8"
SOURCE = "9d5cd8633043b75740d5d59749c6b7365e6aeb53c47098b1a5e80bb18f87881a"


def check(path, size, digest):
    if path.is_symlink() or not path.is_file() or path.stat().st_size != size:
        raise ValueError(f"Missing or unexpected {path.name}")
    if sha256(path.read_bytes()).hexdigest() != digest:
        raise ValueError(f"Wrong SHA-256 for {path.name}")


def prepare(context, source, output):
    source = source.resolve(strict=True)
    check(source, 25_628_437, SOURCE)
    if output.exists() or output.is_symlink():
        raise ValueError("Select a new output directory.")
    if not os.getuid():
        raise ValueError("Run the client build as an ordinary user.")
    manifest = HERE.parent / "python/bitop_cells/application/manifest.json"
    expected = json.loads(manifest.read_bytes())["binary"]
    docker = ["docker", "--context", context]
    endpoint = subprocess.check_output([*docker, "context", "inspect", context, "--format",
                                        "{{.Endpoints.docker.Host}}"], text=True, timeout=10).strip()
    if not endpoint.startswith("unix:///"):
        raise ValueError("Choose a local Docker context with a Unix socket.")
    container = "cells-example-" + uuid.uuid4().hex
    with TemporaryDirectory(prefix=".cells-build-", dir=output.parent) as temp:
        built = Path(temp).resolve()
        if any(":" in str(path) or "\n" in str(path) for path in (source, built, HERE)):
            raise ValueError("Select simple local build and input paths.")
        command = [*docker, "run", "--rm", "--name", container, "--pull=never",
                   "--platform=linux/amd64", "--network=none", "--read-only", "--cap-drop=ALL",
                   "--security-opt=no-new-privileges", "--pids-limit=192", "--memory=2g",
                   "--tmpfs=/tmp:rw,exec,nosuid,nodev,size=1200m,mode=1777",
                   "--user", f"{os.getuid()}:{os.getgid()}",
                   "-v", f"{source}:/source.tar.bz2:ro", "-v", f"{HERE}/build.sh:/build.sh:ro",
                   "-v", f"{built}:/output", BUILDER, "sh", "/build.sh"]
        try:
            subprocess.run(command, check=True, timeout=1200)
        except (KeyboardInterrupt, subprocess.TimeoutExpired):
            subprocess.run([*docker, "rm", "-f", container], check=False, timeout=20)
            raise
        for filename in ("api.tgz", "db.tgz"):
            record = expected[filename]
            check(built / filename, record["bytes"], record["sha256"])
        output.mkdir(mode=0o700)
        for filename in ("api.tgz", "db.tgz"):
            with (output / filename).open("xb") as dest:
                os.fchmod(dest.fileno(), 0o600)
                with (built / filename).open("rb") as src:
                    shutil.copyfileobj(src, dest)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--context", default="default", help="Local Docker context")
    parser.add_argument("--source", type=Path, required=True, help="PostgreSQL 16.16 source tar.bz2")
    parser.add_argument("--output", type=Path, required=True, help="New private output directory")
    args = parser.parse_args()
    try:
        prepare(args.context, args.source, args.output.absolute())
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        parser.exit(1, f"Build failed. {exc}\n")
    print(f"Verified both AMD64 dependencies in {args.output.absolute()}")


if __name__ == "__main__":
    main()
