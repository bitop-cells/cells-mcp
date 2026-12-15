"""One deployment per private state directory. Run plan before up."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import sys

from .. import _models as m
from .._client import CellsError, _directory
from ._deploy import Deployment
from ._journal import Journal, JournalError
from ._recipe import Recipe, digest
from ._state import Blocked, State
from ._wire import Launcher

ACTIONS = ("plan", "up", "status", "verify", "disconnect", "down")


def _identity(path: Path) -> tuple:
    info = _directory(path)
    m.require(path.resolve(strict=True) == path, "private directory")
    return str(path), info.st_dev, info.st_ino


def run(action: str, state: Path) -> dict:
    recipe = Recipe()
    if action == "plan":
        return dict(plan=recipe.id, **recipe.plan)
    if action == "up":
        recipe.prepare(Path(os.environ["CELLS_APP_BUNDLE"]))
    exe = Path(os.environ["CELLS_MCP"])
    credentials = Path(os.environ["CELLS_RUNNER_DIR"])
    journal = Path(os.environ["CELLS_COMPUTE_DIR"])
    runner = os.environ["CELLS_RUNNER_PRINCIPAL"]
    address = os.environ["CELLS_API_ADDRESS"]
    m.require(exe.is_absolute() and exe.is_file() and os.access(exe, os.X_OK), "launcher")
    paths = [_identity(path) for path in (credentials, journal, state)]
    m.require(len({path[1:] for path in paths}) == 3, "separate directories")
    sha = hashlib.sha256()
    with exe.open("rb") as stream:
        for block in iter(lambda: stream.read(1 << 20), b""):
            sha.update(block)
    target = digest([address, runner, str(exe), sha.hexdigest(), paths])
    with Journal(state) as book:
        client = Launcher(executable=exe, credentials=credentials, journal=journal,
                          address=address, runner=runner)
        with client:
            client.check_tools()
            saved = State(book, recipe, target, action == "up")
            app = Deployment(saved, recipe, client)
            actions = {"up": app.up, "status": app.inspect, "verify": app.verify,
                       "disconnect": app.disconnect, "down": app.down}
            return actions[action]()


def main() -> int:
    parser = argparse.ArgumentParser(description="Run the private three-Cell PostgreSQL sample.")
    parser.add_argument("action", choices=ACTIONS)
    parser.add_argument("--state", type=Path, help="Separate existing private 0700 directory")
    args = parser.parse_args()
    if args.action != "plan" and not args.state:
        parser.error("use --state with an absolute path to your deployment directory")
    try:
        answer = run(args.action, args.state)
    except Blocked as error:
        message = str(error)
    except CellsError as error:
        message = f"{error} Keep both journals and use status. Never replay uncertain work."
    except JournalError:
        message = "Private state is unavailable, busy or invalid. Preserve the directory."
    except (OSError, ValueError, KeyError, TypeError, OverflowError, RuntimeError):
        message = "Check the private configuration, recipe and recorded target. Preserve both journals."
    else:
        print(json.dumps(answer, sort_keys=True))
        return 0
    print(message, file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
