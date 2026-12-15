# Python and TypeScript SDKs

Launch an isolated Cell and run commands from a trusted local application.
Both packages start one [compute launcher](../README.md#interactive-compute-for-a-dedicated-runner)
over stdio. The launcher handles mutual TLS, runner authorization, command
journaling and controller requests. The SDK packages use only their
language runtimes. The TypeScript declarations ship with the Node module.

See the [walkthrough](https://docs.cells.bitop.dev/docs/agents/sdk) for
complete examples, including how to reconnect after a lost launch reply.

For a separate Python example that explicitly requests project networking,
see [Deploy a three-Cell application](sample/README.md). It starts a web
frontend, an API and PostgreSQL from a pinned offline bundle. The example
requires an existing project runner. The client methods below still
request isolated networking.

## Install from source

Use a matching checkout of `cells-core` beside `cells-mcp`. In
`cells-mcp` build the launcher with
`cargo build --release --locked --features sandbox`. Set up a
[dedicated compute runner](https://docs.cells.bitop.dev/docs/operators/hosts#connect-your-agent).
Use the ordinary multi-Cell configuration on macOS or Linux.

Run these commands from the directory where you develop your application.
Set `MCP` to the absolute path of this checkout.

```sh
python3 -m venv .venv
.venv/bin/python -m pip install "$MCP/sdk/python"
.venv/bin/python -c 'from bitop_cells import Client'
```

```sh
npm pack --ignore-scripts "$MCP/sdk/node"
npm install --ignore-scripts ./bitop-cells-0.1.0.tgz
node --input-type=module -e "import { Client } from '@bitop/cells'"
```

Use Python 3.9 or newer, or Node 22 or newer with ES modules. Install
from the checkout. These packages have no dependency on public registry
releases of Bitop Cells.

## Connect

Python uses `with Client(**config) as client:`. In Node use
`const client = await Client.connect(config)` and `await client.close()`
in a `finally` block.

| Setting | Value |
| --- | --- |
| `executable` | Absolute path to the trusted `cells-mcp` binary |
| `address` | Private controller host and port, for example `192.0.2.10:7446` |
| `runner` | Dedicated service principal such as `dev-agent` |
| `credentials` | Absolute path to that runner's private credential directory |
| `journal` | Absolute path to its separate persistent compute journal |
| `timeout` in Python or `timeoutMs` in Node | Per RPC, default 180 seconds or 180000 milliseconds |

Use two existing owner-only directories with mode `0700`. Keep their
parents trusted. Each application runs with the full authority of its
local runner. Keep the credentials and journal beyond the reach of
untrusted code. Give each independent launcher its own journal. Open a
new client in each process. A Python child cannot use its parent's client.

## Public API

| Task | Python | Node and TypeScript |
| --- | --- | --- |
| Preview AMD64 capacity | `preview(size="nano")` | `preview({ size: 'nano' })` |
| Read assignments | `list_cells()` or `list_cells(key)` | `listCells()` or `listCells(key)` |
| Launch | `create(key, arch="arm64", ttl=300)` | `create(key, { arch: 'arm64', ttl: 300 })` |
| Find the original launch | `recover(key, ttl=300)` | `recover(key, { ttl: 300 })` |
| Get live state | `status(id)` | `status(id)` |
| Run a command | `exec(cell, text, command_id=label)` | `exec(cell, text, { commandId: label })` |
| Add a new file in `/work` | `upload(cell, name, data, command_id=label)` | `upload(cell, name, data, { commandId: label })` |
| Read a file from `/work` | `download(cell, name)` | `download(cell, name)` |
| Change state | `stop(cell)`, `start(cell)` | `stop(cell)`, `start(cell)` |
| Verify removal | `delete(cell)` | `delete(cell)` |

Both clients default to `nano`, `ubuntu`, `amd64` and a 300-second lease.
They always request `isolated` networking. A Cell reports `network="none"`.
The other supported choices are `micro`, `busybox` and `arm64`. A launch
lease is 15–3,600 seconds. Use the same size, image and TTL for recovery.
The status response omits architecture. Check `uname -m` in the guest if
architecture matters. Ordinary placement preview is advisory and targets AMD64.

Calls return immutable values with the same snake_case result fields.
Inventory only contains `id` and `name`. Use `status` to get a Cell.
Pass the returned Cell to the next operation. Stop preserves its generation
and lease. Start adds one to the generation and keeps the original expiry.

A command is at most 1,024 UTF-8 bytes. Check `exit_code` and `truncated`.
Handle `untrusted_output` and `untrusted_text` as data. Text transfers use
plain filenames and up to 16 KiB of UTF-8. The complete JSON request must
also fit 72 KiB after escaping. The SDK checks transfer sizes and hashes.

## Keep a recovery record

Generate a launch key with `request_id()` or `requestId()` and save it
before calling `create`. Use `command_id()` or `commandId()` for each
command or upload. Keep those labels unique for that Cell across restarts.
The launcher checks the journal, and the controller enforces its own
operation history. Closing the client leaves the lease running.

If a sent mutation fails, including an MCP tool error, the SDK raises
`OutcomeUnknown` with `operation`, `kind` and `reference`. The client
closes before another queued mutation can run. Keep the journal. Reconnect
and inspect the outcome. A local input error is a Python `ValueError` or
JavaScript `TypeError`. Connection and read failures raise `CellsError`.
Catch `OutcomeUnknown` first because it is a subclass of `CellsError`.

- Recover a launch with `recover` using the original key. The launcher
  filters on the full runner-bound request key. The SDK checks the
  matching assignment and the live profile. An empty list is inconclusive.
- Inspect `status` after a lost start or stop. Check the original lease
  and expected generation. For an upload, compare the downloaded bytes.
- For uncertain command execution or deletion, ask the operator to check
  the recorded operation. Only a matching receipt with `disk_removed` and
  `unit_removed` both true verifies deletion.

Never retry an uncertain change, even with another ID. A timeout, process
interruption or client exit cannot cancel work already dispatched.

## Subscribe to runner events

The disposable `events` build adds one opt-in read. Supply the enrolled
feed ID in `event_feed_id` (Python) or `eventFeedId` (Node) when connecting.
Use `read_events(after, limit=16)` or `readEvents({ after, limit: 16 })`
for one page. Omitting `after` starts at enrollment. A cursor belongs to
one feed. Preserve the full string.

`subscribe_events` and `subscribeEvents` yield immutable, nonempty pages
one at a time. The maximum is eight pages per iteration, with 1–32 events
per page. Use `max_pages` or `maxPages` to lower that bound. By default
iteration stops at the current tail. A positive `wait_seconds` or
`waitSeconds` up to 30 allows another poll every half second during that
window. A call already in progress has its own RPC timeout.

Process the events in cursor order and commit the page cursor with your
work. On `CellsError`, reconnect with the last committed cursor. A read
does not replay a mutation. Repeated reads can return the same events.
Use the event cursor for deduplication and `operation_id` only to pair
transitions inside the feed. The original operation receipts still
govern recovery.

## Verify the packages

From `cells-mcp`, install the locked TypeScript compiler with
`npm ci --prefix sdk/tooling --ignore-scripts`. Use a Python environment
with pip, setuptools and wheel. Run `./sdk/check` to build and install
both packages in a temporary directory, exercise the shared stdio peer
and compile a strict TypeScript consumer. With mypy 1.18.2 installed,
`SDK_MYPY=1 ./sdk/check` also checks the wheel and a Python consumer.
See [the signed guest check](https://github.com/bitop-cells/cells-web#verify-python-and-typescript-clients)
for the separate end-to-end test.
