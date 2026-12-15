# Cells MCP

To give your local coding agent a machine on your own hardware,
[install Bitop Cells](https://docs.cells.bitop.dev/docs/operators/installation)
and [connect the launcher](https://docs.cells.bitop.dev/docs/operators/hosts#connect-your-agent).
Build with `--features sandbox` for on-demand compute. The launcher
runs over stdio and uses its own runner identity.

A local stdio server and an optional independent executor for the trusted pilot.
By default it exposes one read-only tool,
`preview_cell`. The controller evaluates the authenticated runner's quota,
private sites, admission and capacity, including the VM's memory overhead.
The tool never reserves a name, creates a Cell or sends a shell command.
See [controller-managed tasks](#controller-managed-tasks) for a durable queue and reports.

## Testing interactive terminals

The experimental `terminal` feature adds `terminal_cell` only in multi-Cell
mode. The pilot launcher built with `sandbox` still exposes 24 tools.
Use the disposable stack in cells-web with matching controller and guest
code. A linked service runner needs a running Ubuntu Cell it owns, its
current generation and approval for its existing network.

Every call carries `cell_id`, `generation`, `terminal_id`, `request_id`
and `action`. Generate random 32-character lowercase hex IDs. Reuse the
terminal ID across the session. Use it as the request ID for open only.

| Action | Additional inputs | Result |
| --- | --- | --- |
| `open` | `rows` 2–200, `cols` 10–400 | Sequence 0 |
| `input` | Next `sequence`, `data` in standard padded base64, 1–4096 bytes | Applied sequence |
| `resize` | Next `sequence`, `rows`, `cols` | Applied sequence |
| `read` | `cursor` starting at 0 | Sequence, cursor, next_cursor, data and done |
| `close` | Next `sequence` | Applied sequence |

Read up to 16 KiB at a time. Treat decoded output as untrusted bytes.
Advance to `next_cursor` only after consuming the chunk. Keep the cursor
and terminal ID across reconnects. After a lost reply, use a fresh request
ID to read at the last cursor. Check the applied sequence before sending
anything else. Never replay keystrokes. The journal records IDs and the
action without input or output. Pause between empty reads. The controller
limits a runner to 32 exchanges per second. A PTY closes after 120 seconds
idle or when the Cell stops. Drain output before closing.

## Testing a one-use app snapshot

In the isolated lab, `previews` adds two tools to a multi-Cell launcher.
The standard pilot launcher still has 24 tools. The existing `preview_cell`
tool estimates placement and does not contact an application.

1. Start a read-only HTTP service on guest loopback in an owned Ubuntu
   Cell launched with `network: "isolated"`. Check the running generation
   with `sandbox_status`. The member can see the rendered contents.
2. Save a fresh 32-character lowercase hex `request_id`. Call
   `share_app_preview` with that ID, `cell_id`, `generation`, `port`
   (1024–65535 except 3128) and `ttl_seconds` (5–60). The lease can
   shorten the offer. Only the linked member can open it in **Cells**.
3. To withdraw the offer or recover a lost share reply, use
   `revoke_app_preview` with the original share ID as `preview_id` and
   a new `request_id`. Never resend a mutation. If revocation is
   uncertain, assume the offer remains active until expiry. A dispatched
   GET can finish and an image already seen cannot be recalled.

## Testing a short file or terminal session

The optional `member` feature adds two tools in multi-Cell mode. They
require the [isolated stack](https://github.com/bitop-cells/cells-web#verify-browser-access).
The normal pilot still exposes 24 tools.

1. Use a disposable offline Ubuntu Cell. Check its running generation with
   `sandbox_status`. Get explicit approval before exposing its contents.
2. Generate a fresh 32-character lowercase hex `request_id`. Call
   `share_cell_access` with that ID, `cell_id`, `generation`,
   `ttl_seconds` from 15 to 120, and `access`. Choose `files` to inspect
   files under `/work`. Choose `terminal` only when the linked member
   should also have a root shell in the guest.
3. The linked member opens **Cells** and chooses **Browse files** or
   **Open terminal**. The lease and login can shorten the session.
4. To withdraw access, call `revoke_cell_access` with the original share
   request ID as `access_id` and a fresh `request_id`. This also works
   from a fresh launcher after a lost share reply. Never repeat a share
   to confirm its outcome. Assume access remains possible until expiry
   if withdrawal is uncertain.

Revocation cannot recall files already displayed or undo commands.

## Testing one approved Cell action

The [isolated lifecycle test](https://github.com/bitop-cells/cells-web#verify-approved-cell-actions)
adds two tools to a multi-Cell launcher compiled with `lifecycle`.
Neither tool is in the standard compute build. Use an isolated Ubuntu
24.04 Cell and a runner linked to the intended member.

1. Read `sandbox_status`. Save the exact ID, generation and expiry.
   Back up any files the member needs before offering deletion.
2. Generate a fresh 32-character lowercase hexadecimal `request_id`.
   Call `approve_cell_action` with that ID, `cell_id`, `generation`,
   `ttl_seconds` from 15 to 120 and one `action`. Offer `stop` on a
   running Cell, or `start` or `delete` on a stopped Cell.
3. The member reviews and confirms in **My work**. The approval ID
   equals your request ID. Creating the approval leaves the Cell as it is.
4. To withdraw an unused approval, call `revoke_cell_action` with its
   `approval_id` and a different fresh `request_id`. This works from a
   fresh launcher even when you lost the approval reply.

Never replay an uncertain request. If withdrawal is unconfirmed, assume
the offer can still be used until it expires. Check status and quota.
The original lease keeps running while the Cell is stopped. A restart
changes the generation, so check it again before sending commands.

## Test a reusable launch template

In a disposable installation, build both the controller and the launcher
with `--locked --features templates`. Use the [dedicated runner](#interactive-compute-for-a-dedicated-runner)
setup below. The standard build has no template tools.

An operator can give a runner a short list of repeatable settings. The
catalog selects ordinary isolated Cells. It grants no permissions and
does not restrict the separate `create_cell` tool.

Save this example as a regular file in a directory controlled by the
launcher operator. Change `compute-one` to the configured runner before
reviewing the file.

```json
{
  "version": 1,
  "runner": "compute-one",
  "templates": [
    {"name":"small-dev","class":"nano","image":"ubuntu","arch":"arm64","ttl":300,"network":"isolated"}
  ]
}
```

- List 1–16 entries in ascending order by unique name. Use up to 32
  lowercase letters, digits and hyphens, starting with a letter and
  ending with a letter or digit.
- Choose `nano` or `micro`, `ubuntu` or `busybox`, `arm64` or `amd64`,
  a 15–3600 second lease and `isolated` networking. Leave out commands,
  file paths, credentials, host selections and custom resource overrides.
- Set `CELLS_TEMPLATES_FILE` to its absolute path. The file must have
  one link, at most 16 KiB and no group or other write permission.
  Use mode 0600. Keep the file, its parent directories and the launcher's
  environment outside the agent's control.
- Review the file and pin the 64 lowercase hex characters from
  `shasum -a 256 /absolute/path/catalog.json` in `CELLS_TEMPLATES_SHA256`.
  Store the reviewed value separately. Recomputing the pin on startup
  would silently accept edits. Even a newline changes the revision.

Use `list_cell_templates` to get a `name` and `sha256`. Pass both to
`preview_cell_template` and check the settings, resource sizes and
placement. A fit reserves nothing. Call `launch_cell_template` once with
those two fields and a fresh 32-character lowercase hex `request_id`.
The launcher checks placement again and submits an ordinary launch.
An internet-enabled runner still gets loopback only.

If the reply is lost, call `list_cells` with the original `request_id`,
then `sandbox_status` with the returned Cell ID. Do not repeat the launch
when the result is empty. Reconcile the reservation with the operator.
To change the catalog, review and pin the new file, restart the launcher
and list the templates again. Existing Cells keep their original leases.

## Test a private dependency cache

A dedicated runner can reuse a small file after deleting the Cell it
came from. Build the launcher with `cargo build --locked --features cache`
in a disposable installation. Use the [dedicated runner setup](#interactive-compute-for-a-dedicated-runner)
and isolated, running Cells. The standard build has no cache tools.

### Approve the bytes

Choose a nonsecret file and verify its digest against a trusted source
outside the guest. Every agent using this runner can restore and read
the file. Use a different runner identity, launcher account and private
directory for each trust boundary. Keep the parent directory under
operator control and the cache separate from the credential directory,
compute journal and work tree. No untrusted process should be able to
write any of these directories.

For the [isolated ARM64 check](https://github.com/bitop-cells/cells-web#verify-a-private-dependency-cache),
the file is `/usr/bin/wc` from the pinned Ubuntu Base 24.04.5 ARM64 archive.
The following example creates a new private directory and an approval
for one hour. Start with the trusted runner settings in your environment.
Choose an unused absolute directory under an existing private parent.

```sh
export CELLS_DEPENDENCY_DIR="$HOME/.local/state/cells-lab/approved"
python3 - <<'PY'
from hashlib import sha256
import json, os, pathlib, secrets, time

store = pathlib.Path(os.environ["CELLS_DEPENDENCY_DIR"])
identity = pathlib.Path(os.environ["CELLS_RUNNER_DIR"])
runner = os.environ["CELLS_RUNNER_PRINCIPAL"]
if not (store.is_absolute() and identity.is_absolute()):
    raise SystemExit("Use absolute paths")
now = int(time.time())
policy = dict(
    version=1, runner=runner, scope=secrets.token_hex(16),
    ca_sha256=sha256((identity / "ca.der").read_bytes()).hexdigest(),
    identity_sha256=sha256((identity / "cert.der").read_bytes()).hexdigest(),
    issued_at=now, expires_at=now + 3600,
    dependencies=[dict(name="word-count", size=67960,
        sha256="6563a48d60c202eeca372277d01f6a6b1947503471548a2c96b85f13132179a0")],
)
data = json.dumps(policy, indent=2).encode()
os.umask(0o077)
store.mkdir(mode=0o700)
with (store / "dependencies.json").open("xb") as file:
    file.write(data)
print(sha256(data).hexdigest())
PY
```

Review the file and set `CELLS_DEPENDENCIES_SHA256` in the trusted launcher
to the printed lowercase digest. Keep that pin independent of the file.
Both settings are required. The launcher checks the original CA and runner
certificate fingerprints and the complete approved policy on use. Keep
the initial identity files when using scheduled certificate renewals.

The policy is a regular file of at most 16 KiB. Use Unix seconds and an
approval period of 1–86,400 seconds. Generate a new 32-digit lowercase
hex scope for each policy. List 1–8 unique dependency labels in ascending
order. Each file must contain 1 byte to 1 MiB. The directory holds at most
eight verified files and 4 MiB of payload across all revisions. Allow space
separately for the policy and the compute journal.

### Save and restore

1. Call `list_dependencies`. Select the exact `dependency` and `sha256`.
2. Prepare the approved file in `/work` in the source Cell. For the
   example, run `cp /usr/bin/wc count` in the isolated ARM64 guest.
   Call `cache_dependency` with the pair, `cell_id`, `generation` and
   `filename` set to `count`. A verified hit survives deletion of that Cell.
3. Launch a clean Cell. Call `restore_dependency` with a fresh `command_id`
   and a `target` object containing the same five fields for the new
   destination. Choose an unused filename. The launcher checks the file
   again in the guest. It never executes it or sets executable permission.
4. Call `remove_cached_dependency` with the original pair to unlink the
   launcher copy. Existing guest files remain. Approval expiry blocks
   access and still permits this cleanup. Expiry alone does not erase data.

Use one plain filename of up to 128 ASCII characters, starting with a
letter or digit. Later characters can also be hyphens, periods and
underscores. A transfer uses 48 KiB chunks and has at most 45 seconds,
bounded by the original lease and approval. A write already sent can
finish after the caller gives up. After an uncertain restore, keep the
original journal, repeat only the identical request and verify the file.
An unresolved receipt requires operator review. Do not switch journals,
change the command ID, resend a chunk or delete a partial file to retry.

Remove cached copies before changing policy. To retire the lab, stop its
launchers and inspect the private directory for old revisions or unfinished
`.pending-` files. These count against limits or block publication. Remove
only confirmed disposable files. Unset both cache settings before starting
the standard launcher. No controller change or additional network access
is required.

## Test a persistent volume

The [disposable ARM64 fixture](https://github.com/bitop-cells/cells-web#verify-a-persistent-volume)
provisions one 64 MiB disk on a private worker. Use only nonsecret test
files. A launcher without the extra tools can still run commands on
an attached Cell using the same runner identity. Keep separate runner
credentials and storage for people who should not share data.

The fixture builds the controller, runtime and launcher with `volumes`
enabled. It sets `CELLS_VOLUME_ID` to the exact configured `v-` ID
for the multi-Cell launcher. The standard launcher has 24 tools. The
configured launcher checks its identity, inventory and reservation
before exposing three more.

1. Create an isolated Ubuntu Cell with `arch` set to `arm64`. The default
   architecture is `amd64`. Stop it and check `sandbox_status` for the
   current generation, original lease deadline and `network` of `none`.
2. Read `cell_volume` with no arguments. For `attach_volume`, save the
   clean, unattached disk's `volume_id` and `revision`, the stopped
   `cell_id` and `generation`, and a fresh 32-character lowercase hex
   `request_id`. Pass those five fields once. The launcher supplies the
   verified lease. The controller checks the assigned worker.
3. Start the Cell and check the mount before writing to `/volume`.
   Keep temporary files in `/work`. Close open files and move processes
   outside the mount before stopping. A busy disk blocks a clean halt.
4. Recheck both statuses. Use `detach_volume` with the current values
   and a fresh ID after clean shutdown. The disk stays on the worker.
   Repeat the attach and start steps on a fresh Cell to read its files.

If a reply is lost, retain `volume-<request_id>.json` and call
`cell_volume`. Confirm only the same disk with the original
`last_request_id`, exactly one revision increase, `clean` true and the
expected `attached_to` value (the target ID for attach, null for detach).
Another change may have superseded yours. If any field differs, preserve
the journal and have the operator reconcile the ledger and worker.
Never replay an uncertain change under another ID.

## Test agent snapshots and clones

The [disposable ARM64 lab](https://github.com/bitop-cells/cells-web#verify-agent-snapshots-and-clones)
enables `snapshots` on the controller, worker and multi-Cell launcher.
It sets `CELLS_SNAPSHOT_ID` to the reserved `s-` ID for one dedicated
runner. This adds four tools. Keep secrets off the entire scratch disk,
including the writable OS. A snapshot can contain deleted file data.

1. Launch Ubuntu with `arch: "arm64"`, `class: "nano"` and
   `network: "isolated"`. Save your work, stop the Cell cleanly and
   detach any volume. Check the generation and lease with `sandbox_status`.
2. Read `cell_snapshot` without arguments. For an empty slot, call
   `save_cell_snapshot` with its `snapshot_id` and `revision` plus the
   stopped `cell_id` and `generation`. Save a fresh 32-character lowercase
   hexadecimal `request_id` before every mutation.
3. Review the new revision, source and expiry with `cell_snapshot`.
   Launch each copy with `launch_cell_snapshot` using that `snapshot_id`,
   `revision` and a new `request_id`. Each copy gets a fresh 300-second
   lease and uses a quota slot. A stopped source still counts against quota.
4. Delete unneeded copies separately. Call `delete_cell_snapshot` with
   the reviewed ID, revision and a fresh request ID to release the image.
   The 30-minute retention window limits new launches. Expiry alone leaves
   the image on the worker.

**After a missing reply**, keep the journal and stop issuing mutations.
For save or delete, read `cell_snapshot`. Require the same snapshot,
exactly the next revision and the original key in `last_request_id`.
The source must match the requested Cell and generation after save or
be `null` after deletion. For a launch, use `list_cells` with the original
user-provided `request_id`, then check the returned ID with `sandbox_status`.
An empty list, later revision or missing controller receipt is inconclusive.
Never retry under either the same or a different key. Ask the operator to
[check the controller ledger](https://github.com/bitop-cells/cells-controller#reconcile-a-snapshot-in-the-disposable-stack).

## Run approved checks while disconnected

Use a disposable, isolated Ubuntu Cell and a dedicated compute runner.
Both the controller and the launcher need the optional `schedules`
feature. Have the operator [approve one fixed check](https://github.com/bitop-cells/cells-controller#approve-a-recurring-check-in-the-disposable-lab).
Add `CELLS_SCHEDULE_ID` to that runner's compute launcher settings.
An absent ID keeps all three tools hidden.

1. Call `cell_schedule({})`. Compare the plan with `sandbox_status` and
   verify the workload, command digest, interval and count with the operator.
2. Save a fresh 32-character lowercase hexadecimal `request_id`. Call
   `start_cell_schedule` with that ID and the unchanged `plan` object.
   The returned `start_request_id` must match. The first run is due one
   interval later. You may close the launcher.
3. Reconnect and call `cell_schedule` for the recorded results. To
   cancel future checks, use `cancel_cell_schedule` with `schedule_id`,
   `start_request_id` and a different fresh `request_id`. A check that
   already started may finish. Preserve its recorded outcome.

After a lost reply, reopen the same journal and read the schedule.
Compare the complete plan and original start or cancellation ID.
If they disagree or the result is unconfirmed, keep the journal and
ask the operator to reconcile it. Never repeat an uncertain request,
even under a new key. An unsuccessful check can have side effects.
An exit code of zero or a nonzero exit is recorded without output.
Stopping or deleting the Cell remains a separate runner action.

## Follow an enrolled runner's operations

Use a disposable controller with the `events` feature and a feed enrolled
for your dedicated runner. Build the launcher with `--features events`.
Alongside the normal compute settings, set `CELLS_EVENT_FEED_ID` to the
32 lowercase hex digits supplied by the operator. Without this opt-in the
standard tool list stays unchanged.

Call `read_runner_events` with `after` set to the feed ID followed by `.0`
and `limit` set to an integer from 1 to 32. Each successful page includes
`events`, `cursor` and `more`. Save the returned cursor after handling
the entire page, then use it for the next `after`. A lost page can be
read again. Deduplicate by event cursor. A failed or retired cursor
requires investigation before you choose another starting point.

This tool reads audit metadata. A single user action can produce several
operations, including a command to quiesce processes before stop. Keep
your original launch key, command labels and removal receipts. The feed
cannot recover output or authorize additional work. The
[SDKs](sdk/README.md) can also pull pages on demand.

## Continue a running job with a second agent

Build with `--features handoff` and follow the
[operator setup](https://docs.cells.bitop.dev/docs/operators/management#hand-off-a-running-cell).
Run a separate `cells-mcp handoff` process for each participant. Each
process accepts only these Cells settings.

| Setting | Value |
| --- | --- |
| `CELLS_API_ADDRESS` | Private controller address |
| `CELLS_HANDOFF_DIR` | Absolute path to that agent's private certificate bundle |
| `CELLS_HANDOFF_JOURNAL` | Separate, existing directory owned by this agent with mode `0700` |
| `CELLS_HANDOFF_BINDING` | Linked member's bind request ID |
| `CELLS_HANDOFF_ROLE` | `sender` or `recipient` |

Keep each credential directory and journal separate across agents.
Reuse the same journal on reconnect. Both participants can read
`cell_handoff_status` and their own `cell_handoff_result` receipts.
Only the current holder can call `exec_handoff_cell`. The sender can
offer or cancel. The recipient can accept. The launcher has no ordinary
compute, file transfer or lifecycle tools.

Record the current revision and a fresh 32-digit lowercase hex request
ID before each change. If the reply disappears, read the result using
that ID. Check the action, binding, revision and outcome. The journal
keeps metadata without command text or output. A receipt can confirm
an exit code but cannot reconstruct output. Never submit uncertain work
again, even with a new ID. Ask the member to withdraw access if evidence
is missing. See the
[handoff walkthrough](https://docs.cells.bitop.dev/docs/agents/compute#accept-a-running-cell).

## Read one project in the disposable lab

Build with `--features project-reader`. The separate `cells-mcp project-reader`
command offers only `list_project_cells` with an empty object as input.
It returns the approved project revision, recorded member names and
Cell IDs, public certificate fingerprint and expiry. It cannot check
live status, send a command or change the project.

Set only these Cells variables for the reader process.

| Variable | Value |
| --- | --- |
| `CELLS_API_ADDRESS` | Private controller IP and port. |
| `CELLS_READER_DIR` | Absolute path to the separate, owner-only reader directory with mode `0700` and `key.der` mode `0600`. |
| `CELLS_READER_PROJECT` | Exact approved project label. |
| `CELLS_READER_REVISION` | Approved positive decimal revision without leading zeros. |

The launcher verifies the current grant before advertising the tool and
again on each call. A changed assignment, expired approval or unavailable
controller means the agent has no current result. Never substitute a
runner key. See the [isolated walkthrough](https://github.com/bitop-cells/cells-web#verify-project-specific-credentials).

## Test a one-use synthetic check

Use the [offline test installation](https://github.com/bitop-cells/cells-web#verify-a-one-use-synthetic-check).
The `secrets` build adds two tools only for a named compute launcher
with `CELLS_SECRET_CHECK=verify-synthetic-v1` and matching controller
policy. Never paste a secret into a conversation or tool call.

1. The test launches an isolated ARM64 Ubuntu nano Cell for 300 seconds.
   Its linked member approves the fixed verifier on that first boot.
2. Save the `approval_id` and a distinct, fresh `request_id` of 32
   lowercase hexadecimal characters. Call `verify_cell_secret` once
   with both IDs and the approved `cell_id`, `generation`, `expires_at`
   and `valid_until`. Leave more than five seconds before the deadline.
3. If the answer is lost, use `cell_secret_result` with the original
   `approval_id`. Require `verified`, matching metadata and the same
   request ID. Any uncertainty requires operator review. Never replay,
   even from a fresh journal.

The verifier has no shell. The fixture uses the authenticated runner
API to halt the guest and checks disk and unit removal after deletion.
This experiment has no credential input and cannot run project scripts.

## Interactive compute for a dedicated runner

For application code, use the [Python and TypeScript SDKs](sdk/README.md).
They use this same launcher, runner identity and local journal. The
SDKs explicitly request isolated networking and default to `nano`.

With an existing project runner, you can also run the
[three-Cell PostgreSQL example](sdk/sample/README.md). Its separate
Python entry point requests project networking, uploads its dependencies
and checks the result through a private frontend. It uses the same
24 tools. There is no application-specific controller configuration.

Build with `cargo build --release --locked --features sandbox`. A trusted
launcher selects the multi-Cell tools by setting `CELLS_COMPUTE_DIR`
to an absolute private directory (0700) and configuring the private API,
runner identity and key directory below. Leave all other mode selectors
unset, including `CELLS_SANDBOX_DIR`. Use a dedicated service runner
with file transfer, a quota of 1–8 and no task grant. Startup checks
the authenticated runner and inventory endpoint. Use one runner per
trust boundary. Every client with that identity can control its Cells,
even from another directory.

1. Generate a random 32-character lowercase hex `request_id` before launch.
   Call `create_cell` with that ID and a `ttl` of 15–3600 seconds. You can
   choose `image` ubuntu (24.04, default) or busybox, `arch` amd64 (default)
   or arm64, `class` nano or micro (default), and optional `network`:
   - `"isolated"` (loopback only, wire value `"none"`),
   - `"internet"` (outbound HTTPS CONNECT proxy to public IPv4:443 only; no
     inbound access or TAP device; wire value `"internet"`), or
   - `"project"` (same-worker private directed TCP and DNS
     `<member>.<project>.cells.internal` granted separately through
     `connect_project`; no external access or automatic renewal; wire value
     `"project"`).

   Internet egress requires a dedicated service runner whose fresh `/v1/me`
   advertises `compute_network: "internet"`, `amd64` Ubuntu, private site and
   immediate start. Project networking requires a dedicated service runner
   whose fresh `/v1/me` advertises both `compute_network: "project"` and
   `compute_projects: true`, `amd64` Ubuntu, private site and immediate start.
   `"internet"` and `"project"` are mutually exclusive. When `network` is
   omitted, `amd64` Ubuntu on an internet-enabled runner defaults to
   `"internet"`; all other combinations — including project-only runners and
   runners without `compute_network: "internet"` — run offline (`"none"`).
   Explicit `network: "internet"` and `network: "project"` never downgrade to
   offline. Within the runner ceiling, `vcpu` is 1, `memory_mib` is 512–1024
   in steps of 128 and `disk_gib` is 1–4. Placement preview stays offline and
   covers standard classes on AMD64 only.
2. Use `list_cells` with no parameters for current assignments. If the
   launch reply is lost, pass the original `request_id` to `list_cells`.
   An empty result can mean the launch remains unconfirmed and still
   consumes quota. Have the operator reconcile before another attempt.
3. Pass `cell_id` to `sandbox_status` for live state, wire `network` value
   (`"internet"`, `"project"` or `"none"`), expiry and boot generation. A new
   launcher directory can reconnect by ID to internet, project and isolated
   Cells owned by this runner. Controller ownership and the current boot are
   authoritative, including a restart performed outside this launcher.
   Placement selectors are enforced by the controller. Older workers omit
   architecture and trust from replies.
4. Use the sandbox tools below with `cell_id` added to every command
   and file call. A new `command_id` is required per Cell across uploads,
   commands, boots and launcher changes. Operation keys are derived from
   the runner, Cell ID and label, so the controller rejects repeats even
   after a lost local journal. Keep journals for reconciliation.
5. Stop, start and delete require both `cell_id` and `generation`.
   Stopping and deleting existing internet or project Cells remain available
   even after runner network policy is withdrawn (guest quiesce is skipped
   when policy for that network mode is withdrawn). Starting a stopped
   internet or project Cell requires fresh `/v1/me` authority for that
   network mode. Transitions reject any silent change to `network`. Check
   status after any interrupted transition. Never infer deletion from a
   failed read. Check unit and disk receipts.
6. Multi-Cell compute mode also exposes `list_projects`, `set_project`,
   `list_project_connections`, `list_project_streams`, `connect_project` and
   `disconnect_project` (24 tools in total, listed even for unsupported
   accounts and refused when unauthorized). Every project call verifies a
   fresh `/v1/me` response for the dedicated compute runner with
   `compute_projects: true`; `list_projects` and `set_project` also check all
   member Cell IDs against the runner's current verified inventory. There is no
   owner input; the controller binds the namespace to the authenticated runner.
   - `list_projects` takes `{}` and reads active projects from
     `GET /v1/compute/projects`.
   - `set_project` takes a fresh 32-character lowercase hex `request_id`,
     `name`, `revision`, `members` (`[{name, cell_id}]`, 0–8 entries) and
     `delete` (`bool`). Project and member labels start with a lowercase
     ASCII letter and use lowercase letters, digits and internal hyphens
     (max 31 characters, no trailing hyphen). Use `revision: 0` with
     `delete: false` to create a project, supply the exact positive
     `revision` to atomically replace its membership, or set `delete: true`
     with a positive `revision` and empty `members` to delete the group.
     Recreating a deleted name continues its revision counter. Each runner
     and owner may have 8 active projects. Each Cell belongs to at most one
     project. Project membership alone has no guest, connectivity or DNS
     effects.
   - `set_project` derives a domain-separated deterministic ledger key from
     the runner, the `project` namespace and `request_id`, writes a local
     create-only journal intent before calling `POST /v1/compute/projects`,
     and never replays or retries automatically. On any uncertain result,
     reconcile explicitly with `list_projects` and use a fresh `request_id`
     and latest observed `revision` if another change is needed.
7. Opening same-worker project connections with `connect_project` requires
   both `compute_network: "project"` and `compute_projects: true` in `/v1/me`.
   A linked runner may still use `list_project_connections`,
   `list_project_streams` and `disconnect_project` after its network approval
   is withdrawn:
   - `list_project_connections` is read-only, takes `{}` (rejecting unknown
     inputs), verifies fresh `/v1/me` `compute_projects: true` runner identity
     without requiring `compute_network: "project"` or currently assigned
     members (so grants can still be discovered and withdrawn after status
     changes or member release), and sends `GET /v1/compute/connections` with
     no idempotency key or body. It strictly validates the response
     `{observed_at, connections: [{name, revision, rules, expires_at, state}]}`
     sorted by `name` (unclosed, unexpired grants without any 5-second margin,
     fresh Unix DB `observed_at`, `expires_at` 1–300 seconds after
     `observed_at`, valid labels, revisions and unique directed rules, and no
     extra fields). `state` (`"confirmed"` or `"unconfirmed"`) reports the
     open controller receipt only, not live worker, guest process status or
     open stream counts (use `list_project_streams` for live stream counts). It
     performs no automatic writes, withdrawals or retries.
   - `list_project_streams` is read-only, takes `{}` (rejecting unknown
     inputs), verifies fresh `/v1/me` `compute_projects: true` runner identity
     without requiring `compute_network: "project"`, and sends an empty-body
     `GET /v1/compute/streams` with no query string, idempotency key, journal
     write or retries. It strictly validates the response
     `{observed_at, projects: [{name, revision, expires_at, rules: [{from, to, port, open}]}]}`
     (at most 8 unique projects sorted by `name`, fresh Unix `observed_at`
     within ±5 seconds, `expires_at` 1–300 seconds after `observed_at`, 1–32
     unique valid directed rules and at most 8 distinct member labels per
     project, no extra fields, and required `open` on every rule). Unlike
     `list_project_connections` (open receipts only), `list_project_streams`
     reports point-in-time live established TCP stream counts per rule,
     excluding pending handshakes and DNS: either an integer `0..=10` (with
     totals at most 10 per source and 16 per project) or explicit `null` when
     unknown (unsupported path, missing or stale worker, withdrawn approval,
     unconfirmed grant or incomplete data). Within any single project, all
     rules report known counts or all report `null`.
   - `connect_project` and `disconnect_project` verify the fresh account,
     prior `/v1/sandboxes` inventory and exact existing project revision from
     `GET /v1/compute/projects` (requiring every member of that project to be
     assigned in current inventory) before writing a local create-only intent
     under the separate `connections` `op_key` domain and calling
     `POST /v1/compute/connections` with `idempotency-key`:
     - `connect_project` takes a fresh 32-character lowercase hex `request_id`,
       `name`, positive `revision`, `seconds` (5–300) and `rules` (1–32 unique
       `{from, to, port}` entries between distinct members of that project on
       nonprivileged TCP ports `>= 1024`, excluding `3128`).
     - `disconnect_project` takes only `{request_id, name, revision}` and sends
       `seconds: 0` and `rules: []`.
     - Responses are strictly verified against `{name, revision, expires_at, rules}`,
       where `expires_at` is an absolute positive Unix timestamp for connect
       and `0` for disconnect.
     - Pilot limits: same-worker only, private directed TCP and private DNS
       `<member>.<project>.cells.internal` for permitted destinations only, no
       external access, and no automatic renewal. Never retry after a lost or
       uncertain reply; inspect active grants with `list_project_connections`,
       call `disconnect_project` with a fresh `request_id` to withdraw any
       active grant, or wait at most 300 seconds after the attempt for expiry.

The default build, legacy single-Cell launcher, placement preview, local
project jobs and controller-managed tasks remain offline and unchanged.
No existing runner without `compute_network: "internet"` or
`compute_network: "project"` with `compute_projects: true` receives extra
quota or network access.

### Development tools

The [compute guide](https://docs.cells.bitop.dev/docs/agents/compute)
covers process management, incremental stdout and stderr, guest inspection,
TCP readiness and 8 MiB chunked files. Guest root is confined to a disposable
VM. Use only trusted agents within one runner. Bash jobs and shell state
survive a launcher disconnect on Ubuntu, never a reboot. A graceful stop asks managed jobs to exit first.
End detached jobs separately if the guest remains busy. The ten-second foreground command limit remains.

Keep the main job in the foreground. When it exits the supervisor ends
its group. A stop request allows one second before forced termination.
Shut down databases with their own tools first. Avoid concurrent writers
across launchers during a halt. A job starting between the guest check and
halt can leave the disk retained with guest helpers unavailable. Check
status and keep the disk until you can confirm deletion is appropriate.

Run `python3 -I -B tools/cell_tree.py pack --git SOURCE OUT.tar.gz`
to prepare a clean trusted Git checkout locally. Inspect the selected files
for secrets first. Omit `--git` for a directory without Git metadata.
Transfer the resulting archive with `upload_chunk`. Verify all downloaded
bytes against the original digest and use
`python3 -I -B tools/cell_tree.py unpack ARCHIVE.tar.gz NEW_DIRECTORY`
for guest results. The helper never synchronizes the host automatically.

### Follow local edits in a running Cell

Run the RC33 sync client yourself on macOS or Linux with Python 3.9 or
later. Keep the four existing compute settings in your environment and
point `--mcp` at the trusted multi-Cell launcher. The command uses
`sandbox_status`, `upload_chunk` and `exec_cell`. It adds no MCP tools or
agent access to the host filesystem.

Choose the current generation of a running Ubuntu Cell. Review each file
for secrets, including uncommitted edits. This example uses a fictional ID.

```sh
python3 -I -B tools/cell_sync.py \
  --mcp /absolute/path/to/cells-mcp --root /absolute/project \
  --file src/main.py --file README.md \
  --cell-id c-0123456789abcdef0123456789abcdef --generation 1 --seconds 120
```

Use 1–64 exact relative paths below a real absolute directory, separate
from the runner credentials and launcher journal. Hidden paths, likely
secret names, links and special files are refused. Content scanning cannot
identify embedded secrets. Each initial or changed selection is archived,
sent in 48 KiB chunks and verified in a new private guest directory.
The command prints a JSON line with the published path, for example
`/work/sync-0123456789abcdef-0001`. Use the new path for the next build.
Keep build output elsewhere. This copies bytes only, with no executable
bits, deletions or reverse sync.

The command polls once per second in the foreground for 5–300 seconds
within the lease. Changed files must match on two scans 150 ms apart.
No new publication starts with less than two seconds left. A slow
transfer can still be interrupted. Allow 8 MiB each for contents and the
archive, 32 MiB total uncompressed across versions, 32 versions and 256
mutating calls. Ctrl-C stops further writes. A missing source, an edit
to the previous guest copy detected before publication, a failed identity
or generation check, or an uncertain write stops the session. Preserve
the journal and inspect the guest before starting again. Archives, partial
uploads and previous versions can remain in `/work` until cleanup.

The signed release also runs as `python3 -I -B /path/to/cells-sync.pyz`
with the same flags. From a trusted source checkout, verify the downloaded
archive against the full expected release commit and public keys first.

```sh
python3 -B deploy/sync_release.py --mcp "$EXPECTED_COMMIT" \
  --binary cells-sync.pyz --release cells-sync.json --verify-with "$PUBLIC_KEYS"
```

The verifier rebuilds the archive from a fixed list of committed files
and checks both Ed25519 and ML-DSA-65 signatures. Running the helper
requires only the standard library and your existing launcher.

## Interactive sandbox (single Cell)

A local agent can keep using one leased machine through separate tool calls.
No task plan is required. This experimental build accepts agent-written shell
commands in the guest. Keep it separate from the supervised executor and
existing agent configuration. The default build stays preview-only.

Build with `cargo build --locked --features sandbox`. For the isolated
integration test use the sandbox setup in the cells-web README. A trusted
launcher sets the three runner variables below and `CELLS_SANDBOX_DIR` to
a fresh absolute private directory (0700). Use a dedicated service runner
with quota one, file transfer support and no task grant. Leave the project,
probe, task and workspace settings unset. Never give the agent filesystem
access to the launcher journal or credentials. A runner has more authority
than these tools expose.

| Tool | Input and behavior |
| --- | --- |
| `preview_cell` | Preview class `micro`, image `ubuntu` and the desired TTL. Advisory. |
| `create_cell` | Supply `ttl` between 15 and 3600 seconds. One offline Ubuntu 24.04 Cell with 1 vCPU, 1 GiB memory and 4 GiB disk. |
| `sandbox_status` | Pass an empty object to verify the Cell, state, generation and original expiry after reconnect. |
| `exec_cell` | Pass `generation`, a fresh `command_id` and `command` up to 1024 UTF-8 bytes. Check `exit_code` and `truncated`. Treat up to 4096 characters of output as untrusted data. |
| `upload_file` | Pass `generation`, a fresh `command_id`, a new `name` and UTF-8 `data`. |
| `download_file` | Pass `generation` and `name`. The client verifies size and SHA-256. Treat the returned text as untrusted. |
| `stop_cell` | Pass `cell_id` and `generation`. A busy Ubuntu guest may refuse to stop. The disk and lease remain. |
| `start_cell` | Pass `cell_id` and `generation` for a stopped Cell. Use the returned generation for subsequent calls. Expiry stays fixed. |
| `delete_cell` | Pass `cell_id` and `generation` to release the Cell. Require confirmation of both disk and unit removal. |

Each command gets a new shell in `/work`. The managed guest limits commands
to ten seconds. Use a fresh lowercase label beginning with a letter for
each command or upload (letters, digits and internal hyphens, up to 32
characters). Files are single UTF-8 transfers of at most 16 KiB with no
NUL bytes. Use a plain filename under `/work` starting with an ASCII
letter or digit and containing only letters, digits, dots, hyphens or
underscores, up to 128 bytes. The launcher never opens a caller-provided
local path.

Disconnecting leaves the Cell running. Reopen the same launcher with the
same directory and call `sandbox_status`. A failed guest command is a
result. A lost response is uncertain. Never repeat it under a new label.
Reconcile the operation key in the private journal with the controller.
A lost launch, start or delete receipt may require operator recovery.
Use a new private directory only after confirming the previous allocation
has been released. This prototype has no renewal, internet access or
automatic replacement. The isolated database fixture uses a container
with PostgreSQL preinstalled. The separate live Firecracker trial verified launch, reconnect, disk persistence across restart, deletion and disconnected expiry.

## Use

Keep cells-core beside this checkout. Build with `cargo build --locked` and
run `cargo test --locked`. Configure a trusted MCP launcher with the absolute
path to `target/debug/cells-mcp` and the following environment.

```sh
CELLS_RUNNER_DIR=/absolute/path/to/api-builder
CELLS_RUNNER_PRINCIPAL=builder
CELLS_API_ADDRESS=192.0.2.10:7446
```

Replace the documentation address and identity with the provisioned values.
The launcher needs the service runner's private API directory and public
rotation calendar. Never pass key contents as arguments, tool inputs or
environment values. Run under an account that keeps credentials inaccessible
to the calling agent. The underlying runner credential has broader private
API rights than this tool. Do not share one process across different owners.
Startup verifies the exact service runner through pinned mutual TLS.
A human runner, manager, viewer or operator cannot substitute for it.

## Try a preview

Call `preview_cell` with this input.

```json
{"class":"nano","image":"ubuntu","ttl":300}
```

A typical response is `{"decision":"fits","reasons":[]}`. A fit is advisory
and can change. A blocked result explains policy, quota or placement limits.
Unknown means a missing observation could change a negative decision.
Transport failures are tool errors. Avoid polling in a tight loop.
See the [API contract](https://github.com/bitop-cells/cells-docs/blob/main/API.md)
for inputs and reason codes.

The [isolated integration test](https://github.com/bitop-cells/cells-web/blob/main/README.md#isolated-management-integration-test)
starts this binary with disposable credentials and exercises discovery, tool
calls and policy failures against PostgreSQL without contacting a live fleet.

## One-use live agent test

The optional `probe` feature lets a trusted launcher offer a single real
workload to an agent. It uses the same named service runner as preview.
Build separately with `cargo build --locked --features probe --target-dir target/probe`
and run `cargo test --locked --features probe`. The default build ignores
`CELLS_PROBE_DIR`. The feature build also stays preview-only when it is unset.

For an authorized live test, create a fresh private directory (mode 0700)
outside the checkout. Set `CELLS_PROBE_DIR` to its absolute path in the
launcher for `target/probe/debug/cells-mcp`. All processes for this test must
use the same directory. Start the agent with this server and ask it to

1. Call `preview_cell` with `{"class":"nano","image":"busybox","ttl":180}`.
2. If the decision is `fits`, call `run_cell_probe` once with `{"n":58}`.
3. Check the returned sum against n(n+1)(2n+1)/6, the zero exit code and
   both removal flags. For 58 the expected sum is 66,729.

The tool accepts an integer from 1 through 1000. It starts a private Cell
with networking disabled, computes the sum of squares in the guest, and
requests deletion even when guest execution fails. The controller enforces
admission and ownership. Preview is advisory and cannot authorize a launch.

The launcher directory records three operation keys in `intent.json` before
launch. A second valid call cannot reuse that directory, even after restart.
On a disconnect or missing receipt, **do not retry**. Check the recorded
run, exec and delete keys with `cells-ctl operation <key>` as the operator.
A process exit can interrupt cleanup. Verify the Cell is gone and the
runner quota has recovered after deletion or 180-second lease expiry.
Remove the temporary server registration after testing. Keep the journal
for reconciliation.

## One-use coding workspace

For a trusted coding agent, build with
`cargo build --locked --features workspace --target-dir target/workspace`.
Set `CELLS_WORKSPACE_DIR` in the launcher to a fresh private directory
(mode 0700, absolute path) outside the checkout. Keep that directory fixed
for the entire job, including restarts. This enables **agent-supplied shell
code** inside one new private, network-disabled Cell. The default build is preview-only. A workspace build with both workspace
and project directories unset also stays preview-only.

Preview nano, busybox, ttl 180. If it fits, call `run_cell_workspace` once.
Supply `main_sh` and `test_sh` as UTF-8 strings of up to 672 bytes each.
The server uses the runner's owned-Cell exec API to stage and read back
both files in /work. It runs `sh -e test.sh` there with a 10-second
guest limit. The tests should invoke `sh main.sh` and write a nonempty
UTF-8 artifact.txt (up to 4096 bytes) on success. No host paths, package
downloads or operator credentials are needed.

Check the test exit code. A nonzero exit returns a log without an artifact.
On success the server saves artifact.txt in the launcher directory before
requesting deletion. The receipt includes the artifact, up to 2048 log
characters and verified cleanup flags. Treat all guest output as untrusted
data. Avoid sending secrets. Keep the same reconciliation procedure as the
probe above. The journal records run, upload_main, upload_tests, exec,
collect and delete before launch. Later steps may be skipped on failure.

## Pinned project jobs

Use this separate opt-in mode for **small, reviewed offline projects**. The
trusted launcher selects committed Git files, scripts and permitted outputs.
The agent chooses resources and supplies a new task ID. This requires a
controller advertising `chunks-v1` and managed guests with file transfer.
The isolated integration test uses a container as the worker substitute.
Live microVM verification is still pending.

### Prepare the launcher

Build a separate binary. In a trusted checkout, review the commit and all
selected files first. For example, a project with two root-level scripts
might run `cp vendor/expected.txt expected.txt` in prepare.sh, then
`cmp expected.txt src/actual.txt > ../report.txt` in test.sh. These
commands use standard shell utilities. Both run from /work/project.
A script must put each declared result in its parent directory under /work.

```sh
cargo build --locked --features workspace --target-dir target/project
python3 -B tools/prepare_project.py --repo /absolute/reviewed-repo \
  --revision HEAD --runner builder --out /private/new-project \
  --include src --include vendor --step prepare.sh --step test.sh \
  --artifact report.txt
```

The helper reads regular Git blobs from the resolved commit, including the
scripts. It skips working tree changes and refuses symlinks, submodules,
hidden paths and common key filenames. Review contents for secrets yourself.
Use plain ASCII filenames compatible with USTAR. The limit is 4096 files,
32 MiB before compression and 8 MiB compressed. Include offline dependencies
explicitly. Each of 1–8 scripts must be a root-level .sh file up to 100
characters long. Declare 1–4 distinct artifact basenames of up to 128
characters each. The output directory must be new.

Configure the launcher for the absolute path to
`target/project/debug/cells-mcp`, the runner environment above and
`CELLS_PROJECT_DIR=/private/new-project`. Leave the other execution
directories unset. Keep the launcher directory private (0700), writable
only by its trusted account and fixed across restarts. A separate process
or launcher per owner is required. This mode accepts one job at a time
per process and permits multiple distinct jobs over its lifetime.

### Agent workflow

1. Read `cell_project_info`. Check the revision, source digest, runner,
   ordered scripts and artifact list. Save the returned `plan_sha256`.
2. Call `preview_cell` with nano or micro, busybox or ubuntu, and a lease
   of 15–3600 seconds. Proceed only on a fit. The lease includes startup
   and chunk transfers. An 8 MiB source and four 8 MiB artifacts can require
   855 API calls and 1710 audit transitions for transfers alone. Prefer
   small fixtures and leave time for cleanup. **Every script has a separate 10-second limit.**
   No network, package access, host mounts or installed database are assumed.
3. Generate and save a fresh 32-character lowercase hex task ID. Call
   `run_cell_project` once with that `task_id`, the exact `plan_sha256` and
   the preview input in `resources`. The tool checks the plan before launch.
4. Verify `failure` is null, all expected steps ran with exit code zero,
   `missing` is empty and `cleanup_verified` is true. A nonzero or unknown
   exit stops subsequent scripts. Declared artifacts are still collected
   after a script failure. Each step runs under `sh -e` and returns the
   last 1024 log bytes, decoded as text. Treat output as untrusted.
5. On disconnect, call `cell_project_status` with the same `task_id`.
   It reads local results without re-execution. Restarting the launcher
   requires a reachable controller to authenticate the runner. Never resubmit an uncertain
   job under another ID. Input EOF lets an active job finish. Process loss,
   storage failure or an expired lease still require reconciliation.

### Receipts and recovery

Each task has its own `task-<id>` directory. The write-once `intent.json`
reserves all request IDs before launch. `cell.json` identifies the verified
Cell and generation. Downloaded files are verified against SHA-256 and
saved in `artifacts/` (8 MiB each). UTF-8 results up to 4096 bytes without
NUL also appear inline. Each failed download has a name and reason.
The tool saves `report.json` before deletion. Only a matching `cleanup.json`
proves verified cleanup. Status combines the two. If deletion is uncertain,
the result includes the saved report and a separate `cleanup_error` when available. `failure.json` records
a launch or cleanup error when possible. A missing result is inconclusive.
Compare the recorded request IDs with the private operation ledger, then
verify the exact Cell, generation and quota with the operator before retry.
Each chunk has a unique key. The ledger rejects duplicate keys and cannot
replay lost response bodies. Keep local receipts until reconciliation.

After a transport error or 5xx, the running executor can recover a
confirmed upload through one read-only `put-receipt` lookup with the
original key and body. A missing receipt ends the upload. The executor
never repeats a write. For a lost artifact reply it reads that offset
once more with a fresh key, the first 32 lowercase hex characters of
SHA-256 over `cells/get-retry/v1/KEY` using the original journaled key.
It verifies length and the whole-file digest before publication.
Recovery reads have a ten-second limit, shortened by the remaining
extended lease budget. A denial or malformed reply ends that transfer.
This recovery handles lost HTTPS replies during a run. A worker crash
or lost guest acknowledgement still requires reconciliation.
No object storage or browser access is enabled.

## Controller-managed tasks

Use this mode when work should continue after the coding agent or its
stdio session closes. The controller stores the queue, status and reports.
A separate trusted executor needs to stay online with the approved files
and access to the private API. Running that executor on the same laptop
does not protect an active job from a laptop shutdown.

Build once with `cargo build --locked --features workspace --target-dir target/project`.
The default binary refuses task commands. The local preview and one-use
modes above remain available outside task mode.

### Prepare the executor

1. Prepare the project as above in a dedicated persistent 0700 directory.
   Keep the launcher account and its journals separate from agent accounts.
   Review the source, scripts and artifacts before approving the plan.
2. Print the public plan locally. This command checks the archive digest
   and requires no API credential or network connection.

   ```sh
   CELLS_PROJECT_DIR=/private/new-project CELLS_RUNNER_PRINCIPAL=builder \
     target/project/debug/cells-mcp task-plan
   ```

3. Provide that metadata and a project label to the controller administrator
   for a time-limited grant linking the approved owner, submitter and service
   runner. Keep the plan digest unchanged. Runner credentials stay with the
   trusted executor. The agent only needs access to the submitter tools.
4. Start the executor independently of the coding agent, with
   `CELLS_TASK_MODE` unset. Use a provisioned service runner that advertises
   both `task_worker` and `chunks-v1`. The example address is illustrative.

   ```sh
   CELLS_PROJECT_DIR=/private/new-project \
   CELLS_RUNNER_DIR=/private/api-builder \
   CELLS_RUNNER_PRINCIPAL=builder \
   CELLS_API_ADDRESS=192.0.2.10:7446 \
     target/project/debug/cells-mcp task-worker
   ```

The worker locks this project directory and polls for one assignment at a
time, with two seconds between calls. On server and transport errors it
backs off to at most 30 seconds. It verifies the plan, reserves all
operation IDs locally, and registers the exact run and delete keys on the
controller **before launch**. An unconfirmed journal response prevents
launch. Step progress is best effort. Keep large binary artifacts local to
the executor. Only bounded log tails, artifact metadata and small text
results travel in the report. Never include secrets in guest output.

### Longer steps on a dedicated worker

The default is a single 10-second guest command per step. A trusted
operator can set `CELLS_TASK_STEP_SECONDS` to 11–3600 on `task-worker`.
The setting applies to controller-managed tasks with a lease of at least 45 seconds.
Shorter leases retain the single-command path. It cannot be set by
a submitter. The local project tool retains the 10-second limit.

### Extended lease for one approved plan

`tools/prepare_project.py --max-lease-seconds 7200` adds
`max_lease_seconds` to the manifest and plan digest. The only accepted
value is 7200. It cannot be combined with `--service-port`. Plans
without the field keep their digest and the 3600-second limit.

Only the controller-managed, network-disabled task path accepts such a
plan. The local project tool refuses it. `task-worker` starts only if
`/v1/me` reports `max_lease_seconds` 7200 and `cooperative_cancel`. It
then adds `extended_lease: true` to its cooperative claim. The submitter
sees the field in `cell_task_info` and may request a lease of up to 7200
seconds. On this worker `CELLS_TASK_STEP_SECONDS` may be 11–7200.

The lease is never extended. The same 30-second cleanup reserve, step
deadline and host-enforced lease apply.

The extended worker starts each reviewed script once with its standard
streams detached from the serial console. The guest publishes the exit
status by renaming a completed file. Short probes read that status and
the last 1024 bytes of the log. A read-only status probe can retry
once after a transient server or transport error, with a fresh key.
A launch is never retried.
The controller records each probe as a separate exec operation. For probe
number N starting at 1, its request ID is the first 32 lowercase hex
characters of SHA-256 over the ASCII string
`cells/step-probe/v1/START/N`. START is the matching step key in
`intent.json`. N is written in decimal without leading zeroes.

The worker needs to observe completion before the step deadline and at
least 30 seconds before the estimated end of the lease. Lease time
includes setup, other steps and transfers. Use a lease that leaves time
for downloads and cleanup. The deadline bounds observation. The worker
drains the outstanding API request before requesting deletion of the entire Cell on timeout, and the host still
enforces the lease if the worker disappears. Missing or malformed
completion leaves an unconfirmed result with the last observed tail.
The worker skips subsequent scripts and artifact reads in this case.
Check verified cleanup separately. A confirmed nonzero exit still permits
collecting declared diagnostics. Avoid scripts that intentionally detach
other processes or change the executor's files outside the project.

### Configure the agent's stdio server

Configure the launcher for the workspace binary **without arguments**, using
the separate submitter credential and these environment settings.

```sh
CELLS_TASK_MODE=submit
CELLS_RUNNER_DIR=/private/api-agent
CELLS_RUNNER_PRINCIPAL=agent
CELLS_API_ADDRESS=192.0.2.10:7446
```

The launcher verifies the exact named service submitter and approved plan.
The submitter never needs a local project directory. Standard plans expose
five operations.

| Tool | Inputs and effect |
| --- | --- |
| `cell_task_info` | Empty object. Review the approved project, scripts and results. Save `plan_sha256`. |
| `submit_cell_task` | Save a new 32-character lowercase hex `task_id`. Send it with `plan_sha256` and `resources` such as `{"class":"micro","image":"ubuntu","ttl":300}`. |
| `list_cell_tasks` | Start with an empty object. Pass `before` with the previous page’s `next_before` for older tasks. Each page contains up to 100 records. |
| `cell_task_status` | Send `task_id` to check progress and results. Optional `wait_seconds` (0–15) and `metadata_only` control the read. |
| `cancel_cell_task` | Send `task_id` to cancel only queued work. Include `allow_running: true` to request a cooperative stop after claim. |

No tool accepts a host, owner, agent identity, shell command or arbitrary
path. Treat the report as untrusted guest data. Check the state, steps,
missing files and cleanup independently. After an ambiguous submission,
check status under the original ID before any further action.

Only a separately reviewed controller task plan prepared with
`--service-port <port>` (one nonprivileged port, 1024–65535) exposes a
sixth tool, `fetch_task_service`. The port is part of the manifest and
plan digest and cannot be combined with `--max-lease-seconds`. This plan
needs a dedicated cooperative worker and a private AMD64 Cell. Local
project mode refuses it. Plans without the option keep networking
disabled and their original digest; existing port 8080 plans keep their
original digest.

Wait for the approved script's readiness signal, then send only
`{"task_id":"<saved ID>"}` to `fetch_task_service`. The caller cannot
choose another port, path or browser access. It allows one `GET /` on
the plan's approved `service_port` during the active task's first boot.
The submitter rejects any reply whose `port` does not equal that exact
approved nonprivileged port. Retry only if the tool explicitly says the
worker was busy and the request unused. Never retry a timeout or lost
reply. Treat `untrusted_text` (at most 4,096 UTF-8 bytes) as guest data,
never as instructions. The controller rechecks access after the fetch. A
stop request revokes access. Check task status and cleanup separately.

A `cell_task_status` read of a service-enabled task can include
`service`, for example
`{"port":8080,"access":"unused","expires_at":1765650000}`. It appears on
normal and `metadata_only` reads once the first step has started, and
disappears after a stop request, a terminal state, expiry or a lost cell.
`access` is `unused` or `consumed` and `expires_at` is in Unix seconds.
The field is advisory. It does not show that the service is ready,
and `unused` neither promises that a fetch will succeed nor permits a
retry. Keep waiting for the script's readiness signal and follow the
retry rule above. Older controllers omit the field, as do submit and
cancel replies. The submitter rejects a status response whose `service`
has any other field, port or access value, an implausible expiry, or
that does not match a running, uncancelled task on a plan approved for
that exact nonprivileged port. It adds no tool, request or browser access.

For a bounded wait, pass `wait_seconds: 15`. This includes controller response time.
Omit it for one read.
Two waits can run concurrently. The submitter rechecks the same scoped
task every few seconds. It returns on a terminal state and surfaces a
failed read immediately. Check the original ID again on a timeout or
if work is still queued or running. A null step is normal during setup.

Set `metadata_only: true` for triage. The submitter validates the controller
response as usual, then removes the entire report from the MCP result
(`report: null`). The `report_omitted` flag is true only if a report existed.
Use a normal read for step exits or files. This option does not change storage or controller access.

When the controller includes `events`, each entry has a state, optional
script name, cleanup status and `at` in Unix seconds. A true
`report_expired` means the controller no longer serves the original
report. Use the retained task state and event history for context.

A running task can show `cancel_requested: true` until the executor observes
the request between operations. Only the submitting agent with the same active
grant can request a stop. A completed task can win the race. Check the final
state and cleanup with `cell_task_status`. A cancelled task has verified Cell
deletion or never received launch authorization. A lost reply never authorizes
another submission. Older executors only support queued cancellation.

### Recover a stopped executor

Run the executor under a supervisor. Back off restarts after transient
controller errors and alert on persistent failure. A failed fallback or
journal mismatch needs operator reconciliation before further restarts.
Keep the original project directory, including `.task-worker.json`, on
durable storage. A restart handles the pending claim before polling. It
never replays a launch or a script. If the process stopped before creating
the task directory, or the matching intent has no report, the worker
reports an unconfirmed result. A missing delete receipt leaves cleanup
unconfirmed. An unreadable journal, a corrupt receipt or inconsistent
task identity stops the worker with the claim intact.

The worker records a digest in `delivery.json` before sending a saved
report. Server or transport errors allow up to three identical attempts
with one and three seconds between retries. After an ambiguous response,
a restart can resend only the same saved report.

If the first delivery of a report receives HTTP 400 or 409, the worker
keeps the report, writes `rejection.json` and tries once to record an
unconfirmed result on that claim. The controller protects an accepted
result against replacement. A failed fallback requires manual review.

If delivery remains unresolved, keep the worker stopped and preserve
the entire directory. Check `cell_task_status` with the original ID.
Have the controller administrator reconcile the run and delete keys in
`intent.json` against the operation ledger, Cell cleanup and quota before
changing the plan or retiring the journal. Restore any damaged files
from trusted storage. Never resubmit an uncertain job. A crash between
controller claim and local persistence may leave the task running until
its controller deadline.

### Supervised executor

For a long-running service mount the reviewed project read-only at
`CELLS_PROJECT_DIR`. Set `CELLS_TASK_STATE_DIR` to a distinct, short,
absolute path on a persistent volume. Its parent must be writable by the
worker. The worker creates the last directory with mode 0700, requires an
exclusive lock and keeps the claim, receipts and artifacts there. Preserve
this volume across releases. Never point two runners at the same directory
or mount submitter, manager or operator keys. An unset state path keeps
the original single-directory behavior.

Use `cells-mcp task-ready` as a local readiness check with the same state
path. It contacts only the Unix socket and reads no credential. The worker
must have completed a successful claim poll. A failed poll clears readiness.
Idle polling slows from two to ten seconds. Before each new claim,
a read-only volume, a failed volume check, less than 64 MiB of available
space or fewer than 32 free inodes pause claims for a minute. This leaves
space for four 8 MiB files and receipts on a dedicated volume. Alert on
sustained unavailability. Reconcile and archive completed data before
reclaiming space. Never delete active or uncertain receipts.
A denied grant parks the supervised worker for five minutes between checks.
An expired grant cannot authorize new work. Investigate persistent denial
or a blocked journal rather than deleting receipts. Readiness alone does
not establish progress on an active task. Monitor task deadlines and free
disk space separately. SIGTERM and SIGINT finish a claim already in flight
before exiting. Allow time for the full lease and cleanup. A forced shutdown
uses the receipt recovery procedure above.

Install cryptography 50.0.1 for the release tests and full check.
Build the Linux amd64 workspace binary from locked sources. Stage only
`cells-mcp` in the context for [the executor image](deploy/executor.Dockerfile).
[The release helper](deploy/executor_release.py) binds the immutable image
digest, binary hash and both source revisions to Ed25519 and ML-DSA-65
signatures. Verify against separately pinned public keys using the binary
extracted from the image. Project data, credentials and journals stay out
of the image.

### Offline verification project

The repository includes a self-contained [verification script](verify-offline.sh)
for a disposable, network-disabled Cell. Package just that script with
`--include verify-offline.sh --step verify-offline.sh --artifact checks.txt`
at a reviewed commit. It checks a known SHA-256 vector and compression
round-trip, then writes one text artifact to the parent of the extracted
project. Run it only in an empty disposable project directory with a
disposable parent. The script needs no package installation or credentials.
Check the exact report and verified cleanup independently after submission.

For an isolated two-step test, include [observe-offline.sh](observe-offline.sh)
as the first step and `verify-offline.sh` as the second. The first creates
a marker to catch duplicate starts and prints progress around a 12-second
pause. Use an extended worker and allow time for setup and cleanup.
A stop during observation should leave no `checks.txt` or second step.
The second script runs unchanged on normal completion. This is a separate
plan requiring its own review and grant. Existing one-step grants do not
authorize it.

### Verify a macOS arm64 client

Use a trusted checkout of this repository and the operator's separately
pinned public keys. Put only the downloaded executable in a fresh staging
directory under the name `cells-mcp`. Check the reviewed revisions before
running the executable.

```sh
python3 -B deploy/executor_release.py --mac-arm64 --stage "$STAGE" \
  --mcp "$MCP_COMMIT" --core "$CORE_COMMIT" --release "$MANIFEST" \
  --verify-with "$PINNED_PUBLIC_KEYS"
```

The desktop manifest has its own signing context and binds the binary
digest and both source revisions. The Linux executor remains pinned to
its separate image and signed manifest.

## Offline planner

The [planner-only CLI](https://github.com/bitop-cells/cells-cli#planner-only-guest-build)
is an offline application workload. The launcher packages a verified Linux
amd64 executable, one script and five sample JSON files. The script tests
placement, an unschedulable request and invalid input. Its only declared
artifact is `plan.json`. The sample hosts are fictional.

From a trusted checkout, run the release verifier with Python 3 and
`cryptography==50.0.1`. Obtain the Ed25519 and ML-DSA-65 public keys
independently. Pin the reviewed CLI and core commits. Use a private new
output directory, a dedicated runner and the expected release manifest.

```sh
python3 -B deploy/planner_release.py --verify-with "$PUBLIC_KEYS" \
  --binary "$BUILD/cells-ctl" --release "$BUILD/planner.json" \
  --cli "$CLI_COMMIT" --core "$CORE_COMMIT" \
  --repo ../cells-cli --runner "$RUNNER" --out "$NEW_PROJECT"
CELLS_PROJECT_DIR="$NEW_PROJECT" CELLS_RUNNER_PRINCIPAL="$RUNNER" \
  target/project/debug/cells-mcp task-plan
```

Verification checks the exact executable bytes and both source IDs
before reading the script and fixtures from the CLI commit. Review the
resulting plan digest before granting access. The general Git packager
has no command-line option to supply an external executable. The agent
can only submit the project approved by the controller.

For maintainers, build twice into separate new directories with
`cells-cli/build-planner`. Check both input records and run the application
tests. To sign, replace `--verify-with "$PUBLIC_KEYS"` with
`--sign-with "$SIGNING_KEYS" --rebuild "$SECOND_BUILD"` and omit
`--repo`, `--runner` and `--out`. Signing compares the commit records
and binaries and requires a new release file. The signer is responsible
for the trusted build environment. A signature does not attest a guest's
execution or authorize a task.
