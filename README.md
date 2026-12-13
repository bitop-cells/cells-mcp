# Cells MCP

A local stdio server for the trusted pilot. By default it exposes one read-only tool,
`preview_cell`. The controller evaluates the authenticated runner's quota,
private sites, admission and capacity, including the VM's memory overhead.
The tool never reserves a name, creates a Cell or sends a shell command.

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
code** inside one new private, network-disabled Cell. The default build and
a workspace build without the variable remain preview-only.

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
