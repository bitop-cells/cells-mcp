# Cells MCP

A local stdio server for the trusted pilot. It exposes one read-only tool,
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
