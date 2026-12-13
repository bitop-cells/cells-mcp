# Supply only the reviewed Linux amd64 executor binary in the build context.
FROM rust:1.98.1-slim-trixie@sha256:4cd829461bd5c4d511c32e269da9cb8929223b666519d8004e35fc8d1d771ab7 AS runtime
FROM scratch
COPY --from=runtime /lib64/ld-linux-x86-64.so.2 /lib64/ld-linux-x86-64.so.2
COPY --from=runtime /lib/x86_64-linux-gnu/libc.so.6 /lib/x86_64-linux-gnu/libm.so.6 /lib/x86_64-linux-gnu/libgcc_s.so.1 /lib/x86_64-linux-gnu/
COPY --chmod=0555 cells-mcp /usr/bin/cells-mcp
USER 10001:10001
ENTRYPOINT ["/usr/bin/cells-mcp", "task-worker"]
