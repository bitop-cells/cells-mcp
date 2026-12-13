# cells-mcp

Planned MCP interface for coding agents. Expose narrowly scoped Cell operations
through the controller, never a general-purpose host shell. Carry the calling
principal and delegated scope through each request.

First operation: preview a Cell placement and return structured rejection
reasons. The controller supplies trusted inventory; a caller supplies only
the requested Cell spec.
