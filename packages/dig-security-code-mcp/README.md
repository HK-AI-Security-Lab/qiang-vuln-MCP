# dig-security-code-mcp

Nine allowlisted, bounded code-intelligence tools over an immutable Docker
Joern CPG. The server returns stable evidence IDs and source/index provenance.

The default stdio command remains backward compatible and starts a disposable,
networkless Joern container for each query:

```powershell
dig-security-code-mcp --artifact-root <ROOT> --index-id <ID> --run-id <RUN>
```

For multi-agent harnesses, start one worker for the complete harness run:

```powershell
dig-security-code-joern-worker `
  --artifact-root <ROOT> `
  --index-id <ID> `
  --run-id <HARNESS_RUN> `
  --session-file <RUN_ROOT>\joern-session.json
```

Wait for the session file, then give every agent's stdio MCP process the same
descriptor:

```powershell
dig-security-code-mcp `
  --artifact-root <ROOT> `
  --index-id <ID> `
  --run-id <AGENT_RUN> `
  --joern-session-file <RUN_ROOT>\joern-session.json
```

Stop the worker from the harness `finally` block; this is portable on Windows
and POSIX and verifies the exact labelled container before stopping it:

```powershell
dig-security-code-joern-stop --session-file <RUN_ROOT>\joern-session.json
```

The worker uses the fixed Joern image digest, imports the CPG once, exposes no
host port, keeps Docker networking disabled, serializes cross-process queries,
and stops its exact labelled container on shutdown. The MCP still exposes only
the allowlisted query tools; it never accepts raw CPGQL from an agent.

Requires `dig-mcp-gateway` protocol major 1.

