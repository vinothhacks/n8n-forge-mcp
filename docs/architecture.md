# Architecture

![MCP client, Rust server and policy, graph and catalog, state vault, and the two n8n control planes.](assets/architecture.png)

`n8n-rs-mcp` runs as a local operator CLI or MCP server. The MCP client supplies tool arguments. The server resolves the configured instance and evaluates policy, supported routes, scopes, and access. The graph and catalog run locally. Remote calls go to the instance's documented control planes.

```mermaid
flowchart TB
    Client["MCP client"] -->|stdio or authenticated loopback HTTP| Server["n8n-mcp-server"]
    CLI["n8n-mcp-cli"] -->|start server or run diagnostics| Server

    subgraph Local["Local Rust workspace"]
        Server -->|authorize tool calls| Policy["n8n-policy"]
        Policy -->|route and scopes| Capability["n8n-capability"]
        Server -->|parse, diff, validate| Graph["n8n-graph + n8n-validator"]
        Graph -->|node and template metadata| Catalog["n8n-catalog-db"]
        Server -->|classify tests and audit| Harness["n8n-test-harness + n8n-audit"]
        Server -->|snapshot, index, journal| Vault["n8n-state-vault"]
        Capability -->|discover and probe| API["n8n-api-client"]
        Capability -->|negotiate tools| Bridge["n8n-mcp-bridge"]
        Server -->|workflow reads, writes and read-back| API
        Server -->|supported Native MCP calls| Bridge
    end

    subgraph Remote["n8n instance"]
        REST["Public API /api/v1"]
        MCP["Instance-Level Native MCP /mcp-server/http"]
    end
    API -->|documented REST requests| REST
    Bridge -.->|optional, separate token| MCP
```

## Component responsibilities

| Component | Responsibility |
| --- | --- |
| `n8n-types` | Shared operation envelope, statuses, risk levels, routes, and redaction. |
| `n8n-mcp-cli`, `n8n-mcp-server` | Operator commands and tool handlers, resource templates, and prompts. |
| `n8n-policy`, `n8n-capability` | Per-instance profile, scope and resource checks, receipt validation, workflow locks, and route negotiation. |
| `n8n-graph`, `n8n-validator`, `n8n-catalog-db` | Workflow IR, graph mutations and diffs, schema and expression validation, and the bundled SQLite FTS5 catalog. |
| `n8n-test-harness`, `n8n-audit` | Side-effect classification and test modes, bounded repair and cleanup, and static or remote audit paths. |
| `n8n-state-vault` | Local sanitized index, encrypted snapshots, and hash-chained operation journal. |
| `n8n-api-client`, `n8n-mcp-bridge` | Origin-checked Public API traffic and optional Native MCP tool calls. |

## Draft edit boundary

A connected node-mutation preview fetches the workflow via the Public API, computes a local diff and validation report, and issues a plan ID. Mutation apply reacquires the workflow under a process-local lock, checks the supplied version hash, attempts a vault snapshot, and uses an eligible Native MCP update or the Public API. The graph mutation handler reads the saved state via the Public API and returns draft and live versions. See the exact call sequence and status checks in the worked example. [Worked example](examples.md) · [Graph handler](../crates/n8n-mcp-server/src/tools/graph_ops.rs)

Receipt requirements depend on the action and instance profile. The `confirm_plan` tool mints a receipt for the reviewed plan. The operator or client approval UI supplies the human review step before invoking it. Draft edits and publishing are separate operations. [Approval model](APPROVAL_MODEL.md) · [Threat model](THREAT_MODEL.md) · [API compatibility](API_COMPATIBILITY.md)
