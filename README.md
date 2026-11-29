# n8n-forge-mcp

![n8n-forge-mcp from Thiran AI Academy. Inspect n8n workflows and review changes before applying them.](docs/assets/banner.png)

[![CI on main](https://github.com/vinothhacks/n8n-forge-mcp/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/vinothhacks/n8n-forge-mcp/actions/workflows/ci.yml)
[![License MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](LICENSE)

n8n-forge-mcp is a Rust Model Context Protocol (MCP) server and operator CLI for inspecting, validating, editing, and testing real n8n workflows. It exposes 24 MCP tools. The executable is named `n8n-rs-mcp`.

## Problem

A node rename can break expressions in other nodes. A workflow test can call external services. An authorized draft edit and a publish have different impacts, so an operator needs to see what will change and which version will run.

## Solution

The server loads the workflow into a graph, validates proposed changes, and returns a diff for review. Server-side policy checks the requested action, instance capabilities and scopes, resource access, protection settings, and approval requirements before guarded writes. The server reads the workflow back after applying an edit and reports draft and active version IDs separately.

## Key features

- **Inspect and validate.** Search an offline SQLite FTS5 catalog of nodes and templates, inspect workflow nodes, and validate graph topology, parameters, and supported JavaScript expressions.
- **Edit and review.** Preview surgical changes such as node renames, connection rewires, and parameter edits. Approval receipts for gated actions are short-lived, single-use, and bound to the principal, target, version hash, and operations.
- **Test and audit.** Classify side effects before simulation, gate manual and production execution, and distinguish audit facts from heuristics and permission gaps.
- **Operate and recover.** Negotiate supported routes, isolate credentials by origin, redact sensitive output, and use the local vault for encrypted snapshots and a hash-chained journal.

## Architecture

[![The MCP client sends requests to the server. Policy and capability checks govern graph validation, vault use, and calls to the n8n Public API or optional Native MCP.](docs/assets/architecture.png)](docs/assets/architecture.svg)

The agent connects over stdio by default. The CLI also offers an authenticated loopback HTTP gateway. Upstream calls use the documented n8n Public API (`/api/v1`) or optional Instance-Level Native MCP (`/mcp-server/http`), with separate credentials. The server avoids undocumented editor endpoints and browser cookies. [Full-size architecture diagram](docs/assets/architecture.svg) · [Architecture and Mermaid diagram](docs/architecture.md) · [API compatibility](docs/API_COMPATIBILITY.md)

## Workflow

[![Inspect an inactive draft, preview the Order Webhook rename, have a human review and confirm the plan, then apply the same edit and read the result back.](docs/assets/workflow.png)](docs/assets/workflow.svg)

1. **Inspect.** Read the draft with `n8n_workflows` and record its version and active status.
2. **Preview.** Call `n8n_mutate_nodes` in `preview` mode and review the diff, `planId`, and `expectedVersionHash`.
3. **Approve.** After the operator approves the exact diff, call `n8n_workflows` with `action: "confirm_plan"` to issue a receipt. `production-guarded` requires one even for an R2 draft mutation.
4. **Apply and read back.** Send the same operations and expected hash with the receipt. Check the saved draft and the returned `activeVersionId`. Publishing is a separate gated action.

[Full-size workflow diagram](docs/assets/workflow.svg) · [Worked example](docs/examples.md)

## Installation

### Build or install the CLI

Build from the repository root with the pinned Rust `1.99.1` toolchain and committed catalog bundle. Add the resulting `n8n-rs-mcp` executable (or `n8n-rs-mcp.exe` on Windows) to your PATH and keep the catalog available.

```sh
cargo build --release --locked --bin n8n-rs-mcp
```

The release workflow targets Windows x64, Linux x64 and arm64, and macOS x64 and arm64. Check availability on GitHub Releases. When archives are published, verify the SHA-256 checksum against `SHA256SUMS.txt` and check the build provenance. [GitHub Releases](https://github.com/vinothhacks/n8n-forge-mcp/releases)

### Check the instance

The documented target baseline is n8n `2.48.7`. Negotiation supports a reduced Public API workflow on older instances down to the documented `2.3.6` compatibility floor. Routes depend on the instance version, enabled features, scopes, and policy. [Compatibility matrix](docs/API_COMPATIBILITY.md)

Inject `N8N_API_KEY` through the process environment or your OS secret store. Set `N8N_API_URL` and `N8N_ENVIRONMENT` for the target, or use the tracked [instance template](examples/instances.example.toml). Native MCP additionally needs `N8N_MCP_BASE_URL` and a separate `N8N_MCP_ACCESS_TOKEN`. Keep credential values out of client JSON and Git.

```sh
n8n-rs-mcp sync-catalog --from pinned-bundle
n8n-rs-mcp doctor --instance staging --no-secret-output
n8n-rs-mcp capabilities --instance staging --format table
```

### Connect the MCP client

Launch the client with the configured environment. Here is a stdio registration for a staging instance.

```json
{
  "mcpServers": {
    "n8n-forge": {
      "command": "n8n-rs-mcp",
      "args": ["mcp", "--instance", "staging", "--policy", "staging-safe"]
    }
  }
}
```

See the [Cursor example](examples/mcp.cursor.example.json), [Claude example](examples/mcp.claude.example.json), and [client guide](docs/USER_GUIDE.md) for Codex, OpenCode, and other client setups. Use `read-only` for production inspection and reserve `full-dev` for disposable development instances. The operator configures the policy.

## Usage example

Ask the client to preview renaming **Order Webhook** to **Verified Intake Webhook** in an inactive draft. Review both the node change and the literal expression reference in **Triage Agent**. The graph fixture also checks that plain text in **Canvas Note** remains intact. [Exact tool arguments and expected behavior](docs/examples.md)

## Results

The committed graph test asserts that the rename updates the node, connection key, pinned-data key, and supported literal references while preserving plain canvas-note text. The separate WireMock acceptance case exercises receipt issuance, guarded apply, read-back, and stale-version rejection. [Graph test](crates/n8n-graph/src/lib.rs) · [Mutation acceptance case](tests/wiremock_n8n/u01_u18_acceptance.rs)

The release gate records a Windows x64 performance baseline. See the measurement scope and the limits of the published evidence. [Benchmarks](docs/benchmarks.md)

## Limitations

- `read-only` blocks writes and executions and rejects `n8n_mutate_nodes` preview in the current handler. Use read and validation tools for production inspection.
- A local workflow lock and pre-write version check leave a race window for edits made by external clients. Use an exclusive editing window where that matters.
- Restoring a draft restores workflow configuration. External effects such as sent messages and database writes persist.
- Simulation is conditional on the side-effect classifier. Pin data alone cannot isolate host commands or filesystem access.
- Local redaction cannot recall data sent to a model provider or transmitted by the running workflow. Treat notes and other remote content as untrusted input.
- Unsupported routes and permission failures may differ by n8n deployment. A denied request does not retry through broader credentials. [Threat model](docs/THREAT_MODEL.md)

## Documentation

- [Architecture and trust boundaries](docs/architecture.md) · [Worked example](docs/examples.md) · [Benchmarks](docs/benchmarks.md)
- [User guide and tool reference](docs/USER_GUIDE.md) · [Operations runbook](docs/OPERATIONS.md) · [Release gate](docs/RELEASE_GATE.md)
- [Approval model](docs/APPROVAL_MODEL.md) · [Threat model](docs/THREAT_MODEL.md) · [API compatibility](docs/API_COMPATIBILITY.md)
- [License](LICENSE) · [Third-party notices and trademark disclosures](docs/THIRD_PARTY_NOTICES.md)

n8n is a trademark of n8n GmbH. n8n-forge-mcp is an independent project.
