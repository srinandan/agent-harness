# Architecture

This document describes how the Antigravity Harness is structured, the Go seams
that keep its components swappable, and how Cloud Run Sandbox enforces the
Brain/Hands security boundary. For functional behavior, see
[`01-functional.md`](01-functional.md). For rationale behind each choice, see
the linked ADRs under [`docs/adr/`](../adr/).

## Stack Summary

| Layer | Choice | ADR |
|---|---|---|
| Control plane & API server | **Go** (`net/http`, SSE, `log/slog`) | [ADR-0001](../adr/0001-go-server-with-acp-cli-harness.md), [ADR-0006](../adr/0006-structured-logging-and-least-privilege-identities.md) |
| Brain (agent harness) | **ACP (Agent Client Protocol)** over stdio; `agy acp` default adapter | [ADR-0001](../adr/0001-go-server-with-acp-cli-harness.md) |
| Hands (execution sandbox) | **Cloud Run Sandbox** (`sandboxLauncher: true` + sandbox templates + per-session `subPath` volume) | [ADR-0002](../adr/0002-brain-and-hands-cloud-run-sandbox.md) |
| Brain-to-Hands bridge | Local **Hands MCP server** managed by Go control plane (plus ACP permission denial of host shell) | [ADR-0002](../adr/0002-brain-and-hands-cloud-run-sandbox.md) |
| Tool & skill discovery | Pluggable `ToolProvider` / `SkillProvider` seams: static/local + **Agent Registry** REST | [ADR-0003](../adr/0003-pluggable-tool-and-skill-providers.md) |
| Sessions & long-term memory | Pluggable `SessionStore` / `MemoryStore` seams: **GEAP Sessions & Memory Bank** (REST) + local in-memory fallback | [ADR-0004](../adr/0004-geap-sessions-and-memory-bank-with-local-fallback.md) |
| Validation surface | Headless REST + SSE API, minimal 10-day weather sample, no web UI | [ADR-0005](../adr/0005-minimal-api-first-proving-scenario.md) |

## Component Diagram

```mermaid
flowchart TD
    Caller["API Caller (curl / downstream app)"]
    Caller -->|"REST + SSE (/v1/sessions)"| HTTP["Go Control Plane (:8080)"]

    subgraph MainContainer ["Cloud Run Main Container (sandboxLauncher: true)"]
        HTTP --> Coord["Session Coordinator"]
        Coord --> Providers["SkillProvider & ToolProvider"]
        Coord --> State["SessionStore & MemoryStore"]
        Coord --> ACP["ACP Client (JSON-RPC stdio)"]
        ACP <-->|"stdio"| Brain["Brain Harness (agy acp)"]
        Brain -->|"MCP (localhost)"| HandsMCP["Local Hands MCP Server"]
        HandsMCP --> HandsExec["HandsExecutor"]
        Brain -.->|"Host shell request"| PermDeny["ACP Permission Gate (DENY)"]
    end

    HandsExec -->|"sandbox run --template=hands-python --template-var=SESSION_DIR=..."| Sandbox["Cloud Run Sandbox (Hands)"]
    Sandbox <-->|"emptyDir subPath"| Vol["Isolated Session Workspace"]
    Coord <-->|"stage skills & read artifacts"| Vol

    Providers --> Static["Local skills/ & MCP config"]
    Providers --> AR["Agent Registry API"]
    State --> InMem["In-Memory Fallback"]
    State --> GEAP["GEAP Sessions & Memory Bank (REST)"]
```

## Core Seams (Ports and Adapters)

Every external or swappable capability sits behind a small Go interface in
`internal/`:

1. **`brain.Harness`** (`internal/brain`): Lifecycle and turn execution over an
   ACP subprocess (`Start`, `NewSession`, `Prompt`, `Close`). Default adapter:
   `AgyAdapter` (`agy acp`). Future adapters (e.g., `PiAdapter` for `pi-acp`)
   implement the same interface.
2. **`hands.Executor`** (`internal/hands`): Executes commands and file
   operations inside an isolated workspace (`Exec`, `ReadFile`, `WriteFile`).
   Adapters:
   - `CloudRunSandboxExecutor`: Invokes `sandbox run` / `sandbox do` with
     `--template` and `--template-var=SESSION_DIR=<session_id>`.
   - `LocalExecutor`: Restricted local-directory runner for offline dev and
     testing.
3. **`providers.SkillProvider` and `providers.ToolProvider`**
   (`internal/providers`): Lists and fetches skill bundles (`SKILL.md` + helper
   scripts) and MCP server specs. Adapters: `StaticProvider`,
   `AgentRegistryProvider`, plus a `CompositeProvider` combining both.
4. **`state.SessionStore` and `state.MemoryStore`** (`internal/state`):
   Persists session metadata/events and generates/retrieves semantic memories.
   Adapters: `GEAPClient` (REST against an empty GEAP Agent Runtime resource)
   and `MemoryFallback` (in-memory store for unit tests and local dev).

## Cloud Run Sandbox Topology

The Cloud Run service YAML (`deploy/service.yaml`) configures:

- **Main container (`brain`):** Runs the Go server + `agy` binary with
  `sandboxLauncher: true` and mounts an in-memory `emptyDir` volume (for
  example, `/workspaces`).
- **Sandbox template (`hands-python`):** Lightweight Python/bash execution
  image with no `agy` binary, no GCP credentials, and no LLM API keys. Mounts
  the shared `emptyDir` volume with `subPath: $(SESSION_DIR)` so each sandbox
  can see only its own session subdirectory.
- **Directory creation invariant:** Because Cloud Run `subPath` does not create
  directories automatically, the Go Session Coordinator creates
  `/workspaces/<session_id>` (validated to match a strict UUID/alphanumeric
  pattern) before launching any sandbox command.

## Security and Isolation Invariants

1. **Brain never runs untrusted shell commands locally:** The Go ACP client
   rejects any host permission request for local shell execution (`run_command`
   / `bash`) and runs `agy acp --sandbox` so execution must traverse the Hands
   MCP server.
2. **Hands hold zero control-plane secrets:** Cloud Run Sandbox containers do
   not inherit `GEMINI_API_KEY`, service account tokens, or metadata server
   admin scopes. Network egress and execution timeouts are bounded per call.
3. **Path confinement:** `HandsExecutor` normalizes all file paths and rejects
   any relative escape (`..`) or symlink escape outside the session's
   `subPath`.
4. **Cloud Run Agent Identity and scaling limits:** The Cloud Run service is
   deployed with `--functional-type=agent` and `--identity-type=agent-identity`
   (immutable once set), automatically registering the harness as an Agent in
   Agent Registry and assigning a system-managed SPIFFE Agent Identity granted
   only GEAP user access, Agent Registry viewer access, and log writer
   permissions. Scaling is explicitly capped at `min=0` to `max=1` instance
   (avoiding the default `max=100`). See
   [ADR-0006](../adr/0006-structured-logging-and-least-privilege-identities.md).
