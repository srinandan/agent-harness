# Architecture

This document covers how Agent Harness is structured, which Go interfaces keep its components swappable, and how Cloud Run Sandbox enforces the Brain and Hands security boundary. See [`01-functional.md`](01-functional.md) for API behavior and [`docs/adr/`](../adr/) for decision rationale.

## Stack summary

| Layer | Choice | ADR |
|---|---|---|
| Control plane & API server | Go (`net/http`, SSE, `log/slog`) | [ADR-0001](../adr/0001-go-server-with-acp-cli-harness.md), [ADR-0006](../adr/0006-structured-logging-and-least-privilege-identities.md) |
| Guardrails | Pluggable `Guardrail` seam: Model Armor dual-layer protection (project Floor Settings + regional REST template with DLP inspect) + `Noop` local fallback | [ADR-0008](../adr/0008-model-armor-dual-layer-guardrails.md) |
| Observability | OpenTelemetry Go SDK (logs, metrics, traces) with GenAI semantic conventions (`gen_ai.*`) exported over OTLP/HTTP | [ADR-0007](../adr/0007-opentelemetry-genai-semantic-conventions.md) |
| Brain (agent harness) | ACP over stdio; `agy acp` default adapter with forkable Markdown agent profile (`agents/default.md`, `--process-per-session --agent`) and configurable `HARNESS_MODEL` (`gemini-4-hydrogen-medium` default on Cloud Run, `auto` fallback locally) | [ADR-0001](../adr/0001-go-server-with-acp-cli-harness.md), [ADR-0009](../adr/0009-forkable-agent-profiles-and-system-prompts.md) |
| Hands (execution sandbox) | Cloud Run Sandbox (`sandboxLauncher: true`, sandbox templates, per-session `subPath` volume) | [ADR-0002](../adr/0002-brain-and-hands-cloud-run-sandbox.md) |
| Brain-to-Hands bridge | Local Hands MCP server managed by Go control plane plus ACP permission denial of host shell | [ADR-0002](../adr/0002-brain-and-hands-cloud-run-sandbox.md) |
| Dual-identity MCP auth | Loopback MCP Auth Proxy (`internal/mcpproxy`) + pluggable `internal/auth.OBOTokenProvider` seam (Agent Identity Auth Manager, RFC 8693 STS, local fake) + session `owner_subject` binding | [ADR-0014](../adr/0014-on-behalf-of-mcp-auth-and-loopback-proxy.md) |
| Tool & skill discovery | Pluggable `ToolProvider` and `SkillProvider` seams: static/local + lazy Agent Registry MCP + `stage_skill` | [ADR-0003](../adr/0003-pluggable-tool-and-skill-providers.md) |
| Sessions & long-term memory | Pluggable `SessionStore` and `MemoryStore` seams: GEAP Sessions and Memory Bank (REST) + local in-memory fallback | [ADR-0004](../adr/0004-geap-sessions-and-memory-bank-with-local-fallback.md) |
| Validation surface | Headless REST + SSE API, 10-day weather sample, no web UI | [ADR-0005](../adr/0005-minimal-api-first-proving-scenario.md) |

## Component diagram

```mermaid
flowchart TD
    Caller["API Caller (curl / downstream app)"]
    Caller -->|"REST + SSE (/v1/sessions)"| HTTP["Go Control Plane (:8080)"]

    subgraph MainContainer ["Cloud Run Main Container (sandboxLauncher: true)"]
        HTTP --> Coord["Session Coordinator"]
        Coord --> Guard["Guardrail Seam"]
        Coord --> Providers["SkillProvider & ToolProvider"]
        Coord --> State["SessionStore & MemoryStore"]
        Coord --> ACP["ACP Client (JSON-RPC stdio)"]
        Profile["Agent Profile (agents/default.md)"] -->|"system prompt + tools: []"| ACP
        ACP <-->|"stdio (--process-per-session)"| Brain["Brain Harness (agy acp)"]
        Brain -->|"MCP (localhost)"| HandsMCP["Local Hands MCP Server"]
        Brain -->|"MCP (localhost, zero OBO tokens)"| MCPProxy["Loopback MCP Auth Proxy"]
        MCPProxy --> OBO["OBOTokenProvider Seam"]
        HandsMCP --> HandsExec["HandsExecutor"]
        Brain -.->|"Host shell request"| PermDeny["ACP Permission Gate (DENY)"]
    end

    HandsExec -->|"sandbox do --stdin=false --template=hands-python --template-var=SESSION_DIR=..."| Sandbox["Cloud Run Sandbox (Hands)"]
    Sandbox <-->|"emptyDir subPath"| Vol["Isolated Session Workspace"]
    Coord <-->|"stage skills & read artifacts"| Vol

    Guard --> MA["Model Armor (Regional Template + DLP)"]
    Providers --> Static["Local skills/ & MCP config"]
    MCPProxy -->|"Agent Identity (ADC)"| AR["Agent Registry API & MCP"]
    MCPProxy -->|"Per-request OBO Token"| DataMCP["Data-Plane MCP Servers"]
    OBO --> AuthMgr["Auth Manager / RFC 8693 STS"]
    State --> InMem["In-Memory Fallback"]
    State --> GEAP["GEAP Sessions & Memory Bank (REST)"]
```

## Core seams

Every external or swappable dependency sits behind a small Go interface under `internal/`:

1. `brain.Harness` (`internal/brain`) manages ACP subprocess lifecycle and turn execution (`Start`, `RunTurn`, `Close`). `AgyAdapter` stages the configured Markdown agent profile (`HARNESS_AGENT_FILE`), drives `agy acp --process-per-session --agent <name>`, and caps concurrent worker processes via `session/close` LRU eviction (`HARNESS_MAX_ACTIVE_SESSIONS`); future adapters such as `PiAdapter` implement the same contract and reuse the profile's Markdown body as their system prompt.
2. `hands.Executor` (`internal/hands`) runs commands and file operations inside an isolated workspace (`Exec`, `ReadFile`, `WriteFile`). `CloudRunSandboxExecutor` invokes `sandbox run` with `--template` and `--template-var=SESSION_DIR=<session_id>`, while `LocalExecutor` runs against a confined local directory for offline development and tests.
3. `providers.SkillProvider` and `providers.ToolProvider` (`internal/providers`) list and fetch skill bundles and MCP server specs. `StaticSkillProvider` and `StaticToolProvider` load local files, `AgentRegistryProvider` handles Agent Registry downloads and the hosted MCP endpoint, and `Composite*Provider` combines them.
4. `state.SessionStore` and `state.MemoryStore` (`internal/state`) store session events and manage semantic memories. `geap.Store` calls GEAP Sessions and Memory Bank over REST against a passive Agent Runtime resource, while `MemoryStore` keeps everything in memory for local dev and CI.
5. `guardrails.Guardrail` (`internal/guardrails`) screens user prompts, untrusted sandbox tool outputs, and completed model responses at the control-plane boundary (`Enabled`, `ScreenUserPrompt`, `ScreenToolOutput`, `ScreenModelResponse`). `modelarmor.Client` calls Google Cloud Model Armor over REST using `internal/gcpauth.TokenProvider`, while `guardrails.Noop` passes requests through when guardrails are disabled or unconfigured.
6. `auth.OBOTokenProvider` (`internal/auth`) resolves per-turn On-Behalf-Of credentials for data-plane MCP servers (`Name`, `Resolve`) behind the loopback `mcpproxy.Proxy` (`internal/mcpproxy`). `AuthManagerProvider` calls Agent Identity Auth Manager (`agentidentitycredentials.googleapis.com` `credentials:retrieve`), `STSProvider` performs RFC 8693 OAuth 2.0 Token Exchange, and `StaticFakeProvider` supports local dev and unit tests.

## Cloud Run Sandbox topology

The Cloud Run service template (`deploy/service.yaml.tmpl`) wires two container roles around a shared in-memory `emptyDir` volume mounted at `/workspaces`:

- The main container (`brain`) runs the Go server and `agy` binary with `sandboxLauncher: true`. It creates `/workspaces/<session_id>` (validated against a strict alphanumeric pattern) before invoking any sandbox command, since Cloud Run `subPath` mounts do not create directories automatically.
- The sandbox template (`hands-python`) is a lightweight Python and bash image with no `agy` binary, no GCP credentials, and no model API keys. It mounts the shared volume with `subPath: $(SESSION_DIR)` so each sandbox sees only its own session directory.

## Security and isolation invariants

1. The Brain never runs untrusted shell commands locally. The declarative agent profile (`agents/default.md`, `tools: []`) strips built-in host coding tools from model declarations, the Go ACP client denies host shell and filesystem execution requests as defense-in-depth, and `agy acp --sandbox` routes execution through the local Hands MCP server.
2. Hands hold zero control-plane or user secrets. Cloud Run Sandbox containers never receive `GEMINI_API_KEY`, ADC tokens, user OBO tokens, or cloud-admin scopes, and every call enforces a timeout.
3. `HandsExecutor` normalizes every file path and rejects relative (`..`) or symlink escapes outside the session's `subPath` directory.
4. The Brain ACP subprocess never holds raw OAuth or user OBO tokens. Remote MCP servers route through the Go control plane's loopback `mcpproxy.Proxy`, which injects fresh per-request credentials (`platform_adc` or `obo`), binds `owner_subject` on `state.Session`, and strips all credential headers from logs, errors, and OTel spans.
5. The Cloud Run service deploys with `--functional-type=agent` and `--identity-type=agent-identity` (both immutable after creation). Cloud Run registers the service in Agent Registry automatically and binds a system-managed SPIFFE Agent Identity granted only GEAP user access, Agent Registry viewer and MCP tool user access, Model Armor user access, telemetry/log writer permissions, and service usage consumer permissions. Scaling stays bounded at `min=0` to `max=1` instance instead of Cloud Run's default of 100. See [ADR-0006](../adr/0006-structured-logging-and-least-privilege-identities.md), [ADR-0008](../adr/0008-model-armor-dual-layer-guardrails.md), and [ADR-0014](../adr/0014-on-behalf-of-mcp-auth-and-loopback-proxy.md).
