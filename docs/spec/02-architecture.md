# Architecture

This document covers how Agent Harness is structured, which Go interfaces keep its components swappable, and how Cloud Run Sandbox enforces the Brain and Hands security boundary. See [`01-functional.md`](01-functional.md) for API behavior and [`docs/adr/`](../adr/) for decision rationale.

## Stack summary

| Layer | Choice | ADR |
|---|---|---|
| Control plane & API server | Go (`net/http`, REST+SSE, A2A v1.0 JSON-RPC, `internal/coordinator`, `internal/outputschema`, `log/slog`) | [ADR-0001](../adr/0001-go-server-with-acp-cli-harness.md), [ADR-0006](../adr/0006-structured-logging-and-least-privilege-identities.md), [ADR-0010](../adr/0010-a2a-protocol-endpoint-and-agent-card.md), [ADR-0015](../adr/0015-cloud-run-iap-caller-verification.md), [ADR-0017](../adr/0017-confined-workspace-file-io-and-a2a-file-parts.md), [ADR-0018](../adr/0018-per-turn-guardrail-budgets-and-cancellation.md), [ADR-0020](../adr/0020-configurable-structured-output-schemas.md), [ADR-0027](../adr/0027-configurable-a2a-agent-cards.md) |
| Guardrails | Pluggable `Guardrail` seam: Model Armor dual-layer protection (project Floor Settings + regional REST template with DLP inspect + tool-output & workspace-file screening) + `Noop` local fallback | [ADR-0008](../adr/0008-model-armor-dual-layer-guardrails.md) |
| Observability & Evaluation | OpenTelemetry Go SDK (`gen_ai.*` and `harness.*` traces, metrics, logs over OTLP/HTTP), trajectory capture with skill provenance, pluggable deterministic + sampled GEAP LLM-as-judge evaluator, and opt-in Plan-Execute-Review verifier | [ADR-0007](../adr/0007-opentelemetry-genai-semantic-conventions.md), [ADR-0011](../adr/0011-agent-trajectory-and-skill-provenance.md), [ADR-0012](../adr/0012-sampled-online-agent-evaluation.md), [ADR-0013](../adr/0013-opt-in-plan-execute-review-mode.md) |
| Brain (agent harness) | Generic ACP adapter (`internal/brain/acp`) with `agy acp` wrapper (`internal/brain/agy`, `--process-per-session --agent`) and portable `SystemPrompt` hydration for non-`agy` ACP binaries (`pi-acp`) | [ADR-0001](../adr/0001-go-server-with-acp-cli-harness.md), [ADR-0009](../adr/0009-forkable-agent-profiles-and-system-prompts.md) |
| Hands (execution sandbox) | Cloud Run Sandbox (`sandboxLauncher: true`, sandbox templates, per-session `subPath` volume) + optional `hands.WorkspaceStore` (Firestore REST v1 text-only persistence with `NoopWorkspaceStore` local fallback) | [ADR-0002](../adr/0002-brain-and-hands-cloud-run-sandbox.md), [ADR-0026](../adr/0026-firestore-text-only-workspace-persistence.md) |
| Brain-to-Hands bridge | Local Hands MCP server managed by Go control plane plus ACP permission denial of host shell | [ADR-0002](../adr/0002-brain-and-hands-cloud-run-sandbox.md), [ADR-0020](../adr/0020-configurable-structured-output-schemas.md) |
| Dual-identity MCP auth & schema governance | Loopback MCP Auth Proxy (`internal/mcpproxy`) + pluggable `internal/auth.OBOTokenProvider` seam (Agent Identity Auth Manager, RFC 8693 STS, local fake) + `gcpauth.IDTokenProvider` (`google_id_token`, Cloud Run IAM `X-Serverless-Authorization`) + 3-tier Registry-authoritative MCP tool schema enforcement + session `owner_subject` binding | [ADR-0014](../adr/0014-on-behalf-of-mcp-auth-and-loopback-proxy.md), [ADR-0022](../adr/0022-registry-authoritative-mcp-tool-schemas.md) |
| Tool & skill discovery | Pluggable `ToolProvider` and `SkillProvider` seams: static/local + lazy Agent Registry MCP + `stage_skill` + `bindings:fetchAvailable` ([end-to-end flow](../discovery-flow.md)) | [ADR-0003](../adr/0003-pluggable-tool-and-skill-providers.md), [ADR-0022](../adr/0022-registry-authoritative-mcp-tool-schemas.md) |
| Sessions & long-term memory | Pluggable `SessionStore`, optional `SessionMetadataStore`, and `MemoryStore` seams: GEAP Sessions (`:appendEvent` `stateDelta`) and Memory Bank (REST) with configurable TTLs + local in-memory fallback | [ADR-0004](../adr/0004-geap-sessions-and-memory-bank-with-local-fallback.md), [ADR-0016](../adr/0016-durable-control-plane-state-in-session-state.md), [ADR-0019](../adr/0019-geap-owner-subject-userid-filtering.md), [ADR-0025](../adr/0025-configurable-geap-session-and-memory-bank-ttl.md) |
| Companion adapters | Optional, deployment-toggled (`GCHAT_ENABLED=true`) Google Chat Workspace Add-on companion service (`cmd/gchat-adapter`) speaking pure A2A v1.0 to Brain | [ADR-0021](../adr/0021-optional-google-chat-adapter.md) |
| Validation surface | Headless REST + SSE API, 10-day weather sample, no web UI | [ADR-0005](../adr/0005-minimal-api-first-proving-scenario.md) |

> **ADR numbering note:** `ADR-0023` and `ADR-0024` are intentionally reserved for planned designs tracked in `#142` (BigQuery analytics export) and `#143` (Outbound A2A delegation).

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
    Coord <-->|"stage skills, hydrate/flush text files & read artifacts"| Vol
    Coord <-->|"WorkspaceStore (REST + Model Armor)"| Firestore["Cloud Firestore (Text Workspace Persistence)"]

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

1. `brain.Harness` (`internal/brain`) manages ACP subprocess lifecycle and turn execution (`Name`, `Start`, `RunTurn`, `Close`). `acp.Adapter` (`internal/brain/acp`) owns the generic ACP lifecycle (LRU eviction, in-flight pinning, TTL refresh, and portable `SystemPrompt` cold-start hydration), while `agy.Adapter` (`internal/brain/agy`) adds `agy`-specific `--process-per-session --agent` profile staging. Any ACP binary (such as `pi-acp`) plugs directly into `acp.Adapter` via `HARNESS_BIN`.
2. `hands.Executor` (`internal/hands`) runs commands and file operations inside an isolated workspace (`PrepareWorkspace`, `RemoveWorkspace`, `Exec`, `ReadFile`, `WriteFile`). `CloudRunSandboxExecutor` invokes `sandbox do --stdin=false --` with `--template` and `--template-var=SESSION_DIR=<session_id>`, while `LocalExecutor` runs against a confined `*os.Root` local directory for offline development and tests. Alongside it, `hands.WorkspaceStore` (`Enabled`, `Hydrate`, `Flush`, `Delete`) persists UTF-8 text workspace files across container restarts using `FirestoreWorkspaceStore` (Firestore REST v1 + `internal/gcpauth`, Model Armor screened, `ownerSubject`-enforced, TTL-expired) on Cloud Run with automatic fallback to `NoopWorkspaceStore` in local memory mode ([ADR-0026](../adr/0026-firestore-text-only-workspace-persistence.md)).
3. `providers.SkillProvider` and `providers.ToolProvider` (`internal/providers`) list and fetch skill bundles and MCP server configs (`MCPServerConfig`). `StaticSkillProvider` and `StaticToolProvider` load local files, `AgentRegistryProvider` handles Agent Registry skill downloads, hosted MCP discovery, TTL-cached `bindings:fetchAvailable` bound MCP discovery, and vetted `Service.mcpServerSpec.content` (`TOOL_SPEC`) / `McpServer.tools[]` schema retrieval ([ADR-0022](../adr/0022-registry-authoritative-mcp-tool-schemas.md)), and `Composite*Provider` combines them.
4. `state.SessionStore`, optional `state.SessionMetadataStore`, and `state.MemoryStore` (`internal/state`) store session events and manage semantic memories. `geap.Client` (`internal/state/geap`) calls GEAP Sessions (persisting state deltas via `:appendEvent` `actions.stateDelta` and skipping `/events` on metadata-only lookups) and Memory Bank over REST against a passive Agent Runtime resource, while `state.InMemoryStore` keeps everything in memory for local dev and CI.
5. `guardrails.Guardrail` (`internal/guardrails`) screens user prompts, untrusted sandbox tool outputs, and completed model responses at the control-plane boundary (`Enabled`, `ScreenUserPrompt`, `ScreenToolOutput`, `ScreenModelResponse`). `modelarmor.Client` calls Google Cloud Model Armor over REST using `internal/gcpauth.TokenProvider`, while `guardrails.Noop` passes requests through when guardrails are disabled or unconfigured.
6. `auth.OBOTokenProvider` (`internal/auth`) resolves per-turn On-Behalf-Of and vaulted Auth Manager credentials for data-plane MCP servers (`Name`, `Resolve`) behind the loopback `mcpproxy.Proxy` (`internal/mcpproxy`), alongside `gcpauth.IDTokenProvider` for `google_id_token` and orthogonal Cloud Run IAM `X-Serverless-Authorization` headers. `AuthManagerProvider` calls Agent Identity Auth Manager (`agentidentitycredentials.googleapis.com` `credentials:retrieve`), `STSProvider` performs RFC 8693 OAuth 2.0 Token Exchange, and `StaticFakeProvider` supports local dev and unit tests. For Agent Registry-bound MCP servers, `mcpproxy.Proxy` enforces 3-tier Registry-authoritative tool schemas (Tier 1 offline `tools/list` + lazy upstream init from `TOOL_SPEC` or `McpServer.tools[].inputSchema`, Tier 2 hybrid `McpServer.tools[]` allowlisting + description/annotation pinning + Model Armor screening on `inputSchema`, Tier 3 configurable empty-spec fallback/deny; [ADR-0022](../adr/0022-registry-authoritative-mcp-tool-schemas.md)).

## Cloud Run Sandbox topology

The Cloud Run service template (`deploy/service.yaml.tmpl`) wires two container roles around a shared in-memory `emptyDir` volume mounted at `/workspaces`:

- The main container (`brain`) runs the Go server and `agy` binary with `sandboxLauncher: true` (published as the clean reusable `agent-harness-brain-base` `base` target and the demo-equipped `demo` target in `deploy/Dockerfile.brain`). It creates `/workspaces/<session_id>` (validated against a strict alphanumeric pattern) before invoking any sandbox command, since Cloud Run `subPath` mounts do not create directories automatically.
- The sandbox template (`hands-python`) is a distroless Python 3 image (no `/bin/sh`) with no `agy` binary, no GCP credentials, and no model API keys. It mounts the shared volume with `subPath: $(SESSION_DIR)` so each sandbox sees only its own session directory.

## Security and isolation invariants

1. The Brain never runs untrusted shell commands locally. The declarative agent profile (`agents/default.md`, `tools: []`) strips built-in host coding tools from model declarations, the Go ACP client denies host shell and filesystem execution requests as defense-in-depth, and `agy acp --sandbox` routes execution through the local Hands MCP server.
2. Hands hold zero control-plane or user secrets. Cloud Run Sandbox containers never receive `GEMINI_API_KEY`, ADC tokens, user OBO tokens, or cloud-admin scopes, and every call enforces a timeout.
3. `HandsExecutor` normalizes every file path and rejects relative (`..`) or symlink escapes outside the session's `subPath` directory.
4. The Brain ACP subprocess never holds raw OAuth, API-key, ID-token, or user OBO credentials. Remote MCP servers route through the Go control plane's loopback `mcpproxy.Proxy`, which injects fresh per-request credentials (`platform_adc`, `auth_manager`, `obo`, `google_id_token`, and orthogonal Cloud Run IAM `X-Serverless-Authorization`), binds `owner_subject` on `state.Session`, and strips all credential headers from logs, errors, and OTel spans.
5. The Cloud Run service deploys with `--functional-type=agent` and `--identity-type=agent-identity` (both immutable after creation). Cloud Run registers the service in Agent Registry automatically and binds a system-managed SPIFFE Agent Identity granted only minimum required roles: `roles/aiplatform.user` (plus resource-scoped `roles/aiplatform.agentContextEditor` on the passive GEAP `ReasoningEngine`), `roles/agentregistry.viewer` (including `agentregistry.services.get` for Tier 1 `TOOL_SPEC` reads), `roles/mcp.toolUser`, `roles/modelarmor.user`, `roles/logging.logWriter`, `roles/telemetry.writer`, `roles/serviceusage.serviceUsageConsumer`, and `roles/datastore.user` when Firestore workspace persistence is enabled (plus resource-scoped `roles/agentidentity.user` on bound Auth Manager providers). Scaling stays bounded at `min=0` to `max=1` instance instead of Cloud Run's default of 100. See [ADR-0006](../adr/0006-structured-logging-and-least-privilege-identities.md), [ADR-0008](../adr/0008-model-armor-dual-layer-guardrails.md), [ADR-0014](../adr/0014-on-behalf-of-mcp-auth-and-loopback-proxy.md), [ADR-0022](../adr/0022-registry-authoritative-mcp-tool-schemas.md), and [ADR-0026](../adr/0026-firestore-text-only-workspace-persistence.md).
