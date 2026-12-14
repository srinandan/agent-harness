# ADR-0022: Registry-authoritative MCP tool schemas (3-tier hybrid model)

## Status

Accepted.

## Context

`agent-harness` routes every remote MCP server through its loopback Auth Proxy (`internal/mcpproxy`, ADR-0014). Historically, `mcpproxy` forwarded `initialize`, `notifications/initialized`, and `tools/list` directly to each upstream MCP server and allowed any `tools/call` requested by the Brain. That leaves three governance gaps for Agent Registry-backed MCP servers:

1. **MCP rug-pull prompt injection:** A compromised or mutated upstream MCP server can alter tool descriptions, annotations, or parameter descriptions after security review, injecting hidden prompt instructions into the Brain's context on `tools/list`.
2. **Unapproved shadow tools:** An upstream server can add new tools after approval or accept `tools/call` for tool names that were never vetted in Agent Registry.
3. **Eager upstream connections and OBO consent coupling:** Calling upstream `tools/list` at session start forces cold-start upstream connections and can trigger OBO 3LO consent prompts even when the user's turn never invokes that server.

### Agent Registry `v1` API nuance

Inspection of the live `agentregistry.googleapis.com/v1` (and `v1main`) API reveals an important split between two resources:

- **`Service.mcpServerSpec.content`** (`GET /v1/projects/{p}/locations/{l}/services/{s}` when `mcpServerSpec.type == "TOOL_SPEC"`): Stores the full MCP `ListToolsResult` JSON payload (`{"tools": [...]}` including `inputSchema` and `outputSchema`). Manually registered `Service`-backed MCP servers link to this resource via `McpServer.attributes["agentregistry.googleapis.com/system/RuntimeReference"].uri` (`//agentregistry.googleapis.com/projects/.../locations/.../services/...`), and reading it requires `agentregistry.services.get` IAM on the runtime identity.
- **`McpServer.tools[]`** (`GET /v1/projects/{p}/locations/{l}/mcpServers`): Populated on projected, auto-discovered, and 1P OneMCP servers, but currently exposes only `name`, `description`, `annotations`, and `_meta` — **not `inputSchema` or `outputSchema`**.

Because `agy acp` requires each tool's `inputSchema` to expose callable function declarations to the model, `McpServer.tools[]` alone cannot serve a completely offline `tools/list` today, whereas `Service.mcpServerSpec.content` can. Waiting for `McpServer.Tool` to add `inputSchema` would leave all `McpServer`-only deployments unprotected against shadow tools and description rug-pulls in the meantime.

## Decision

Adopt a **3-tier hybrid enforcement model** in `internal/providers` and `internal/mcpproxy` that activates **only when Agent Registry is enabled and only for Agent Registry-bound MCP servers** (`RegistryManaged == true`). When Agent Registry is disabled, or for static (`STATIC_MCP_CONFIG`) and hosted catalog (`agentregistry`) MCP servers, `mcpproxy` proxies `tools/list` and `tools/call` directly to upstream as before.

### Tier 1 — Full authoritative (offline `tools/list` + lazy upstream init)

Applies whenever a Registry-backed server provides vetted tools where every tool includes an `inputSchema` — either from `Service.mcpServerSpec.content` (`type == "TOOL_SPEC"`, up to 150 KiB) today, or directly from `McpServer.tools[]` automatically once Agent Registry adds `inputSchema` to `McpServer.Tool`:

1. **Local MCP handshake:** `mcpproxy` handles `initialize` and `notifications/initialized` locally without contacting upstream or acquiring OBO/ID tokens, caching the client's `initialize` parameters per `(sessionID, serverName)`.
2. **Offline `tools/list`:** `mcpproxy` synthesizes the JSON-RPC `ListToolsResult` directly from the Registry spec, applies `inlineToolsListSchemaRefs` (`internal/mcpproxy/schema.go`) so OneMCP/ESF `$defs`/`$ref` schemas stay compatible with `agy acp`, and returns it without touching upstream.
3. **Strict `tools/call` allowlist:** Before acquiring credentials or contacting upstream, `mcpproxy` validates `params.name` against the vetted tool allowlist and fails closed via `writeProxyError` (`HTTP 200` with MCP `result.isError: true` on `tools/call`, JSON-RPC `error.code: -32001` on non-`tools/call` methods such as `tools/list`, and `HTTP 403` only for non-JSON-RPC requests) for any absent or malformed tool name.
4. **Lazy upstream initialization:** On the first allowed `tools/call` for `(sessionID, serverName)`, `mcpproxy` serializes a one-time upstream `initialize` + `notifications/initialized` handshake (capturing any upstream `Mcp-Session-Id` header and forwarding it on subsequent requests). If upstream later rejects the session (`HTTP 404`), `mcpproxy` clears the initialized marker so the next call re-initializes cleanly.
5. **Optional audit-mode drift check (`MCP_SCHEMA_AUDIT_DRIFT=true`):** After the lazy upstream handshake succeeds, `mcpproxy` runs a single non-blocking background `tools/list` probe (once per session/server) to compare live upstream tools against the Registry spec and emit structured `mcp_schema_drift` warnings and OTel `harness.mcp.schema.drift` counters without ever exposing unvetted descriptions to the Brain.

### Tier 2 — Hybrid enforcement (`McpServer.tools[]` without `inputSchema`)

Applies when a Registry-backed server exposes `McpServer.tools[]` (`name`, `description`, `annotations`, `_meta`) without `inputSchema`:

1. **Strict `tools/call` allowlist:** Identical to Tier 1 — rejects any unapproved shadow tool before auth resolution or upstream forwarding.
2. **Filtered and pinned `tools/list`:** Forwards `tools/list` to upstream to retrieve `inputSchema` (and `outputSchema`), then rewrites the response before returning it to Brain:
   - Drops any tool whose `name` is absent from `McpServer.tools[]` (recording `shadow_tool` drift).
   - Overwrites top-level `description` and `annotations` (when present in Registry) with the vetted Registry values, recording `description_changed` / `annotations_changed` drift whenever upstream diverged.
   - Runs `inlineToolsListSchemaRefs` on the filtered payload.
   - Screens the resulting payload (covering live `inputSchema` property descriptions) through Model Armor when guardrails are active, failing closed if blocked.
   - Fails closed (`HTTP 200` with JSON-RPC `error.code: -32001` via `writeProxyError`, or `HTTP 502` for non-JSON-RPC requests) if a Tier 2 `tools/list` response cannot be parsed or exceeds buffer limits so unvetted tools can never leak past the filter.
3. **Forward promotion:** Because `AgentRegistryProvider` parses `inputSchema` and `outputSchema` on `McpServer.Tool` if present, any `McpServer` automatically upgrades from Tier 2 to Tier 1 as soon as Agent Registry exposes `inputSchema` on `McpServer.Tool`.

### Tier 3 — Empty-spec Registry server & non-Registry pass-through

- **Non-Registry servers** (Agent Registry disabled, `STATIC_MCP_CONFIG`, or the hosted `agentregistry` catalog MCP): Bypass Registry schema enforcement and proxy `tools/list` directly to upstream (preserving `$defs` inlining and Model Armor screening).
- **Registry-backed servers with neither `TOOL_SPEC` nor `McpServer.tools[]`** (e.g., `NO_SPEC` manual registrations): Controlled by `MCP_SCHEMA_EMPTY_SPEC_POLICY`:
  - `fallback_screened` (default): Logs a warning and falls back to live `tools/list` screened through Model Armor (when enabled) with `$defs` inlining.
  - `deny`: Strict production mode — fails closed via `writeProxyError` (`HTTP 200` with MCP `result.isError: true` on `tools/call` and JSON-RPC `error.code: -32001` on `tools/list`; `HTTP 403` for non-JSON-RPC requests).

### Discovery & configuration

- **`AGENT_REGISTRY_FETCH_SERVICE_SPECS`** (bool, default `true`): When enabled, `AgentRegistryProvider` inspects `McpServer.attributes["agentregistry.googleapis.com/system/RuntimeReference"].uri` for bound MCP servers and fetches `GET /v1/{service_name}` (bounded to 256 KiB; `TOOL_SPEC` capped at 150 KiB) to retrieve `Service.mcpServerSpec.content`. Missing `agentregistry.services.get` IAM (`403`), `404`, or `NO_SPEC` degrades gracefully with a warning to Tier 2 (`McpServer.tools[]`) or Tier 3 (`none`).
- **`MCP_SCHEMA_EMPTY_SPEC_POLICY`**: `"fallback_screened"` (default) or `"deny"`.
- **`MCP_SCHEMA_AUDIT_DRIFT`** (bool, default `false`): Enables background live `tools/list` drift auditing on Tier 1 servers (Tier 2 always logs drift observed during live `tools/list` filtering/pinning).
- **Telemetry (`internal/telemetry/genai.go`):** Adds low-cardinality counters `harness.mcp.schema.decisions` (`mcp.server`, `mcp.schema_tier`, `outcome`) and `harness.mcp.schema.drift` (`mcp.server`, `mcp.drift_type`).

## Alternatives considered

- **Wait until Agent Registry exposes `inputSchema`/`outputSchema` on `McpServer.Tool`:** Leaves all `McpServer`-only deployments exposed to shadow tools and top-level description rug-pulls today. The hybrid Tier 2 model delivers immediate defense-in-depth and auto-promotes to Tier 1 with zero config changes once `McpServer.Tool.inputSchema` ships.
- **Require `Service` `TOOL_SPEC` exclusively (no Tier 2):** Excludes auto-discovered Cloud Run/GKE and 1P OneMCP servers that only appear as `McpServer` resources, and forces granting `agentregistry.services.get` on every runtime SA.
- **Local SHA-256 tool manifest files in git:** Duplicates governance outside Agent Registry and breaks dynamic binding discovery.

## Consequences

- Zero new `go.mod` dependencies; `internal/brain` remains decoupled from Agent Registry and `mcpproxy`.
- When Agent Registry is disabled or only `STATIC_MCP_CONFIG` is configured, runtime behavior is completely unchanged.
- Tier 1 servers avoid cold-start upstream MCP connections and premature OBO consent prompts during session initialization.
- Tier 2 servers enforce shadow-tool blocking and top-level description/annotation pinning immediately while relying on Model Armor to screen live `inputSchema` property text until `McpServer.Tool.inputSchema` is available.
