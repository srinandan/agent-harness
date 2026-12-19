# Functional Specification

This document defines the API-visible behavior of Agent Harness. Update this specification before changing external behavior so code and docs stay aligned.

## Callers and tenancy

The service exposes a headless REST and SSE HTTP API on Cloud Run.

When JWT caller verification is disabled (local dev or single-tenant deployments), callers can create sessions and send messages using a server-generated `session_id` and an optional `scope` tag for grouping memories.

When JWT caller verification is enabled (`IAP_VERIFY_JWT_AUDIENCE` via `IAP_ENABLED=true`, `CALLER_VERIFY_JWT_AUDIENCE`, or `A2A_VERIFY_JWT_AUDIENCE`), every session is bound to the verified caller's `owner_subject`. Reading, deleting, or sending messages to a session belonging to a different caller is rejected (`403 Forbidden` on REST, JSON-RPC `-31003` on A2A) so warm ACP workers and per-session workspaces cannot leak across users. Cross-origin mutating requests are rejected unless the `Origin` matches the service origin or `ALLOWED_ORIGINS`.

## Core flows

### 1. Session creation and resumption

1. A caller creates a session with `POST /v1/sessions`, optionally passing a memory `scope`, static skill names to pre-stage, or a `use_registry` flag.
2. The server allocates a `session_id` (enforcing `MAX_SESSIONS_PER_OWNER`, default `100`, when caller verification is enabled), writes a session record to `SessionStore`, stages any requested predetermined skills, and creates an isolated per-session workspace directory under the shared memory volume (upload quota capped by `MAX_WORKSPACE_BYTES_PER_SESSION`, default 50 MiB).
3. Callers list their own sessions with `GET /v1/sessions` (owner-scoped when JWT verification is enabled, with optional `scope`, `limit`, and `page_token` filters), inspect session metadata and recorded turns with `GET /v1/sessions/{id}`, upload or download workspace files (up to 10 MiB per file, confined to the session workspace via `*os.Root`) with `PUT`/`GET /v1/sessions/{id}/files/{path...}`, and delete a session (closing its ACP worker, removing its workspace, and deleting its `SessionStore` record) with `DELETE /v1/sessions/{id}`.
4. The reference Cloud Run deployment runs with `maxScale: 1` (single active instance, `containerConcurrency: 8`). If the container restarts between turns, the server hydrates a fresh Brain ACP session using bounded recent turns from `SessionStore` (last 20 events / 32 KiB cap), relevant facts from `MemoryStore`, and durable control-plane state (`pending_plan`, `pending_consent`, and recorded A2A task records) persisted inside the session's `sessionState`. When `WORKSPACE_PERSISTENCE_ENABLED=true` in `STATE_STORE_MODE=geap` with `GOOGLE_CLOUD_PROJECT` set (default on Cloud Run; automatically falling back to an ephemeral no-op store in `memory` mode or when explicitly disabled; [ADR-0026](../adr/0026-firestore-text-only-workspace-persistence.md)), UTF-8 text workspace files (up to `WORKSPACE_PERSIST_MAX_FILE_BYTES`, default 256 KiB; `WORKSPACE_PERSIST_MAX_FILES`, default 50) are screened through Model Armor and persisted in Cloud Firestore so they hydrate across container restarts and replicas, while binary files and larger uploads remain ephemeral under `/workspaces` (`emptyDir`). Any `loaded_skills` missing from a fresh workspace are automatically re-staged from configured skill providers before the resumed turn executes. On `SIGTERM`, the server cancels its base request context so in-flight turns terminate cleanly and persist interrupted state before HTTP shutdown completes.

### 2. Turn execution and streaming

Callers send prompts to `POST /v1/sessions/{id}/messages`:

1. When Model Armor guardrails are enabled, the server screens the user prompt before writing to `SessionStore` or invoking the Brain. If a policy filter matches (or screening fails in fail-closed mode), the server emits an SSE `guardrail_block` event (`stage: "user_prompt"`) and stops immediately.
2. Before running the turn, the server prepares session context: it loads predetermined static skills and MCP definitions, attaches the hosted Agent Registry MCP server when dynamic discovery is enabled, and injects matching long-term memories from `MemoryStore` for the session's scope.
3. The server dispatches the prompt to the Brain (`agy acp` running the declarative profile from `HARNESS_AGENT_FILE`, default `agents/default.md`) and streams structured Server-Sent Events (SSE) in real time: thoughts, tool calls, sandbox runs, text deltas, and turn completion. While guardrails are enabled, `thought`, `tool_call`, and `tool_result` events stream live while `text_delta` chunks buffer until the final response is screened.
4. Built-in host coding tools are omitted from the model tool declarations via the agent profile (`tools: []`), and the Go ACP permission gate still denies any host shell execution request as defense-in-depth. All commands, code, and skill scripts execute through the Hands MCP tools inside Cloud Run Sandbox.
5. When guardrails are enabled, the server screens the completed model response before sending answer text or persisting the turn. On block, it emits `guardrail_block` (`stage: "model_response"`), skips `SessionStore` and `MemoryStore` writes, and delivers zero unsafe `text_delta` bytes. Otherwise, buffered `text_delta` chunks flush, the server appends the user and assistant events to `SessionStore`, and triggers memory extraction in `MemoryStore`.
6. Callers may opt into a bounded **Plan → Execute → Review** control-plane loop by setting `execution_mode: "plan_execute_review"` (with optional `max_iterations` up to 3 and `require_plan_approval: true`) on session creation, message submission, or A2A metadata. Standard `"direct"` execution remains the default. When `require_plan_approval: true`, planning runs under a read-only Hands policy, persists the pending plan in `SessionStore`, and pauses (`plan_pending_approval` SSE event / A2A `TASK_STATE_INPUT_REQUIRED` task state) until the caller approves, rejects, or revises the plan via a structured `plan_decision` (`{"decision":"approve"|"reject"|"revise","feedback":"..."}`) or text reply, even across Cloud Run restarts. An independent reviewer (`eval.Reviewer`) evaluates each execution trajectory outside the executor's ACP context and drives bounded revisions before final Model Armor response screening.
7. Every turn enforces configurable control-plane guardrail budgets: `TURN_TIMEOUT` (default `240s`), `MAX_TOOL_CALLS_PER_TURN` (default `25`, `0` disables), and optional `MAX_TOKENS_PER_TURN` (default `0`, disabled). Exceeding a budget cancels the active turn and emits a structured `budget_exceeded` error without persisting partial turns.

### 3. Static and dynamic skill loading and dual-identity MCP auth

Predetermined skills placed under `STATIC_SKILLS_DIR` (default `./skills`) and MCP endpoints listed in `STATIC_MCP_CONFIG` work without external registry calls.

When `AGENT_REGISTRY_ENABLED=true`, the control plane attaches the hosted Agent Registry MCP server (`https://agentregistry.googleapis.com/mcp`) to the ACP session with read-only permission guardrails. The Brain searches the catalog lazily via `search_skills` or `search_mcp_servers`, then calls `stage_skill` on the local Hands MCP server so the Go control plane downloads, validates, and unzips the chosen skill into the credential-less Hands workspace.

All remote MCP servers (including `agentregistry` and configured data-plane MCP servers) route through a loopback MCP Auth Proxy inside the Go control plane so the ACP Brain subprocess never holds raw OAuth or OBO tokens and credentials refresh per request:

- **Platform MCPs (`auth_mode: "platform_adc"`)**, such as `agentregistry`, authenticate with the Brain's Agent Identity (ADC).
- **Google OIDC ID-token MCPs (`auth_mode: "google_id_token"`)** mint and cache an audience-scoped Google OIDC ID token from the GCP metadata server (for example, an IAP-protected MCP server configured with `"audience": "<iap-oauth-client-id>"`) and attach `Authorization: Bearer <id-token>`.
- **Private Cloud Run IAM transport (`cloud_run_iam: true`)** is orthogonal to `auth_mode`: the loopback proxy mints a metadata-server Google OIDC ID token scoped to `cloud_run_audience` (defaulting to the upstream `scheme://host` origin) and injects `X-Serverless-Authorization: Bearer <id-token>` for Cloud Run IAM (`roles/run.invoker`), leaving `Authorization` free for user OBO or Auth Manager tokens. Agent Registry-bound MCP servers hosted on `*.run.app` enable `cloud_run_iam: true` automatically.
- **Vaulted Auth Manager MCPs (`auth_mode: "auth_manager"`)** retrieve agent-scoped vaulted API keys or 2LO tokens from Agent Identity Auth Manager (for example, the batteries-included Google Maps MCP `https://mapstools.googleapis.com/mcp` injecting `X-Goog-Api-Key`) without exposing API keys to `agy acp` or Hands sandboxes. When an **Agent Registry Binding** links the deployed agent's `urn:agent:...` to a target `urn:mcp:...` and `authProviderBinding`, the control plane discovers the target MCP server and Auth Manager provider automatically via `bindings:fetchAvailable` (with `deploy/mcp-maps.json` available as a static fallback).
- **Data-plane OBO MCPs (`auth_mode: "obo"`)** resolve strict per-user On-Behalf-Of (OBO) credentials scoped to the verified caller and target server via the pluggable `OBOTokenProvider` seam (Agent Identity Auth Manager 3LO, RFC 8693 STS, or local test fake). Raw inbound Cloud Run transport ID tokens are never forwarded directly to third-party MCP servers.
- When an `obo` MCP call requires 3-legged OAuth user consent (`ConsentRequiredError`), the proxy halts tool retries and the control plane persists the pending consent metadata on the session and emits a terminal SSE `auth_required` event (or A2A `TASK_STATE_AUTH_REQUIRED` task state) containing `consent_url`, `auth_provider_id`, `consent_nonce`, and `uid`. After the user grants consent in their browser, the caller's BFF/CLI invokes `POST /v1/auth/finalize` with `user_id_validation_state` so the control plane calls Agent Identity Auth Manager `credentials:finalize`. Under IAP (`IAP_ENABLED=true`), an interactive browser redirect to `GET /v1/auth/callback` validates the active `pending_consent` record without mutating state, sets a double-submit `HttpOnly` CSRF cookie, and renders a one-click confirmation page that submits `POST /v1/auth/finalize`; the subsequent turn retry then succeeds automatically.

Because discovery runs per session without restarting the container, adding or removing a skill in Agent Registry takes effect on subsequent sessions. See [`docs/discovery-flow.md`](../discovery-flow.md) for the full prompt-to-tool walkthrough, multi-skill handling, binding cache freshness, and eager versus lazy tool schema loading.

### 4. Proving scenario: weather briefing

To keep the repository focused on the reusable harness rather than application logic, v1 ships one end-to-end sample:

1. In session 1, the caller asks for current weather (or a multi-day forecast up to 10 days) for a city such as Tokyo and states a preference (Celsius and concise bullet summaries).
2. The Brain uses the predetermined `skills/weather-briefing/SKILL.md` skill, calls `lookup_weather` on the bound Google Maps MCP server (`https://mapstools.googleapis.com/mcp`, authenticated via Agent Identity Auth Manager and `internal/mcpproxy` with zero API keys exposed to `agy acp` or Hands), and discovers `weather-forecast-summary` lazily via Agent Registry MCP.
3. The Brain calls `stage_skill` if needed, writes the returned forecast JSON with `sandbox_write_file`, and invokes `sandbox_exec` on the Hands MCP server to run the offline Python summarizer inside an ephemeral Cloud Run Sandbox mounted to the session's `subPath` workspace (`SANDBOX_ALLOW_EGRESS=false` by default).
4. In session 2, the caller asks for a multi-day forecast for another city without repeating preferences. The Brain recalls the saved unit and formatting preference from `MemoryStore` and applies it automatically.

### 5. Agent2Agent (A2A) discovery and invocation

To interoperate with Agent Registry, Gemini Enterprise, and ADK `RemoteA2aAgent`:

1. `GET /.well-known/agent-card.json` publishes an A2A v1.0 Agent Card describing the loaded agent profile, streaming capabilities, JSON-RPC interface URL (`/a2a`), and this agent's own public skills (plus `securitySchemes`/`securityRequirements` and `capabilities.extendedAgentCard: true` when authenticated). `GET /extendedAgentCard` and JSON-RPC `GetExtendedAgentCard` return fuller details about this agent's own skills and runtime capabilities to authenticated callers without enumerating external Agent Registry catalog items. Downstream agents may optionally supply endpoint-agnostic JSON templates via `HARNESS_AGENT_CARD_FILE` and `HARNESS_EXTENDED_AGENT_CARD_FILE` (with `supportedInterfaces` injected at runtime per ADR-0027); when unset, the server falls back to the auto-generated cards.
2. `POST /a2a` handles A2A v1.0 JSON-RPC 2.0 `SendMessage`, `SendStreamingMessage`, `GetTask`, `CancelTask`, and `GetExtendedAgentCard` using canonical ProtoJSON wire shapes (deprecated v0.3 methods and schemas are not accepted) over the same session coordinator, Model Armor zero-leak guardrails, and durable GEAP persistence (so tasks and pending plans survive restarts) as `/v1/sessions/{id}/messages`. `SendMessage` and `SendStreamingMessage` also support inline A2A v1.0 binary `Part` inputs (`raw` base64 up to 5 MiB per file, staged under `uploads/` in the session workspace) and optional workspace file outputs requested via `metadata.output_files`.

## Local development and offline testing

Setting `HANDS_MODE=local`, `STATE_STORE_MODE=memory`, and `AGENT_REGISTRY_ENABLED=false` (with no Model Armor template configured or `MODEL_ARMOR_ENABLED=false`) runs the entire HTTP and SSE control plane locally with zero GCP dependencies.

Unit tests use deterministic fakes for ACP, Hands, Agent Registry, Model Armor, and GEAP Sessions and Memory Bank.
