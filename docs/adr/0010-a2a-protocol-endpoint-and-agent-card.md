# ADR-0010: A2A protocol endpoint and Agent Card

## Status

Accepted.

## Context

Agent Harness deploys to Cloud Run with `--functional-type=agent` and `--identity-type=agent-identity`, which enables automatic registration in Google Cloud Agent Registry. Prior to this ADR, the control plane only exposed its custom REST + SSE API (`/v1/sessions`, `/v1/sessions/{id}/messages`). While convenient for direct `curl` callers, downstream orchestrators—such as Gemini Enterprise, ADK `RemoteA2aAgent`, and other agents discovering this service through Agent Registry—speak the open Agent2Agent (A2A) protocol:

1. Discovery relies on `GET /.well-known/agent-card.json` conforming to the A2A v1.0 Agent Card schema validated by Agent Registry (`supportedInterfaces` with `protocolBinding: "JSONRPC"`, `protocolVersion: "1.0.0"`, `capabilities`, `defaultInputModes`, `defaultOutputModes`, and non-empty `skills`).
2. Invocation uses JSON-RPC 2.0 on `POST /a2a` for unary (`message/send`, `SendMessage`), streaming SSE (`message/stream`, `SendStreamingMessage`), and task lookup (`tasks/get`, `GetTask`).
3. Adding A2A must not duplicate session hydration, Model Armor zero-leak screening, ACP execution, OpenTelemetry GenAI instrumentation, or GEAP persistence logic—and must not introduce heavy external SDK dependencies.

## Decision

Add a pure Go stdlib A2A protocol adapter directly on the control plane HTTP server (`internal/api/a2a.go`) sharing the exact same turn execution coordinator as `/v1/sessions/{id}/messages`:

1. **Agent Card discovery (`GET /.well-known/agent-card.json`) & Extended Agent Card (`GET /extendedAgentCard`)**:
   - Serve an A2A v1.0 Agent Card (omitting deprecated v0.3-only top-level fields such as `security` and `supportsAuthenticatedExtendedCard` so Agent Registry validates it cleanly as a v1.0 card).
   - When called **without** an `Authorization` header (e.g., local dev or unauthenticated Cloud Run), return the plain Agent Card (`capabilities.extendedAgentCard: false`, omitting `securitySchemes` and `securityRequirements`).
   - When called **with** an `Authorization` header (e.g., Cloud Run with `--no-allow-unauthenticated`), advertise A2A v1.0 `securitySchemes` (`httpAuthSecurityScheme`), `securityRequirements`, and `capabilities.extendedAgentCard: true` without ever echoing credentials.
   - Serve the authenticated Extended Agent Card at `GET /extendedAgentCard` (returning `401 Unauthorized` if `Authorization` is missing or invalid) and via JSON-RPC `GetExtendedAgentCard` / `agent/getAuthenticatedExtendedCard`, revealing richer detail about this agent's own skills (`inputModes`/`outputModes`, capability tags) and runtime capabilities without enumerating unrelated external catalog items from Agent Registry.
   - Derive `name` and `description` from the loaded agent profile (`HARNESS_AGENT_FILE`, default `agents/default.md`), and derive `skills` from `StaticSkills` (falling back to a default profile-derived skill so `skills` is always non-empty).
   - Derive `supportedInterfaces[0].url` (`.../a2a`, `protocolBinding: "JSONRPC"`, `protocolVersion: "1.0.0"`) from `PUBLIC_BASE_URL` when set, or from the incoming request's `X-Forwarded-Proto` and `Host`.
2. **A2A JSON-RPC 2.0 endpoint (`POST /a2a`)**:
   - Accept both A2A v1.0 (`SendMessage`, `SendStreamingMessage`, `GetTask`) and v0.3 (`message/send`, `message/stream`, `tasks/get`) method names.
   - Map `params.message.contextId` directly to `session_id` (validated with `hands.ValidateSessionID` to preserve workspace isolation). If omitted, mint a fresh `sess-<hex>` ID; if valid but not yet present in `SessionStore`, lazily create and prepare the session.
   - Route every turn through the shared `Server.executeTurn` coordinator so Model Armor prompt/tool/response guardrails, zero-leak output buffering, ACP token usage telemetry, and GEAP Sessions/Memory Bank persistence apply identically to REST and A2A callers.
   - Map guardrail blocks cleanly to A2A task state `"rejected"` (with zero leaked output text) and harness errors to `"failed"`.
   - Maintain a bounded in-memory task index (capped at 256 tasks) for `tasks/get` / `GetTask` lookups.

## Consequences

- **Positive**: Any Agent Harness deployment or fork is immediately discoverable by Agent Registry and callable by Gemini Enterprise, ADK `RemoteA2aAgent`, and standard A2A clients without extra sidecars or third-party dependencies.
- **Positive**: Security invariants (Model Armor zero-leak screening, `ValidateSessionID` confinement, Brain/Hands isolation) are enforced identically across REST and A2A via one shared turn coordinator.
- **Trade-off**: `tasks/get` reads from an in-memory bounded task map (re-hydrating task history across cold restarts via `SessionStore` if `contextId` is reused); full durable multi-replica task storage remains out of scope while Cloud Run stays bounded to `maxScale: 1`.
