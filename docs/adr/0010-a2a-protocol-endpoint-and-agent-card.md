# ADR-0010: A2A protocol endpoint and Agent Card

## Status

Accepted. Extended by [ADR-0027](0027-configurable-a2a-agent-cards.md) (optional configurable Agent Card and Extended Agent Card JSON templates with runtime-injected `supportedInterfaces`).

## Context

Agent Harness deploys to Cloud Run with `--functional-type=agent` and `--identity-type=agent-identity`, which enables automatic registration in Agent Registry. Prior to this ADR, the control plane only exposed its custom REST + SSE API (`/v1/sessions`, `/v1/sessions/{id}/messages`). While convenient for direct `curl` callers, downstream orchestrators (such as Gemini Enterprise, ADK `RemoteA2aAgent`, and other agents discovering this service through Agent Registry) speak the open Agent2Agent (A2A) protocol:

1. Discovery relies on `GET /.well-known/agent-card.json` conforming to the A2A v1.0 Agent Card schema validated by Agent Registry (`supportedInterfaces` with `protocolBinding: "JSONRPC"`, `protocolVersion: "1.0"`, `capabilities`, `defaultInputModes`, `defaultOutputModes`, and non-empty `skills`).
2. Invocation uses A2A v1.0 JSON-RPC 2.0 on `POST /a2a` for unary (`SendMessage`), streaming SSE (`SendStreamingMessage`), task lookup (`GetTask`), task cancellation (`CancelTask`), and authenticated extended card discovery (`GetExtendedAgentCard`).
3. Adding A2A must not duplicate session hydration, Model Armor zero-leak screening, ACP execution, OpenTelemetry GenAI instrumentation, or GEAP persistence logic, and must not introduce heavy external SDK dependencies.

## Decision

Add a pure Go stdlib A2A protocol adapter directly on the control plane HTTP server (`internal/api/a2a.go`) sharing the exact same turn execution coordinator as `/v1/sessions/{id}/messages`:

1. **Agent Card discovery (`GET /.well-known/agent-card.json`) & Extended Agent Card (`GET /extendedAgentCard`)**:
   - Serve an A2A v1.0 Agent Card (omitting deprecated v0.3-only top-level fields such as `security` and `supportsAuthenticatedExtendedCard` so Agent Registry validates it as a v1.0 card).
   - When called **without** an `Authorization` header (e.g., local dev or unauthenticated Cloud Run), return the plain Agent Card (`capabilities.extendedAgentCard: false`, omitting `securitySchemes` and `securityRequirements`).
   - When called **with** an `Authorization` header (e.g., Cloud Run with `--no-allow-unauthenticated`), advertise A2A v1.0 `securitySchemes` (`httpAuthSecurityScheme`), `securityRequirements`, and `capabilities.extendedAgentCard: true` without ever echoing credentials.
   - Serve the authenticated Extended Agent Card at `GET /extendedAgentCard` (returning `401 Unauthorized` if `Authorization` is missing or invalid) and via JSON-RPC `GetExtendedAgentCard`, revealing richer detail about this agent's own skills (`inputModes`/`outputModes`, capability tags) and runtime capabilities without enumerating unrelated external catalog items from Agent Registry.
   - Derive `name` and `description` from the loaded agent profile (`HARNESS_AGENT_FILE`, default `agents/default.md`), and derive `skills` from `StaticSkills` (falling back to a default profile-derived skill so `skills` is always non-empty).
   - Derive `supportedInterfaces[0].url` (`.../a2a`, `protocolBinding: "JSONRPC"`, `protocolVersion: "1.0"`) from `PUBLIC_BASE_URL` when set, or from the incoming request's `X-Forwarded-Proto` and `Host`.
2. **A2A v1.0 JSON-RPC 2.0 endpoint (`POST /a2a`)**:
   - Accept A2A v1.0 method names (`SendMessage`, `SendStreamingMessage`, `GetTask`, `CancelTask`, `GetExtendedAgentCard`) and serialize canonical ProtoJSON wire shapes (`SendMessageResponse`, `StreamResponse`, `ROLE_USER`/`ROLE_AGENT`, `TASK_STATE_*`, unified `Part` without `kind` discriminators). Deprecated v0.3 method names and wire formats are not supported.
   - Map `params.message.contextId` directly to `session_id` (validated with `hands.ValidateSessionID` to preserve workspace isolation). If omitted, mint a fresh `sess-<hex>` ID; if valid but not yet present in `SessionStore`, lazily create and prepare the session.
   - Route every turn through `Coordinator.RunTurn` so Model Armor prompt/tool/response guardrails, zero-leak output buffering, ACP token usage telemetry, and GEAP Sessions/Memory Bank persistence apply identically to REST and A2A callers.
   - Map guardrail blocks to `TASK_STATE_REJECTED` (with zero leaked output text), plan approval pauses to `TASK_STATE_INPUT_REQUIRED`, 3LO OBO consent handoffs to `TASK_STATE_AUTH_REQUIRED`, cancellations to `TASK_STATE_CANCELED`, and harness errors to `TASK_STATE_FAILED`.
   - Maintain a bounded in-memory task index (backed by durable `sessionState` persistence per [ADR-0016](0016-durable-control-plane-state-in-session-state.md)) for `GetTask` and `CancelTask` lookups.

## Consequences

- Any Agent Harness deployment or fork is immediately discoverable by Agent Registry and callable by Gemini Enterprise, ADK `RemoteA2aAgent`, and standard A2A clients without extra sidecars or third-party dependencies.
- Security invariants (Model Armor zero-leak screening, `ValidateSessionID` confinement, Brain/Hands isolation) are enforced identically across REST and A2A via one shared turn coordinator.
- As a trade-off in the initial release, `tasks/get` read only from an in-memory bounded task map; [ADR-0016](0016-durable-control-plane-state-in-session-state.md) supersedes this trade-off by persisting sanitized A2A tasks in `sessionState` across Cloud Run cold starts.
