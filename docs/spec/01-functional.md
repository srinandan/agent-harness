# Functional Specification

This document defines the user-visible and API-visible behavior of the
Antigravity Harness. All code changes affecting external behavior must trace
back to this specification.

## Callers and Tenancy Model

- The service exposes a headless REST + SSE HTTP API on Cloud Run.
- In v1, the service is **not user-specific**: one or more callers can create
  sessions and send messages to the harness using a caller-supplied or
  server-generated `session_id` and optional `scope` tag (for memory grouping).

## Core Flows

### 1. Session Creation and Resumption

1. A caller creates a session via `POST /v1/sessions` (optionally passing an
   initial scope, static skill names, or dynamic discovery hints).
2. The server allocates a `session_id`, creates a corresponding record in the
   configured `SessionStore`, and prepares an isolated per-session workspace
   directory under the shared memory volume.
3. Callers can inspect session metadata and recorded turns via
   `GET /v1/sessions/{id}`.
4. If a Cloud Run instance restarts or scales out between turns, the server
   hydrates a fresh Brain ACP session using recent history from `SessionStore`
   and relevant facts from `MemoryStore`.

### 2. Turn Execution and Streaming (`POST /v1/sessions/{id}/messages`)

1. A caller sends a user prompt to `POST /v1/sessions/{id}/messages`.
2. The server performs pre-turn preparation:
   - Loads predetermined static skills and MCP tool definitions.
   - Queries the configured dynamic `SkillProvider` / `ToolProvider` (Agent
     Registry when enabled) for authorized skills and MCP servers, staging
     skill bundles (`SKILL.md` and scripts) into the session's workspace.
   - Retrieves relevant long-term memories from `MemoryStore` for the session's
     scope and injects them as context.
3. The server dispatches the turn to the Brain (`agy acp` over stdio) and
   streams structured Server-Sent Events (SSE) back to the caller in real time:
   thoughts, tool calls, sandbox execution events, text deltas, and final turn
   completion.
4. Any request by the Brain to execute host shell commands directly is denied.
   All command, code, and skill-script execution flows through the Hands
   sandbox tools into Cloud Run Sandbox.
5. On turn completion, the server appends the turn to `SessionStore` and
   triggers asynchronous or post-turn memory extraction in `MemoryStore`.

### 3. Dynamic Skill and Tool Loading

- **Predetermined (static):** Skills placed under `STATIC_SKILLS_DIR` (default
  `./skills`) and MCP endpoints configured via `STATIC_MCP_CONFIG` are
  available without external registry calls.
- **Dynamic (Agent Registry):** When `AGENT_REGISTRY_ENABLED=true`, the server
  queries Agent Registry for registered skills and MCP servers, materializes
  discovered skill files into the session workspace, and passes discovered MCP
  server specs to the ACP session.
- **Live refresh:** Because discovery runs at session setup or refresh time
  without restarting the container, adding or removing a skill/tool in Agent
  Registry takes effect on subsequent sessions or refresh calls.

### 4. Minimal Proving Scenario: 10-Day Weather Forecast

To keep the repository focused on the harness lego block rather than domain
complexity, v1 ships one minimal end-to-end sample:

1. **Prompt 1 (Preferences + Forecast):** Caller asks for the 10-day weather
   forecast for a city (for example, Tokyo) and states a preference (for
   example, Celsius and concise bullet summaries).
2. **Brain + Providers:** The Brain loads a predetermined local formatting
   skill (`skills/weather-briefing/SKILL.md`) and dynamically discovers a
   weather lookup capability (from Agent Registry or built-in web/Open-Meteo
   tool, requiring zero third-party API keys).
3. **Hands (Cloud Run Sandbox):** The Brain delegates forecast processing
   (fetching or computing 10-day high/low/precipitation statistics via a small
   Python script) to the Hands MCP tool, which executes inside an ephemeral
   Cloud Run Sandbox against the session's isolated `subPath` workspace.
4. **Memory Recall (Prompt 2, new session):** In a second session, the caller
   asks for the 10-day weather in another city without repeating unit or format
   preferences. The Brain recalls the saved preference from `MemoryStore` and
   applies it automatically.

## Local Development and Offline Testing

- Setting `HANDS_MODE=local`, `STATE_STORE_MODE=memory`, and
  `AGENT_REGISTRY_ENABLED=false` allows running and testing the entire HTTP/SSE
  control plane locally with zero GCP dependencies.
- Unit tests use deterministic fakes for ACP, Hands, Agent Registry, and GEAP
  Sessions & Memory Bank.
