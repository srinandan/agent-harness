# Contracts

This document specifies the HTTP/SSE API, Go seam interfaces, and Hands MCP
tool schemas for the Antigravity Harness. Update this document before altering
wire formats or cross-package interfaces.

## 1. HTTP API

Base URL: `http://localhost:8080` (local) or Cloud Run service URL.
All JSON bodies use `application/json` and snake_case field names.

### `GET /healthz`

Returns `200 OK` when the HTTP server is ready.

```json
{
  "status": "ok",
  "harness": "agy",
  "hands_mode": "cloudrun",
  "state_mode": "geap"
}
```

### `POST /v1/sessions`

Creates a new session and prepares its isolated workspace directory.

Request:
```json
{
  "scope": "default",
  "skills": ["weather-briefing"],
  "use_registry": true
}
```

Response (`201 Created`):
```json
{
  "session_id": "sess_01J...",
  "scope": "default",
  "loaded_skills": ["weather-briefing", "open-meteo-forecast"],
  "loaded_mcp_servers": ["hands"],
  "created_at": "2026-12-05T18:00:00Z"
}
```

### `GET /v1/sessions/{session_id}`

Returns session metadata and recorded turn history from `SessionStore`.

Response (`200 OK`):
```json
{
  "session_id": "sess_01J...",
  "scope": "default",
  "created_at": "2026-12-05T18:00:00Z",
  "events": [
    {"role": "user", "text": "10-day weather for Tokyo in Celsius", "timestamp": "..."},
    {"role": "assistant", "text": "...", "timestamp": "..."}
  ]
}
```

### `POST /v1/sessions/{session_id}/messages`

Sends a message to the session and streams turn execution over **Server-Sent
Events (`text/event-stream`)**.

Request:
```json
{
  "message": "What is the 10-day weather forecast for Tokyo? Prefer Celsius.",
  "refresh_providers": false
}
```

SSE Event Envelope (`event: <type>\ndata: <json>\n\n`):

| Event `type` | Payload fields | Description |
|---|---|---|
| `session_ready` | `session_id`, `loaded_skills`, `memories_injected` | Pre-turn context hydrated |
| `thought` | `delta` | Streaming reasoning chunk from ACP harness |
| `tool_call` | `call_id`, `name`, `args` | Brain invoked a tool (MCP or built-in) |
| `sandbox_exec` | `template`, `command`, `exit_code`, `duration_ms` | Hands executed a command in Cloud Run Sandbox |
| `tool_result` | `call_id`, `name`, `status`, `output` | Tool execution result returned to Brain |
| `text_delta` | `delta` | Streaming assistant response text |
| `done` | `session_id`, `final_text`, `memories_updated` | Turn finished cleanly |
| `error` | `code`, `message` | Terminal or recoverable turn error |

## 2. Core Go Seam Interfaces

```go
// internal/brain
type Harness interface {
    Start(ctx context.Context) error
    RunTurn(ctx context.Context, req TurnRequest, emit func(Event)) (TurnResult, error)
    Close() error
}

// internal/hands
type Executor interface {
    Exec(ctx context.Context, sessionID string, req ExecRequest) (ExecResult, error)
    ReadFile(ctx context.Context, sessionID string, relPath string) ([]byte, error)
    WriteFile(ctx context.Context, sessionID string, relPath string, data []byte) error
}

// internal/providers
type SkillProvider interface {
    ListSkills(ctx context.Context) ([]Skill, error)
    GetSkill(ctx context.Context, skillID string) (Skill, error)
}

type ToolProvider interface {
    ListMCPServers(ctx context.Context) ([]MCPServerSpec, error)
}

// internal/state
type SessionStore interface {
    CreateSession(ctx context.Context, session Session) error
    GetSession(ctx context.Context, sessionID string) (Session, error)
    AppendEvent(ctx context.Context, sessionID string, event TurnEvent) error
}

type MemoryStore interface {
    RetrieveMemories(ctx context.Context, scope string, query string, limit int) ([]Memory, error)
    GenerateMemories(ctx context.Context, scope string, events []TurnEvent) error
}
```

## 3. Local Hands MCP Server Tools

Exposed by the Go control plane over loopback HTTP/stdio to the Brain ACP
session (`mcpServers` entry named `hands`):

- **`sandbox_exec`**
  - Input: `{ "command": ["python3", "scripts/summarize.py"], "timeout_seconds": 30 }`
  - Behavior: Executes inside the session's Cloud Run Sandbox (`subPath`
    mounted at `/workspace`) with zero control-plane secrets.
  - Output: `{ "exit_code": 0, "stdout": "...", "stderr": "...", "timed_out": false }`
- **`sandbox_read_file`**
  - Input: `{ "path": "output/forecast.json" }`
  - Behavior: Reads a file relative to `/workspace` (rejects `..` escapes).
- **`sandbox_write_file`**
  - Input: `{ "path": "input/data.json", "content": "..." }`
  - Behavior: Writes a file relative to `/workspace` (rejects `..` escapes).
- **`stage_skill`**
  - Input: `{ "skill_id": "open-meteo-forecast" }`
  - Behavior: Control-plane bridge that fetches the skill from the configured
    `SkillProvider` (Agent Registry or static), validates and unzips its bundle
    into `/workspace/.agents/skills/<skill_id>/`, and returns `SKILL.md` and
    the list of staged relative paths so Hands can execute its scripts with
    zero GCP credentials.
