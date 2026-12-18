# Contracts

This document specifies the HTTP and SSE wire formats, Go seam interfaces, and local Hands MCP tools for Agent Harness. Update these contracts before changing endpoints or cross-package interfaces.

## 1. HTTP API

The API listens on `LISTEN_ADDR:PORT` (default `127.0.0.1:8080` locally; Cloud Run sets `K_SERVICE`, where the server binds `0.0.0.0:PORT` unless `LISTEN_ADDR` is explicitly configured; forks running the Brain container outside Cloud Run must set `LISTEN_ADDR=0.0.0.0` to accept external traffic). All JSON payloads use `application/json` with snake_case field names.

- **Cross-origin protection:** In every mode (verified and unverified), mutating requests (`POST`, `PUT`, `PATCH`, `DELETE`) that carry an `Origin` header are rejected with `403 cross_origin_denied` unless the origin matches the service's own origin (`PUBLIC_BASE_URL` or request host; in unverified local dev, loopback hosts only) or an entry in `ALLOWED_ORIGINS`.
- **Content-Type enforcement:** JSON endpoints require `application/json` (and `POST /a2a` requires `application/json`, `application/a2a+json`, or `application/json-rpc`), returning `415 unsupported_media_type` when the header is missing or unsupported (except `POST /v1/sessions` with an empty body and `POST /v1/auth/finalize` when submitting the `application/x-www-form-urlencoded` confirmation form).
- **Quotas & error codes:** `POST /v1/sessions` rejects unknown skill names with `400 unknown_skill` and enforces `MAX_SESSIONS_PER_OWNER` (default `100`, returning `429 session_quota_exceeded`). `PUT /v1/sessions/{id}/files/{path...}` enforces `MAX_WORKSPACE_BYTES_PER_SESSION` (default `50 MiB`, returning `413 workspace_quota_exceeded`). Submitting `plan_decision` without a pending plan returns `409 no_pending_plan`. When all ACP worker slots are occupied past the slot acquisition timeout, turns emit `harness_busy`.

### `GET /v1/health` (and `GET /healthz` locally)

Returns `200 OK` once the HTTP server is ready to accept traffic. Use `/v1/health` on Cloud Run since Google Frontend reserves `/healthz`. When a caller JWT or IAP verifier is configured, unauthenticated requests (such as Cloud Run startup probes) receive minimal `{"status": "ok"}`, while authenticated callers receive the full runtime status below.

```json
{
  "status": "ok",
  "harness": "agy",
  "agent": "agent-harness-default",
  "model": "auto",
  "hands_mode": "cloudrun",
  "state_mode": "geap",
  "otel_mode": "otlp",
  "model_armor_enabled": true,
  "eval_enabled": false,
  "mcp_proxy_enabled": true,
  "obo_provider": "auth_manager",
  "output_schema_mode": "none",
  "workspace_persistence_enabled": true
}
```

When `HARNESS_OUTPUT_SCHEMA_FILE` is configured, `output_schema_mode` reports `"optional"` or `"required"` and `output_artifact_name` reports the configured A2A artifact name (ADR-0020).

### `POST /v1/sessions`

Creates a session record, stages any requested skills, and initializes an isolated workspace directory.

Request:
```json
{
  "scope": "default",
  "skills": ["weather-briefing"],
  "use_registry": true,
  "model": "auto",
  "execution_mode": "direct",
  "require_plan_approval": false
}
```

Response (`201 Created`):
```json
{
  "session_id": "sess-01J...",
  "scope": "default",
  "model": "auto",
  "use_registry": true,
  "execution_mode": "direct",
  "require_plan_approval": false,
  "loaded_skills": ["weather-briefing"],
  "loaded_mcp_servers": ["hands", "agentregistry"],
  "created_at": "2026-12-05T18:00:00Z"
}
```

### `GET /v1/sessions`

Lists sessions owned by the authenticated caller. Requires JWT or IAP caller verification (`403 caller_verification_required` when verification is disabled). Supports optional query parameters: `scope`, `limit` (default `20`, max `100`), and `page_token`.

Response (`200 OK`):
```json
{
  "sessions": [
    {
      "session_id": "sess-01J...",
      "scope": "default",
      "owner_subject": "user-sub",
      "model": "auto",
      "use_registry": true,
      "execution_mode": "direct",
      "loaded_skills": ["weather-briefing"],
      "loaded_mcp_servers": ["hands", "agentregistry"],
      "has_pending_plan": false,
      "created_at": "2026-12-05T18:00:00Z"
    }
  ],
  "next_page_token": "..."
}
```

### `GET /v1/sessions/{session_id}`

Returns session metadata and recorded turn history from `SessionStore`.

Response (`200 OK`):
```json
{
  "session_id": "sess-01J...",
  "scope": "default",
  "owner_subject": "accounts.google.com:1234567890",
  "model": "auto",
  "use_registry": true,
  "execution_mode": "direct",
  "require_plan_approval": false,
  "loaded_skills": ["weather-briefing"],
  "loaded_mcp_servers": ["hands", "agentregistry"],
  "created_at": "2026-12-05T18:00:00Z",
  "expires_at": "2027-02-03T18:00:00Z",
  "events": [
    {"role": "user", "text": "10-day weather for Tokyo in Celsius", "timestamp": "..."},
    {"role": "assistant", "text": "...", "timestamp": "..."}
  ]
}
```

Optional metadata fields (`owner_subject`, `model`, `execution_mode`, `require_plan_approval`) are omitted when empty/false. `expires_at` is included when session TTL expiration is active (`SESSION_TTL`, default `1440h` / 60 days; omitted when TTL is `0`, see [ADR-0025](../adr/0025-configurable-geap-session-and-memory-bank-ttl.md)).

### `PUT /v1/sessions/{session_id}/files/{path...}`

Uploads raw file bytes (max 10 MiB per file) into the session's confined workspace via `Hands.WriteFile` (`*os.Root` + traversal/symlink rejection). Writes under `.agents/` are rejected with `400 Bad Request` so staged skills cannot be tampered with via file upload. When `WorkspaceStore` is enabled (`WORKSPACE_PERSISTENCE_ENABLED=true` in GEAP mode), UTF-8 text files within `WORKSPACE_PERSIST_MAX_FILE_BYTES` are screened through Model Armor and flushed to Firestore (returning `403 guardrail_blocked` fail-closed on a guardrail hit); binary files and larger text uploads remain available ephemerally in the local workspace volume.

- Returns `200 OK` with `{"session_id": "...", "path": "...", "bytes": N}`.
- Returns `400 Bad Request` on invalid session ID or unsafe path, `403 Forbidden` on cross-owner access or Model Armor guardrail block, `404 Not Found` if the session does not exist, and `413 Request Entity Too Large` if the body exceeds 10 MiB.

### `GET /v1/sessions/{session_id}/files/{path...}`

Downloads a file (max 10 MiB) from the session's confined workspace via `Hands.ReadFile`, setting `Content-Type`, `Content-Disposition: attachment`, `X-Content-Type-Options: nosniff`, and `Cache-Control: no-store`. When `WorkspaceStore` is enabled and no turn is active on the session, persisted UTF-8 text files are hydrated from Firestore before reading so cold restarts and multi-replica reads succeed seamlessly.

- Returns `200 OK` with raw file bytes.
- Returns `400 Bad Request` on invalid path/traversal, `403 Forbidden` on cross-owner access, `404 Not Found` when the session or file does not exist, and `413 Request Entity Too Large` if the file exceeds 10 MiB.

### `DELETE /v1/sessions/{session_id}`

Closes any active ACP session worker for `session_id`, deletes persisted workspace documents from `WorkspaceStore` (enforcing `ownerSubject`), removes its isolated per-session workspace directory, and deletes the session record from `SessionStore`.

- Returns `204 No Content` on success.
- Returns `400 Bad Request` on invalid `session_id` format.
- Returns `404 Not Found` if the session does not exist.
- Does not delete long-term memories (memories are cross-session by design; use the `/v1/memories` endpoints below to remove them).

### `GET /v1/memories`

Lists long-term memories stored for the authenticated caller within a scope. Requires JWT or IAP caller verification (`403 caller_verification_required` when verification is disabled). Supports optional query parameters: `scope` (default `"default"`), `limit` (default `20`, max `100`), and `page_token`.

Response (`200 OK`):
```json
{
  "memories": [
    {
      "id": "mem_0001",
      "scope": "default",
      "fact": "User prefers Celsius for weather forecasts.",
      "created_at": "2026-12-05T18:00:00Z",
      "expires_at": "2027-02-03T18:00:00Z"
    }
  ],
  "next_page_token": "..."
}
```

`scope` in each entry reflects the caller's logical scope (internal tenant-namespace prefixes are omitted). `expires_at` is omitted when memory TTL expiration is disabled (`0`), and `next_page_token` is omitted when no additional pages remain.

### `DELETE /v1/memories/{memory_id}`

Deletes a single long-term memory owned by the authenticated caller in the given scope. Requires JWT or IAP caller verification (`403 caller_verification_required` when verification is disabled). Supports optional query parameter `scope` (default `"default"`).

- Returns `204 No Content` on success.
- Returns `400 Bad Request` on invalid `memory_id` or `scope`.
- Returns `404 Not Found` if the memory does not exist or belongs to a different caller or scope.

### `DELETE /v1/memories`

Deletes all long-term memories owned by the authenticated caller in the given scope without affecting other scopes or callers. Requires JWT or IAP caller verification (`403 caller_verification_required` when verification is disabled). Supports optional query parameter `scope` (default `"default"`).

- Returns `200 OK` with `{"deleted": N}` (where `N` is the number of deleted memories; `0` if none exist).
- Returns `400 Bad Request` on invalid `scope`.

### `POST /v1/sessions/{session_id}/messages`

Submits a user prompt and streams turn progress as Server-Sent Events (`text/event-stream`).

Request:
```json
{
  "message": "What is the 10-day weather forecast for Tokyo? Prefer Celsius.",
  "model": "gemini-4-hydrogen-medium",
  "refresh_providers": false,
  "execution_mode": "direct",
  "max_iterations": 2,
  "require_plan_approval": false,
  "plan_decision": {
    "decision": "approve",
    "feedback": ""
  }
}
```

When resuming a paused plan, callers may send structured `plan_decision` (`decision`: `"approve"`, `"reject"`, or `"revise"` with optional `feedback`; `message` may be omitted for `"approve"`/`"reject"`) or a plain text reply for backwards compatibility.

Each event uses the standard SSE envelope (`event: <type>\ndata: <json>\n\n`):

| Event `type` | Payload fields | Description |
|---|---|---|
| `session_ready` | `session_id`, `model`, `loaded_skills`, `memories_injected` | Pre-turn context hydrated |
| `thought` | `delta` | Streaming reasoning chunk from ACP harness |
| `plan` | `entries` (ACP) or `iteration`, `steps`, `acceptance_criteria`, `raw_plan` (Plan mode) | Structured plan emitted by ACP harness or Plan-Execute-Review planning phase |
| `plan_pending_approval` | `session_id`, `steps`, `acceptance_criteria`, `message` | Terminal pause event emitted when `require_plan_approval: true` awaits caller approval before executing |
| `auth_required` | `session_id`, `server_name`, `consent_url`, `auth_provider_id` (optional), `consent_nonce` (optional), `uid` (optional), `message` | Terminal pause event emitted when an OBO data-plane MCP server requires 3-legged OAuth user consent |
| `tool_call` | `call_id`, `name`, `args` | Brain invoked a tool (MCP or built-in) |
| `tool_result` | `call_id`, `name`, `status`, `output` | Tool execution result returned to Brain |
| `review` | `iteration`, `verdict`, `score`, `critique`, `missing_items` | Independent reviewer verdict (`pass` or `revise`) emitted during `plan_execute_review` mode |
| `text_delta` | `delta` | Streaming assistant response text (buffered until response screening, required structured-output verification, and any active review loop complete) |
| `structured_output` | `artifact_name`, `schema_id`, `schema_sha256`, `data` | Validated structured JSON payload captured via `HARNESS_OUTPUT_SCHEMA_FILE` (emitted immediately before `done` when captured) |
| `guardrail_block` | `stage`, `reason`, `matched_filters`, `message` | Terminal event emitted when Model Armor blocks a `user_prompt` or `model_response` (including structured output payloads) or fails closed on screening error |
| `done` | `session_id`, `model`, `final_text`, `memories_updated`, `structured_output` (optional), `usage` (optional), `review` (optional) | Turn completed (`structured_output` carries the validated payload when captured; `usage` reports token accounting; `review` reports `execution_mode`, `iterations`, `verdict`, `critique` when run in `plan_execute_review` mode) |
| `error` | `code`, `message` | Terminal or recoverable turn error (e.g., `harness_error`, `harness_busy`, `state_error`, `output_schema_violation`, `budget_exceeded` when `TURN_TIMEOUT`, `MAX_TOOL_CALLS_PER_TURN`, or `MAX_TOKENS_PER_TURN` is exceeded) |

### `POST /v1/auth/finalize`

Completes a 3-legged OAuth (3LO) consent flow with Agent Identity Auth Manager (`credentials:finalize`) after the end user is redirected back from the provider consent page. Accepts `application/json` for programmatic callers and `application/x-www-form-urlencoded` (with double-submit `csrf_token` cookie validation) from the `GET /v1/auth/callback` confirmation page.

Request (`application/json`):
```json
{
  "auth_provider_id": "projects/<project>/locations/<region>/authProviders/bigquery-mcp-3lo",
  "user_id_validation_state": "<encrypted state returned by consent redirect>",
  "consent_nonce": "<consent_nonce from auth_required event>",
  "session_id": "sess-01J..."
}
```

- When `session_id` or `uid` is supplied, `auth_provider_id` is validated against (or resolved from) the session's persisted pending consent metadata after verifying session ownership. `POST /v1/auth/finalize` always requires `consent_nonce` and verifies it matches the stored pending consent nonce.
- Caller `userId` is taken strictly from the verified caller identity (`IAP` or `OIDC` JWT `sub` claim); unauthenticated `user_id` body/query overrides are never honored.
- Returns `200 OK` with `{"status": "finalized", "auth_provider_id": "..."}` (or static confirmation HTML for form submissions) once credentials are vaulted and any cached per-user OBO token entry is evicted so the next turn retry succeeds immediately.
- Returns `400 Bad Request` on missing/mismatched fields, `401 Unauthorized` when unauthenticated, `403 Forbidden` if `session_id` belongs to another caller or the CSRF token fails, `415 Unsupported Media Type` on unsupported `Content-Type`, `501 Not Implemented` if the active `OBO_PROVIDER` does not support finalization, or `502 Bad Gateway` if Auth Manager rejects finalization.

### `GET /v1/auth/callback`

Read-only browser redirect target for IAP-fronted deployments (`IAP_ENABLED=true`) where `continue_uri` points directly to the harness. Accepts Auth Manager's redirect query parameters (`user_id_validation_state`, `auth_provider_name`, `uuid`, plus camelCase aliases and optional `session_id` / `consent_nonce`), authenticates the signed-in caller via IAP/JWT, validates session ownership and pending consent metadata without mutating state, sets an `HttpOnly` `SameSite=Lax` CSRF cookie scoped to `/v1/auth/finalize`, and renders a one-click HTML confirmation page (`Cache-Control: no-store`, `Referrer-Policy: same-origin`, `X-Frame-Options: DENY`) that submits `POST /v1/auth/finalize`. Overriding the global `Referrer-Policy: no-referrer` header strictly on this confirmation page lets browsers send a same-origin `Origin` header instead of `Origin: null` while keeping cross-origin requests stripped of referrer and origin.

### `GET /.well-known/agent-card.json`

Returns an A2A v1.0 Agent Card (`application/json`) compliant with Agent Registry's schema validation.

- When unauthenticated (neither a verified IAP/OIDC caller nor an `Authorization` header when caller verification is disabled), the server returns the plain Agent Card with `capabilities.extendedAgentCard: false` (unless `HARNESS_EXTENDED_AGENT_CARD_FILE` is configured or the public template sets `capabilities.extendedAgentCard: true`) and omits `securitySchemes` and `securityRequirements` (unless explicitly declared in the public card template).
- When authenticated — either via verified `X-Goog-IAP-JWT-Assertion` (when `IAP_VERIFY_JWT_AUDIENCE` is configured), verified `Authorization: Bearer <jwt>` (when `CALLER_VERIFY_JWT_AUDIENCE` / `A2A_VERIFY_JWT_AUDIENCE` is configured), or an `Authorization` header when no caller verifier is configured (e.g., Cloud Run with `--no-allow-unauthenticated`) — the server sets `capabilities.extendedAgentCard: true` and includes either the template's declared `securitySchemes`/`securityRequirements` or synthesized A2A v1.0 `securitySchemes` (`httpAuthSecurityScheme` for the detected HTTP auth scheme or `bearerAuth` for IAP-only callers, never echoing the token) and `securityRequirements`. When a verifier is configured and the request presents an invalid or missing token, the public Agent Card falls back to the unauthenticated card view.
- **Optional custom templates ([ADR-0027](../adr/0027-configurable-a2a-agent-cards.md)):** Set `HARNESS_AGENT_CARD_FILE` and/or `HARNESS_EXTENDED_AGENT_CARD_FILE` to regular JSON files (`<= 128 KiB`) containing endpoint-agnostic A2A v1.0 Agent Card templates (for example, `name`, `description`, `version`, `provider`, `documentationUrl`, `iconUrl`, `capabilities.extensions`, `securitySchemes`, `securityRequirements`, `defaultInputModes`, `defaultOutputModes`, and `skills`). Both default to empty and fall back to the auto-generated cards above when unset. Omitted fields inherit in order: extended template (on extended endpoints only), then public template, then profile/harness defaults. Templates must omit `supportedInterfaces` (always injected at request time from `PUBLIC_BASE_URL` or `X-Forwarded-Proto` + `Host` + `/a2a` with `protocolBinding: "JSONRPC"` and `protocolVersion: "1.0"`) and `signatures` (invalidated by runtime interface injection). Startup fails fast on unknown fields, deprecated v0.3 top-level fields, explicit `null` fields, `skills: []`, duplicate skill IDs, unsupported capabilities (`pushNotifications: true`, `streaming: false`), conflicting `extendedAgentCard: false` when `HARNESS_EXTENDED_AGENT_CARD_FILE` is set, malformed or dangling security scheme definitions, or explicit `defaultOutputModes` omitting `application/json` when `HARNESS_OUTPUT_SCHEMA_FILE` is configured.

```json
{
  "name": "agent-harness-default",
  "description": "Headless Cloud Run agent harness...",
  "version": "0.9.10",
  "supportedInterfaces": [
    {
      "url": "https://<service-url>/a2a",
      "protocolBinding": "JSONRPC",
      "protocolVersion": "1.0"
    }
  ],
  "capabilities": {
    "streaming": true,
    "pushNotifications": false,
    "extendedAgentCard": true
  },
  "securitySchemes": {
    "bearerAuth": {
      "httpAuthSecurityScheme": {
        "scheme": "Bearer",
        "bearerFormat": "JWT",
        "description": "HTTP Bearer authentication (e.g., Google Cloud Run IAM identity token)."
      }
    }
  },
  "securityRequirements": [
    {
      "schemes": {
        "bearerAuth": {
          "list": []
        }
      }
    }
  ],
  "defaultInputModes": ["text/plain", "application/octet-stream"],
  "defaultOutputModes": ["text/plain", "application/octet-stream"],
  "skills": [
    {
      "id": "weather-briefing",
      "name": "weather-briefing",
      "description": "...",
      "tags": ["agent-harness", "weather-briefing"]
    }
  ]
}
```

### `GET /extendedAgentCard`

Authenticated A2A v1.0 Extended Agent Card endpoint. Requires an authenticated caller (`X-Goog-IAP-JWT-Assertion` when `IAP_VERIFY_JWT_AUDIENCE` is configured, `Authorization: Bearer <jwt>` when OIDC verification is configured, or an `Authorization` header when no verifier is configured; returns `401 Unauthorized` with `WWW-Authenticate: Bearer` when absent or invalid). When `HARNESS_EXTENDED_AGENT_CARD_FILE` is configured, it serves that validated template (inheriting omitted fields from `HARNESS_AGENT_CARD_FILE` and harness defaults, injecting `supportedInterfaces` at request time, and omitting the synthetic `agent-runtime-capabilities` skill). Otherwise it returns richer detail about this agent itself: its own static (or public-template) skills plus an `agent-runtime-capabilities` self-description (never enumerating unrelated external catalog skills from Agent Registry).

Caller token verification behaves as follows (see [ADR-0015](../adr/0015-cloud-run-iap-caller-verification.md)):

- **IAP verification (`IAP_VERIFY_JWT_AUDIENCE`):** The server verifies incoming `X-Goog-IAP-JWT-Assertion` ES256 tokens against Google's IAP JWKS (`https://www.gstatic.com/iap/verify/public_key-jwk`), validating the ECDSA P-256 signature, the Google Cloud IAP issuer (`https://cloud.google.com/iap`), audience, expiry, not-before time, and non-empty subject.
- **OIDC verification (`CALLER_VERIFY_JWT_AUDIENCE` or `A2A_VERIFY_JWT_AUDIENCE`):** The server verifies incoming `Authorization: Bearer <jwt>` RS256 ID tokens against Google's JWKS (`https://www.googleapis.com/oauth2/v3/certs`), validating the RSA signature, issuer, audience, expiry, and not-before time. Verified Google OIDC subjects are canonicalized to `accounts.google.com:<sub>` so direct IAP and BFF OIDC callers share one identity namespace.
- **Delegated user assertions (`OBO_TRUSTED_ASSERTION_CALLERS` or legacy `OBO_TRUSTED_ASSERTION_SUBJECTS` + `OBO_USER_ASSERTION_JWT_AUDIENCE`):** Must be paired with a primary IAP or OIDC caller verifier. `OBO_TRUSTED_ASSERTION_CALLERS` accepts a JSON array of `{"subject","mode","audience","jwks_url?","max_ttl?"}` objects supporting `"iap"`, `"oidc"`, and `"sa_jwt"` modes (where `sa_jwt` requires a valid Google Cloud service account email `subject`, is rejected when `OBO_PROVIDER=sts`, verifies RS256 against the service account's JWKS with `iss == subject`, exact single `aud`, required `iat`/`exp`, bounded lifetime `<= max_ttl` plus skew with `max_ttl` capped at `1h`, and canonicalizes bare `sub` to `accounts.google.com:<sub>`). `OBO_TRUSTED_ASSERTION_CALLERS` cannot be combined with `OBO_TRUSTED_ASSERTION_SUBJECTS`; duplicate subjects fail closed at startup, and runtime callers matching more than one entry fail closed with `403 ambiguous_assertion_caller` (`-31003` on A2A). Only allowlisted callers (matching verified `sub` or `email` with `email_verified: true`) may send `X-User-Assertion`, verified strictly with that caller's own verifier; untrusted callers receive `403 Forbidden` on REST or `-31003` on A2A, and trusted callers omitting the header receive `401 missing_user_assertion` (`-31001` on A2A). Verified delegated callers set `CallerIdentity.Delegated = true` and `DelegatorSubject`.
- **Per-turn `X-Auth-Continue-URI` (`OBO_ALLOWED_CONTINUE_URIS`):** Comma-separated exact `https://` URLs (or `http://` loopback off Cloud Run; validated with no wildcards, backslashes, `..` path segments, userinfo, query strings, fragments, or whitespace/control/format characters). On `POST /a2a` (`SendMessage`/`SendStreamingMessage`) and `POST /v1/sessions/{session_id}/messages`, only delegated callers (`CallerIdentity.Delegated == true`) may send `X-Auth-Continue-URI` (`403` / `-31003` otherwise), and duplicate or unlisted values are rejected (`400` / `-32602`). Accepted values bind to `mcpproxy.TurnBinding.ContinueURI` without altering the token cache key. `X-Auth-Continue-URI` is reserved, blocked from MCP `forward_headers`, and stripped unconditionally before upstream MCP calls.
- **Direct-caller callback-only guard (`OBO_DIRECT_CALLER_CALLBACK_ONLY`):** Boolean (default `false`; requires at least one trusted assertion caller at startup). When `true`, authenticated non-delegated callers (`!CallerIdentity.Delegated`) may access `GET /v1/auth/callback` and `POST /v1/auth/finalize` (plus minimal `/healthz`, `/v1/health`, and the plain public `GET /.well-known/agent-card.json`), while `GET /extendedAgentCard`, `/v1/sessions*`, and `/v1/memories*` return `403 direct_caller_forbidden` and `POST /a2a` returns JSON-RPC `-31003`.
- **Route enforcement:** When either verifier is active, it applies across `GET /.well-known/agent-card.json`, `GET /extendedAgentCard`, `POST /a2a`, `/v1/sessions*`, `/v1/memories*`, and `/v1/auth/*`. The server extracts `CallerIdentity` (`sub`, `email`, delegation provenance, and optional delegated `X-User-Assertion`) and enforces `owner_subject` matching on existing sessions (`403 Forbidden` on REST, JSON-RPC `-31003` on A2A).
- **Default Cloud Run IAM:** When neither verifier is set, Cloud Run IAM (`--no-allow-unauthenticated`) handles transport authentication at the edge.

### `POST /a2a`

A2A v1.0.1 JSON-RPC 2.0 endpoint sharing the control plane's session coordinator, Model Armor zero-leak guardrails, and OTel GenAI telemetry (request body capped at 36 MiB to accommodate up to 5 inline 5 MiB base64 binary `Part` attachments plus JSON overhead). Uses A2A v1.0 ProtoJSON wire shapes (no `kind` discriminators, `ROLE_USER`/`ROLE_AGENT` roles, `TASK_STATE_*` enums, and unified `Part` objects with `text`/`raw`/`url`/`data`, `filename`, and `mediaType`). Deprecated v0.3 method names (`message/send`, `message/stream`, `tasks/get`, `tasks/cancel`, `agent/getAuthenticatedExtendedCard`) return `-32601 Method not found`.

JSON-RPC error responses always include `"id"` (`null` on parse or pre-decode authentication errors; the request's `"id"` once decoded, including version mismatch). Server authentication, authorization, and quota error codes sit outside the JSON-RPC and A2A reserved `-32768..-32000` range (`-31001` unauthenticated, `-31003` forbidden, `-31029` rate/quota exceeded).

Documented intentional relaxations relative to A2A v1.0.1:
- **Default `A2A-Version` (§3.6.2):** Omitting `A2A-Version` defaults to `1.0` for ergonomics with simple `curl` and SDK callers; an explicit `A2A-Version` header or query parameter with a major.minor other than `1.0` returns `-32009` (`VersionNotSupportedError`).
- **Synchronous `SendMessage` (§3.2.2):** `SendMessage` always runs synchronously to completion (ignoring `configuration.returnImmediately`); callers needing incremental progress should use `SendStreamingMessage`.
- **Unsupported optional methods:** `ListTasks` and `SubscribeToTask` are not implemented and return `-32601`; push notification methods (`SetTaskPushNotificationConfig`, `GetTaskPushNotificationConfig`, `ListTaskPushNotificationConfigs`, `DeleteTaskPushNotificationConfig`) return `-32003` (`PushNotificationNotSupportedError`, §3.3.4).

Supported methods:

- `SendMessage`: executes one turn synchronously. New tasks always receive a server-generated `task_<session_id>_<hex>` ID (§3.4.2). When `params.message.taskId` is supplied, it must reference an existing non-terminal task owned by the caller: unknown `taskId` returns `-32001` (`TaskNotFoundError`, §3.4.2), a task in a terminal state (`TASK_STATE_COMPLETED`, `TASK_STATE_FAILED`, `TASK_STATE_CANCELED`, `TASK_STATE_REJECTED`) returns `-32004` (`UnsupportedOperationError`, §3.1.1), a conflicting `contextId` returns `-32602`, and an omitted `contextId` is inferred from the existing task (§3.4.3). Inline base64 binary `Part` attachments (`raw`, up to 5 MiB each) are staged into `uploads/<name>` before the turn. Returns a `SendMessageResponse` (`{"task": <Task>}`) where `task.status.state` is `TASK_STATE_COMPLETED`, `TASK_STATE_INPUT_REQUIRED` (plan approval), `TASK_STATE_AUTH_REQUIRED` (3LO OBO consent with `metadata.auth_required.consent_url`), `TASK_STATE_REJECTED` (guardrail block), `TASK_STATE_CANCELED`, or `TASK_STATE_FAILED` (with `metadata.error_code` on errors such as `budget_exceeded` or `output_schema_violation`). When `HARNESS_OUTPUT_SCHEMA_FILE` is configured and the agent emits a validated payload, the completed task includes a named `Artifact` carrying a `DataPart` (`data`, `mediaType: "application/json"`, `metadata.schema_id`, `metadata.schema_sha256`) alongside the `"response"` `TextPart` artifact when narrative prose is present (ADR-0020). Callers may also pass `params.metadata.output_files` (array of relative workspace paths, max 5 MiB each) to attach generated workspace files as binary `Part` (`raw`/`filename`/`mediaType`) artifacts on the completed task.
- `SendStreamingMessage`: streams JSON-RPC 2.0 SSE frames wrapping A2A v1.0 `StreamResponse` objects, beginning with an initial `{"task": <Task>}` frame in `TASK_STATE_WORKING` (§3.1.2) followed by `{"statusUpdate": <TaskStatusUpdateEvent>}` and `{"artifactUpdate": <TaskArtifactUpdateEvent>}` frames (buffering final answer text until Model Armor approves the response).
- `GetTask`: returns a recorded A2A `Task` by `params.id` across memory cache and durable `SessionStore` state via O(1) direct session lookup for server-generated `task_<session_id>_<hex>` IDs. A compact `TASK_STATE_WORKING` record is persisted before turn execution begins so in-flight tasks are visible to `GetTask`; if a container restart orphans a `TASK_STATE_WORKING` record (no active turn running on the current instance), `GetTask` reports it as `TASK_STATE_FAILED` with `metadata.error_code: "turn_interrupted"`. Returns JSON-RPC `-32001` `TaskNotFoundError` when unknown or `-31003` if owned by another caller.
- `CancelTask`: cancels an active in-flight or non-terminal (`TASK_STATE_WORKING`, `TASK_STATE_INPUT_REQUIRED`, `TASK_STATE_AUTH_REQUIRED`) A2A `Task` by `params.id`, cancels any active turn context, clears any pending plan on the session, persists `status.state: "TASK_STATE_CANCELED"`, and returns the updated `Task` (returns `-32001` `TaskNotFoundError` if unknown, `-31003` if owned by another caller, or `-32002` `TaskNotCancelableError` if the task is already terminal).
- `GetExtendedAgentCard`: returns the authenticated Extended Agent Card when authenticated (or JSON-RPC `-31001` when unauthenticated).

## 2. Core Go seam interfaces

```go
// internal/brain
type Harness interface {
    Name() string
    Start(ctx context.Context) error
    RunTurn(ctx context.Context, req TurnRequest, emit func(Event)) (TurnResult, error)
    Close() error
}

// Optional interface implemented by harnesses that hold per-session workers.
type SessionCloser interface {
    CloseSession(ctx context.Context, sessionID string) error
}

// Optional interface implemented by harnesses that queue for worker slots and
// invoke TurnRequest.OnSessionAcquired once a slot is acquired.
type SlotManagedHarness interface {
    ManagesSessionSlots() bool
}

// internal/hands
type Executor interface {
    PrepareWorkspace(ctx context.Context, sessionID string) (string, error)
    RemoveWorkspace(ctx context.Context, sessionID string) error
    Exec(ctx context.Context, sessionID string, req ExecRequest) (ExecResult, error)
    ReadFile(ctx context.Context, sessionID string, relPath string) ([]byte, error)
    WriteFile(ctx context.Context, sessionID string, relPath string, data []byte) error
}

// Optional interface implemented by executors that support bounded file reads.
type BoundedFileReader interface {
    ReadFileBounded(ctx context.Context, sessionID string, relPath string, maxBytes int64) ([]byte, error)
}

// ContentScreener screens UTF-8 workspace file content before durable persistence.
type ContentScreener interface {
    ScreenWorkspaceFile(ctx context.Context, relPath, content string) error
}

// WorkspaceStore persists and hydrates per-session UTF-8 text workspace files
// across container restarts and replicas (ADR-0026).
type WorkspaceStore interface {
    Enabled() bool
    Hydrate(ctx context.Context, sessionID, ownerSubject, sessionDir string) (WorkspaceSnapshot, error)
    Flush(ctx context.Context, sessionID, ownerSubject, sessionDir string, baseline WorkspaceSnapshot, screener ContentScreener) (FlushResult, error)
    Delete(ctx context.Context, sessionID, ownerSubject string) error
}

// internal/coordinator
type HandsBridge interface {
    EndpointForSession(sessionID string) (string, map[string]string)
    BindSessionTurnWithOptions(sessionID string, ctx context.Context, opts hands.TurnBindingOptions) func()
}

type MCPProxyBridge interface {
    OBOProviderName() string
    EndpointForSession(sessionID string, spec mcpproxy.UpstreamSpec) (brain.MCPServerSpec, error)
    RemoveSession(sessionID string)
    BindSessionTurn(sessionID string, ctx context.Context, binding mcpproxy.TurnBinding) func()
    FinalizeConsent(ctx context.Context, req auth.FinalizeConsentRequest) error
}
// mcpproxy.TurnBinding.ReadOnly mirrors hands.TurnBindingOptions.ReadOnly
// during the planning phase of plan_execute_review: tools/list remains open
// for discovery, while tools/call is restricted to servers constrained by
// AllowedToolPrefixes (such as agentregistry) and tools explicitly annotated
// with readOnlyHint: true in an authoritative Agent Registry spec (Tier 1).

// internal/providers
type SkillProvider interface {
    ListSkills(ctx context.Context) ([]Skill, error)
    GetSkill(ctx context.Context, skillID string) (Skill, error)
}

type ToolProvider interface {
    ListMCPServers(ctx context.Context) ([]MCPServerConfig, error)
}
// MCPServerConfig supports auth_mode ("none", "platform_adc", "auth_manager",
// "obo", "google_id_token"), optional audience, orthogonal cloud_run_iam /
// cloud_run_audience (X-Serverless-Authorization), and Agent Registry vetted
// tool metadata (RegistryManaged, RegistrySpecSource, HasAuthoritativeSchemas,
// RegistryTools) enforced by internal/mcpproxy (ADR-0022).

// internal/state
type SessionStore interface {
    CreateSession(ctx context.Context, session Session) error
    GetSession(ctx context.Context, sessionID string) (Session, error)
    ListSessions(ctx context.Context, opts ListSessionsOptions) (ListSessionsResult, error)
    UpdateSessionState(ctx context.Context, sessionID string, patch map[string]any) error
    AppendEvent(ctx context.Context, sessionID string, event TurnEvent) error
    DeleteSession(ctx context.Context, sessionID string) error
}

// Optional interface implemented by stores (GEAP, InMemoryStore) that can load
// session metadata and sessionState without fetching conversation event history.
type SessionMetadataStore interface {
    GetSessionMetadata(ctx context.Context, sessionID string) (Session, error)
}

type MemoryStore interface {
    RetrieveMemories(ctx context.Context, scope string, query string, limit int) ([]Memory, error)
    ListMemories(ctx context.Context, opts ListMemoriesOptions) (ListMemoriesResult, error)
    GenerateMemories(ctx context.Context, scope string, events []TurnEvent) error
    DeleteMemory(ctx context.Context, scope string, memoryID string) error
    DeleteMemories(ctx context.Context, scope string) (int, error)
}

// internal/gcpauth
type IDTokenProvider interface {
    IDToken(ctx context.Context, audience string) (token string, expiresAt time.Time, err error)
}

// internal/guardrails
type Guardrail interface {
    Enabled() bool
    ScreenUserPrompt(ctx context.Context, prompt string) (Decision, error)
    ScreenModelResponse(ctx context.Context, prompt, response string) (Decision, error)
    ScreenToolOutput(ctx context.Context, toolName, output string) (Decision, error)
}

// internal/eval
type Evaluator interface {
    Name() string
    Enabled() bool
    Evaluate(ctx context.Context, traj brain.Trajectory) (Report, error)
}

type Reviewer interface {
    Name() string
    Enabled() bool
    Review(ctx context.Context, req ReviewRequest) (ReviewVerdict, error)
}

// internal/auth
type OBOTokenProvider interface {
    Name() string
    Resolve(ctx context.Context, req OBOContext) (TokenResult, error)
}

// Optional interface implemented by OBO providers (such as AuthManagerProvider)
// that finalize interactive 3LO consent handshakes.
type ConsentFinalizer interface {
    Finalize(ctx context.Context, req FinalizeConsentRequest) error
}
```

## 3. Local Hands MCP server tools

The Go control plane exposes a loopback Streamable HTTP MCP server (`mcpServers` entry named `hands`) authenticated with a per-process bearer token and bound per session at `/mcp/{session_id}`:

| Tool | Input | Behavior |
|---|---|---|
| `sandbox_exec` | `{"command": ["python3", "scripts/summarize.py"], "timeout_seconds": 30}` | Runs the command inside the session's Cloud Run Sandbox (`/workspace`) with zero control-plane secrets, screens combined `stdout`/`stderr` through `Guardrail.ScreenToolOutput` when enabled (blocking with `isError: true` on policy hit or fail-closed error), and returns `exit_code`, `stdout`, `stderr`, and `timed_out`. |
| `sandbox_read_file` | `{"path": "output/forecast.json"}` | Reads a file relative to `/workspace`, rejecting `..` path escapes, and screens file contents through `Guardrail.ScreenToolOutput` when enabled before returning to the Brain. |
| `sandbox_write_file` | `{"path": "input/data.json", "content": "..."}` | Writes a file relative to `/workspace`, rejecting `..` path escapes. |
| `stage_skill` | `{"skill_id": "weather-forecast-summary"}` | Fetches the skill in the Go control plane via `SkillProvider`, validates and unzips its bundle into `/workspace/.agents/skills/<skill_id>/`, emits a `skill.stage` span and `skill_staged` structured log with immutable provenance (`uid`, `skill_id`, `revision`, `revision_id`, `source`), and returns `SKILL.md`, provenance metadata, and the staged paths so Hands can run scripts without GCP credentials. |
| `emit_structured_output` *(only when `HARNESS_OUTPUT_SCHEMA_FILE` is set; name configurable via `HARNESS_OUTPUT_TOOL_NAME`)* | JSON object matching the configured Draft 2020-12 JSON Schema | Validates payload size (`<= HARNESS_OUTPUT_MAX_BYTES`) and JSON Schema synchronously, returning field-level validation errors (`isError: true`) for in-turn self-correction or recording the canonical JSON for Model Armor screening and A2A `DataPart` / REST `structured_output` emission. Denied during Plan-Execute-Review's read-only planning phase (ADR-0020). |

## 4. Declarative agent profile (`agents/*.md`)

`HARNESS_AGENT_FILE` (default `agents/default.md`, or `/app/agents/default.md` in the Brain container; set to `none` to fall back to `agy`'s built-in default agent) points to a Markdown file with YAML frontmatter and H1 (`#`) system prompt sections:

```markdown
---
name: agent-harness-default
description: "Short agent description"
session_ttl: 1440h
memory_bank_ttl: 1440h
tools: []
inheritMcp: true
inheritCustomizations: false
---

# Role & Identity
...

# Execution Rules
...
```

- `name` must match `^[a-z0-9][a-z0-9_-]{0,63}$` and is reported as `"agent"` in `GET /v1/health`.
- `session_ttl` and `memory_bank_ttl` *(optional, [ADR-0025](../adr/0025-configurable-geap-session-and-memory-bank-ttl.md))* accept Go durations (for example `720h` or `0` to disable expiration) and override the global `SESSION_TTL` / `MEMORY_BANK_TTL` defaults (`1440h`). Non-zero `session_ttl` must be at least `24h`. These control-plane keys are stripped before staging the profile for `agy`.
- `tools: []` omits built-in host coding tools while `inheritMcp: true` (paired with `agy acp --process-per-session --agent <name>`) attaches dynamic session MCP servers (`hands`, `agentregistry`, and static MCP servers).
