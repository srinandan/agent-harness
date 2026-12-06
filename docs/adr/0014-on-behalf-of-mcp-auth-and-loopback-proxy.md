# ADR-0014: On-Behalf-Of (OBO) MCP authentication via loopback auth proxy

## Status

Proposed (tracked in #52; complements ADR-0002, ADR-0006, ADR-0010, ADR-0011, ADR-0013, and #39).

## Context

Today Agent Harness authenticates all outbound calls using the Brain's **Agent Identity** (Cloud Run `--identity-type=agent-identity` via ADC). That single-identity model is appropriate for platform infrastructure: Cloud Logging, Cloud Trace/OTel, Vertex AI / GEAP Sessions and Memory Bank, Model Armor, and Agent Registry catalog discovery.

However, relying solely on Agent Identity breaks down as soon as the agent calls user-facing or data-plane MCP servers (BigQuery, Google Drive/Workspace, GitHub, Jira, Salesforce, or internal customer APIs):

1. **Confused deputy risk**: Calling data-plane MCP servers with the Brain's Agent Identity grants every caller the union of the agent's data permissions rather than scoping access to the invoking end user.
2. **Missing end-user attribution**: Downstream audit logs record only the agent principal, losing traceability to the human user who initiated the request.
3. **Stale tokens frozen in ACP sessions**: Today `internal/providers/agentregistry.go` attaches static OAuth2 `Authorization` headers to `brain.MCPServerSpec`, which `internal/brain/agy/adapter.go` passes once during ACP `session/new` (forcing a 45-minute `HARNESS_SESSION_MAX_AGE` refresh workaround and placing bearer tokens inside the ACP subprocess).
4. **Hands sandbox security boundary**: Cloud Run Sandbox containers (`hands-python`) execute untrusted skill scripts and shell commands. Injecting user OBO tokens into Hands would allow a prompt injection or malicious script to exfiltrate end-user credentials.
5. **Agent Gateway SWP readiness gap (#39)**: While Agent Gateway is the preferred long-term enterprise egress control plane, Cloud Run's self-managed Secure Web Proxy (SWP) Agent Gateway path is currently Gated Preview, requires VPC + CA Service + TLS Inspection Policy + SWP + custom root CA injection in distroless containers, breaks outbound mTLS (`*.mtls.googleapis.com` / `*.mtls.run.app`), and does not yet provide turnkey end-user OBO token brokering on Cloud Run. Meanwhile, **Agent Identity Auth Manager** (`agentidentitycredentials.googleapis.com`) already works directly from Cloud Run with `--identity-type=agent-identity` and requires no SWP or VPC setup.

## Decision

Adopt a **dual-identity authentication model** enforced by a **loopback MCP Auth Proxy** in the Go control plane behind a pluggable `internal/auth.OBOTokenProvider` seam, while keeping both Hands and the ACP Brain subprocess free of raw user tokens:

```mermaid
flowchart LR
    Caller["End User / Calling App"] -->|"REST + SSE or /a2a<br/>(verified CallerIdentity)"| CP["Go Control Plane"]

    subgraph MainContainer ["Cloud Run Main Container (Brain + Agent Identity)"]
        CP -->|"Platform APIs<br/>(Agent Identity / ADC)"| Plat["GEAP, Model Armor, OTel,<br/>Agent Registry REST"]
        CP <-->|"stdio (zero OBO tokens)"| ACP["agy acp (Brain)"]
        ACP -->|"HTTP/SSE<br/>127.0.0.1/mcp/session/server"| Proxy["Loopback MCP Auth Proxy"]
        ACP -->|"127.0.0.1/mcp/session"| HandsMCP["Hands MCP Server"]
        Proxy -->|"Resolve OBO token"| Broker["OBOTokenProvider Seam"]
    end

    HandsMCP -->|"sandbox do (zero credentials)"| Hands["Cloud Run Sandbox (Hands)"]
    Proxy -->|"Platform MCP (agentregistry)<br/>Agent Identity (ADC)"| ARMCP["Agent Registry MCP"]
    Proxy -->|"Data-Plane MCP<br/>Per-request OBO Token"| DataMCP["User-Data MCP Servers<br/>(BigQuery, GitHub, SaaS, etc.)"]
    Broker -.->|"Today (no SWP)"| AM["Agent Identity Auth Manager<br/>or RFC 8693 STS"]
    Broker -.->|"Future (#39)"| AGW["Agent Gateway<br/>(assertion passthrough)"]
```

### 1. Dual-identity split (Platform vs. OBO)

- **Platform dependencies (`platform_adc`)**: Vertex AI / GEAP, Model Armor, Cloud Trace/Logging, and the hosted Agent Registry MCP server continue using the Brain's **Agent Identity** (ADC).
- **Data-plane MCP servers (`obo`)**: Configured or discovered user-data MCP servers authenticate per turn on behalf of the invoking caller via `OBOTokenProvider`.
- **Hands remains 100% credential-free**: User OBO tokens are never passed into Cloud Run Sandbox containers (`hands-python`) or their environment variables. When a workflow needs authenticated external data processed in a sandbox script, the Brain invokes the MCP tool through the loopback proxy and writes only the non-secret tool result into `/workspaces/<session_id>`.

### 2. Caller identity extraction and session ownership binding

- Extend `api.TokenVerifier` (ADR-0010 / PR #41) so verified callers yield a structured `CallerIdentity`:
  - `Subject` (stable principal identifier, such as OIDC `sub`)
  - `Email` (optional, for non-secret audit correlation when configured)
  - `Assertion` (delegated user assertion token for OBO exchange, kept distinct from the Cloud Run transport `Authorization` token when callers separate transport IAM auth from end-user identity)
- Persist `owner_subject` on `state.Session` (in-memory store and GEAP `sessionState`).
- Enforce owner matching on `GET /v1/sessions/{id}`, `DELETE /v1/sessions/{id}`, `POST /v1/sessions/{id}/messages`, and `/a2a` when caller verification is enabled, returning `403 Forbidden` on cross-user access so warm ACP sessions and per-session workspaces cannot leak across users.

### 3. Pluggable `internal/auth.OBOTokenProvider` seam

Keep vendor auth clients out of `internal/brain` behind a minimal Go interface in `internal/auth`:

```go
type OBOContext struct {
    Caller         CallerIdentity
    SessionID      string
    ServerName     string
    TargetURL      string
    AuthProviderID string // e.g., Auth Manager provider resource name
    Scopes         []string
}

type TokenResult struct {
    AccessToken  string
    TokenType    string            // defaults to "Bearer"
    ExpiresAt    time.Time
    ExtraHeaders map[string]string
}

// ErrConsentRequired wraps a ConsentURL when 3-legged OAuth user consent is needed.
type ConsentRequiredError struct {
    ServerName string
    ConsentURL string
    Message    string
}

type OBOTokenProvider interface {
    Resolve(ctx context.Context, req OBOContext) (TokenResult, error)
}
```

Adapters behind this seam:
1. **`AuthManagerProvider` (GCP)**: Calls Google Cloud Agent Identity Auth Manager (`https://agentidentitycredentials.googleapis.com/v1/projects/{project}/locations/{location}/authProviders/{id}/credentials:retrieve`) authenticated with the Brain's Agent Identity (ADC) and the caller's user/session context. Supports 3-legged OAuth (3LO), 2LO, Cross-App Access, and vaulted API keys directly from Cloud Run with zero SWP or VPC setup.
2. **`STSProvider` (Generic OAuth 2.1 / RFC 8693)**: Exchanges the verified caller assertion for an audience-scoped access token via an RFC 8693 Token Exchange endpoint (`sts.googleapis.com` or an enterprise IdP).
3. **`StaticFakeProvider` (Local dev & tests)**: Deterministic in-memory provider supporting valid tokens, expiry, and simulated `ConsentRequiredError` flows for table-driven unit tests.
4. **Future `GatewayPassthroughProvider` (#39)**: Once Agent Gateway supports end-user OBO brokering on Cloud Run, swaps behind the exact same seam by attaching only the verified user assertion header (instead of minting a downstream bearer token in-process) so Agent Gateway brokers credentials at the network edge.

### 4. Loopback MCP Auth Proxy (`internal/mcpproxy`)

- Run a loopback-only HTTP reverse proxy (`127.0.0.1:0`) inside the Go control plane, following the same per-turn binding lifecycle (`BindSessionTurn`) established by `HandsMCP` in ADR-0011.
- Register remote MCP servers with `agy acp` using loopback URLs (`http://127.0.0.1:<port>/mcp/{session_id}/{server_name}`) and **zero** sensitive headers in ACP `session/new`.
- On every outbound MCP request:
  1. Look up the active turn's `CallerIdentity` and OTel `trace.SpanContext` by `session_id` (safe because turns are serialized per session).
  2. Resolve the server's auth mode (`platform_adc` vs `obo`).
  3. Fetch a fresh credential (with short in-memory expiry-aware caching keyed by `(caller.Subject, server_name)` and never shared across users) and inject `Authorization` (plus `x-goog-user-project` for Google APIs).
  4. Stream HTTP and SSE responses without buffering (`FlushInterval: -1`) so Streamable HTTP MCP servers work identically to direct connections.
  5. Never forward the raw inbound Cloud Run transport ID token (`aud = <cloud-run-service-url>`) to third-party MCP servers.
  6. Strip all `Authorization` and credential headers from logs, error messages, and OTel spans.

### 5. Interactive 3LO consent handoff (SSE and A2A)

- If an MCP tool invocation fails with `ConsentRequiredError` (3LO user consent required):
  - The loopback proxy records the pending consent challenge on the active turn and returns a structured MCP error to the Brain instructing it to stop retrying that tool.
  - The control plane emits a terminal SSE event `auth_required` (`session_id`, `server_name`, `consent_url`, `message`) and maps the task to A2A `input-required` with the `consent_url` in task metadata, reusing the pause/resume control-plane pattern introduced in ADR-0013 (`plan_pending_approval`).
  - Once the user completes consent in their browser and sends a follow-up turn, the next `RetrieveCredentials` call succeeds automatically.

### 6. Observability

- Nest an `mcp.proxy.call` child span under `invoke_agent` (correlated via `BindSessionTurn`) recording only non-secret attributes:
  - `harness.mcp.server`
  - `harness.mcp.auth_mode` (`"platform_adc"`, `"obo"`, or `"none"`)
  - `harness.mcp.obo_provider` (`"auth_manager"`, `"sts"`, `"gateway_passthrough"`, `"fake"`)
  - `harness.caller.subject_hash` (salted/truncated SHA-256 hash, never raw PII or tokens)
  - `harness.mcp.consent_required` (boolean)

## Alternatives considered

1. **Wait for Agent Gateway SWP (#39) to handle OBO**: Defers end-user delegation indefinitely behind Gated Preview allowlisting, VPC/SWP/CA Service provisioning, and future gateway OBO support on Cloud Run. Building the loopback proxy + `OBOTokenProvider` seam first delivers real OBO immediately (backed by Agent Identity Auth Manager) and keeps the future migration to Agent Gateway a single adapter swap.
2. **Inject OBO tokens into Hands Cloud Run Sandbox containers**: Violates ADR-0002's core security invariant ("Hands hold zero control-plane secrets"). Untrusted code or prompt-injected shell commands inside Hands could immediately read and exfiltrate user tokens.
3. **Pass OBO tokens directly into ACP `session/new` `MCPServerSpec.Headers`**: Freezes user tokens for the lifetime of the warm ACP worker, exposes raw user credentials to the ACP subprocess, cannot handle per-request token refresh or 3LO consent interruption cleanly, and fails if a token expires mid-session.
4. **Forward the inbound Cloud Run `Authorization` Bearer token to downstream MCP servers**: Confused-audience vulnerability. Cloud Run IAM requires an ID token scoped to the Cloud Run service URL; forwarding it to third-party MCP servers leaks a valid token for `agent-harness` to external hosts and fails downstream audience/scope checks.

## Consequences

- **Strong least-privilege boundary**: Platform operations use Agent Identity; user-data MCP operations run with user-delegated OBO credentials; Hands stays 100% credential-free; and `agy acp` never sees raw OBO tokens.
- **Eliminates stale MCP token headers**: Per-request credential injection in the loopback proxy removes the need to tear down warm ACP sessions solely to rotate OAuth2 headers on MCP servers.
- **Direct GCP integration without SWP overhead**: `AuthManagerProvider` leverages Google Cloud's managed Agent Identity Auth Manager vault and OAuth refresh engine immediately on Cloud Run.
- **Clean migration path to Agent Gateway (#39)**: Swapping to `GatewayPassthroughProvider` later requires no changes to `internal/brain`, `internal/hands`, or session ownership enforcement.
- **Phased rollout**:
  - **Phase 1**: `CallerIdentity` + `owner_subject` session binding + `internal/auth` seam (`STSProvider` + fakes) + `internal/mcpproxy` loopback reverse proxy (migrating `agentregistry` MCP off frozen headers too).
  - **Phase 2**: `AuthManagerProvider` (`agentidentitycredentials.googleapis.com` `RetrieveCredentials`) + 3LO `auth_required` SSE / A2A `input-required` consent flow.
  - **Phase 3**: Optional `GatewayPassthroughProvider` adapter aligned with #39 when Agent Gateway OBO brokering is available on Cloud Run.
