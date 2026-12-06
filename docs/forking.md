# Forking Agent Harness into a Custom Agent

Agent Harness is designed as a reusable Cloud Run foundation. To turn a fork into a dedicated domain agent (such as a financial analyst, IT operations assistant, or claims triage service) without modifying the Go control plane, work through this checklist.

## 1. Rename deployment and GCP resource identifiers

Pick a distinct service name, Artifact Registry repository, and GEAP Agent Runtime display name so your fork deploys cleanly alongside other agents in the same GCP project:

- Set `SERVICE_NAME`, `AR_REPO`, and `GEAP_ENGINE_DISPLAY_NAME` via environment variables or defaults in [`Makefile`](../Makefile), [`scripts/setup_infra.sh`](../scripts/setup_infra.sh), [`scripts/build.sh`](../scripts/build.sh), and [`scripts/deploy.sh`](../scripts/deploy.sh).
- Update the Go module path in [`go.mod`](../go.mod) and import paths if you plan to import packages from this repo externally (optional for standalone deployments).

## 2. Replace the agent profile and system prompt

Edit [`agents/default.md`](../agents/default.md) (or add another profile under `agents/` and set `HARNESS_AGENT_FILE`):

- Update `name` (lowercase alphanumeric with hyphens/underscores, reported on `GET /v1/health`) and `description`.
- Keep `tools: []` and `inheritMcp: true` so `agy acp --process-per-session --agent <name>` strips built-in host coding tools while keeping your attached MCP servers (`hands`, `agentregistry`, and any static MCP servers) available.
- Replace the `# Role & Identity` and `# Execution Rules` H1 sections with your domain persona, decision rules, and output formatting instructions.
- To opt out of custom agent profiles and revert to `agy`'s built-in default agent, set `HARNESS_AGENT_FILE=none`.

**Security and performance trade-offs**: Using a custom profile with `tools: []` removes host coding tools from the model's tool schema completely (defense-in-depth ahead of the ACP permission gate), isolates each active session in its own `agy` worker process, and cuts input tokens and wasted tool retries on every LLM step. The trade-off is a small one-time worker startup delay on the first turn of a cold ACP session from `--process-per-session`; warm follow-up turns reuse the worker up to `HARNESS_MAX_ACTIVE_SESSIONS` (default `2`).

## 3. Swap static skills, MCP servers, and Agent Registry catalog

- **Static skills**: Replace `skills/weather-briefing/` with your domain `SKILL.md` bundles and update the `COPY` line in [`deploy/Dockerfile.brain`](../deploy/Dockerfile.brain). Keep `STATIC_SKILLS_DIR` pointed at `/app/skills` (or your local path).
- **Dynamic skill discovery (Agent Registry)**:
  - Keep `AGENT_REGISTRY_ENABLED=true` and update [`scripts/register_skills.sh`](../scripts/register_skills.sh) to publish your domain skills to Agent Registry.
  - Or set `AGENT_REGISTRY_ENABLED=false` in [`deploy/service.yaml.tmpl`](../deploy/service.yaml.tmpl) if your agent only uses predetermined static skills and MCP servers.
- **Static MCP servers (optional fallback)**: Replace or remove [`deploy/mcp-maps.json`](../deploy/mcp-maps.json) (and its `COPY` line in [`deploy/Dockerfile.brain`](../deploy/Dockerfile.brain)) if you attach MCP servers via `STATIC_MCP_CONFIG` rather than Agent Registry Bindings.

## 4. Configure authenticated MCP servers, Bindings, and caller identity

All remote MCP servers route through the Go control plane's loopback MCP Auth Proxy so `agy acp` and Hands sandboxes never hold raw OAuth tokens or API keys (see [ADR-0014](adr/0014-on-behalf-of-mcp-auth-and-loopback-proxy.md)):

- **Provision MCP access out of band via Agent Registry Bindings (recommended)**:
  1. Create an Agent Identity Auth Manager `AuthProvider` for each external MCP server (API key, 2LO, or 3LO OAuth) and grant `roles/agentidentity.user` on that `AuthProvider` to your forked Cloud Run service's SPIFFE Agent Identity.
  2. Register the target MCP server in Agent Registry (`gcloud agent-registry services create`) and create an Agent Registry `Binding` (`gcloud agent-registry bindings create`) linking your deployed agent's `urn:agent:...` (`--source-identifier`), the target MCP server's `urn:mcp:...` (`--target-identifier`), and `--auth-provider-binding`.
  3. Deploy with `OBO_PROVIDER=auth_manager` (and `AGENT_REGISTRY_BINDINGS_LOCATION` set to the region holding your Bindings, already wired to `${REGION}` in [`deploy/service.yaml.tmpl`](../deploy/service.yaml.tmpl)). At runtime, the harness queries `FetchAvailableBindings` (`bindings:fetchAvailable`) and attaches **only** the MCP servers explicitly granted to its agent identity—never unbound catalog entries.
  4. Use [`scripts/setup_maps_mcp.sh`](../scripts/setup_maps_mcp.sh) (`make setup-maps-mcp`) as a template for your own domain MCP provisioning script.
- **Alternative: RFC 8693 STS token exchange**: If your organization brokers user tokens through an enterprise IdP or `sts.googleapis.com` instead of Auth Manager, set `OBO_PROVIDER=sts`, `OBO_STS_TOKEN_ENDPOINT`, and optional `OBO_STS_AUDIENCE` / `OBO_STS_CLIENT_ID` / `OBO_STS_CLIENT_SECRET`, and mark your MCP entries `auth_mode: "obo"`.
- **Multi-user caller verification and session ownership**: If your fork serves multiple end users (or calls 3LO `auth_mode: "obo"` MCP servers), set `CALLER_VERIFY_JWT_AUDIENCE` (or `A2A_VERIFY_JWT_AUDIENCE`) to your Cloud Run service URL. The control plane will cryptographically verify incoming Bearer JWTs, bind `owner_subject` on every `state.Session`, reject cross-user session/task access (`403` / A2A `-32003`), read optional delegated assertions from `X-User-Assertion` (never forwarding raw Cloud Run transport tokens), and emit SSE `auth_required` / A2A `input-required` events when 3LO user consent is required.
- **MCP proxy protocol compatibility (what to check when plugging in your own MCP servers or swapping harnesses)**:
  - **API-key header mapping ([`deploy/mcp-api-key-headers.json`](../deploy/mcp-api-key-headers.json), `MCP_API_KEY_HEADERS_CONFIG`)**: OAuth (2LO and 3LO) credentials always use the `Authorization` header returned by Auth Manager and never consult this file. This mapping applies **only** to API-key AuthProviders, because Agent Identity Auth Manager's API-key connector always returns `header: "X-API-Key"` and Agent Registry Bindings do not yet carry a custom header name. Edit [`deploy/mcp-api-key-headers.json`](../deploy/mcp-api-key-headers.json) (no Go changes needed) to map host patterns (`"hosts": {"*.googleapis.com": "X-Goog-Api-Key"}`) or specific MCP server names (`"servers": {"datadog": "DD-API-KEY"}`) to the header your upstream expects. Explicit `header_name` in `STATIC_MCP_CONFIG` still takes highest precedence.
  - **`tools/list` JSON Schema `$defs`/`$ref` inlining ([`internal/mcpproxy/schema.go`](../internal/mcpproxy/schema.go))**: Many MCP servers (including Google Cloud OneMCP/ESF servers, FastMCP, Pydantic, and Zod v4) emit JSON Schema `$defs`/`definitions` with local `#/$defs/<Name>` or `#/definitions/<Name>` `$ref` pointers inside tool `inputSchema`, which `agy acp` silently drops. The loopback proxy automatically inlines local top-level `$defs`/`definitions` references (up to depth 16, cycle-safe) on uncompressed `application/json` `tools/list` responses (up to 2 MiB) while leaving `tools/call` and SSE streams completely untouched. What this means for your fork:
    - If your upstream MCP server uses nested JSON pointers (for example `#/$defs/Foo/properties/bar`), external `$ref` URLs, `oneOf`/`anyOf` unions unsupported by your ACP harness, or streams `tools/list` over `text/event-stream`, extend `inlineToolsListSchemaRefs` in [`internal/mcpproxy/schema.go`](../internal/mcpproxy/schema.go) or flatten those tool schemas on the MCP server.
    - If you replace `agy acp` with a harness that natively resolves JSON Schema 2020-12 `$defs`/`$ref` and want strict byte-for-byte passthrough on `tools/list`, remove the `inlineToolsListSchemaRefs` branch in [`internal/mcpproxy/proxy.go`](../internal/mcpproxy/proxy.go).

## 5. Configure or disable Model Armor guardrails

Model Armor runs in two layers (see [ADR-0008](adr/0008-model-armor-dual-layer-guardrails.md)):

- **Customize for your domain (recommended)**:
  - Set a fork-specific `MODEL_ARMOR_TEMPLATE_ID` and `DLP_INSPECT_TEMPLATE_ID` in [`Makefile`](../Makefile) / [`scripts/setup_infra.sh`](../scripts/setup_infra.sh) / [`scripts/deploy.sh`](../scripts/deploy.sh).
  - Edit the Cloud DLP `infoTypes` and `customInfoTypes` in [`scripts/setup_infra.sh`](../scripts/setup_infra.sh) to match the secrets, customer identifiers, or compliance patterns relevant to your domain.
  - Set `MODEL_ARMOR_FLOOR_MODE=inspect_only` if you want project-wide Layer 1 Floor Settings to audit without blocking, or keep the default `inspect_and_block`.
  - Optionally set `MODEL_ARMOR_RESPONSE_TEMPLATE` if response screening should use a stricter template than prompt screening.
- **Disable Model Armor**:
  - Skip provisioning in `make setup-infra` with `SETUP_MODEL_ARMOR=false`.
  - Disable runtime screening on Cloud Run with `MODEL_ARMOR_ENABLED=false` (selects `guardrails.Noop` and restores direct `text_delta` streaming).

## 6. Customize the Hands sandbox image

If your skill scripts require extra Python libraries or CLI tools inside the isolated Cloud Run Sandbox:

- Add packages to [`deploy/Dockerfile.hands`](../deploy/Dockerfile.hands).
- Keep the container running as UID/GID `65532` (matching the distroless Brain container so `/workspace` file permissions align) and never bake model API keys or GCP credentials into the Hands image.
- If your domain scripts do not need outbound internet access, set `SANDBOX_ALLOW_EGRESS=false` in [`deploy/service.yaml.tmpl`](../deploy/service.yaml.tmpl) to block all egress from Cloud Run Sandboxes.

## 7. Tune model, concurrency, and observability

- **Model**: Set `HARNESS_MODEL` in [`Makefile`](../Makefile) or [`deploy/service.yaml.tmpl`](../deploy/service.yaml.tmpl) (`gemini-4-hydrogen-medium` by default on Cloud Run for fast everyday turns, or set `auto` / another model ID; callers can still override per session or per turn).
- **Worker memory cap**: Adjust `HARNESS_MAX_ACTIVE_SESSIONS` (default `2`) to control how many `--process-per-session` ACP worker processes stay warm inside the 2 GiB Brain container before older idle sessions are closed via `session/close` and re-hydrated on demand from GEAP Sessions.
- **Telemetry**: `OTEL_MODE=otlp` exports GenAI traces, metrics, and logs to Cloud Telemetry (`https://telemetry.googleapis.com`). Set `OTEL_GENAI_CAPTURE_CONTENT=true` only if you want prompt/response bodies logged to Cloud Logging (disabled by default for privacy). Set `OTEL_MODE=noop` to turn off OTLP export.

## 8. Replace the smoke test and deploy

1. Replace the Tokyo/London prompts in [`scripts/smoke_test.sh`](../scripts/smoke_test.sh) with a representative multi-session scenario for your domain (keep the Model Armor prompt and response canary checks if guardrails are enabled).
2. Run local checks:
   ```bash
   make check
   make local-run
   ```
3. Provision, build, deploy, and verify on Cloud Run:
   ```bash
   make setup-infra
   make build
   make register-skills   # omit if AGENT_REGISTRY_ENABLED=false
   make deploy
   # Optional: bind authenticated MCP servers out of band (e.g., Google Maps MCP template) and enable Auth Manager
   make setup-maps-mcp
   make deploy OBO_PROVIDER=auth_manager
   BASE_URL="$(gcloud run services describe "${SERVICE_NAME}" --region=us-central1 --format='value(status.url)')" make smoke-test
   ```
