# Forking Agent Harness into a Custom Agent

Agent Harness is designed as a reusable Cloud Run foundation. To turn a fork into a dedicated domain agent (such as a financial analyst, IT operations assistant, or claims triage service) without modifying the Go control plane, work through this checklist.

## 1. Rename deployment and GCP resource identifiers

Pick a distinct service name, Artifact Registry repository, and GEAP Agent Runtime display name so your fork deploys cleanly alongside other agents in the same GCP project:

- Set `SERVICE_NAME`, `AR_REPO`, and `GEAP_ENGINE_DISPLAY_NAME` via environment variables or defaults in [`Makefile`](../Makefile), [`scripts/setup_infra.sh`](../scripts/setup_infra.sh), [`scripts/build.sh`](../scripts/build.sh), and [`scripts/deploy.sh`](../scripts/deploy.sh).
- Update the Go module path in [`go.mod`](../go.mod) and import paths if you plan to import packages from this repo externally (optional for standalone deployments).

## 2. Replace the agent profile and system prompt

Edit [`agents/default.md`](../agents/default.md) (or add another profile under `agents/` and set `HARNESS_AGENT_FILE`):

- Update `name` (lowercase alphanumeric with `-` or `_`, reported on `GET /v1/health`) and `description`.
- Keep `tools: []` and `inheritMcp: true` so `agy acp --process-per-session --agent <name>` strips built-in host coding tools while keeping your attached MCP servers (`hands`, `agentregistry`, and any static MCP servers) available.
- Replace the `# Role & Identity` and `# Execution Rules` H1 sections with your domain persona, decision rules, and output formatting instructions.
- To opt out of custom agent profiles and revert to `agy`'s built-in default agent, set `HARNESS_AGENT_FILE=none`.

**Security and performance trade-offs**: Using a custom profile with `tools: []` removes host coding tools from the model's tool schema completely (defense-in-depth ahead of the ACP permission gate), isolates each active session in its own `agy` worker process, and cuts input tokens and wasted tool retries on every LLM step. The trade-off is a small one-time worker startup delay on the first turn of a cold ACP session from `--process-per-session`; warm follow-up turns reuse the worker up to `HARNESS_MAX_ACTIVE_SESSIONS` (default `2`).

## 3. Swap static skills and MCP catalog

- Static skills: replace `skills/weather-briefing/` with your domain `SKILL.md` bundles and update the `COPY` line in [`deploy/Dockerfile.brain`](../deploy/Dockerfile.brain). Keep `STATIC_SKILLS_DIR` pointed at `/app/skills` (or your local path).
- Dynamic skill discovery via Agent Registry:
  - Keep `AGENT_REGISTRY_ENABLED=true` and update [`scripts/register_skills.sh`](../scripts/register_skills.sh) to publish your domain skills to Agent Registry.
  - Or set `AGENT_REGISTRY_ENABLED=false` in [`deploy/service.yaml.tmpl`](../deploy/service.yaml.tmpl) if your agent only uses predetermined static skills and MCP servers.
- Static MCP servers (optional fallback): replace or remove [`deploy/mcp-maps.json`](../deploy/mcp-maps.json) (and its `COPY` line in [`deploy/Dockerfile.brain`](../deploy/Dockerfile.brain)) if you attach MCP servers via `STATIC_MCP_CONFIG` rather than Agent Registry Bindings.

## 4. Configure MCP auth and Bindings

All remote MCP servers route through the Go control plane's loopback MCP Auth Proxy so `agy acp` and Hands sandboxes never hold raw OAuth tokens or API keys (see [ADR-0014](adr/0014-on-behalf-of-mcp-auth-and-loopback-proxy.md)).

### Out-of-band Agent Registry Bindings (recommended)

1. Create an Agent Identity Auth Manager `AuthProvider` for each external MCP server (API key, 2LO, or 3LO OAuth) and grant `roles/agentidentity.user` on that `AuthProvider` to your forked Cloud Run service's SPIFFE Agent Identity.
2. Register the target MCP server in Agent Registry (`gcloud agent-registry services create`) and create an Agent Registry `Binding` (`gcloud agent-registry bindings create`) linking your deployed agent's `urn:agent:...` (`--source-identifier`), the target MCP server's `urn:mcp:...` (`--target-identifier`), and `--auth-provider-binding`.
3. Deploy with `OBO_PROVIDER=auth_manager` (and `AGENT_REGISTRY_BINDINGS_LOCATION` set to the region holding your Bindings, already wired to `${REGION}` in [`deploy/service.yaml.tmpl`](../deploy/service.yaml.tmpl)). At runtime, the harness queries `FetchAvailableBindings` (`bindings:fetchAvailable`) and attaches only the MCP servers explicitly granted to its agent identity, never unbound catalog entries.
4. Use [`scripts/setup_maps_mcp.sh`](../scripts/setup_maps_mcp.sh) (`make setup-maps-mcp`) as a template for your own domain MCP provisioning script.

### RFC 8693 STS and caller verification

- If your organization brokers user tokens through an enterprise IdP or `sts.googleapis.com` instead of Auth Manager, set `OBO_PROVIDER=sts`, `OBO_STS_TOKEN_ENDPOINT`, and optional `OBO_STS_AUDIENCE` / `OBO_STS_CLIENT_ID` / `OBO_STS_CLIENT_SECRET`, and mark your MCP entries `auth_mode: "obo"`.
- If your fork serves multiple end users (or calls 3LO `auth_mode: "obo"` MCP servers), set `CALLER_VERIFY_JWT_AUDIENCE` (or `A2A_VERIFY_JWT_AUDIENCE`) to your Cloud Run service URL. The control plane cryptographically verifies incoming Bearer JWTs, binds `owner_subject` on every `state.Session`, rejects cross-user session/task access (`403` / A2A `-32003`), reads optional delegated assertions from `X-User-Assertion` (never forwarding raw Cloud Run transport tokens), and emits SSE `auth_required` / A2A `input-required` events when 3LO user consent is required.

### MCP proxy protocol compatibility

- API-key header mapping ([`deploy/mcp-api-key-headers.json`](../deploy/mcp-api-key-headers.json), `MCP_API_KEY_HEADERS_CONFIG`): OAuth (2LO and 3LO) credentials always use the `Authorization` header returned by Auth Manager and never consult this file. This mapping applies only to API-key AuthProviders, because Agent Identity Auth Manager's API-key connector always returns `header: "X-API-Key"` and Agent Registry Bindings do not yet carry a custom header name. Edit [`deploy/mcp-api-key-headers.json`](../deploy/mcp-api-key-headers.json) (no Go changes needed) to map host patterns (`"hosts": {"*.googleapis.com": "X-Goog-Api-Key"}`) or specific MCP server names (`"servers": {"datadog": "DD-API-KEY"}`) to the header your upstream expects. Explicit `header_name` in `STATIC_MCP_CONFIG` still takes highest precedence.
- `tools/list` JSON Schema `$defs`/`$ref` inlining ([`internal/mcpproxy/schema.go`](../internal/mcpproxy/schema.go)): Many MCP servers (including Google Cloud OneMCP/ESF servers, FastMCP, Pydantic, and Zod v4) emit JSON Schema `$defs`/`definitions` with local `#/$defs/<Name>` or `#/definitions/<Name>` `$ref` pointers inside tool `inputSchema`, which `agy acp` silently drops. The loopback proxy automatically inlines local top-level `$defs`/`definitions` references (up to depth 16, cycle-safe) on uncompressed `application/json` `tools/list` responses (up to 2 MiB) while leaving `tools/call` and SSE streams untouched:
  - If your upstream MCP server uses nested JSON pointers (for example `#/$defs/Foo/properties/bar`), external `$ref` URLs, `oneOf`/`anyOf` unions unsupported by your ACP harness, or streams `tools/list` over `text/event-stream`, extend `inlineToolsListSchemaRefs` in [`internal/mcpproxy/schema.go`](../internal/mcpproxy/schema.go) or flatten those tool schemas on the MCP server.
  - If you replace `agy acp` with a harness that natively resolves JSON Schema 2020-12 `$defs`/`$ref` and want strict byte-for-byte passthrough on `tools/list`, remove the `inlineToolsListSchemaRefs` branch in [`internal/mcpproxy/proxy.go`](../internal/mcpproxy/proxy.go).

## 5. Configure or disable Model Armor guardrails

Model Armor runs in two layers (see [ADR-0008](adr/0008-model-armor-dual-layer-guardrails.md)).

To customize Model Armor for your domain (recommended):

- Set a fork-specific `MODEL_ARMOR_TEMPLATE_ID` and `DLP_INSPECT_TEMPLATE_ID` in [`Makefile`](../Makefile), [`scripts/setup_infra.sh`](../scripts/setup_infra.sh), and [`scripts/deploy.sh`](../scripts/deploy.sh).
- Edit the Cloud DLP `infoTypes` and `customInfoTypes` in [`scripts/setup_infra.sh`](../scripts/setup_infra.sh) to match the secrets, customer identifiers, or compliance patterns relevant to your domain.
- Set `MODEL_ARMOR_FLOOR_MODE=inspect_only` if you want project-wide Layer 1 Floor Settings to audit without blocking, or keep the default `inspect_and_block`.
- Optionally set `MODEL_ARMOR_RESPONSE_TEMPLATE` if response screening should use a stricter template than prompt screening.

To disable Model Armor:

- Skip provisioning in `make setup-infra` with `SETUP_MODEL_ARMOR=false`.
- Disable runtime screening on Cloud Run with `MODEL_ARMOR_ENABLED=false` (selects `guardrails.Noop` and restores direct `text_delta` streaming).

## 6. Customize the Hands sandbox image

If your skill scripts require extra Python libraries or CLI tools inside the isolated Cloud Run Sandbox:

- Add packages to [`deploy/Dockerfile.hands`](../deploy/Dockerfile.hands).
- Keep the container running as UID/GID `65532` (matching the distroless Brain container so `/workspace` file permissions align) and never bake model API keys or GCP credentials into the Hands image.
- If your domain scripts do not need outbound internet access, set `SANDBOX_ALLOW_EGRESS=false` in [`deploy/service.yaml.tmpl`](../deploy/service.yaml.tmpl) to block all egress from Cloud Run Sandboxes.

## 7. Tune model and observability

- Set `HARNESS_MODEL` in [`Makefile`](../Makefile) or [`deploy/service.yaml.tmpl`](../deploy/service.yaml.tmpl) (`gemini-4-hydrogen-medium` by default on Cloud Run for fast everyday turns, or set `auto` / another model ID; callers can still override per session or per turn).
- Adjust `HARNESS_MAX_ACTIVE_SESSIONS` (default `2`) to control how many `--process-per-session` ACP worker processes stay warm inside the 2 GiB Brain container before older idle sessions are closed via `session/close` and re-hydrated on demand from GEAP Sessions.
- Leave `OTEL_MODE=otlp` to export GenAI traces, metrics, and logs to Cloud Telemetry (`https://telemetry.googleapis.com`). Set `OTEL_GENAI_CAPTURE_CONTENT=true` only if you want prompt/response bodies logged to Cloud Logging (disabled by default for privacy), or set `OTEL_MODE=noop` to turn off OTLP export.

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

---

## Worked Example: Retail Data Analyst Agent (BigQuery 3LO OAuth 2.0 + Google Maps MCP)

This end-to-end walkthrough forks Agent Harness into a **Retail Data Analyst** service (`retail-analyst`) that lets authenticated business analysts ask natural-language questions across two remote MCP servers with two distinct authentication modes:

1. **BigQuery remote MCP (`https://bigquery.googleapis.com/mcp`)** using **3-legged OAuth 2.0 (`auth_mode: "obo"`)** through Agent Identity Auth Manager (`bigquery-mcp-3lo`). Every analyst authorizes with their own Google identity so BigQuery dataset IAM, row-level security, and audit logs apply per user.
2. **Google Maps Grounding Lite MCP (`https://mapstools.googleapis.com/mcp`)** using an **agent-scoped vaulted API key (`auth_mode: "auth_manager"`)** through Agent Identity Auth Manager (`google-maps`). Analysts do not need individual Maps keys or OAuth prompts.
3. **Sandboxed Hands (`hands` MCP)** running isolated Python analysis scripts with `SANDBOX_ALLOW_EGRESS=false` and zero credentials.

### Example prompt

> "Which West Coast stores dropped more than 10% YoY in Q4 in `retail_ops.store_revenue`, and what transit stations or nearby retail competitors exist around the bottom 3 store addresses?"

### Step 1: Create the declarative agent profile (`agents/analyst.md`)

Create `agents/analyst.md` to strip built-in host coding tools (`tools: []`), inherit the loopback MCP servers (`inheritMcp: true`), and define the analyst's SQL and geospatial workflow:

```markdown
---
name: retail-data-analyst
description: "Headless retail data analyst combining per-user BigQuery 3LO SQL queries with Google Maps location intelligence."
tools: []
inheritMcp: true
inheritCustomizations: true
---

# Role & Identity

You are a headless Retail Data Analyst running inside Agent Harness on Cloud Run. You answer store performance and site-selection questions by combining governed BigQuery queries with Google Maps location context.

# Execution Rules

- Operate exclusively through attached MCP tools (`bigquery`, `google_maps`, `hands`, and `agentregistry` when enabled). Never attempt host shell commands or local repository edits.
- For BigQuery questions, always discover schemas first (`list_dataset_ids`, `list_table_ids`, `get_table_info`) before writing SQL.
- Always use `execute_sql_readonly` with explicit partition/date filters and a `LIMIT` clause (at most 500 rows). Never run DDL, DML, or unfiltered `SELECT *` scans.
- For location context around store addresses or coordinates returned by BigQuery, call `google_maps` MCP tools to inspect nearby transit and competitors.
- When multi-step variance calculations or summary formatting are needed, run scripts inside the credential-free `hands` sandbox (`sandbox_exec` / `sandbox_write_file`).
- Never ask users to paste OAuth tokens, API keys, or service-account JSON. If `bigquery` returns an authorization requirement, pause cleanly so the control plane can prompt for 3LO consent.
- Cite the BigQuery dataset/table names and date window in every final answer, and keep executive summaries concise with a Markdown comparison table.
```

Copy the new profile into [`deploy/Dockerfile.brain`](../deploy/Dockerfile.brain) (the existing `COPY agents /app/agents` line already includes every file under `agents/`) and point `HARNESS_AGENT_FILE=/app/agents/analyst.md` at deployment time.

### Step 2: Add a domain skill and lock down Hands egress

1. Create `skills/store-variance/SKILL.md` (and optional `skills/store-variance/scripts/rank_stores.py`) describing your organization's YoY variance formula and output table format.
2. Replace `COPY skills/weather-briefing ...` in [`deploy/Dockerfile.brain`](../deploy/Dockerfile.brain) with `COPY skills/store-variance /app/skills/store-variance` (or register the skill in Agent Registry via `scripts/register_skills.sh`).
3. Because BigQuery and Google Maps are called through the Brain's loopback MCP Auth Proxy rather than directly from sandbox scripts, disable outbound internet egress in Hands by setting `SANDBOX_ALLOW_EGRESS=false`.

### Step 3: Provision AuthProviders and Agent Registry Bindings

Export your fork's identifiers once:

```bash
export PROJECT_ID="your-gcp-project"
export REGION="us-central1"
export SERVICE_NAME="retail-analyst"
export AR_REPO="retail-analyst"
export GEAP_ENGINE_DISPLAY_NAME="retail-analyst-state"
```

#### 3a. Enable required APIs

```bash
gcloud services enable \
  bigquery.googleapis.com \
  mapstools.googleapis.com \
  apikeys.googleapis.com \
  agentidentity.googleapis.com \
  agentidentitycredentials.googleapis.com \
  agentregistry.googleapis.com \
  --project="${PROJECT_ID}"
```

#### 3b. Configure the BigQuery 3LO OAuth 2.0 AuthProvider

1. In Google Cloud Console (**APIs & Services → Credentials**), create an **OAuth 2.0 Web Application Client** and add the Agent Identity Auth Manager callback redirect URI documented in Google Cloud's 3LO Auth Manager guide. Note the `OAUTH_CLIENT_ID` and `OAUTH_CLIENT_SECRET`.
2. Create the `bigquery-mcp-3lo` AuthProvider in Agent Identity Auth Manager (never commit `OAUTH_CLIENT_SECRET` to git):

```bash
gcloud agent-identity auth-providers create bigquery-mcp-3lo \
  --project="${PROJECT_ID}" \
  --location="${REGION}" \
  --three-legged-oauth-client-id="${OAUTH_CLIENT_ID}" \
  --three-legged-oauth-client-secret="${OAUTH_CLIENT_SECRET}" \
  --three-legged-oauth-authorization-url="https://accounts.google.com/o/oauth2/v2/auth" \
  --three-legged-oauth-token-url="https://oauth2.googleapis.com/token" \
  --three-legged-oauth-default-continue-uri="https://your-bff.example.com/auth/callback"
```

> Set `--three-legged-oauth-default-continue-uri` to your frontend/BFF callback URL (which calls `POST /v1/auth/finalize` with the analyst's Bearer JWT), or to `https://<cloud-run-url>/v1/auth/callback` if your Cloud Run service is fronted by IAP or an auth proxy that injects the analyst's verified Bearer JWT on browser redirects.

3. Grant `roles/agentidentity.user` on `bigquery-mcp-3lo` to your forked Cloud Run service's SPIFFE Agent Identity:

```bash
PROJECT_NUMBER="$(gcloud projects describe "${PROJECT_ID}" --format='value(projectNumber)')"
ORG_ID="$(gcloud projects get-ancestors "${PROJECT_ID}" --format='value(id)' --filter='type=organization')"
AGENT_PRINCIPAL="principal://agents.global.org-${ORG_ID}.system.id.goog/resources/run/projects/${PROJECT_NUMBER}/locations/${REGION}/services/${SERVICE_NAME}"

gcloud agent-identity auth-providers add-iam-policy-binding bigquery-mcp-3lo \
  --project="${PROJECT_ID}" \
  --location="${REGION}" \
  --member="${AGENT_PRINCIPAL}" \
  --role="roles/agentidentity.user"
```

#### 3c. Register BigQuery MCP and bind both MCP servers in Agent Registry

1. Deploy the forked service first (Step 5 below) so Cloud Run auto-registers `retail-analyst` in Agent Registry, then register `bigquery-mcp` and bind it to `retail-analyst` with the 3LO AuthProvider and read-only BigQuery scope:

```bash
gcloud agent-registry services create bigquery-mcp \
  --project="${PROJECT_ID}" \
  --location="${REGION}" \
  --display-name="BigQuery MCP" \
  --description="Google Cloud BigQuery remote MCP server" \
  --mcp-server-spec-type=no-spec \
  --interfaces="protocolBinding=jsonrpc,url=https://bigquery.googleapis.com/mcp"

SOURCE_AGENT_URN="$(gcloud agent-registry agents list --project="${PROJECT_ID}" --location="${REGION}" --filter="displayName=${SERVICE_NAME}" --format="value(agentId)" --limit=1)"
BQ_MCP_URN="$(gcloud agent-registry mcp-servers list --project="${PROJECT_ID}" --location="${REGION}" --filter="name~bigquery-mcp$" --format="value(mcpServerId)" --limit=1)"

gcloud agent-registry bindings create "${SERVICE_NAME}-bigquery" \
  --project="${PROJECT_ID}" \
  --location="${REGION}" \
  --display-name="Retail Analyst to BigQuery MCP (3LO)" \
  --source-identifier="${SOURCE_AGENT_URN}" \
  --target-identifier="${BQ_MCP_URN}" \
  --auth-provider-binding="projects/${PROJECT_ID}/locations/${REGION}/authProviders/bigquery-mcp-3lo"
```

2. Provision and bind the second MCP server (**Google Maps Grounding Lite MCP**, vaulted API key) using the shipped helper script:

```bash
make setup-maps-mcp PROJECT_ID="${PROJECT_ID}" REGION="${REGION}" SERVICE_NAME="${SERVICE_NAME}"
```

#### Alternative: static MCP catalog (`deploy/mcp-analyst.json`)

If you prefer explicit static MCP configuration over Agent Registry Bindings (or want to test locally before creating Bindings), add `deploy/mcp-analyst.json`, copy it into `deploy/Dockerfile.brain`, and set `STATIC_MCP_CONFIG=/app/deploy/mcp-analyst.json`:

```json
[
  {
    "name": "bigquery",
    "url": "https://bigquery.googleapis.com/mcp",
    "auth_mode": "obo",
    "auth_provider_id": "bigquery-mcp-3lo",
    "scopes": ["https://www.googleapis.com/auth/bigquery.readonly"],
    "continue_uri": "https://your-bff.example.com/auth/callback",
    "quota_project": "your-gcp-project"
  },
  {
    "name": "google_maps",
    "url": "https://mapstools.googleapis.com/mcp",
    "auth_mode": "auth_manager",
    "auth_provider_id": "google-maps",
    "header_name": "X-Goog-Api-Key"
  }
]
```

Notice how both MCP servers share the same loopback proxy with zero secrets in the container: `bigquery` uses per-user 3LO (`auth_mode: "obo"`), while `google_maps` uses the agent-scoped vaulted API key (`auth_mode: "auth_manager"`).

### Step 4: Configure Model Armor DLP and runtime env vars

1. Customize the Cloud DLP `infoTypes` in [`scripts/setup_infra.sh`](../scripts/setup_infra.sh) (for example, adding `EMAIL_ADDRESS`, `PHONE_NUMBER`, and `CREDIT_CARD_NUMBER`) so sensitive customer PII returned by accidental queries is blocked before streaming to the analyst.
2. Set your Cloud Run deployment parameters (either in [`deploy/service.yaml.tmpl`](../deploy/service.yaml.tmpl) or as `make deploy` overrides):
   - `HARNESS_AGENT_FILE=/app/agents/analyst.md`
   - `OBO_PROVIDER=auth_manager`
   - `OBO_AUTH_MANAGER_LOCATION=us-central1`
   - `CALLER_VERIFY_JWT_AUDIENCE=https://<your-cloud-run-service-url>` (required for multi-user 3LO so every session is cryptographically bound to the analyst's `owner_subject`)
   - `SANDBOX_ALLOW_EGRESS=false`
   - `AGENT_REGISTRY_ENABLED=true` and `AGENT_REGISTRY_BINDINGS_LOCATION=us-central1`

### Step 5: Build, deploy, and run a 3LO analyst turn

```bash
# 1. Provision GCP infrastructure (Artifact Registry, GEAP, Model Armor, Agent Identity IAM)
make setup-infra PROJECT_ID="${PROJECT_ID}" REGION="${REGION}" SERVICE_NAME="${SERVICE_NAME}" \
  AR_REPO="${AR_REPO}" GEAP_ENGINE_DISPLAY_NAME="${GEAP_ENGINE_DISPLAY_NAME}"

# 2. Build Brain and Hands images
make build PROJECT_ID="${PROJECT_ID}" REGION="${REGION}" AR_REPO="${AR_REPO}"

# 3. Deploy the Cloud Run service (initial deploy registers the service in Agent Registry)
make deploy PROJECT_ID="${PROJECT_ID}" REGION="${REGION}" SERVICE_NAME="${SERVICE_NAME}" \
  AR_REPO="${AR_REPO}" HARNESS_AGENT_FILE=/app/agents/analyst.md \
  OBO_PROVIDER=auth_manager SANDBOX_ALLOW_EGRESS=false

# 4. Run Step 3c above to bind bigquery-mcp + google-maps, then enable caller JWT verification
SERVICE_URL="$(gcloud run services describe "${SERVICE_NAME}" --project="${PROJECT_ID}" --region="${REGION}" --format='value(status.url)')"
make deploy PROJECT_ID="${PROJECT_ID}" REGION="${REGION}" SERVICE_NAME="${SERVICE_NAME}" \
  AR_REPO="${AR_REPO}" HARNESS_AGENT_FILE=/app/agents/analyst.md \
  OBO_PROVIDER=auth_manager SANDBOX_ALLOW_EGRESS=false \
  CALLER_VERIFY_JWT_AUDIENCE="${SERVICE_URL}"
```

#### End-to-end 3LO runtime flow (`curl`)

```bash
ANALYST_JWT="$(gcloud auth print-identity-token --audiences="${SERVICE_URL}")"

# 1. Create an owner-bound analyst session
SID="$(curl -fsS -X POST "${SERVICE_URL}/v1/sessions" \
  -H "Authorization: Bearer ${ANALYST_JWT}" \
  -H "Content-Type: application/json" \
  -d '{"scope":"retail-q4","use_registry":true}' | jq -r '.session_id')"

# 2. Send the first BigQuery + Maps question -> pauses with SSE `auth_required`
curl -N -X POST "${SERVICE_URL}/v1/sessions/${SID}/messages" \
  -H "Authorization: Bearer ${ANALYST_JWT}" \
  -H "Content-Type: application/json" \
  -d '{"message":"Which West Coast stores dropped >10% YoY in Q4 in retail_ops.store_revenue, and what transit is near the bottom 3?"}'
# Emits:
#   event: auth_required
#   data: {"session_id":"...","server_name":"bigquery","auth_provider_id":"projects/.../authProviders/bigquery-mcp-3lo","consent_url":"https://accounts.google.com/o/oauth2/v2/auth?...","consent_nonce":"...","uid":"..."}

# 3. Analyst opens consent_url in browser, approves BigQuery read-only access, and the
#    BFF receives ?userIdValidationState=... on continue_uri and finalizes credentials:
curl -fsS -X POST "${SERVICE_URL}/v1/auth/finalize" \
  -H "Authorization: Bearer ${ANALYST_JWT}" \
  -H "Content-Type: application/json" \
  -d "{\"session_id\":\"${SID}\",\"user_id_validation_state\":\"${USER_ID_VALIDATION_STATE}\"}"
# Returns: {"status":"finalized","auth_provider_id":"projects/.../authProviders/bigquery-mcp-3lo"}

# 4. Retry the prompt -> BigQuery runs as the analyst (3LO), Maps runs via vaulted API key,
#    and the response streams cleanly
curl -N -X POST "${SERVICE_URL}/v1/sessions/${SID}/messages" \
  -H "Authorization: Bearer ${ANALYST_JWT}" \
  -H "Content-Type: application/json" \
  -d '{"message":"Which West Coast stores dropped >10% YoY in Q4 in retail_ops.store_revenue, and what transit is near the bottom 3? Also save a CSV summary to outputs/q4_variance.csv."}'

# 5. (Optional) Download the generated CSV artifact from the isolated session workspace
curl -fsS -H "Authorization: Bearer ${ANALYST_JWT}" \
  "${SERVICE_URL}/v1/sessions/${SID}/files/outputs/q4_variance.csv" -o q4_variance.csv
```
