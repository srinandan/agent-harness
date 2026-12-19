# Building a Custom Agent on Agent Harness

Agent Harness is designed as a reusable Cloud Run foundation. Choose between two adoption paths depending on whether you need to customize Go code:

- **Option A (recommended, zero Go code forked):** Build a thin `Dockerfile` `FROM` the prebuilt `agent-harness-brain-base` image (or mount your agent profile at runtime on Cloud Run) and reuse `agent-harness-hands`.
- **Option B (full repository fork):** Fork this repository when you need custom Go control-plane extensions, custom Hands packages, or customized infra scripts.

## Option A: Consume the prebuilt `agent-harness-brain-base` image

[`deploy/Dockerfile.brain`](../deploy/Dockerfile.brain) publishes two distroless runtime targets via `make build` ([`deploy/cloudbuild.yaml`](../deploy/cloudbuild.yaml) and [`scripts/build.sh`](../scripts/build.sh), both with verified SLSA build provenance and exported SPDX SBOMs):

| Target / Image | Contents | Intended consumer |
|---|---|---|
| `base` (`<region>-docker.pkg.dev/<project>/<repo>/agent-harness-brain-base:<tag>`) | `/app/server`, `/usr/local/bin/agy`, writable `/workspaces`, empty read-only `/app/agents/` and `/app/skills/`, and default `/app/deploy/mcp-api-key-headers.json`. Sets `STATIC_SKILLS_DIR=/app/skills`. Zero demo profiles, zero demo skills, zero sample MCP configs. | Downstream domain apps building thin images without forking the Go control plane. |
| `demo` (`<region>-docker.pkg.dev/<project>/<repo>/agent-harness-brain:<tag>`, default target) | `FROM base` plus `agents/default.md`, `skills/weather-briefing/`, and `deploy/mcp-maps.json`, with `HARNESS_AGENT_FILE=/app/agents/default.md`. | `agent-harness` quickstart demos and smoke tests. |

### Thin downstream Dockerfile (zero Go code forked)

Layer only your own Markdown agent profile (and any optional static skills) onto `agent-harness-brain-base`:

```dockerfile
FROM us-central1-docker.pkg.dev/<project>/<repo>/agent-harness-brain-base:<tag>

# Use --chmod=0644 (files) / --chmod=0755 (dirs) so the distroless nonroot user
# (UID 65532) can read root-owned assets even when built from restrictive umasks.
COPY --chmod=0644 agents/copilot.md /app/agents/copilot.md
# Optional static skills (omit if all skills are discovered dynamically via Agent Registry):
# COPY --chmod=0755 skills/my-skill/ /app/skills/my-skill/

ENV HARNESS_AGENT_FILE=/app/agents/copilot.md
```

Tips for `agent-harness-brain-base` consumers:

- **Default profile lookup:** If you copy your profile to `/app/agents/default.md`, the server auto-discovers `./agents/default.md` even without setting `HARNESS_AGENT_FILE`. Otherwise set `HARNESS_AGENT_FILE` in your `Dockerfile` or Cloud Run service env vars.
- **No-build runtime mounting:** You can also deploy `agent-harness-brain-base:<tag>` directly on Cloud Run and mount your `agents/*.md` file via a Cloud Run Secret Manager or GCS volume mount, pointing `HARNESS_AGENT_FILE` at the mounted path.
- **Empty static skills:** `STATIC_SKILLS_DIR=/app/skills` starts empty cleanly so dynamic skill discovery through Agent Registry works without exposing `weather-briefing`.
- **Hands sandbox image:** Reuse the matching `<region>-docker.pkg.dev/<project>/<repo>/agent-harness-hands:<tag>` image for Python 3.13 stdlib scripts, or extend it per [section 6](#6-customize-the-hands-sandbox-image) if your skills need third-party Python packages.

### Dedicated GEAP ReasoningEngine (Sessions & Memory Bank)

`agent-harness-brain-base` bakes in `STATE_STORE_MODE=geap` without a default `GEAP_AGENT_ENGINE_ID`. Every downstream app deployed in the same GCP project **must** set `GEAP_AGENT_ENGINE_ID` (and `GEAP_LOCATION`) at deploy time to its own dedicated GEAP `ReasoningEngine` (for example `<app>-state` or `<app>-agent`). Never reuse `agent-harness-state` across apps, or sessions and Memory Bank entries will mix across agents.

1. **Create a passive ReasoningEngine** (if your app does not already have one) and resolve your project/org identifiers:

```bash
export PROJECT_ID="your-gcp-project"
export REGION="us-central1"
export SERVICE_NAME="your-service-name"
PROJECT_NUMBER="$(gcloud projects describe "${PROJECT_ID}" --format='value(projectNumber)')"
ORG_ID="$(gcloud projects get-ancestors "${PROJECT_ID}" --format='json' | jq -r '.[] | select(.type=="organization") | .id')"

TOKEN="$(gcloud auth application-default print-access-token 2>/dev/null || gcloud auth print-access-token)"
OP_JSON="$(curl -fsSL -X POST \
  -H "Authorization: Bearer ${TOKEN}" \
  -H "x-goog-user-project: ${PROJECT_ID}" \
  -H "Content-Type: application/json" \
  "https://${REGION}-aiplatform.googleapis.com/v1beta1/projects/${PROJECT_ID}/locations/${REGION}/reasoningEngines" \
  -d "{
    \"displayName\": \"${SERVICE_NAME}-state\",
    \"description\": \"Passive GEAP Agent Runtime backing Sessions and Memory Bank for ${SERVICE_NAME}\",
    \"spec\": { \"identityType\": \"AGENT_IDENTITY\" },
    \"contextSpec\": {
      \"memoryBankConfig\": {
        \"ttlConfig\": { \"defaultTtl\": \"5184000s\" }
      }
    }
  }")"
# Extract the ReasoningEngine ID once the creation LRO finishes (or look up by displayName):
GEAP_AGENT_ENGINE_ID="$(echo "${OP_JSON}" | jq -r '.name // empty' | sed -n 's|.*/reasoningEngines/\([^/]*\)/operations/.*|\1|p')"
if [[ -z "${GEAP_AGENT_ENGINE_ID}" ]]; then
  GEAP_AGENT_ENGINE_ID="$(curl -fsSL \
    -H "Authorization: Bearer ${TOKEN}" \
    -H "x-goog-user-project: ${PROJECT_ID}" \
    "https://${REGION}-aiplatform.googleapis.com/v1beta1/projects/${PROJECT_ID}/locations/${REGION}/reasoningEngines" \
    | jq -r --arg name "${SERVICE_NAME}-state" '.reasoningEngines[]? | select(.displayName==$name) | .name' | head -n1 | awk -F/ '{print $NF}')"
fi
```

2. **Grant `roles/aiplatform.agentContextEditor`** to the downstream Cloud Run service's Agent Identity so it can read and write Sessions and Memory Bank on that ReasoningEngine:

```bash
AGENT_PRINCIPAL="principal://agents.global.org-${ORG_ID}.system.id.goog/resources/run/projects/${PROJECT_NUMBER}/locations/${REGION}/services/${SERVICE_NAME}"
gcloud projects add-iam-policy-binding "${PROJECT_ID}" \
  --member="${AGENT_PRINCIPAL}" \
  --role="roles/aiplatform.agentContextEditor" \
  --condition="expression=resource.name.startsWith('projects/${PROJECT_NUMBER}/locations/${REGION}/reasoningEngines/${GEAP_AGENT_ENGINE_ID}'),title=${SERVICE_NAME}-geap-state"
```

3. **Tune memory, TTL retention, and session ownership per role:**
   - Set `ASYNC_MEMORY_GENERATION=true` (default) for primary conversational agents that should build long-term user memories, and `ASYNC_MEMORY_GENERATION=false` for stateless reviewer, critic, or batch worker agents.
   - Configure retention via `SESSION_TTL` and `MEMORY_BANK_TTL` (default `1440h` = 60 days; set `0` to disable; non-zero `SESSION_TTL` must be at least `24h`; see [ADR-0025](adr/0025-configurable-geap-session-and-memory-bank-ttl.md)). Re-running `make setup-infra MEMORY_BANK_TTL=720h` (or `MEMORY_BANK_TTL_SECONDS=...`) reconciles the `ReasoningEngine`'s `contextSpec.memoryBankConfig.ttlConfig.defaultTtl`; set `GEAP_SYNC_MEMORY_BANK_TTL=true` only if you want best-effort startup reconciliation and grant `aiplatform.reasoningEngines.update`.
   - Individual agent profiles (`agents/*.md`) can override global defaults with `session_ttl` and `memory_bank_ttl` frontmatter keys (including `0` to disable expiration). When `memory_bank_ttl` overrides `MEMORY_BANK_TTL` to a different positive duration, the background memory worker automatically patches generated memories with the profile TTL.
   - In BFF topologies, sessions and memories bind to the calling Service Account's subject unless delegated end-user identity is enabled via `X-User-Assertion` (`OBO_TRUSTED_ASSERTION_SUBJECTS` + `OBO_USER_ASSERTION_JWT_AUDIENCE`).

### Text-only workspace persistence (Firestore, ADR-0026)

By default (`WORKSPACE_PERSISTENCE_ENABLED=true`), Cloud Run deployments (`STATE_STORE_MODE=geap` with `GOOGLE_CLOUD_PROJECT` set) persist UTF-8 text workspace files across container restarts and scale-to-zero using Cloud Firestore REST API v1, while local `STATE_STORE_MODE=memory` runs automatically fall back to ephemeral storage.

- **Isolate collections across apps:** Downstream apps sharing a GCP project and `(default)` Firestore database should set a distinct `WORKSPACE_FIRESTORE_COLLECTION` (default `workspaces`, for example `<service-name>-workspaces`) or dedicated `WORKSPACE_FIRESTORE_DATABASE` so session workspaces never collide.
- **IAM and TTL (Option A setup):** Grant `roles/datastore.user` to your Cloud Run Agent Identity only when `WORKSPACE_PERSISTENCE_ENABLED=true`, and enable the Firestore TTL policy on collection group `files`, field `expireAt` (`make setup-infra` automates this for Option B forks):

```bash
gcloud projects add-iam-policy-binding "${PROJECT_ID}" \
  --member="${AGENT_PRINCIPAL}" \
  --role="roles/datastore.user" \
  --condition=None

gcloud firestore fields ttls update expireAt \
  --collection-group=files \
  --database="${WORKSPACE_FIRESTORE_DATABASE:-(default)}" \
  --project="${PROJECT_ID}" \
  --enable-ttl
```

- **Knobs & operational behavior:** Tune retention with `WORKSPACE_FIRESTORE_TTL` (default `1440h` = 60 days; set `0` to disable `expireAt`), per-file text cap with `WORKSPACE_PERSIST_MAX_FILE_BYTES` (default `262144` = 256 KiB, max `524288`), and file-count cap with `WORKSPACE_PERSIST_MAX_FILES` (default `50`, max `500`). Collections are created lazily on first workspace file write or upload (normal Q&A turns that do not create workspace files write zero Firestore documents), and unowned sessions (when caller verification is disabled) intentionally skip Firestore persistence to preserve tenant isolation.
- **Disable persistence:** Set `WORKSPACE_PERSISTENCE_ENABLED=false` (and skip the `roles/datastore.user` grant) for stateless or read-only agents that use strictly ephemeral workspaces.

### Registry-authoritative MCP tool schemas (ADR-0022)

When `AGENT_REGISTRY_ENABLED=true`, `internal/mcpproxy` enforces Agent Registry's vetted tool definitions on bound MCP servers (`STATIC_MCP_CONFIG` servers and deployments with `AGENT_REGISTRY_ENABLED=false` continue proxying `tools/list` directly):

- **Tier 1 (offline `tools/list` + zero-consent lazy upstream init):** When a bound `McpServer` links via `RuntimeReference` to a `Service` with `mcpServerSpec.type == TOOL_SPEC` (up to Agent Registry's 150 KiB / `153600`-byte tool-spec cap, or once `McpServer.tools[]` exposes `inputSchema`), `mcpproxy` serves `agy`'s full startup discovery sequence (`initialize`, `notifications/*`, `tools/list` with `$defs` inlining, `resources/list`, `prompts/list`, `ping`, and `GET`) offline from the Registry spec, allowlists `tools/call`, and defers upstream MCP initialization until the first approved `tools/call`. On 3LO OBO MCP servers, non-tool turns never trigger consent prompts — consent runs lazily only when a tool is actually called. Set `AGENT_REGISTRY_FETCH_SERVICE_SPECS=false` if your runtime identity intentionally omits `agentregistry.services.get`.
- **Tier 2 (hybrid `McpServer.tools[]` enforcement):** When only `McpServer.tools[]` (`name`, `description`, `annotations`, `_meta` without `inputSchema`) is present, `mcpproxy` enforces the Registry tool-name allowlist on `tools/call`, filters shadow tools out of live `tools/list`, pins top-level Registry `description`/`annotations`, and screens `inputSchema` through Model Armor.
- **Tier 3 (empty-spec policy & drift auditing):** Set `MCP_SCHEMA_EMPTY_SPEC_POLICY=deny` (default `fallback_screened`) to fail closed when a bound Registry server has neither `TOOL_SPEC` nor `McpServer.tools[]`. Set `MCP_SCHEMA_AUDIT_DRIFT=true` to run a background live `tools/list` drift audit on Tier 1 servers without exposing unvetted descriptions to the Brain.

### Option A production checklist (BFF, OAuth scopes, health probes, and skill discovery)

- **Cloud Run health probes & graceful drain:** Include `/v1/health` `startupProbe` and `livenessProbe` in your downstream Cloud Run service manifest (matching [`deploy/service.yaml.tmpl`](../deploy/service.yaml.tmpl) and [`deploy/gchat-service.yaml.tmpl`](../deploy/gchat-service.yaml.tmpl)). Both `cmd/server` and `cmd/gchat-adapter` budget graceful `SIGTERM` shutdown inside Cloud Run's 10-second window (9-second drain context).

- **BFF 3LO OAuth callback proxy:** When the agent sits behind private Cloud Run IAP and a separate BFF calls it as a Service Account, set the Auth Manager provider's `--three-legged-oauth-default-continue-uri` to the BFF (for example `https://<bff-host>/auth/callback`). Have the BFF validate CSRF state and `POST` to the agent's `/v1/auth/finalize` under the BFF's IAP Service Account identity, preserving pending prompt context in a short-lived `HttpOnly` cookie when Cloud Run URL aliases differ.
- **Canonical Google OAuth scopes in Agent Registry Bindings:** Pass canonical scope URIs (for example `openid,https://www.googleapis.com/auth/userinfo.email`) rather than shorthand aliases like `email` in `--auth-provider-binding-scopes` so Auth Manager's granted-scope check matches Google OAuth's token response without looping consent.
- **Skill and MCP discovery hygiene (automatic in runtime context):** When `AGENT_REGISTRY_ENABLED=true`, Agent Harness automatically injects the Agent Registry discovery contract into each cold-start session's `[Runtime Context]` block (`parent`, `search_skills` with `filter="state=ACTIVE"` and `searchType="SEMANTIC"`/`"KEYWORD"` over `list_skills`, `stage_skill` handoff using resource `name` or short ID, keyword-only catalog-only `search_mcp_servers` over `list_mcp_servers`, and read-only scope). Downstream `agents/*.md` profiles do not need to duplicate those rules; keep profiles focused on domain-specific instructions (for example, which skill to query first). Grant per-skill `roles/agentregistry.viewer` via `gcloud agent-registry skills add-iam-policy-binding`. See [`discovery-flow.md`](discovery-flow.md) for the full end-to-end discovery sequence, multi-skill handling, and tradeoffs.
- **Lazy MCP tool loading (`agy` `1.5.26+`):** To avoid `agy`'s 20,000-token (60 KB) customization budget evicting large tools when attaching multiple MCP servers, `hands` stays eager while all other attached MCP servers default to lazy loading via `call_mcp_tool`. Forks keep `tools: []` (zero host `read_file` access): the Brain inspects lazy tool schemas through `get_mcp_tool_schema` on `hands` (backed by `mcpproxy`'s per-session `tools/list` cache across all three ADR-0022 tiers) and `agy.Adapter` appends the session hint automatically. Set optional `MCP_EAGER_SERVERS=server_a,server_b` to opt small, frequently used MCP servers into eager loading and skip the schema lookup turn.
- **Bring your own (BYO) Model Armor template:** Do not reference the sample `agent-harness` template from [`scripts/setup_infra.sh`](../scripts/setup_infra.sh). Provision your own self-contained Layer 2 regional template, grant the service's Agent Identity `roles/modelarmor.user`, and pass `MODEL_ARMOR_TEMPLATE_ID` (with `GOOGLE_CLOUD_PROJECT` and `MODEL_ARMOR_LOCATION`) or `MODEL_ARMOR_TEMPLATE`, keeping `MODEL_ARMOR_FAIL_CLOSED=true`. See [section 5](#5-configure-or-disable-model-armor-guardrails).

### Configurable A2A Agent Cards (ADR-0027)

When `HARNESS_AGENT_CARD_FILE` and `HARNESS_EXTENDED_AGENT_CARD_FILE` are unset, Agent Harness auto-generates A2A v1.0 Agent Cards from `HARNESS_AGENT_FILE` (`name`/`description`), the harness version (`internal/version.Version`), and `STATIC_SKILLS_DIR` (falling back to a single generic skill when all skills are discovered dynamically from Agent Registry).

To publish your own human-readable display name, agent version, provider metadata, security schemes, curated domain skills, and authenticated extended card, bake endpoint-agnostic JSON templates (`<= 128 KiB`) into your thin image (or mount them on Cloud Run):

```dockerfile
COPY --chmod=0644 agents/agent-card.json /app/agents/agent-card.json
COPY --chmod=0644 agents/extended-agent-card.json /app/agents/extended-agent-card.json

ENV HARNESS_AGENT_CARD_FILE=/app/agents/agent-card.json \
    HARNESS_EXTENDED_AGENT_CARD_FILE=/app/agents/extended-agent-card.json
```

Rules for custom card templates:

- **Omit `supportedInterfaces` and `signatures`:** Because the container image does not know its deployed URL at build time, Agent Harness injects `supportedInterfaces` (`PUBLIC_BASE_URL` or request `X-Forwarded-Proto` + `Host`, plus `/a2a`, `protocolBinding: "JSONRPC"`, `protocolVersion: "1.0"`) right before serving. Startup fails fast if a template includes `supportedInterfaces` or pre-computed `signatures`.
- **Omit fields you want inherited:** `HARNESS_EXTENDED_AGENT_CARD_FILE` inherits unspecified fields from `HARNESS_AGENT_CARD_FILE`, and both fall back to profile/harness defaults. Setting `skills` replaces generated skills verbatim without adding the `"agent-harness"` tag; setting `HARNESS_EXTENDED_AGENT_CARD_FILE` omits the synthetic `agent-runtime-capabilities` skill so you control authenticated disclosure.
- **Keep `application/json` when using structured outputs:** If you set `HARNESS_OUTPUT_SCHEMA_FILE` and explicitly define `defaultOutputModes`, include `"application/json"` (or omit `defaultOutputModes` to inherit the harness default automatically).

### Configurable structured output schemas (optional mixed-mode & required mode)

By default (`HARNESS_OUTPUT_SCHEMA_FILE` unset), Agent Harness returns free-flowing Markdown text. When your downstream agent needs schema-validated JSON delivered as an A2A v1.0 `DataPart` (`application/json`) without prompt-engineering fenced code blocks or writing regex extractors in your BFF, bake a Draft 2020-12 JSON Schema (root `"type": "object"`, local `#/$defs/...` references only) into your thin image and configure it via environment variables (see [ADR-0020](adr/0020-configurable-structured-output-schemas.md)):

```dockerfile
FROM us-central1-docker.pkg.dev/<project>/<repo>/agent-harness-brain-base:<tag>

COPY --chmod=0644 agents/copilot.md /app/agents/copilot.md
COPY --chmod=0644 schemas/proposed-action.schema.json /app/schemas/proposed-action.schema.json

ENV HARNESS_AGENT_FILE=/app/agents/copilot.md
ENV HARNESS_OUTPUT_SCHEMA_FILE=/app/schemas/proposed-action.schema.json
ENV HARNESS_OUTPUT_SCHEMA_MODE=optional
ENV HARNESS_OUTPUT_ARTIFACT_NAME=hitl_proposal
```

Choose the mode that matches your agent role:

- **`HARNESS_OUTPUT_SCHEMA_MODE=optional` (mixed-mode conversational agent):** General Q&A turns ("Hi, what can you do?", "Should I buy AAPL?" analysis-only) stream normal Markdown and emit only the `"response"` `TextPart` artifact. When a turn warrants a structured payload (such as a drafted trade proposal), the agent calls the harness-provided `emit_structured_output` tool on `hands`, which validates the JSON synchronously and emits a separate named A2A `DataPart` artifact (`name: "hitl_proposal"`, `mediaType: "application/json"`) alongside the streamed `"response"` prose.
- **`HARNESS_OUTPUT_SCHEMA_MODE=required` (deterministic machine-to-machine agent, such as a compliance reviewer):** Every completed turn must emit a valid JSON payload matching the schema. If the model forgets to call `emit_structured_output`, the harness runs up to `HARNESS_OUTPUT_MAX_RETRIES` (default `1`, max `2`) bounded repair turns and fails closed (`TASK_STATE_FAILED`, `metadata.error_code: "output_schema_violation"`) if still unsatisfied.
- **Additional knobs:** `HARNESS_OUTPUT_TOOL_NAME` (default `emit_structured_output`), `HARNESS_OUTPUT_MAX_RETRIES` (`0..2`, default `1`), and `HARNESS_OUTPUT_MAX_BYTES` (`1024..49152`, default `32768`).
- **Guardrails & trust boundary:** The harness automatically screens serialized structured outputs through Model Armor (`StageModelResponse`) and advertises `application/json` on `/.well-known/agent-card.json`. Your BFF reads `task.artifacts` (or SSE `artifactUpdate` / REST `structured_output`) by artifact name and `parts[0].data`, while retaining ownership of domain-level trust-boundary invariants (server-minted IDs, live valuation checks, tenant ownership).

### Optional Google Chat companion adapter (ADR-0021)

By default (`GCHAT_ENABLED=false`), Agent Harness deploys strictly headless. When you want a ready-made Google Chat interface for demos, single-agent assistants, or interactively testing multi-turn sessions, Memory Bank recall, dynamic Agent Registry skills, Model Armor, Plan-Execute-Review, structured outputs, and 3LO OBO flows, enable the optional companion adapter (`cmd/gchat-adapter`, see [ADR-0021](adr/0021-optional-google-chat-adapter.md)):

- **Separate private Cloud Run service:** Runs as its own distroless service (`<service>-gchat`, `--no-allow-unauthenticated`, `--no-cpu-throttling`, dedicated least-privilege runtime SA) speaking pure A2A v1.0 to Brain. `agent-harness-brain-base` stays completely free of Chat dependencies, ingress changes, or credentials.
- **Zero persona duplication:** Domain instructions and skills stay in Brain (`agents/*.md`). The adapter fetches Brain's A2A Agent Card (`/.well-known/agent-card.json`) automatically to populate onboarding welcome text, `/help`, and Card v2 headers, with optional `GCHAT_WELCOME_MESSAGE` and `GCHAT_CARD_TITLE` env var overrides.
- **Deploy-time toggle and Chat app registration:**

```bash
# Build and deploy both Brain/Hands and the optional Google Chat companion adapter
make build GCHAT_ENABLED=true
make deploy GCHAT_ENABLED=true IAP_ENABLED=true OBO_PROVIDER=auth_manager

# Or build/deploy only the companion adapter (supports cross-project GCHAT_CHAT_PROJECT_ID)
make gchat-build
make gchat-deploy GCHAT_CHAT_PROJECT_ID="${CHAT_PROJECT_ID:-$PROJECT_ID}" \
  GCHAT_ASYNC_MODE=card_refresh \
  GCHAT_SIMULATOR_SA="${SERVICE_NAME}-smoke@${PROJECT_ID}.iam.gserviceaccount.com"

# Configure the Google Workspace Add-on Chat app (/new, /help, /status; requires user gcloud account)
make gchat-configure GCHAT_CHAT_PROJECT_ID="${CHAT_PROJECT_ID:-$PROJECT_ID}" \
  GCHAT_APP_NAME="My Agent" \
  GCHAT_APP_DESCRIPTION="Domain AI assistant" \
  GCHAT_TEST_USERS="you@example.com"
```

- **Choosing a delivery mode (`GCHAT_ASYNC_MODE`):**
  - `chat_api`: For same-project Workspace deployments where the adapter's runtime SA can call the Google Chat REST API (`https://www.googleapis.com/auth/chat.bot`) to post an in-thread acknowledgement (`messageReplyOption=REPLY_MESSAGE_FALLBACK_TO_NEW_THREAD`) and patch the final reply in place past Google Chat's 30-second webhook deadline. Guarantees threaded replies even on brand-new top-level DM and Space messages.
  - `card_refresh` *(default)*: Waits up to `GCHAT_SYNC_BUDGET` (default `15s`) for a direct reply; if Brain is still running, keeps the A2A turn alive in the background and returns a Card v2 **"Check result"** button showing elapsed time. Works with zero Chat REST API credentials, including cross-project deployments (note that Google Chat's synchronous `createMessageAction` threads replies when triggered inside an existing thread, but posts top-level replies for brand-new top-level messages).
- **1:1 DMs vs. Spaces & local simulation:** Defaults to 1:1 DMs (`GCHAT_MULTIUSER_SPACES=false`) with `/new`, `/help`, and `/status` slash commands; set `GCHAT_MULTIUSER_SPACES=true` to also allow shared Spaces. Both 1:1 DMs and multi-user Spaces partition A2A sessions by `(tenant, space.name, thread.name)` by default (replies inside a thread continue that thread's session, while each new top-level question outside the thread starts a fresh session; per-user GEAP Memory Bank scope `gchat:<user.Name>` carries across DM threads). Verify end to end locally or against Cloud Run with `make local-run-gchat`, `make gchat-smoke-test`, or `./scripts/simulate_gchat.sh --interactive`.
- **Multi-user standalone 3LO OBO (and BFF coexistence):** By default, `GCHAT_ALLOW_SHARED_SA_3LO=false` blocks 3LO OAuth in Chat so users never share the adapter's service account token. To enable per-user 3LO without deploying a web UI or exposing `gchat-adapter` to `allUsers`, keep `gchat-adapter` private and reuse Brain's IAP-protected `GET /v1/auth/callback` endpoint:
  1. Grant end users `roles/iap.httpsResourceAccessor` on Brain so their browsers can finish OAuth consent at `https://<brain-url>/v1/auth/callback`. Set `OBO_DIRECT_CALLER_CALLBACK_ONLY=true` on Brain so direct human callers are blocked (`403 direct_caller_forbidden` on REST, `-31003` on A2A) from `/a2a`, `/extendedAgentCard`, `/v1/sessions*`, and `/v1/memories*` while still accessing `GET /v1/auth/callback`, `POST /v1/auth/finalize`, `/v1/health`, and the plain public agent card. If end users belong to a different Google Workspace org than Brain's GCP project, attach a custom external Web OAuth client to Brain's IAP settings while preserving existing `programmaticClients` for the BFF and `gchat-adapter` service accounts.
  2. Configure per-caller delegated assertion verification on Brain via `OBO_TRUSTED_ASSERTION_CALLERS` (mutually exclusive with `OBO_TRUSTED_ASSERTION_SUBJECTS`) and allowlist Brain's callback URL via `OBO_ALLOWED_CONTINUE_URIS` (exact URLs, no wildcards/queries/fragments; `X-Auth-Continue-URI` is reserved from MCP `forward_headers`). Also set `PUBLIC_BASE_URL="${BRAIN_URL}"` so HSTS, the `Secure` attribute on the CSRF cookie, and same-origin `Origin` checks stay `https` even when Cloud Run's Envoy ambient sidecar forwards `X-Forwarded-Proto: http`:

```bash
BRAIN_URL="$(gcloud run services describe "${SERVICE_NAME}" --project="${PROJECT_ID}" --region="${REGION}" --format='value(status.url)')"
GCHAT_SA="${SERVICE_NAME}-gchat-sa@${PROJECT_ID}.iam.gserviceaccount.com"
BFF_SA="frontend-sa@${PROJECT_ID}.iam.gserviceaccount.com"

# Include the BFF entry when a web UI/BFF coexists on the same Brain; omit it for standalone Chat.
export OBO_TRUSTED_ASSERTION_CALLERS="$(cat <<JSON
[
  {"subject":"${BFF_SA}","mode":"iap","audience":"/projects/${PROJECT_NUMBER}/locations/${REGION}/services/frontend"},
  {"subject":"${GCHAT_SA}","mode":"sa_jwt","audience":"${BRAIN_URL}","max_ttl":"5m"}
]
JSON
)"
export PUBLIC_BASE_URL="${BRAIN_URL}"
export OBO_ALLOWED_CONTINUE_URIS="${BRAIN_URL}/v1/auth/callback"
export OBO_DIRECT_CALLER_CALLBACK_ONLY=true

make deploy IAP_ENABLED=true OBO_PROVIDER=auth_manager
```

  3. Deploy `gchat-adapter` with `GCHAT_USER_ASSERTION_MODE=sa_jwt` (or `user_id_token` when the Add-on supplies `authorizationEventObject.userIdToken`) and `GCHAT_AUTH_CONTINUE_URI="${BRAIN_URL}/v1/auth/callback"`. `scripts/deploy_gchat.sh` automatically grants resource-level `roles/iam.serviceAccountTokenCreator` to `${GCHAT_SA}` **on itself** (never project-level; set `GCHAT_GRANT_SELF_TOKEN_CREATOR=false` if pre-provisioned). Make sure `iamcredentials.googleapis.com` is enabled. Because `make gchat-deploy` defaults `GCHAT_OIDC_VERIFY=cloud_run_iam`, pairing it with `sa_jwt` requires explicitly setting `GCHAT_ALLOW_SA_JWT_WITH_CLOUD_RUN_IAM=true` (when the project has no untrusted `run.routes.invoke` principals) or switching to `GCHAT_OIDC_VERIFY=strict_oidc` (with `invoker-iam-disabled`):

```bash
make gchat-deploy \
  GCHAT_CHAT_PROJECT_ID="${CHAT_PROJECT_ID:-$PROJECT_ID}" \
  GCHAT_USER_ASSERTION_MODE=sa_jwt \
  GCHAT_ALLOW_SA_JWT_WITH_CLOUD_RUN_IAM=true \
  GCHAT_AUTH_CONTINUE_URI="${BRAIN_URL}/v1/auth/callback"
```

  4. **Trust boundary & smoke-test notes:** Startup fails closed if `GCHAT_OIDC_VERIFY=none` when `GCHAT_USER_ASSERTION_MODE` is set, and fails closed if `sa_jwt` is paired with `cloud_run_iam` without `GCHAT_ALLOW_SA_JWT_WITH_CLOUD_RUN_IAM=true`. `scripts/deploy_gchat.sh` also refuses `GCHAT_SIMULATOR_SA` alongside `sa_jwt` unless `GCHAT_ALLOW_SIMULATOR_WITH_SA_JWT=true` is passed for isolated testing. Under `cloud_run_iam`, any principal holding `run.routes.invoke` (including inherited project/folder roles) can forge `event.chat.user.name`, so omit `GCHAT_SIMULATOR_SA` on production redeploys (which revokes its `roles/run.invoker` binding automatically) and avoid granting project-level `roles/run.invoker`, or switch to `GCHAT_OIDC_VERIFY=strict_oidc`. When testing with `GCHAT_USER_ASSERTION_MODE=sa_jwt`, ensure simulated `event.chat.user.name` values use the numeric `users/<digits>` format and verify with two distinct Google accounts that consent grants and sessions stay isolated.
- **When to keep Chat in your consuming app instead:** If your downstream application enforces domain trust boundaries in a custom BFF (such as custom approval cards, independent reviewer orchestration, or trade execution), place Chat in front of your BFF rather than pointing the generic adapter directly at Brain.

---

## Option B: Fork the full repository

To turn a full fork into a dedicated domain agent (such as a financial analyst, IT operations assistant, or claims triage service), work through this checklist.

## 1. Rename deployment and GCP resource identifiers

Pick a distinct service name, Artifact Registry repository, and GEAP Agent Runtime display name so your fork deploys alongside other agents in the same GCP project:

- Set `SERVICE_NAME`, `AR_REPO`, and `GEAP_ENGINE_DISPLAY_NAME` via environment variables (or update defaults in [`Makefile`](../Makefile) for `SERVICE_NAME`, and in [`scripts/setup_infra.sh`](../scripts/setup_infra.sh), [`scripts/build.sh`](../scripts/build.sh), and [`scripts/deploy.sh`](../scripts/deploy.sh) for `AR_REPO` and `GEAP_ENGINE_DISPLAY_NAME`). Also set dedicated `MODEL_ARMOR_TEMPLATE_ID` and `DLP_INSPECT_TEMPLATE_ID` values (see [section 5](#5-configure-or-disable-model-armor-guardrails)).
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
2. Register the target MCP server in Agent Registry (`gcloud agent-registry services create`) — or look up its built-in OneMCP `mcpServerId` URN under `--location=global` if it is a Google Cloud OneMCP server such as BigQuery — and create an Agent Registry `Binding` (`gcloud agent-registry bindings create`) linking your deployed agent's `urn:agent:...` (`--source-identifier`), the target MCP server's `urn:mcp:...` (`--target-identifier`), and `--auth-provider-binding`.
   - **Custom Cloud Run MCP servers:** Prefer explicit registration via `gcloud agent-registry services create --mcp-server-spec-type=tool-spec` over Cloud Run's `--functional-type=MCP_SERVER` auto-ingestion when you need tool schemas populated in Agent Registry.
3. Deploy with `OBO_PROVIDER=auth_manager` (and `AGENT_REGISTRY_BINDINGS_LOCATION` set to the region holding your Bindings, already wired to `${REGION}` in [`deploy/service.yaml.tmpl`](../deploy/service.yaml.tmpl)). At runtime, the harness queries `FetchAvailableBindings` (`bindings:fetchAvailable`) and attaches only the MCP servers explicitly granted to its agent identity, never unbound catalog entries.
4. Use [`scripts/setup_maps_mcp.sh`](../scripts/setup_maps_mcp.sh) (`make setup-maps-mcp`) as a template for your own domain MCP provisioning script.

### Private Cloud Run and IAP MCP servers

When your agent calls a private first-party Cloud Run MCP server deployed with `--no-allow-unauthenticated`, use Cloud Run's native dual-header pattern (`X-Serverless-Authorization` + `Authorization`):

- **Transport layer (`X-Serverless-Authorization`):** The loopback MCP Auth Proxy mints and caches a Google OIDC ID token from the metadata server (`aud` defaults to the MCP server's `scheme://host` origin, or `cloud_run_audience` if set) and attaches `X-Serverless-Authorization: Bearer <agent-id-token>`. Google Front End (GFE) validates this header against Cloud Run IAM (`roles/run.invoker` granted to the agent's identity) and strips it before forwarding.
- **Application / user layer (`Authorization`):** Orthogonal to `cloud_run_iam`. When paired with an Agent Registry `AuthProviderBinding` (`auth_mode: "obo"` or `"auth_manager"`), the proxy attaches the Auth Manager 3LO OBO or STS user token in `Authorization: Bearer <user-token>`, which GFE forwards intact (without `SIGNATURE_REMOVED_BY_GOOGLE`) so the MCP server can cryptographically verify the end user.
- **Automatic detection for bound Cloud Run MCPs:** Any Agent Registry-bound MCP server whose URL host ends in `.run.app` automatically enables `cloud_run_iam: true`, whether or not an `AuthProviderBinding` is attached.
- **Custom domains or IAP-fronted MCP servers:** In `STATIC_MCP_CONFIG`, set `"cloud_run_iam": true` (and optional `"cloud_run_audience"`) for custom domains mapped to Cloud Run IAM, or set `"auth_mode": "google_id_token"` with `"audience": "<iap-oauth-client-id>"` when targeting an IAP-protected MCP server (`roles/iap.httpsResourceAccessor`).

### Caller authentication: IAP vs. Cloud Run IAM vs. container-only OIDC

When `OBO_PROVIDER` is enabled (`auth_manager` or `sts`), the control plane requires cryptographic caller verification (`IAP_VERIFY_JWT_AUDIENCE` or `CALLER_VERIFY_JWT_AUDIENCE`) so every `state.Session`, Memory Bank namespace, and 3LO consent record binds to a verified `owner_subject` (`OBO_ALLOW_UNVERIFIED_CALLER=true` is for local development only).

> **Cloud Run IAM signature stripping (`SIGNATURE_REMOVED_BY_GOOGLE`):** On a Cloud Run service deployed with `--no-allow-unauthenticated`, Google Front End (GFE) validates incoming Google OIDC ID tokens in `Authorization: Bearer <jwt>` and replaces the signature segment with `SIGNATURE_REMOVED_BY_GOOGLE` before forwarding the request to your container. As a result, setting `CALLER_VERIFY_JWT_AUDIENCE` on a `--no-allow-unauthenticated` Cloud Run service will reject `gcloud auth print-identity-token` requests with `401 invalid_token`. Choose one of the caller-authentication patterns below based on your architecture (see [ADR-0015](adr/0015-cloud-run-iap-caller-verification.md)):

| Pattern | How it works | Pros | Cons / Caveats |
|---|---|---|---|
| **Native Cloud Run IAP (`IAP_ENABLED=true`)** *(Recommended for multi-user, UI, and OBO)* | Enables IAP directly on Cloud Run (`run.googleapis.com/iap-enabled: "true"`). IAP authenticates callers at the edge and injects a freshly signed ES256 JWT in `X-Goog-IAP-JWT-Assertion`. The server verifies it via `IAP_VERIFY_JWT_AUDIENCE=/projects/<PROJECT_NUMBER>/locations/<REGION>/services/<SERVICE_NAME>`. | Edge protection plus full cryptographic verification inside the container; real human `sub`/`email` for browser UIs and `GET /v1/auth/callback` 3LO redirects; zero signature-stripping issues. | CLI/CI and `make smoke-test` cannot use human `gcloud auth print-identity-token` credentials and must authenticate via a Service Account (`roles/iap.httpsResourceAccessor`); cross-origin pure browser SPAs (without a BFF or shared LB) hit cookie and login-redirect friction; external A2A callers need IAP access. |
| **Cloud Run IAM only (`IAP_ENABLED=false`, `OBO_PROVIDER=none`)** *(Default quickstart)* | Cloud Run IAM (`--no-allow-unauthenticated`) gates traffic at the edge using `roles/run.invoker`. No in-container JWT verifier is configured. | Fastest 5-minute setup; works directly with `gcloud auth print-identity-token` and `make smoke-test`. | No per-user `owner_subject` isolation or multi-user 3LO OBO; cannot run `OBO_PROVIDER=auth_manager` or `sts` without setting `OBO_ALLOW_UNVERIFIED_CALLER=true` (local dev only). |
| **Container-only OIDC (`--allow-unauthenticated` + `CALLER_VERIFY_JWT_AUDIENCE`)** | Disables Cloud Run IAM at the edge so GFE forwards `Authorization: Bearer <jwt>` intact; the Go server verifies RS256 tokens directly against Google JWKS. | Standard `Authorization: Bearer` works for A2A clients, backends, and CLIs with full RS256 verification. | Removes edge IAM protection (often blocked by GCP org policies forbidding `allUsers`); unauthenticated traffic reaches the container; no CORS support for cross-origin browser SPAs (use a BFF or shared origin instead). |
| **BFF / Gateway / Chat Adapter + `X-User-Assertion`** | A trusted BFF or `gchat-adapter` authenticates to the agent (via IAP or container OIDC) using its Service Account, and forwards a per-user assertion in `X-User-Assertion` (configured with per-caller rules in `OBO_TRUSTED_ASSERTION_CALLERS` supporting `iap`, `oidc`, and `sa_jwt`, or the legacy single-mode pair `OBO_TRUSTED_ASSERTION_SUBJECTS` + `OBO_USER_ASSERTION_JWT_AUDIENCE`). | Decouples frontend UX from the agent backend, supports multiple coexisting callers (such as a BFF and standalone Google Chat) sharing canonical `accounts.google.com:<sub>` identities, and preserves per-user isolation and 3LO OBO across hops. | Requires configuring `OBO_TRUSTED_ASSERTION_CALLERS` (and `OBO_DIRECT_CALLER_CALLBACK_ONLY=true` if end users also hold IAP access for `/v1/auth/callback`). |

#### Choosing a UI topology with IAP

- **UI and agent behind the same Load Balancer or origin:** Works directly. Users sign in once with Google, and every REST, SSE, and `/v1/auth/callback` request carries a verified `X-Goog-IAP-JWT-Assertion`.
- **Separate UI with a BFF:** Works without browser cookie conflicts. Grant the BFF's Service Account `roles/iap.httpsResourceAccessor` on the agent, configure both `OBO_TRUSTED_ASSERTION_SUBJECTS` (the BFF Service Account) and `OBO_USER_ASSERTION_JWT_AUDIENCE` (the Google OIDC audience expected in the delegated token), and forward the end user's Google OIDC JWT in `X-User-Assertion`.
- **Standalone cross-origin SPA (no BFF, no shared proxy):** Avoid pairing directly with IAP. Cross-origin `fetch()` and `EventSource` calls fail against IAP's third-party cookie rules and `302` Google Sign-In redirects; place a BFF or shared Load Balancer in front instead.

#### Setting up native Cloud Run IAP and a smoke-test Service Account

To enable IAP on your Cloud Run service and run automated smoke tests (and CLI debugging) through an impersonated Service Account:

```bash
# 1. Provision IAP API, smoke-test Service Account, roles/iap.httpsResourceAccessor,
#    IAP programmaticClients entry, and roles/iam.serviceAccountTokenCreator for your account
make setup-iap

# 2. Deploy with native Cloud Run IAP + Auth Manager OBO
#    (scripts/deploy.sh sets IAP_VERIFY_JWT_AUDIENCE automatically when IAP_ENABLED=true)
make deploy IAP_ENABLED=true OBO_PROVIDER=auth_manager

# 3. Run the end-to-end smoke test under the smoke-test Service Account
#    (scripts/smoke_test.sh auto-resolves the SA oauth2ClientId audience and passes --include-email)
PROJ="$(gcloud config get-value project)"
SERVICE_URL="$(gcloud run services describe "${SERVICE_NAME}" --region=us-central1 --format='value(status.url)')"
SMOKE_SA="${SERVICE_NAME}-smoke@${PROJ}.iam.gserviceaccount.com"
BASE_URL="${SERVICE_URL}" SMOKE_IMPERSONATE_SA="${SMOKE_SA}" make smoke-test
```

### RFC 8693 STS

- If your organization brokers user tokens through an enterprise IdP or `sts.googleapis.com` instead of Auth Manager, set `OBO_PROVIDER=sts`, `OBO_STS_TOKEN_ENDPOINT`, and optional `OBO_STS_AUDIENCE` / `OBO_STS_CLIENT_ID` / `OBO_STS_CLIENT_SECRET`, and mark your MCP entries `auth_mode: "obo"`. Pair with `IAP_VERIFY_JWT_AUDIENCE` (plus `X-User-Assertion` from a BFF, since IAP JWTs are not upstream IdP tokens for STS) or `CALLER_VERIFY_JWT_AUDIENCE`.

### MCP proxy protocol compatibility

- API-key header mapping ([`deploy/mcp-api-key-headers.json`](../deploy/mcp-api-key-headers.json), `MCP_API_KEY_HEADERS_CONFIG`): OAuth (2LO and 3LO) credentials always use the `Authorization` header returned by Auth Manager and never consult this file. This mapping applies only to API-key AuthProviders, because Agent Identity Auth Manager's API-key connector always returns `header: "X-API-Key"` and Agent Registry Bindings do not yet carry a custom header name. Edit [`deploy/mcp-api-key-headers.json`](../deploy/mcp-api-key-headers.json) (no Go changes needed) to map host patterns (`"hosts": {"*.googleapis.com": "X-Goog-Api-Key"}`) or specific MCP server names (`"servers": {"datadog": "DD-API-KEY"}`) to the header your upstream expects. Explicit `header_name` in `STATIC_MCP_CONFIG` still takes highest precedence.
- `tools/list` JSON Schema `$defs`/`$ref` inlining ([`internal/mcpproxy/schema.go`](../internal/mcpproxy/schema.go)): Many MCP servers (including Google Cloud OneMCP/ESF servers, FastMCP, Pydantic, and Zod v4) emit JSON Schema `$defs`/`definitions` with local `#/$defs/<Name>` or `#/definitions/<Name>` `$ref` pointers inside tool `inputSchema`, which `agy acp` silently drops. The loopback proxy automatically inlines local top-level `$defs`/`definitions` references (up to depth 16, cycle-safe) on uncompressed `application/json` `tools/list` responses (up to 2 MiB) while leaving `tools/call` and SSE streams untouched:
  - If your upstream MCP server uses nested JSON pointers (for example `#/$defs/Foo/properties/bar`), external `$ref` URLs, `oneOf`/`anyOf` unions unsupported by your ACP harness, or streams `tools/list` over `text/event-stream`, extend `inlineToolsListSchemaRefs` in [`internal/mcpproxy/schema.go`](../internal/mcpproxy/schema.go) or flatten those tool schemas on the MCP server.
  - If you replace `agy acp` with a harness that natively resolves JSON Schema 2020-12 `$defs`/`$ref` and want strict byte-for-byte passthrough on `tools/list`, remove the `inlineToolsListSchemaRefs` branch in [`internal/mcpproxy/proxy.go`](../internal/mcpproxy/proxy.go).

## 5. Configure or disable Model Armor guardrails

Model Armor runs in two layers (see [ADR-0008](adr/0008-model-armor-dual-layer-guardrails.md)).

### Bring your own Layer 2 template

Agent Harness supports BYO Layer 2 Model Armor templates. The default `agent-harness` Model Armor template and `agent-harness-secrets` Cloud DLP inspect template created by [`scripts/setup_infra.sh`](../scripts/setup_infra.sh) are test and sample templates for standalone Agent Harness testing only. They are not a shared contract, and nothing outside Agent Harness should depend on them.

Every forked project or downstream application that enables Model Armor must create its own self-contained Layer 2 regional Model Armor template outside the project-wide global floor settings:

- **Floor-conforming filters:** Include RAI (`HATE_SPEECH`, `DANGEROUS`, `SEXUALLY_EXPLICIT`, `HARASSMENT`), prompt-injection and jailbreak, and malicious-URI filters directly in your template at thresholds equal to or stricter than your project floor. Agent Harness uses this single template to screen MCP tool outputs (when `MODEL_ARMOR_SCREEN_TOOL_OUTPUT=true`, the default), and those calls bypass the GEAP (`AI_PLATFORM`) Layer 1 floor.
- **Dedicated Cloud DLP inspect template:** Attach a regional DLP inspect template via `sdpSettings.advancedConfig.inspectTemplate` covering both secrets and credentials (such as API keys, auth tokens, and cloud credentials) and your fork's domain-specific PII.
- **Template metadata (recommended):** Set `templateMetadata` with `logTemplateOperations: true`, `logSanitizeOperations: true`, and `multiLanguageDetection.enableMultiLanguageDetection: true` (matching the reference payload in [`scripts/setup_infra.sh`](../scripts/setup_infra.sh)).
- **IAM and floor mode:** Grant your Cloud Run Agent Identity `roles/modelarmor.user`. Set `MODEL_ARMOR_FLOOR_MODE=inspect_only` if project-wide Layer 1 floor settings should audit without blocking, or keep the default `inspect_and_block`.

Configure runtime screening with either a template ID or a full resource name, and keep `MODEL_ARMOR_FAIL_CLOSED=true` so screening errors block instead of passing uninspected text:

```shell
# Option 1: same-project template ID (used with GOOGLE_CLOUD_PROJECT and MODEL_ARMOR_LOCATION)
MODEL_ARMOR_ENABLED=true
MODEL_ARMOR_LOCATION="${REGION}"
MODEL_ARMOR_TEMPLATE_ID="my-app-guardrail"
MODEL_ARMOR_FAIL_CLOSED=true

# Option 2: full resource name (overrides MODEL_ARMOR_TEMPLATE_ID; supports cross-project templates)
MODEL_ARMOR_ENABLED=true
MODEL_ARMOR_TEMPLATE="projects/${PROJECT_ID}/locations/${REGION}/templates/my-app-guardrail"
MODEL_ARMOR_FAIL_CLOSED=true
```

For full forks using the shipped scripts, update the Cloud DLP `infoTypes` and `customInfoTypes` in [`scripts/setup_infra.sh`](../scripts/setup_infra.sh) and pass fork-specific template IDs rather than using the defaults:

```shell
DLP_INSPECT_TEMPLATE_ID="my-app-secrets" MODEL_ARMOR_TEMPLATE_ID="my-app-guardrail" make setup-infra
make deploy MODEL_ARMOR_TEMPLATE_ID="my-app-guardrail" MODEL_ARMOR_FAIL_CLOSED=true
```

If you manage your Layer 2 template outside [`scripts/setup_infra.sh`](../scripts/setup_infra.sh), run `make setup-infra SETUP_MODEL_ARMOR=false` so the script skips creating the sample templates and patching project-wide floor settings (it still enables `modelarmor.googleapis.com` and binds `roles/modelarmor.user`). To use `MODEL_ARMOR_TEMPLATE` (Option 2), or to configure a separate `MODEL_ARMOR_RESPONSE_TEMPLATE` or `MODEL_ARMOR_TOOL_TEMPLATE`, add those variables to [`deploy/service.yaml.tmpl`](../deploy/service.yaml.tmpl) or your Option A Cloud Run service manifest.

### Disable Model Armor

- Skip provisioning in `make setup-infra` with `SETUP_MODEL_ARMOR=false`.
- Disable runtime screening on Cloud Run with `MODEL_ARMOR_ENABLED=false` (selects `guardrails.Noop` and restores direct `text_delta` streaming).

## 6. Customize the Hands sandbox image

If your skill scripts require extra Python libraries or CLI tools inside the isolated Cloud Run Sandbox:

- Add Python packages to [`deploy/Dockerfile.hands`](../deploy/Dockerfile.hands) using a multi-stage build: install dependencies in a `python:3.13-slim` builder stage (for example, `pip install --target=/opt/pydeps ...`), copy `/opt/pydeps` into the `gcr.io/distroless/python3-debian13:nonroot` runtime stage, and set `ENV PYTHONPATH=/opt/pydeps`.
- Keep the container running as UID/GID `65532` (matching the distroless Brain container so `/workspace` file permissions align), keep `ENTRYPOINT []` so Cloud Run Sandbox commands invoke `python3` directly, and never bake model API keys or GCP credentials into the Hands image.
- If your domain scripts do not need outbound internet access, pass `SANDBOX_ALLOW_EGRESS=false` to `make deploy` (or change the default in [`Makefile`](../Makefile) and [`scripts/deploy.sh`](../scripts/deploy.sh)) to block all egress from Cloud Run Sandboxes.

## 7. Tune model and observability

- Set `HARNESS_MODEL` in [`Makefile`](../Makefile) or [`deploy/service.yaml.tmpl`](../deploy/service.yaml.tmpl) (`gemini-4-hydrogen-medium` by default on Cloud Run for fast everyday turns, or set `auto` / another model ID; callers can still override per session or per turn).
- Adjust `HARNESS_MAX_ACTIVE_SESSIONS` (default `2`) to control how many `--process-per-session` ACP worker processes stay warm inside the 2 GiB Brain container before older idle sessions are closed via `session/close` and re-hydrated on demand from GEAP Sessions.
- Leave `OTEL_MODE=otlp` to export GenAI traces, metrics, and logs to Cloud Telemetry (`https://telemetry.googleapis.com`). Add `OTEL_GENAI_CAPTURE_CONTENT=true` in [`deploy/service.yaml.tmpl`](../deploy/service.yaml.tmpl) only if you want prompt/response bodies logged to Cloud Logging (disabled by default for privacy), or set `OTEL_MODE=noop` to turn off OTLP export.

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
   # Optional: bind authenticated MCP servers out of band (e.g., Google Maps MCP template),
   # provision native Cloud Run IAP + smoke-test Service Account, and enable Auth Manager
   make setup-maps-mcp
   make setup-iap
   make deploy IAP_ENABLED=true OBO_PROVIDER=auth_manager
   PROJ="$(gcloud config get-value project)"
   BASE_URL="$(gcloud run services describe "${SERVICE_NAME}" --region=us-central1 --format='value(status.url)')" \
     SMOKE_IMPERSONATE_SA="${SERVICE_NAME}-smoke@${PROJ}.iam.gserviceaccount.com" \
     make smoke-test
   ```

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
inheritCustomizations: false
---

# Role & Identity

You are a headless Retail Data Analyst running inside Agent Harness on Cloud Run. You answer store performance and site-selection questions by combining governed BigQuery queries with Google Maps location context.

# Execution Rules

- Operate exclusively through attached MCP tools (`bigquery_googleapis_com`, `google_maps`, `hands`, and `agentregistry` when enabled; rename `bigquery_googleapis_com` to `bigquery_mcp` if using the static JSON fallback below). Never attempt host shell commands or local repository edits.
- For BigQuery questions, always discover schemas first (`list_dataset_ids`, `list_table_ids`, `get_table_info`) before writing SQL.
- Always use `execute_sql_readonly` with explicit partition/date filters and a `LIMIT` clause (at most 500 rows). Never run DDL, DML, or unfiltered `SELECT *` scans.
- For location context around store addresses or coordinates returned by BigQuery, call `google_maps` MCP tools to inspect nearby transit and competitors.
- When multi-step variance calculations or summary formatting are needed, run Python scripts inside the credential-free `hands` sandbox (`sandbox_exec` with `["python3", ...]` / `sandbox_write_file`; the default Hands image has no shell).
- Never ask users to paste OAuth tokens, API keys, or service-account JSON. If `bigquery_googleapis_com` (or `bigquery_mcp`) returns an authorization requirement, pause cleanly so the control plane can prompt for 3LO consent.
- Cite the BigQuery dataset/table names and date window in every final answer, and keep executive summaries concise with a Markdown comparison table.
```

[`deploy/Dockerfile.brain`](../deploy/Dockerfile.brain) already stages the entire `agents/` directory into `/out/demo-assets/agents/` for the default `demo` target (copied to `/app/agents/` with `0755/0644` permissions), so adding `agents/analyst.md` includes it automatically. Point `HARNESS_AGENT_FILE=/app/agents/analyst.md` at deployment time.

### Step 2: Add a domain skill and lock down Hands egress

1. Create `skills/store-variance/SKILL.md` (and optional `skills/store-variance/scripts/rank_stores.py`) describing your organization's YoY variance formula and output table format.
2. In [`deploy/Dockerfile.brain`](../deploy/Dockerfile.brain) (`demo-assets` stage, Stage 2b), replace `COPY skills/weather-briefing/ /out/demo-assets/skills/weather-briefing/` with `COPY skills/store-variance/ /out/demo-assets/skills/store-variance/` so `chmod -R u=rwX,go=rX /out/demo-assets` and `COPY --from=demo-assets /out/demo-assets/ /app/` stage it at `/app/skills/store-variance/` (or register the skill in Agent Registry via `scripts/register_skills.sh`).
3. Because BigQuery and Google Maps are called through the Brain's loopback MCP Auth Proxy rather than directly from sandbox scripts, disable outbound internet egress in Hands by setting `SANDBOX_ALLOW_EGRESS=false`.

### Step 3: Provision AuthProviders and Agent Registry Bindings

Export your fork's identifiers once:

```bash
export PROJECT_ID="your-gcp-project"
export REGION="us-central1"
export SERVICE_NAME="retail-analyst"
export AR_REPO="retail-analyst"
export GEAP_ENGINE_DISPLAY_NAME="retail-analyst-state"
export MODEL_ARMOR_TEMPLATE_ID="retail-analyst"
export DLP_INSPECT_TEMPLATE_ID="retail-analyst-secrets"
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
2. Create the `bigquery-mcp-3lo` AuthProvider in Agent Identity Auth Manager, passing the OAuth client secret via a `0600` `--flags-file` rather than a CLI argument so it does not appear in process listings (read `OAUTH_CLIENT_SECRET` from Secret Manager or an untracked env var; never commit it to git):

```bash
# Export OAUTH_CLIENT_ID and OAUTH_CLIENT_SECRET from your secret store before running
OLD_UMASK="$(umask)"
umask 077
FLAGS_FILE="$(mktemp)"
trap 'rm -f "${FLAGS_FILE}"' EXIT
python3 -c 'import json, os; print(json.dumps({"--three-legged-oauth-client-secret": os.environ["OAUTH_CLIENT_SECRET"]}))' >"${FLAGS_FILE}"
umask "${OLD_UMASK}"

gcloud agent-identity auth-providers create bigquery-mcp-3lo \
  --project="${PROJECT_ID}" \
  --location="${REGION}" \
  --three-legged-oauth-client-id="${OAUTH_CLIENT_ID}" \
  --flags-file="${FLAGS_FILE}" \
  --three-legged-oauth-authorization-url="https://accounts.google.com/o/oauth2/v2/auth" \
  --three-legged-oauth-token-url="https://oauth2.googleapis.com/token" \
  --three-legged-oauth-default-continue-uri="https://your-bff.example.com/auth/callback"

rm -f "${FLAGS_FILE}"
trap - EXIT
```

> Set `--three-legged-oauth-default-continue-uri` to your frontend/BFF callback URL (which calls `POST /v1/auth/finalize` with the analyst's Bearer JWT and `consent_nonce`), or to `https://<cloud-run-url>/v1/auth/callback` when Cloud Run IAP (`IAP_ENABLED=true`) authenticates browser redirects (the callback accepts Auth Manager's `user_id_validation_state`, `auth_provider_name`, and `uuid` parameters and matches them against the signed-in caller's pending consent).

3. Grant `roles/agentidentity.user` on `bigquery-mcp-3lo` to your forked Cloud Run service's SPIFFE Agent Identity, and ensure analysts hold `roles/mcp.toolUser`, `roles/bigquery.jobUser`, and `roles/bigquery.dataViewer` on the BigQuery project:

```bash
PROJECT_NUMBER="$(gcloud projects describe "${PROJECT_ID}" --format='value(projectNumber)')"
ORG_ID="$(gcloud projects get-ancestors "${PROJECT_ID}" --format='json' | python3 -c "
import json, sys
for item in json.load(sys.stdin):
    if item.get('type') == 'organization':
        print(item.get('id', ''))
        break
")"
AGENT_PRINCIPAL="principal://agents.global.org-${ORG_ID}.system.id.goog/resources/run/projects/${PROJECT_NUMBER}/locations/${REGION}/services/${SERVICE_NAME}"

gcloud agent-identity auth-providers add-iam-policy-binding bigquery-mcp-3lo \
  --project="${PROJECT_ID}" \
  --location="${REGION}" \
  --member="${AGENT_PRINCIPAL}" \
  --role="roles/agentidentity.user"
```

#### 3c. Bind BigQuery (OneMCP) and Google Maps MCP in Agent Registry

1. Deploy the forked service first (Step 5 below) so Cloud Run auto-registers `retail-analyst` in Agent Registry. Because BigQuery is exposed via Google Cloud OneMCP (`https://bigquery.googleapis.com/mcp`), the BigQuery MCP server is already registered in Agent Registry under `--location=global` (`displayName="bigquery.googleapis.com"`). You do not need to run `gcloud agent-registry services create` for it — look up its existing `mcpServerId` URN directly and create the `Binding` with the 3LO AuthProvider and BigQuery scope (`--auth-provider-binding-scopes` is required so the harness classifies the binding as per-user `obo`):

```bash
SOURCE_AGENT_URN="$(gcloud agent-registry agents list --project="${PROJECT_ID}" --location="${REGION}" --filter="displayName=${SERVICE_NAME}" --format="value(agentId)" --limit=1)"
BQ_MCP_URN="$(gcloud agent-registry mcp-servers list --project="${PROJECT_ID}" --location=global --filter='displayName="bigquery.googleapis.com"' --format="value(mcpServerId)" --limit=1)"

gcloud agent-registry bindings create "${SERVICE_NAME}-bigquery" \
  --project="${PROJECT_ID}" \
  --location="${REGION}" \
  --display-name="Retail Analyst to BigQuery MCP (3LO)" \
  --source-identifier="${SOURCE_AGENT_URN}" \
  --target-identifier="${BQ_MCP_URN}" \
  --auth-provider-binding="projects/${PROJECT_ID}/locations/${REGION}/authProviders/bigquery-mcp-3lo" \
  --auth-provider-binding-scopes="https://www.googleapis.com/auth/bigquery"
```

> **Custom Cloud Run MCP servers:** Unlike built-in Google Cloud OneMCP servers, custom Cloud Run MCP servers do need registration in Agent Registry. Prefer explicit registration with `gcloud agent-registry services create --mcp-server-spec-type=tool-spec` over `--functional-type=MCP_SERVER` auto-ingestion when tool schemas need to be populated in Agent Registry.

2. Provision and bind the second MCP server (**Google Maps Grounding Lite MCP**, vaulted API key) using the shipped helper script:

```bash
make setup-maps-mcp GOOGLE_CLOUD_PROJECT="${PROJECT_ID}" GOOGLE_CLOUD_LOCATION="${REGION}" SERVICE_NAME="${SERVICE_NAME}"
```

#### Alternative: static MCP catalog (`deploy/mcp-analyst.json`)

If you prefer explicit static MCP configuration over Agent Registry Bindings (or want to test locally before creating Bindings), add `deploy/mcp-analyst.json`, add `COPY deploy/mcp-analyst.json /out/demo-assets/deploy/mcp-analyst.json` to the `demo-assets` stage (Stage 2b) in `deploy/Dockerfile.brain`, and set `STATIC_MCP_CONFIG=/app/deploy/mcp-analyst.json`:

```json
[
  {
    "name": "bigquery_mcp",
    "url": "https://bigquery.googleapis.com/mcp",
    "auth_mode": "obo",
    "auth_provider_id": "bigquery-mcp-3lo",
    "scopes": ["https://www.googleapis.com/auth/bigquery"],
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

Notice how both MCP servers share the same loopback proxy with zero secrets in the container: `bigquery_mcp` uses per-user 3LO (`auth_mode: "obo"`), while `google_maps` uses the agent-scoped vaulted API key (`auth_mode: "auth_manager"`).

### Step 4: Configure Model Armor DLP and runtime env vars

1. Use dedicated `MODEL_ARMOR_TEMPLATE_ID` (`retail-analyst`) and `DLP_INSPECT_TEMPLATE_ID` (`retail-analyst-secrets`) values instead of the sample `agent-harness` defaults (see [section 5](#5-configure-or-disable-model-armor-guardrails)), and keep `MODEL_ARMOR_FAIL_CLOSED=true`.
2. Customize the Cloud DLP `infoTypes` in [`scripts/setup_infra.sh`](../scripts/setup_infra.sh) (for example, adding `EMAIL_ADDRESS`, `PHONE_NUMBER`, and `CREDIT_CARD_NUMBER`) so sensitive customer PII returned by accidental queries is blocked before streaming to the analyst.
3. Set your Cloud Run deployment parameters as `make deploy` overrides (or in [`deploy/service.yaml.tmpl`](../deploy/service.yaml.tmpl)):
   - `HARNESS_AGENT_FILE=/app/agents/analyst.md`
   - `OBO_PROVIDER=auth_manager` (region defaults to `GOOGLE_CLOUD_LOCATION` via `OBO_AUTH_MANAGER_LOCATION` in `service.yaml.tmpl`)
   - `IAP_ENABLED=true` (recommended on Cloud Run so IAP handles Google Sign-In and injects a signed `X-Goog-IAP-JWT-Assertion`; if running behind a BFF that forwards end-user OIDC tokens in `X-User-Assertion`, also set `OBO_USER_ASSERTION_JWT_AUDIENCE` and `OBO_TRUSTED_ASSERTION_SUBJECTS`)
   - `SANDBOX_ALLOW_EGRESS=false`
   - `AGENT_REGISTRY_ENABLED=true` (bindings location defaults to `GOOGLE_CLOUD_LOCATION`)

### Step 5: Build and run a 3LO analyst turn

```bash
# 1. Provision GCP infrastructure (Artifact Registry, GEAP, Model Armor, Agent Identity IAM)
DLP_INSPECT_TEMPLATE_ID="${DLP_INSPECT_TEMPLATE_ID}" \
  MODEL_ARMOR_TEMPLATE_ID="${MODEL_ARMOR_TEMPLATE_ID}" \
  make setup-infra GOOGLE_CLOUD_PROJECT="${PROJECT_ID}" GOOGLE_CLOUD_LOCATION="${REGION}" SERVICE_NAME="${SERVICE_NAME}" \
  AR_REPO="${AR_REPO}" GEAP_ENGINE_DISPLAY_NAME="${GEAP_ENGINE_DISPLAY_NAME}"

# 2. Build Brain and Hands images
make build GOOGLE_CLOUD_PROJECT="${PROJECT_ID}" GOOGLE_CLOUD_LOCATION="${REGION}" AR_REPO="${AR_REPO}"

# 3. Deploy the Cloud Run service (initial deploy registers the service in Agent Registry)
make deploy GOOGLE_CLOUD_PROJECT="${PROJECT_ID}" GOOGLE_CLOUD_LOCATION="${REGION}" SERVICE_NAME="${SERVICE_NAME}" \
  AR_REPO="${AR_REPO}" HARNESS_AGENT_FILE=/app/agents/analyst.md \
  MODEL_ARMOR_TEMPLATE_ID="${MODEL_ARMOR_TEMPLATE_ID}" MODEL_ARMOR_FAIL_CLOSED=true \
  SANDBOX_ALLOW_EGRESS=false

# 4. Run Step 3c above to bind BigQuery (OneMCP) + google-maps, provision IAP + smoke SA,
#    then enable native Cloud Run IAP + Auth Manager OBO
make setup-iap GOOGLE_CLOUD_PROJECT="${PROJECT_ID}" GOOGLE_CLOUD_LOCATION="${REGION}" SERVICE_NAME="${SERVICE_NAME}"
make deploy GOOGLE_CLOUD_PROJECT="${PROJECT_ID}" GOOGLE_CLOUD_LOCATION="${REGION}" SERVICE_NAME="${SERVICE_NAME}" \
  AR_REPO="${AR_REPO}" HARNESS_AGENT_FILE=/app/agents/analyst.md \
  MODEL_ARMOR_TEMPLATE_ID="${MODEL_ARMOR_TEMPLATE_ID}" MODEL_ARMOR_FAIL_CLOSED=true \
  IAP_ENABLED=true OBO_PROVIDER=auth_manager SANDBOX_ALLOW_EGRESS=false
```

#### End-to-end 3LO runtime flow

- **Interactive browser users (recommended for multi-user 3LO):** Open your IAP-fronted UI or BFF in the browser. IAP authenticates each analyst with their own Google identity (`X-Goog-IAP-JWT-Assertion`). When `auth_required` arrives, open `consent_url`; Auth Manager redirects back to `/v1/auth/callback?user_id_validation_state=...&auth_provider_name=...&uuid=...` (which renders a one-click confirmation page posting to `POST /v1/auth/finalize`), or to your BFF.
- **Single-identity smoke-test `curl` flow:** Human `gcloud` accounts cannot mint custom-audience identity tokens for IAP. The `curl` commands below run under the single `${SERVICE_NAME}-smoke` Service Account created by `make setup-iap`, so the consent grant is stored under that smoke-test identity. For multi-user BFF deployments, configure both `OBO_TRUSTED_ASSERTION_SUBJECTS` and `OBO_USER_ASSERTION_JWT_AUDIENCE` on `make deploy` and forward each end user's verified Google OIDC JWT in `X-User-Assertion`:

```bash
SERVICE_URL="$(gcloud run services describe "${SERVICE_NAME}" --project="${PROJECT_ID}" --region="${REGION}" --format='value(status.url)')"
SMOKE_SA="${SERVICE_NAME}-smoke@${PROJECT_ID}.iam.gserviceaccount.com"
SA_CLIENT_ID="$(gcloud iam service-accounts describe "${SMOKE_SA}" --project="${PROJECT_ID}" --format='value(oauth2ClientId)')"
CALLER_JWT="$(gcloud auth print-identity-token \
  --impersonate-service-account="${SMOKE_SA}" \
  --audiences="${SA_CLIENT_ID}" \
  --include-email)"

# 1. Create an owner-bound analyst session
SID="$(curl -fsS -X POST "${SERVICE_URL}/v1/sessions" \
  -H "Authorization: Bearer ${CALLER_JWT}" \
  -H "Content-Type: application/json" \
  -d '{"scope":"retail-q4","use_registry":true}' | jq -r '.session_id')"

# 2. Send the first BigQuery + Maps question -> pauses with SSE `auth_required`
curl -N -X POST "${SERVICE_URL}/v1/sessions/${SID}/messages" \
  -H "Authorization: Bearer ${CALLER_JWT}" \
  -H "Content-Type: application/json" \
  -d '{"message":"Which West Coast stores dropped >10% YoY in Q4 in retail_ops.store_revenue, and what transit is near the bottom 3?"}'
# Emits:
#   event: auth_required
#   data: {"session_id":"...","server_name":"bigquery_googleapis_com","auth_provider_id":"projects/.../authProviders/bigquery-mcp-3lo","consent_url":"https://accounts.google.com/o/oauth2/v2/auth?...","consent_nonce":"...","uid":"..."}

# 3. After completing consent in the browser, finalize with user_id_validation_state
#    and the original consent_nonce:
curl -fsS -X POST "${SERVICE_URL}/v1/auth/finalize" \
  -H "Authorization: Bearer ${CALLER_JWT}" \
  -H "Content-Type: application/json" \
  -d "{\"session_id\":\"${SID}\",\"consent_nonce\":\"${CONSENT_NONCE}\",\"user_id_validation_state\":\"${USER_ID_VALIDATION_STATE}\"}"
# Returns: {"status":"finalized","auth_provider_id":"projects/.../authProviders/bigquery-mcp-3lo"}

# 4. Retry the prompt -> BigQuery runs with the vaulted 3LO grant for this identity,
#    Maps runs via vaulted API key, and the response streams cleanly
curl -N -X POST "${SERVICE_URL}/v1/sessions/${SID}/messages" \
  -H "Authorization: Bearer ${CALLER_JWT}" \
  -H "Content-Type: application/json" \
  -d '{"message":"Which West Coast stores dropped >10% YoY in Q4 in retail_ops.store_revenue, and what transit is near the bottom 3? Also save a CSV summary to outputs/q4_variance.csv."}'

# 5. (Optional) Download the generated CSV artifact from the isolated session workspace
curl -fsS -H "Authorization: Bearer ${CALLER_JWT}" \
  "${SERVICE_URL}/v1/sessions/${SID}/files/outputs/q4_variance.csv" -o q4_variance.csv
```
