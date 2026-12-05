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
- **Static MCP servers**: Create a JSON MCP server list and set `STATIC_MCP_CONFIG=/app/mcp-servers.json` (remember to `COPY` it into `deploy/Dockerfile.brain`).
- **Dynamic discovery (Agent Registry)**:
  - Keep `AGENT_REGISTRY_ENABLED=true` and update [`scripts/register_skills.sh`](../scripts/register_skills.sh) to publish your domain skills to Agent Registry.
  - Or set `AGENT_REGISTRY_ENABLED=false` in [`deploy/service.yaml.tmpl`](../deploy/service.yaml.tmpl) if your agent only uses predetermined static skills and MCP servers.

## 4. Configure or disable Model Armor guardrails

Model Armor runs in two layers (see [ADR-0008](adr/0008-model-armor-dual-layer-guardrails.md)):

- **Customize for your domain (recommended)**:
  - Set a fork-specific `MODEL_ARMOR_TEMPLATE_ID` and `DLP_INSPECT_TEMPLATE_ID` in [`Makefile`](../Makefile) / [`scripts/setup_infra.sh`](../scripts/setup_infra.sh) / [`scripts/deploy.sh`](../scripts/deploy.sh).
  - Edit the Cloud DLP `infoTypes` and `customInfoTypes` in [`scripts/setup_infra.sh`](../scripts/setup_infra.sh) to match the secrets, customer identifiers, or compliance patterns relevant to your domain.
  - Set `MODEL_ARMOR_FLOOR_MODE=inspect_only` if you want project-wide Layer 1 Floor Settings to audit without blocking, or keep the default `inspect_and_block`.
  - Optionally set `MODEL_ARMOR_RESPONSE_TEMPLATE` if response screening should use a stricter template than prompt screening.
- **Disable Model Armor**:
  - Skip provisioning in `make setup-infra` with `SETUP_MODEL_ARMOR=false`.
  - Disable runtime screening on Cloud Run with `MODEL_ARMOR_ENABLED=false` (selects `guardrails.Noop` and restores direct `text_delta` streaming).

## 5. Customize the Hands sandbox image

If your skill scripts require extra Python libraries or CLI tools inside the isolated Cloud Run Sandbox:

- Add packages to [`deploy/Dockerfile.hands`](../deploy/Dockerfile.hands).
- Keep the container running as UID/GID `65532` (matching the distroless Brain container so `/workspace` file permissions align) and never bake model API keys or GCP credentials into the Hands image.
- If your domain scripts do not need outbound internet access, set `SANDBOX_ALLOW_EGRESS=false` in [`deploy/service.yaml.tmpl`](../deploy/service.yaml.tmpl) to block all egress from Cloud Run Sandboxes.

## 6. Tune model, concurrency, and observability

- **Model**: Set `HARNESS_MODEL` in [`Makefile`](../Makefile) or [`deploy/service.yaml.tmpl`](../deploy/service.yaml.tmpl) (`gemini-4-hydrogen-medium` by default on Cloud Run for fast everyday turns, or set `auto` / another model ID; callers can still override per session or per turn).
- **Worker memory cap**: Adjust `HARNESS_MAX_ACTIVE_SESSIONS` (default `2`) to control how many `--process-per-session` ACP worker processes stay warm inside the 2 GiB Brain container before older idle sessions are closed via `session/close` and re-hydrated on demand from GEAP Sessions.
- **Telemetry**: `OTEL_MODE=otlp` exports GenAI traces, metrics, and logs to Cloud Telemetry (`https://telemetry.googleapis.com`). Set `OTEL_GENAI_CAPTURE_CONTENT=true` only if you want prompt/response bodies logged to Cloud Logging (disabled by default for privacy). Set `OTEL_MODE=noop` to turn off OTLP export.

## 7. Replace the smoke test and deploy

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
   BASE_URL="$(gcloud run services describe "${SERVICE_NAME}" --region=us-central1 --format='value(status.url)')" make smoke-test
   ```
