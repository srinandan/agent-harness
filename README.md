# Agent Harness (Cloud Run)

[![CI](https://github.com/srinandan/agent-harness/actions/workflows/ci.yml/badge.svg)](https://github.com/srinandan/agent-harness/actions/workflows/ci.yml)
[![OSV-Scanner](https://github.com/srinandan/agent-harness/actions/workflows/osv-scanner.yml/badge.svg)](https://github.com/srinandan/agent-harness/actions/workflows/osv-scanner.yml)
[![CodeQL](https://github.com/srinandan/agent-harness/actions/workflows/codeql.yml/badge.svg)](https://github.com/srinandan/agent-harness/actions/workflows/codeql.yml)
[![Release](https://img.shields.io/github/v/tag/srinandan/agent-harness?label=version)](https://github.com/srinandan/agent-harness/tags)
[![License](https://img.shields.io/github/license/srinandan/agent-harness)](./LICENSE)
[![Go Version](https://img.shields.io/github/go-mod/go-version/srinandan/agent-harness?filename=go.mod)](./go.mod)
[![Python Version](https://img.shields.io/badge/python-3.13+-blue.svg)](./deploy/Dockerfile.hands)

Agent Harness is a small, headless Go REST and SSE agent server built for Cloud Run. It gives demos and prototypes a reusable foundation: a swappable Agent Client Protocol (ACP) Brain (`agy acp` by default), isolated Cloud Run Sandbox Hands, pluggable Agent Registry discovery, and GEAP Sessions and Memory Bank persistence.

> Disclaimer: This repository is an experimental reference implementation and personal prototyping foundation. It is not an official Google or Google Cloud product.

## Architecture

```text
  API Caller (curl / A2A client / downstream app)
               | REST+SSE (/v1/sessions) & A2A (/a2a, /.well-known/agent-card.json)
               v
  +-------------------------------------------------------------------------------+
  |          Cloud Run Service: Main Container (sandboxLauncher: true)            |
  |                                                                               |
  |   Go Control Plane Server (:8080)                                             |
  |     - REST/SSE API, Session Coordinator & OTel GenAI Telemetry                |
  |     - Guardrail Seam (zero-leak prompt & response screening)                  |
  |     - ACP Client (JSON-RPC stdio, --process-per-session, host shell denied)   |
  |     - Local Hands MCP Server (bridges tool calls -> sandbox CLI)              |
  |     - Loopback MCP Auth Proxy (per-request ADC / Auth Manager / OBO auth)     |
  |     - Pluggable Providers & State Adapters                                    |
  |         |                  |                 |                      |         |
  |   [ACP stdio]      [Guardrail Seam]  [MCP Proxy & Reg.]   [Session/Memory]    |
  |         v                  |                 |                      |         |
  |   +------------------+     |                 |                      |         |
  |   |      Brain       |     |                 |                      |         |
  |   |    (agy acp)     |     |                 |                      |         |
  |   |  +------------+  |     |                 |                      |         |
  |   |  |  Profile   |  |     |                 |                      |         |
  |   |  | default.md |  |     |                 |                      |         |
  |   |  +------------+  |     |                 |                      |         |
  |   +--------|---------+     |                 |                      |         |
  +------------|---------------|-----------------|----------------------|---------+
               | sandbox run   |                 |                      |
               | (subPath)     v                 v                      v
               v        +--------------+  +------------------+  +--------------------+
       +--------------+ | Model Armor  |  | Agent Registry   |  | GEAP Sessions &    |
       |    Hands     | | Template+DLP |  | Bindings/Skills  |  | Memory Bank (REST) |
       |  Cloud Run   | | + Floor Set. |  | & Auth Manager / |  | + Local In-Memory  |
       |   Sandbox    | | (+ Noop dev) |  | Data-Plane MCPs  |  +--------------------+
       |(zero secrets)| +--------------+  +------------------+
       +--------------+
```

## Capabilities

| Capability | How it works |
|---|---|
| Swappable Brain over ACP | Drives `agy acp` over JSON-RPC stdio behind a Go `Harness` interface with a declarative Markdown agent profile ([`agents/default.md`](agents/default.md)) that strips host coding tools and sets the domain system prompt, so another ACP harness (such as Pi) can plug in without touching the HTTP server or sandbox layer. |
| Brain and Hands isolation | Keeps planning, sessions, and model calls in the main container with host shell execution blocked. Skill scripts and Python code run inside ephemeral distroless Python 3 Cloud Run Sandboxes (no `/bin/sh`) holding zero model or cloud-admin credentials. |
| Static and dynamic tools and skills | Combines local `SKILL.md` bundles and static MCP configs with lazy skill discovery via the hosted Agent Registry MCP server (`stage_skill`) and out-of-band authorized MCP servers resolved through Agent Registry `FetchAvailableBindings`. |
| Dual-identity MCP auth & OBO proxy | Routes remote MCP servers through an in-process loopback MCP Auth Proxy (`internal/mcpproxy`) backed by a pluggable `OBOTokenProvider` seam (Agent Identity Auth Manager, RFC 8693 STS, or local fake): platform MCPs use Agent Identity (ADC), vaulted API-key/2LO MCPs use Auth Manager, and user-data MCPs resolve per-user OBO credentials with 3LO `auth_required` / A2A `TASK_STATE_AUTH_REQUIRED` consent handoff. |
| Managed state with local fallback | Persists turns, durable control-plane state (`pending_plan`, `pending_consent`, and recent A2A task records), and long-term memories in GEAP Sessions and Memory Bank on Cloud Run (with owner-scoped `GET /v1/sessions`, workspace file upload/download `PUT`/`GET /v1/sessions/{id}/files/{path...}`, non-blocking async memory generation, and `DELETE /v1/sessions/{id}` cleanup), and switches to an in-memory store for offline development and unit tests. |
| Dual-layer Model Armor guardrails & turn budgets | Pairs project-wide Model Armor Floor Settings (`AI_PLATFORM` and `GOOGLE_MCP_SERVER`) with a regional Model Armor template backed by Cloud DLP secret inspection, enforcing zero-leak prompt, tool-output (Hands, `stage_skill`, remote MCP), plan-text, and response screening alongside per-turn budgets (`TURN_TIMEOUT`, `MAX_TOOL_CALLS_PER_TURN`, `MAX_TOKENS_PER_TURN`). |
| A2A v1.0 protocol & Agent Card | Publishes an Agent Registry-compliant A2A v1.0 Agent Card at `GET /.well-known/agent-card.json` (plus `GET /extendedAgentCard`) and an A2A v1.0 JSON-RPC 2.0 endpoint at `POST /a2a` (`SendMessage`, `SendStreamingMessage`, `GetTask`, `CancelTask`, `GetExtendedAgentCard`) sharing the exact same guardrails, telemetry, and state seams. |
| Native Cloud Run IAP & 3LO consent | Supports native Cloud Run IAP (`make setup-iap`, `IAP_ENABLED=true`) for per-user browser sign-in and programmatic smoke-test Service Account verification, plus `POST /v1/auth/finalize` and `GET /v1/auth/callback` for 3LO OAuth consent completion. |
| API-first proving sample | Ships a 10-day weather forecast scenario with no web UI, exercising every layer over `curl` and SSE. |

## Security posture

Agent Harness enforces defense-in-depth across the Brain, Hands, and model I/O boundaries:

- [`agents/default.md`](agents/default.md) sets `tools: []`, removing built-in shell and file-editing tools (`run_command`, `read_file`, `write_file`, `edit_file`) from the model's function-calling schema so prompt injection cannot invoke them. Each active session runs in an isolated `agy` worker (`--process-per-session`) bounded by LRU `session/close` eviction.
- The Go ACP client denies host shell and filesystem execution requests as a second backstop, and both the Brain (`gcr.io/distroless/base-debian13:nonroot`) and Hands (`gcr.io/distroless/python3-debian13:nonroot`) containers run on digest-pinned Debian 13 distroless images with no shell binary.
- Untrusted scripts and commands run inside ephemeral Cloud Run Sandboxes mounted only to an isolated per-session `subPath` workspace (rejecting `..` traversal), with zero model API keys, user OBO tokens, or GCP credentials in the sandbox environment.
- `agy acp` never holds raw OAuth, API-key, or user OBO credentials. All remote MCP traffic routes through the loopback MCP Auth Proxy, which injects fresh per-request credentials (strictly scoped to out-of-band Agent Registry `Bindings` or static config), strips credentials from logs and OTel spans, and enforces `owner_subject` matching on sessions and A2A tasks when JWT verification (`CALLER_VERIFY_JWT_AUDIENCE` / `A2A_VERIFY_JWT_AUDIENCE`) is enabled.
- Project-wide Model Armor Floor Settings (`AI_PLATFORM`, `GOOGLE_MCP_SERVER`) pair with a regional Model Armor template backed by Cloud DLP inspect templates to screen prompts, untrusted Hands tool outputs (`sandbox_exec` and `sandbox_read_file` for indirect prompt injection), and responses (buffering `text_delta` for zero-leak output blocking and failing closed by default; opt out with `MODEL_ARMOR_ENABLED=false`).
- Cloud Run deploys with `--functional-type=agent` and `--identity-type=agent-identity` (no static service-account keys), granted only scoped IAM roles (`aiplatform.user`, `agentregistry.viewer`, `mcp.toolUser`, `modelarmor.user`, `logging.logWriter`, `telemetry.writer`, `serviceusage.serviceUsageConsumer`).
- [`deploy/cloudbuild.yaml`](deploy/cloudbuild.yaml) sets `options.requestedVerifyOption: VERIFIED` so Cloud Build attaches signed SLSA build provenance to both Brain and Hands images, and `make build` exports SPDX SBOMs via Artifact Analysis (`EXPORT_SBOM=true`).

*Trade-offs*: `--process-per-session` adds a small one-time worker startup delay on the first turn of a cold session (warm follow-up turns reuse the worker and benefit from smaller prompts and cleaner tool selection), and strict zero-leak response screening buffers answer `text_delta` chunks until Model Armor approves the response while `thought` and `tool_call` events stream live.

## Documentation and repository map

Start with the specifications under [`docs/spec/`](docs/spec/):

- [`00-overview.md`](docs/spec/00-overview.md) covers purpose, v1 scope, and explicit non-goals.
- [`01-functional.md`](docs/spec/01-functional.md) defines the API flows and the 10-day weather proving scenario.
- [`02-architecture.md`](docs/spec/02-architecture.md) outlines the stack, Go seams, and Cloud Run Sandbox topology.
- [`03-contracts.md`](docs/spec/03-contracts.md) specifies the HTTP/SSE schemas, Go interfaces, and Hands MCP tools.

Design decisions live in [`docs/adr/`](docs/adr/). To adapt a fork into your own custom domain agent, follow [`docs/forking.md`](docs/forking.md). Coding-agent workflows and engineering rules live in [`AGENTS.md`](AGENTS.md) and [`.agent/skills/`](.agent/skills/).

## Quickstart

### Local development

Run the full HTTP and SSE stack locally on `127.0.0.1:8080` using in-memory state and the local Hands runner (`make local-run` uses `agy`; use `make local-run-stub` for zero-dependency offline runs without `agy` or GCP):

```bash
make check          # Run gofmt, go vet, and race-enabled unit tests
make local-build    # Build ./bin/server
make local-run-stub # Start server offline with StubHarness (zero GCP / zero agy)
make local-run      # Start server locally with agy (in-memory state + local hands)
make smoke-test     # Run two-session 10-day weather SSE smoke test
```

### Cloud Run deployment

Use the Makefile targets to provision foundational infrastructure, build images, register the dynamic sample skill, and deploy to Cloud Run:

```bash
# 1. Provision APIs, Artifact Registry, GEAP Agent Runtime (AGENT_IDENTITY), Model Armor guardrails, and Agent Identity IAM
make setup-infra

# 2. Build and push Brain & Hands container images via Cloud Build
make build

# 3. Register the dynamic open-meteo-forecast skill in Agent Registry
make register-skills

# 4. Deploy Cloud Run service (--functional-type=agent, --identity-type=agent-identity, 0..1 scale, Cloud Run Sandbox)
make deploy

# 5. (Optional) Provision native Cloud Run IAP + Google Maps MCP via Agent Identity Auth Manager
make setup-iap
make setup-maps-mcp
make deploy IAP_ENABLED=true OBO_PROVIDER=auth_manager

# 6. Run end-to-end smoke test against the deployed Cloud Run service (impersonating the IAP smoke-test SA)
PROJ="$(gcloud config get-value project)"
BASE_URL="$(gcloud run services describe agent-harness --region=us-central1 --format='value(status.url)')" \
SMOKE_IMPERSONATE_SA="agent-harness-smoke@${PROJ}.iam.gserviceaccount.com" \
make smoke-test

# Teardown Cloud Run service
make clean
```

## Contributing and security

See [`CONTRIBUTING.md`](CONTRIBUTING.md) for contribution steps and [`SECURITY.md`](SECURITY.md) for vulnerability reporting. This repository is licensed under the Apache License, Version 2.0 ([`LICENSE`](LICENSE)).
