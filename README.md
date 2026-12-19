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
  API Caller (curl / A2A client / optional Google Chat adapter / downstream app)
               | REST+SSE (/v1/sessions) & A2A (/a2a, /.well-known/agent-card.json)
               v
  +-------------------------------------------------------------------------------+
  |          Cloud Run Service: Main Container (sandboxLauncher: true)            |
  |                                                                               |
  |   Go Control Plane Server (:8080)                                             |
  |     - REST/SSE API, Session Coordinator & OTel GenAI Telemetry                |
  |     - Guardrail Seam (zero-leak prompt, tool, workspace & response screening) |
  |     - ACP Client (JSON-RPC stdio, host shell denied)                          |
  |     - Local Hands MCP Server (sandbox CLI, skill staging & output schema)     |
  |     - Loopback MCP Auth Proxy (ADC / Auth Manager / OBO + ADR-0022 schemas)   |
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
               | sandbox do    |                 |                      |
               | (subPath)     v                 v                      v
               v        +--------------+  +------------------+  +--------------------+
       +--------------+ | Model Armor  |  | Agent Registry   |  | GEAP Sessions &    |
       |    Hands     | | Template+DLP |  | Bindings/Skills/ |  | Memory Bank (TTL)  |
       |  Cloud Run   | | + Floor Set. |  | Tool Specs &     |  | + Firestore Text   |
       |   Sandbox    | | (+ Noop dev) |  | Auth Manager /   |  |   Workspace Files  |
       |(zero secrets)| +--------------+  | Data-Plane MCPs  |  | (+ Local Fallback) |
       +--------------+                   +------------------+  +--------------------+
```

## Capabilities

| Capability | How it works |
|---|---|
| Swappable Brain over ACP | Drives `agy acp` over JSON-RPC stdio behind a Go `Harness` interface with a declarative Markdown agent profile ([`agents/default.md`](agents/default.md)), so another ACP harness (such as Pi) can plug in without touching the HTTP server or sandbox layer. |
| Brain and Hands isolation | Keeps planning, sessions, and model calls in the main container with host shell execution blocked. Skill scripts and Python code run inside ephemeral distroless Python 3 Cloud Run Sandboxes holding zero model or cloud-admin credentials. |
| Static and dynamic tools and skills | Combines local `SKILL.md` bundles and static MCP configs with dynamic skill and authorized MCP server discovery through Agent Registry ([`docs/discovery-flow.md`](docs/discovery-flow.md)). |
| Dual-identity MCP auth & OBO proxy | Routes remote MCP servers through an in-process loopback Auth Proxy that injects fresh per-request credentials (Agent Identity for platform MCPs, Auth Manager for vaulted API keys, and per-user OBO tokens with 3LO consent handoff for user-data MCPs) and enforces 3-tier Agent Registry-authoritative MCP tool schemas against rug-pull drift and shadow tools when Agent Registry is enabled ([`ADR-0022`](docs/adr/0022-registry-authoritative-mcp-tool-schemas.md)). |
| Managed state with local fallback | Persists sessions, turns, durable workflow state, and long-term memories in GEAP Sessions and Memory Bank on Cloud Run with configurable retention TTLs (`SESSION_TTL`, `MEMORY_BANK_TTL`, and per-profile overrides; default 60 days, [`ADR-0025`](docs/adr/0025-configurable-geap-session-and-memory-bank-ttl.md)), plus Model Armor-screened UTF-8 text workspace files in Cloud Firestore ([`ADR-0026`](docs/adr/0026-firestore-text-only-workspace-persistence.md)), with automatic in-memory/ephemeral fallbacks and TTL parity for offline development and tests. |
| Dual-layer Model Armor guardrails & turn budgets | Pairs project-wide Model Armor Floor Settings with a regional Model Armor and Cloud DLP template to screen prompts, tool outputs, plans, and responses, alongside configurable per-turn time, tool-call, and token budgets. |
| A2A v1.0 protocol & Agent Card | Publishes an A2A v1.0 Agent Card at `/.well-known/agent-card.json` and a JSON-RPC 2.0 endpoint at `/a2a` sharing the same guardrails, telemetry, and state layer as the REST API. |
| Configurable structured outputs | Optionally enforces a Draft 2020-12 JSON Schema in mixed (`optional`) or deterministic (`required`) mode via a loopback Hands tool, emitting Model Armor-screened A2A `DataPart` artifacts and REST SSE events while falling back to free-flowing text when unset ([`ADR-0020`](docs/adr/0020-configurable-structured-output-schemas.md), [`docs/forking.md`](docs/forking.md)). |
| Native Cloud Run IAP & 3LO consent | Supports native Cloud Run IAP for browser sign-in and Service Account callers, plus built-in 3LO OAuth consent completion. |
| Optional Google Chat adapter | Deployment-toggled (`GCHAT_ENABLED=true`) companion Cloud Run service (`cmd/gchat-adapter`) speaking pure A2A v1.0 to Brain with Workspace Add-on auth, Agent Card auto-discovery, `/new` and threaded sessions, `chat_api` and `card_refresh` delivery modes, and a live simulator ([`ADR-0021`](docs/adr/0021-optional-google-chat-adapter.md)). |
| API-first proving sample | Ships a 10-day weather forecast scenario with no web UI, exercising every layer over `curl` and SSE. |

## Security posture

Agent Harness enforces defense-in-depth across the Brain, Hands, and model I/O boundaries:

- [`agents/default.md`](agents/default.md) removes built-in host shell and file tools from the model's function-calling schema so prompt injection cannot invoke them, and each active session runs in an isolated `agy` worker.
- The Go ACP client denies host shell and filesystem execution requests as a second backstop, and both Brain and Hands run on digest-pinned Debian 13 distroless images with no shell binary.
- Untrusted scripts and commands run inside ephemeral Cloud Run Sandboxes confined to an isolated per-session workspace with zero model API keys, user OBO tokens, or GCP credentials.
- `agy acp` never holds raw OAuth, API-key, or user OBO credentials. All remote MCP traffic routes through the loopback Auth Proxy, which injects fresh per-request credentials, strips secrets from logs and traces, enforces session and task ownership for authenticated callers, and enforces 3-tier Agent Registry-authoritative MCP tool schemas against rug-pull drift and shadow tools when Agent Registry is enabled ([`ADR-0022`](docs/adr/0022-registry-authoritative-mcp-tool-schemas.md)).
- Project-wide Model Armor Floor Settings and a regional Model Armor + Cloud DLP template screen prompts, untrusted tool outputs, Firestore-persisted text workspace files (`owner_subject`-enforced, [`ADR-0026`](docs/adr/0026-firestore-text-only-workspace-persistence.md)), and responses, buffering final answers for zero-leak output blocking and failing closed by default.
- Cloud Build attaches signed SLSA build provenance to Brain and Hands images, and SPDX SBOMs are exported.

*Trade-offs*: Cold sessions incur a small one-time worker startup delay (warm follow-up turns reuse the worker), and strict zero-leak response screening buffers final answer text until Model Armor approves it while thoughts and tool calls stream live.

## Documentation and repository map

Start with the specifications under [`docs/spec/`](docs/spec/):

- [`00-overview.md`](docs/spec/00-overview.md) covers purpose, v1 scope, and explicit non-goals.
- [`01-functional.md`](docs/spec/01-functional.md) defines the API flows and the 10-day weather proving scenario.
- [`02-architecture.md`](docs/spec/02-architecture.md) outlines the stack, Go seams, and Cloud Run Sandbox topology.
- [`03-contracts.md`](docs/spec/03-contracts.md) specifies the HTTP/SSE schemas, Go interfaces, and Hands MCP tools.

Design decisions live in [`docs/adr/`](docs/adr/). For the end-to-end prompt walkthrough covering skill discovery, MCP binding attachment, multi-skill prompts, and eager versus lazy tool schemas, read [`docs/discovery-flow.md`](docs/discovery-flow.md). To adapt a fork into your own custom domain agent, follow [`docs/forking.md`](docs/forking.md). Coding-agent workflows and engineering rules live in [`AGENTS.md`](AGENTS.md) and [`.agent/skills/`](.agent/skills/).

## Quickstart

### Local development

Run the full HTTP and SSE stack locally on `127.0.0.1:8080` using in-memory state and the local Hands runner (`make local-run` uses `agy`; use `make local-run-stub` for zero-dependency offline runs without `agy` or GCP):

```bash
make check            # Run gofmt, go vet, and race-enabled unit tests
make local-build      # Build ./bin/server and ./bin/gchat-adapter
make local-run-stub   # Start server offline with StubHarness (zero GCP / zero agy)
make local-run        # Start server locally with agy (in-memory state + local hands)
make local-run-gchat  # (Optional) Start Google Chat adapter on :8081 targeting localhost:8080
make smoke-test       # Run two-session weather SSE smoke test
make gchat-smoke-test # (Optional) Simulate Google Workspace Add-on Chat interactions
```

### Cloud Run deployment

Use the Makefile targets to provision foundational infrastructure, build images, register the dynamic sample skill, and deploy to Cloud Run:

```bash
# 1. Provision APIs, Artifact Registry, GEAP Agent Runtime, Model Armor guardrails, and IAM
make setup-infra

# 2. Build and push Brain & Hands container images via Cloud Build
make build

# 3. Register the dynamic offline weather-forecast-summary skill in Agent Registry
make register-skills

# 4. Provision Google Maps MCP (provides lookup_weather) via Agent Identity Auth Manager
#    and native Cloud Run IAP (optional: omit setup-iap / IAP_ENABLED if not using IAP)
make setup-iap
make setup-maps-mcp

# 5. Deploy Cloud Run service with Cloud Run Sandbox (egress disabled by default)
make deploy IAP_ENABLED=true OBO_PROVIDER=auth_manager

# 6. Run end-to-end smoke test against the deployed Cloud Run service (impersonating the IAP smoke-test SA)
PROJ="$(gcloud config get-value project)"
BASE_URL="$(gcloud run services describe agent-harness --region=us-central1 --format='value(status.url)')" \
SMOKE_IMPERSONATE_SA="agent-harness-smoke@${PROJ}.iam.gserviceaccount.com" \
make smoke-test

# 7. (Optional) Build, deploy, and configure the Google Chat companion adapter (ADR-0021)
#    You can also pass GCHAT_ENABLED=true directly to `make build` and `make deploy`.
make gchat-build
make gchat-deploy GCHAT_SIMULATOR_SA="agent-harness-smoke@${PROJ}.iam.gserviceaccount.com"
make gchat-configure GCHAT_APP_NAME="Agent Harness" GCHAT_TEST_USERS="you@example.com"
GCHAT_URL="$(gcloud run services describe agent-harness-gchat --region=us-central1 --format='value(status.url)')" \
GCHAT_SIMULATOR_SA="agent-harness-smoke@${PROJ}.iam.gserviceaccount.com" \
make gchat-smoke-test

# Teardown Cloud Run service
make clean
```

## Contributing and security

See [`CONTRIBUTING.md`](CONTRIBUTING.md) for contribution steps and [`SECURITY.md`](SECURITY.md) for vulnerability reporting. This repository is licensed under the Apache License, Version 2.0 ([`LICENSE`](LICENSE)).
