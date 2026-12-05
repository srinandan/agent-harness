# Agent Harness (Cloud Run)

[![CI](https://github.com/srinandan/agent-harness/actions/workflows/ci.yml/badge.svg)](https://github.com/srinandan/agent-harness/actions/workflows/ci.yml)
[![OSV-Scanner](https://github.com/srinandan/agent-harness/actions/workflows/osv-scanner.yml/badge.svg)](https://github.com/srinandan/agent-harness/actions/workflows/osv-scanner.yml)
[![CodeQL](https://github.com/srinandan/agent-harness/actions/workflows/codeql.yml/badge.svg)](https://github.com/srinandan/agent-harness/actions/workflows/codeql.yml)
[![Release](https://img.shields.io/github/v/tag/srinandan/agent-harness?label=version)](https://github.com/srinandan/agent-harness/tags)
[![License](https://img.shields.io/github/license/srinandan/agent-harness)](./LICENSE)
[![Go Version](https://img.shields.io/github/go-mod/go-version/srinandan/agent-harness?filename=go.mod)](./go.mod)
[![Python Version](https://img.shields.io/badge/python-3.12+-blue.svg)](./deploy/Dockerfile.hands)

Agent Harness is a small, headless Go REST and SSE agent server built for Cloud Run. It gives demos and prototypes a reusable foundation: a swappable Agent Client Protocol (ACP) Brain (`agy acp` by default), isolated Cloud Run Sandbox Hands, pluggable Agent Registry discovery, and GEAP Sessions and Memory Bank persistence.

> Disclaimer: This repository is an experimental reference implementation and personal prototyping foundation. It is not an official Google or Google Cloud product.

## Architecture

```text
  API Caller (curl / downstream app)
               | HTTP POST + SSE Stream (/v1/sessions, /v1/sessions/{id}/messages)
               v
  +-------------------------------------------------------------------------------+
  |          Cloud Run Service: Main Container (sandboxLauncher: true)            |
  |                                                                               |
  |   Go Control Plane Server (:8080)                                             |
  |     - REST/SSE API, Session Coordinator & OTel GenAI Telemetry                |
  |     - Guardrail Seam (zero-leak prompt & response screening)                  |
  |     - ACP Client (JSON-RPC stdio, --process-per-session, host shell denied)   |
  |     - Local Hands MCP Server (bridges tool calls -> sandbox CLI)              |
  |     - Pluggable Providers & State Adapters                                    |
  |         |                  |                 |                      |         |
  |   [ACP stdio]      [Guardrail Seam]  [Tool/Skill Seams]   [Session/Memory]    |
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
               v        +--------------+  +---------------+  +--------------------+
       +--------------+ | Model Armor  |  |Agent Registry |  | GEAP Sessions &    |
       |    Hands     | | Template+DLP |  | Dynamic Tools |  | Memory Bank (REST) |
       |  Cloud Run   | | + Floor Set. |  | & Skills      |  | + Local In-Memory  |
       |   Sandbox    | | (+ Noop dev) |  | + Static      |  +--------------------+
       |(zero secrets)| +--------------+  +---------------+
       +--------------+
```

## Capabilities

| Capability | How it works |
|---|---|
| Swappable Brain over ACP | Drives `agy acp` over JSON-RPC stdio behind a Go `Harness` interface with a declarative Markdown agent profile ([`agents/default.md`](agents/default.md)) that strips host coding tools and sets the domain system prompt, so another ACP harness (such as Pi) can plug in without touching the HTTP server or sandbox layer. |
| Brain and Hands isolation | Keeps planning, sessions, and model calls in the main container with host shell execution blocked. Scripts, shell commands, and code run inside ephemeral Cloud Run Sandboxes holding zero model or cloud-admin credentials. |
| Static and dynamic tools and skills | Combines local `SKILL.md` bundles and static MCP configs with lazy discovery through the hosted Agent Registry MCP server and a control-plane `stage_skill` bridge. |
| Managed state with local fallback | Persists turns and long-term memories in GEAP Sessions and Memory Bank on Cloud Run, and switches to an in-memory store for offline development and unit tests. |
| Dual-layer Model Armor guardrails | Pairs project-wide Model Armor Floor Settings (`AI_PLATFORM` and `GOOGLE_MCP_SERVER`) with a regional Model Armor template backed by Cloud DLP secret inspection, enforcing zero-leak prompt and response screening behind a pluggable `Guardrail` seam (`MODEL_ARMOR_ENABLED=false` disables it cleanly). |
| API-first proving sample | Ships a 10-day weather forecast scenario with no web UI, exercising every layer over `curl` and SSE. |

## Documentation and repository map

Start with the specifications under [`docs/spec/`](docs/spec/):

- [`00-overview.md`](docs/spec/00-overview.md) covers purpose, v1 scope, and explicit non-goals.
- [`01-functional.md`](docs/spec/01-functional.md) defines the API flows and the 10-day weather proving scenario.
- [`02-architecture.md`](docs/spec/02-architecture.md) outlines the stack, Go seams, and Cloud Run Sandbox topology.
- [`03-contracts.md`](docs/spec/03-contracts.md) specifies the HTTP/SSE schemas, Go interfaces, and Hands MCP tools.

Design decisions live in [`docs/adr/`](docs/adr/). To adapt a fork into your own custom domain agent, follow [`docs/forking.md`](docs/forking.md). Coding-agent workflows and engineering rules live in [`AGENTS.md`](AGENTS.md) and [`.agent/skills/`](.agent/skills/).

## Quickstart

### Local development

Run the full HTTP and SSE stack offline using in-memory state and the local Hands runner:

```bash
make check         # Run gofmt, go vet, and race-enabled unit tests
make local-build   # Build ./bin/server
make local-run     # Start server locally (in-memory state + local hands)
make smoke-test    # Run two-session 10-day weather SSE smoke test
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

# 5. Run end-to-end smoke test against the deployed Cloud Run service
BASE_URL="$(gcloud run services describe agent-harness --region=us-central1 --format='value(status.url)')" make smoke-test

# Teardown Cloud Run service
make clean
```

## Contributing and security

See [`CONTRIBUTING.md`](CONTRIBUTING.md) for contribution steps and [`SECURITY.md`](SECURITY.md) for vulnerability reporting. This repository is licensed under the Apache License, Version 2.0 ([`LICENSE`](LICENSE)).
