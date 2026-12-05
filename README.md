# Antigravity Harness (Cloud Run)

A minimal, headless Go REST + SSE agent harness running on Cloud Run. It serves
as a reusable foundational lego block for agent demos and prototypes, pairing a
swappable **ACP (Agent Client Protocol)** Brain (`agy acp` by default) with
isolated **Cloud Run Sandbox** Hands, pluggable **Agent Registry** skill/tool
discovery, and **GEAP Sessions & Memory Bank** persistence.

> **Disclaimer:** This repository is an experimental reference implementation
> and personal prototyping foundation. It is not an official Google or Google
> Cloud product.

---

## Architecture: Brain and Hands

```text
  API Caller (curl / downstream app)
               | HTTP POST + SSE Stream (/v1/sessions, /v1/sessions/{id}/messages)
               v
  +----------------------------------------------------------------------+
  |        Cloud Run Service: Main Container (sandboxLauncher: true)     |
  |                                                                      |
  |   Go Control Plane Server (:8080)                                    |
  |     - REST/SSE API & Session Coordinator                             |
  |     - ACP Client (JSON-RPC over stdio; host shell denied)            |
  |     - Local Hands MCP Server (bridges tool calls -> sandbox CLI)     |
  |     - Pluggable Providers & State Adapters                           |
  |         |                    |                      |                |
  |   [ACP stdio]       [Tool/Skill Seams]      [Session/Memory Seams]   |
  |         v                    |                      |                |
  |   +-----------+              |                      |                |
  |   |   Brain   |              |                      |                |
  |   | (agy acp) |              |                      |                |
  |   +-----------+              |                      |                |
  +------|-----------------------|----------------------|----------------+
         | sandbox run/do        |                      |
         | (isolated subPath)    v                      v
         v             +------------------+   +-------------------------+
  +----------------+   |  Agent Registry  |   | GEAP Sessions &         |
  |     Hands      |   |  (Dynamic Tools  |   | Memory Bank (REST)      |
  | Cloud Run      |   |   & Skills)      |   | + Local In-Memory Dev   |
  | Sandbox        |   | + Local Static   |   +-------------------------+
  | (zero secrets) |   +------------------+
  +----------------+
```

---

## Key Capabilities

- **Swappable Brain over ACP:** Drives `agy acp` over JSON-RPC stdio behind a
  clean Go `Harness` interface so alternative ACP harnesses (such as Pi) can be
  plugged in without rewriting the API server or sandbox layer.
- **Brain and Hands Isolation:** The Brain plans, tracks sessions, and invokes
  models in the main container with host shell execution disabled. Predictable
  execution (skill scripts, shell commands, code) is delegated to ephemeral
  Cloud Run Sandboxes with zero model or cloud-admin secrets.
- **Pluggable Static and Dynamic Tools/Skills:** Supports predetermined local
  `SKILL.md` bundles and MCP servers alongside dynamic discovery from Agent
  Registry behind decoupled Go interfaces.
- **Managed State with Local Fallback:** Persists conversation history and
  extracted long-term memories in GEAP Sessions & Memory Bank on Cloud Run,
  with a zero-dependency in-memory fallback for local development and tests.
- **Minimal Proving Sample:** Validated end-to-end via API (no frontend UI)
  with a simple 10-day weather forecast scenario exercising every layer.

---

## Documentation and Repository Map

- **Specifications:** [`docs/spec/`](docs/spec/)
  - [`00-overview.md`](docs/spec/00-overview.md): Purpose, scope, and non-goals
  - [`01-functional.md`](docs/spec/01-functional.md): Functional behavior and minimal 10-day weather proving flow
  - [`02-architecture.md`](docs/spec/02-architecture.md): Stack summary, seams, and Cloud Run Sandbox topology
  - [`03-contracts.md`](docs/spec/03-contracts.md): HTTP/SSE API, Go interfaces, and Hands MCP tool contracts
- **Architecture Decision Records:** [`docs/adr/`](docs/adr/)
- **Coding-Agent SDLC Guidelines:** [`AGENTS.md`](AGENTS.md) and [`.agent/skills/`](.agent/skills/)

---

## Quickstart

### Local Development (Offline / In-Memory)

```bash
make check         # Run gofmt, go vet, and race-enabled unit tests
make local-build   # Build ./bin/server
make local-run     # Start server locally (in-memory state + local hands)
make smoke-test    # Run two-session 10-day weather SSE smoke test
```

### Cloud Run Deployment (Foundational Infra -> Build -> Deploy)

```bash
# 1. Provision APIs, Artifact Registry, GEAP Agent Runtime (AGENT_IDENTITY), and Agent Identity IAM
make setup-infra

# 2. Build and push Brain & Hands container images via Cloud Build
make build

# 3. Register the dynamic open-meteo-forecast skill in Agent Registry
make register-skills

# 4. Deploy Cloud Run service (--functional-type=agent, --identity-type=agent-identity, 0..1 scale, Cloud Run Sandbox)
make deploy

# 5. Run end-to-end smoke test against the deployed Cloud Run service
BASE_URL="$(gcloud run services describe antigravity-harness --region=us-central1 --format='value(status.url)')" make smoke-test

# Teardown Cloud Run service
make clean
```

---

## Contributing and Security

- See [`CONTRIBUTING.md`](CONTRIBUTING.md) for contribution guidelines.
- See [`SECURITY.md`](SECURITY.md) for vulnerability reporting.
- Licensed under the Apache License, Version 2.0. See [`LICENSE`](LICENSE).
