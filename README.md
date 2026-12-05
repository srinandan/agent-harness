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

## Quick Verification

```bash
make help    # List available local dev, test, lint, and deploy targets
make check   # Run go vet, gofmt check, and race-enabled unit tests
```

---

## Contributing and Security

- See [`CONTRIBUTING.md`](CONTRIBUTING.md) for contribution guidelines.
- See [`SECURITY.md`](SECURITY.md) for vulnerability reporting.
- Licensed under the Apache License, Version 2.0. See [`LICENSE`](LICENSE).
