# Overview

## What this is

Antigravity Harness is a minimal, headless Go HTTP/SSE agent server built to
run on Cloud Run. It serves as a reusable foundational lego block for demos and
prototypes (such as downstream apps like `portfolio-copilot`), offering a
self-hosted counterpart to Managed Agents APIs.

The harness separates reasoning from execution using a **Brain and Hands**
model:

- **Brain:** An ACP (Agent Client Protocol) agent harness (`agy acp` by
  default, behind a swappable Go interface) hosted inside the main Cloud Run
  container (`sandboxLauncher: true`). The Brain handles model inference,
  planning, session context, and long-term memory.
- **Hands:** Ephemeral **Cloud Run Sandboxes** that execute skill scripts,
  shell commands, and code inside isolated containers mounted to per-session
  `subPath` workspace directories, holding zero model or cloud-admin secrets.

## Why this architecture

1. **Swappable agent harness:** Speaking ACP over stdio from Go lets the same
   HTTP/SSE server, sandbox runner, registry loader, and memory layer drive
   `agy acp` today and swap in another ACP-compatible harness (such as Pi)
   later with minimal adapter code. See
   [ADR-0001](../adr/0001-go-server-with-acp-cli-harness.md).
2. **Real security boundary:** Keeping model credentials and memory on the
   Brain while jailing all code and skill execution inside Cloud Run Sandbox
   prevents untrusted tool output or scripts from accessing host credentials.
   See [ADR-0002](../adr/0002-brain-and-hands-cloud-run-sandbox.md).
3. **Decoupled Cloud building blocks:** Core packages depend only on Go
   interfaces. Agent Registry is the flagship dynamic tool/skill provider and
   GEAP Sessions & Memory Bank is the flagship state backend, while local
   static configs and in-memory stores work cleanly offline and in tests. See
   [ADR-0003](../adr/0003-pluggable-tool-and-skill-providers.md) and
   [ADR-0004](../adr/0004-geap-sessions-and-memory-bank-with-local-fallback.md).

## What "done" looks like for v1

- Go HTTP/SSE API server compiles, passes `make check` (`go vet`, `gofmt`,
  `go test -race ./...`), and runs locally in offline/in-memory mode.
- ACP client drives `agy acp` over stdio with host shell execution denied on
  the Brain.
- Hands executor bridges tool/script execution into Cloud Run Sandbox
  (`sandboxLauncher: true` + sandbox template with per-session `subPath`
  isolation) on Cloud Run, with a local fallback runner for dev/tests.
- Pluggable tool and skill providers load predetermined local skills/MCP tools
  and dynamically discover skills/MCP servers from Agent Registry.
- Pluggable session and memory stores persist turns and recall facts via GEAP
  Sessions & Memory Bank (REST) on Cloud Run, with an in-memory fallback for
  local testing.
- Deployed to Cloud Run via `Makefile` and verified end-to-end via API (`curl`
  smoke tests) using the minimal **10-day weather** proving scenario.

## Non-goals (explicitly out of scope for v1)

- Any web frontend or visual UI (API-only verification).
- Per-user authentication, user-specific isolation, or multi-tenant quotas
  (one or more shared callers may message the harness).
- Implementing a second ACP harness adapter (such as `pi-acp`) in v1; only the
  clean Go interface is required.
- Implementing a Firestore state adapter in v1; only the clean Go interfaces
  are required.
- Complex domain business logic beyond the minimal 10-day weather proving
  scenario.
