# Overview

## What this is

Antigravity Harness is a headless Go HTTP and SSE agent server built for Cloud Run. It gives demos and prototypes (such as downstream apps like `portfolio-copilot`) a reusable, self-hosted foundation alongside managed agent APIs.

The design splits reasoning from execution into a Brain and Hands model:

- The Brain is an Agent Client Protocol (ACP) harness (`agy acp` by default, behind a swappable Go interface) running in the main Cloud Run container (`sandboxLauncher: true`). It handles model inference, planning, session state, and long-term memory.
- Hands are ephemeral Cloud Run Sandboxes that run skill scripts, shell commands, and code inside isolated per-session `subPath` workspaces holding zero model or cloud-admin secrets.

## Why this architecture

1. Swappable agent harness. Speaking ACP over stdio from Go lets the same HTTP/SSE server, sandbox runner, provider layer, and state layer drive `agy acp` today and adopt another ACP harness (such as Pi) later with a thin adapter. See [ADR-0001](../adr/0001-go-server-with-acp-cli-harness.md).
2. Real security boundary. Keeping model credentials and memory in the Brain while jailing script and code execution inside Cloud Run Sandbox stops untrusted tool output or scripts from reading host secrets. See [ADR-0002](../adr/0002-brain-and-hands-cloud-run-sandbox.md).
3. Decoupled cloud building blocks. Core packages depend only on Go interfaces. Agent Registry handles dynamic skill and tool discovery and GEAP Sessions and Memory Bank handle managed state, while local static configs and in-memory stores work offline and in unit tests. See [ADR-0003](../adr/0003-pluggable-tool-and-skill-providers.md) and [ADR-0004](../adr/0004-geap-sessions-and-memory-bank-with-local-fallback.md).

## Scope for v1

A v1 build is complete when the following pieces work together:

- The Go HTTP/SSE server compiles, passes `make check` (`go vet`, `gofmt`, `go test -race ./...`), and runs locally in offline in-memory mode.
- The ACP client drives `agy acp` over stdio and denies host shell execution on the Brain.
- The Hands executor runs tools and scripts inside Cloud Run Sandbox (`sandboxLauncher: true` with a sandbox template and per-session `subPath` isolation) on Cloud Run, falling back to a local runner for development and tests.
- Pluggable tool and skill providers load predetermined local skills and MCP configs while supporting lazy discovery from Agent Registry.
- Pluggable session and memory stores persist turns and recall facts through GEAP Sessions and Memory Bank on Cloud Run, with an in-memory fallback locally.
- The Makefile deploys the service to Cloud Run and verifies the 10-day weather proving scenario end to end over `curl`.

## Explicit non-goals for v1

- Any web frontend or visual UI; all validation runs through the HTTP/SSE API.
- Per-user authentication, per-user isolation, or multi-tenant quotas; shared callers can message the harness directly.
- A second ACP harness adapter (such as `pi-acp`) in v1; only the Go `Harness` seam is required.
- A Firestore state adapter in v1; only the `SessionStore` and `MemoryStore` seams are required.
- Domain business logic beyond the 10-day weather proving scenario.
