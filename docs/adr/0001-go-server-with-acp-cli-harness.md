# ADR-0001: Go HTTP/SSE control plane driving `agy` over ACP

## Status
Accepted.

## Context
We want a reusable Cloud Run agent harness lego block powered by Antigravity
(`agy`) that can later be reused across demo and prototype applications. Two
primary integration options exist:

1. **Python server with `google-antigravity` SDK:** The public Antigravity SDK
   (`pip install google-antigravity`) is Python-only. It offers rich in-process
   hooks and native GEAP/ADC auth, but tightly couples the server to the Python
   SDK and Antigravity's SDK abstractions.
2. **Go server wrapping `agy` CLI over ACP (Agent Client Protocol):** Go runs a
   lightweight HTTP/SSE server and drives `agy acp` as a JSON-RPC stdio
   subprocess behind a `brain.Harness` Go interface.

A secondary requirement is **harness swappability**: being able to swap `agy`
for another agent harness (such as Pi via `pi-acp`, or other ACP-compatible
agents) without rewriting the HTTP API, session orchestration, registry loader,
or sandbox layer.

## Decision
Build the control plane in **Go** (`net/http`, SSE, `log/slog`) and speak
**ACP (Agent Client Protocol)** over stdio to `agy acp` behind a narrow
`brain.Harness` interface.

## Alternatives Considered
- **Python + `google-antigravity` SDK:** Stronger in-process hook ergonomics,
  but Python-only and locks the harness layer to a single SDK rather than an
  open protocol.
- **Go wrapping `agy -p --output-format stream-json`:** Works for one-shot
  prompts, but couples parsing and session flags to `agy`-specific CLI syntax
  instead of a cross-harness protocol like ACP.

## Consequences
- **Positive:** Swapping `agy acp` for `pi-acp` or another ACP harness requires
  only a thin adapter (command/flags, auth env vars, and skill staging path).
- **Positive:** Single compiled Go server binary with strong concurrency
  primitives for multiplexing SSE streams, ACP stdio JSON-RPC, and sandbox
  process execution.
- **Trade-off:** Subprocess lifecycle management (crash recovery, cancellation,
  stdio framing) and headless `agy` auth (`AGY_ADC_AUTH=true` / `GEMINI_API_KEY`)
  must be handled cleanly in Go.
- **Trade-off:** Because ACP v2 is moving away from editor-delegated
  `terminal/*` and `fs/*` callbacks (and adapters like `pi-acp` execute locally
  by default), sandbox enforcement cannot rely solely on ACP terminal callbacks
  (see [ADR-0002](0002-brain-and-hands-cloud-run-sandbox.md)).
