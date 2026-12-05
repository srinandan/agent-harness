---
name: unit-testing
description: >-
  Testing conventions for this repo — table-driven Go tests, fakes for
  external seams (ACP subprocess, Cloud Run Sandbox, Agent Registry, GEAP
  Sessions & Memory Bank), and golden/error/security-boundary coverage. Use
  when writing or reviewing any new function, handler, or adapter.
metadata:
  audience: coding-agent
  version: "0.1.0"
---

# Unit testing

Applies to all Go packages in this repository (`internal/`, `cmd/`). Every new
exported function, HTTP handler, or adapter with logic beyond trivial wiring
needs unit tests before the PR is considered done — not added later.

## Go conventions

- **Table-driven tests**, co-located as `*_test.go` next to the code under
  test.
- **Test behavior, not implementation** — assert on outputs, SSE events,
  sandbox commands, and side effects rather than internal call order, unless
  the sequence itself is a security or protocol invariant (e.g., "deny host
  shell permission before returning" or "initialize ACP before session/new").
- **Fakes at the seam** — external boundaries (ACP subprocess stdio, Cloud
  Run Sandbox CLI, Agent Registry REST API, GEAP Sessions & Memory Bank REST
  API) sit behind small Go interfaces with minimal in-memory or `httptest`
  fakes. Never hit live GCP services or spawn external network calls in unit
  tests.
- **Minimum per function:** one golden-path case and one error-path case. Add
  edge cases where the boundary matters (context cancellation, malformed
  JSON-RPC frames, path traversal in sandbox workspace paths, empty registry
  responses, SSE client disconnect).
- **Security boundaries require explicit negative tests:**
  - Brain permission handler MUST reject host shell/filesystem execution
    attempts from the ACP harness.
  - Hands executor MUST reject `..` path traversal outside the session's
    `subPath` directory and MUST strip Brain/GCP credentials from sandbox
    process environments.
- Always run with the race detector (`go test -race ./...`) because ACP
  stdio streaming and SSE handlers are concurrent.

## What NOT to do

- Don't write a test just to move a coverage number — see
  `code-coverage/SKILL.md`.
- Don't let fakes drift silently from real API contracts — keep fakes minimal
  and update them whenever `docs/spec/03-contracts.md` changes.
- Don't test Go language mechanics (e.g., struct field assignment) — test your
  logic and invariants.
