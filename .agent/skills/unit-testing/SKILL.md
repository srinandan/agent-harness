---
name: unit-testing
description: >-
  Testing conventions for this repo: table-driven Go tests, fakes for external
  seams (ACP subprocess, Cloud Run Sandbox, Agent Registry, GEAP Sessions and
  Memory Bank), and golden, error, and security-boundary coverage. Use when
  writing or reviewing any new function, handler, or adapter.
metadata:
  audience: coding-agent
  version: "0.1.0"
---

# Unit testing

These conventions apply to every Go package under `internal/` and `cmd/`. Any new exported function, HTTP handler, or adapter with logic beyond trivial wiring needs unit tests in the same PR rather than in a follow-up.

## Go conventions

- Write table-driven tests co-located in `*_test.go` next to the code under test.
- Test observable behavior rather than private call order: assert on return values, SSE events, sandbox commands, and side effects. Only assert on sequence when order itself is a protocol or security invariant, such as denying host shell execution before returning or initializing ACP before `session/new`.
- Keep external boundaries behind small Go interfaces backed by in-memory or `httptest` fakes. Unit tests cover the ACP stdio subprocess, Cloud Run Sandbox CLI, Agent Registry API, and GEAP Sessions and Memory Bank REST API without hitting live GCP services or the network.
- Include at least one golden-path case and one error-path case per function. Add edge cases wherever boundaries matter: context cancellation, malformed JSON-RPC frames, workspace path traversal, empty registry responses, and SSE client disconnects.
- Cover security boundaries with explicit negative tests:
  - The Brain permission handler must deny host shell and filesystem execution requests coming from the ACP harness.
  - The Hands executor must reject `..` path traversal outside the session's `subPath` directory and strip Brain and GCP credentials from sandbox environments.
- Run tests with the race detector (`go test -race ./...`), since ACP stdio streaming and SSE handlers execute concurrently.

## What to avoid

- Do not add tests solely to nudge a coverage percentage. See [code-coverage/SKILL.md](../code-coverage/SKILL.md).
- Do not let test fakes drift from real wire formats. Keep fakes small and update them whenever `docs/spec/03-contracts.md` changes.
- Do not test Go language mechanics such as struct field assignment; focus on package logic and invariants.
