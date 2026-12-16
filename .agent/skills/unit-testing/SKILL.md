---
name: unit-testing
description: >-
  Testing conventions for this repo: table-driven Go tests, 1:1 file and
  behavior-based naming, fakes for external seams (ACP subprocess, Cloud Run
  Sandbox, Agent Registry, GEAP Sessions and Memory Bank), and golden, error,
  and security-boundary coverage. Use when writing or reviewing any new
  function, handler, or adapter.
metadata:
  audience: coding-agent
  version: "0.2.0"
---

# Unit testing

These conventions apply to every Go package under `internal/` and `cmd/`. Any new exported function, HTTP handler, or adapter with logic beyond trivial wiring needs unit tests in the same PR rather than in a follow-up.

## File and test naming

- Mirror production files 1:1: put tests for `foo.go` in `foo_test.go`. Split a test file only when it grows past roughly 700 lines, using a topic suffix such as `foo_<topic>_test.go`.
- Put shared package-level fakes, stubs, and request builders in `test_helpers_test.go` (or a dedicated `foo_fake_test.go` for a large stateful fake).
- Append new tests and regression cases to the matching existing `*_test.go` file, even when running parallel fix branches. Reconcile merge conflicts at merge time rather than leaving permanent sidecar files behind.
- Never name test files, `Test*` functions, or `t.Run` subtests after process artifacts, audit-finding IDs, PR or issue numbers, or vague umbrella labels (`batch1`, `track2`, `secfix`, `hardening`, `guards`, `review_remediation`, `reliability`, `h05`, `m22`, `l08`, `issue28`, `pr123`). Name every test after the observable behavior and invariant it verifies.
- Mention an ADR, issue, or audit ID in a short comment only when it explains *why* a non-obvious invariant exists.

## Go conventions

- Write table-driven tests co-located in `*_test.go` next to the code under test.
- Test observable behavior rather than private call order: assert on return values, SSE events, sandbox commands, and side effects. Only assert on sequence when order itself is a protocol or security invariant, such as denying host shell execution before returning or initializing ACP before `session/new`.
- Keep external boundaries behind small Go interfaces backed by in-memory or `httptest` fakes. Unit tests cover the ACP stdio subprocess, Cloud Run Sandbox CLI, Agent Registry API, and GEAP Sessions and Memory Bank REST API without hitting live GCP services or the network.
- Reuse existing fakes (`test_helpers_test.go`, `gcpauth.StaticTokenProvider`, `auth.NewStaticFakeProvider()`) before introducing another stub.
- Include at least one golden-path case and one error-path case per function. Add edge cases wherever boundaries matter: context cancellation, malformed JSON-RPC frames, workspace path traversal, empty registry responses, and SSE client disconnects.
- Cover security boundaries with explicit negative tests:
  - The Brain permission handler must deny host shell and filesystem execution requests coming from the ACP harness.
  - The Hands executor must reject `..` path traversal outside the session's `subPath` directory and strip Brain and GCP credentials from sandbox environments.
- Confirm every negative test fails for the intended reason (assert `errors.Is`, status code, JSON-RPC error code, or `dec.Reason`, not only `err != nil` or `allowed == false`).
- Assert non-empty counts before looping over recorded spans, log entries, metrics, or streamed events so a loop cannot pass silently when zero items are emitted.
- Never call `t.Fatalf` from a non-test goroutine or while holding a mutex lock. Check pointers for `nil` before calling methods on them in failure messages.
- Synchronize concurrent tests with channels, barriers, or `WaitGroup`s rather than `time.Sleep`, and clean up temporary state (including read-only directories) via `t.Cleanup`.
- Run tests with the race detector (`go test -race ./...`), since ACP stdio streaming and SSE handlers execute concurrently.
- Include the Apache-2.0 `Copyright 2026 Google LLC` header on every new test file.

## What to avoid

- Do not add tests solely to nudge a coverage percentage. See [code-coverage/SKILL.md](../code-coverage/SKILL.md).
- Do not let test fakes drift from real wire formats. Keep fakes small and update them whenever `docs/spec/03-contracts.md` changes.
- Do not test Go language mechanics such as struct field assignment, constant-to-constant equality, or `encoding/json` round-trips on structs without custom marshalers.
