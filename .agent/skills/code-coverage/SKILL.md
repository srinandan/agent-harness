---
name: code-coverage
description: >-
  Coverage targets and exclusions for this Go repository, and why coverage is
  a signal rather than a target. Use when assessing whether a change has
  adequate test coverage or when coverage drops in CI.
metadata:
  audience: coding-agent
  version: "0.1.0"
---

# Code coverage

Coverage is a signal for finding untested code, not a target to write tests
against. Don't add a test whose only purpose is moving the number.

## Targets

- Go packages (`internal/...`): **80% line coverage**, measured with:
  ```bash
  go test -race ./... -coverprofile=coverage.out && go tool cover -func=coverage.out
  ```
- **Security and isolation surfaces** (Brain permission denial, Hands
  sandbox path confinement, credential stripping): aim close to **100%**
  branch coverage regardless of package-wide averages. These invariants are
  the core point of the Brain/Hands architecture.

## Exclusions

Don't count against the target, and don't chase coverage on:
- `cmd/server/main.go` wiring and dependency-injection setup with no
  branching logic
- Generated code
- Thin transport wrappers with no branching logic of their own

## Where enforced

Run locally before opening or updating any PR via `make check`, and verified
in GitHub Actions (`ci.yml`).

## When coverage drops

Treat a coverage regression as a prompt to ask "what code just got added
without a test," not as a number to patch. If the honest answer is "this line
genuinely doesn't need a test" (e.g., an unreachable defensive switch branch),
note it in the PR rather than padding with a low-value test.
