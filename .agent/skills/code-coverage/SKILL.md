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

Treat coverage as a signal for finding untested branches, not a number to game. Skip tests whose only purpose is moving a percentage.

## Targets

Aim for 80% line coverage across Go packages under `internal/...`, measured with:

```bash
go test -race ./... -coverprofile=coverage.out && go tool cover -func=coverage.out
```

For security and isolation boundaries (Brain permission denial, Hands workspace path confinement, and credential stripping), aim close to 100% branch coverage regardless of the package average. Those invariants are the reason the Brain and Hands split exists.

## Exclusions

Do not count these files against the target or write filler tests for them:

- `cmd/server/main.go` wiring and dependency injection with no branching logic
- Generated code
- Thin transport wrappers with no branching logic of their own

## Where enforced

Run `make check` locally before pushing or updating a PR. GitHub Actions runs the same checks in `.github/workflows/ci.yml`.

## When coverage drops

Use a coverage dip as a prompt to ask what new code went in without a test. If the honest answer is that an unreachable defensive switch branch does not warrant a test, call that out in the PR instead of adding low-value padding.
