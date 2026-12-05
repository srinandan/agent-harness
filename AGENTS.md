# AGENTS.md

Working instructions for AI coding agents and human contributors in this repository.

## What this repo is

Antigravity Harness is a headless Go REST and SSE agent server for Cloud Run built around a Brain and Hands split.

The Brain runs in the main Cloud Run container (`sandboxLauncher: true`). It is a Go HTTP/SSE control plane driving an Agent Client Protocol (ACP) harness over stdio (`agy acp` by default, behind a swappable interface so harnesses like Pi can plug in later). The Brain handles model calls, planning, sessions, and memory while blocking host shell execution.

Hands run inside ephemeral Cloud Run Sandboxes. Each sandbox executes skill scripts, shell commands, and code inside an isolated per-session `subPath` workspace with zero model or cloud-admin credentials.

Go interfaces decouple the core packages from `agy`, Agent Registry (dynamic tools and skills alongside local static configs), and GEAP Sessions and Memory Bank (with an in-memory fallback for local development and tests). Read [`docs/spec/00-overview.md`](docs/spec/00-overview.md), [`docs/spec/02-architecture.md`](docs/spec/02-architecture.md), and [`docs/adr/`](docs/adr/) before making larger changes.

## Two skills folders

This repository has two separate `skills` directories with different audiences:

- `/skills` holds runtime skills for the deployed agent harness, such as the 10-day weather proving sample. These load locally or register in Agent Registry for dynamic discovery. Any change here changes product behavior and should trace back to `docs/spec/01-functional.md`.
- `/.agent/skills` holds engineering guidelines for coding agents working in this repo. Read them before writing code; they cover concise Go style, module design, unit testing, coverage expectations, and two-axis code review.

## Repository map

```text
cmd/server/        Go entrypoint and dependency wiring (no business logic)
internal/
  api/             HTTP/SSE handlers and request/response DTOs
  brain/           ACP JSON-RPC stdio client, Brain/Hands loop, harness adapters
  gcpauth/         ADC token source helper for GCP REST and MCP calls
  hands/           HandsExecutor seam (Cloud Run Sandbox CLI + local fallback) + Hands MCP server
  providers/       SkillProvider & ToolProvider seams (static/local + Agent Registry)
  state/           SessionStore & MemoryStore seams (GEAP Sessions/Memory Bank + in-memory)
skills/            Runtime skills for the deployed harness (minimal weather sample)
deploy/            Dockerfiles (brain + sandbox template) and Cloud Run service YAML
scripts/           Bash/gcloud helpers for setup, skill registration, deploy, and API smoke tests
docs/{spec,adr}/   Spec-driven design and Architecture Decision Records
.agent/skills/     Engineering-practice skills for coding agents
```

## Build and test

```bash
# Full verification (format check, go vet, race-enabled tests) - MUST pass before push
make check

# Linting only
make lint          # go vet ./... and gofmt check

# Tests with race detector and coverage
make test          # go test -race ./...
make coverage      # generates coverage.out and prints per-function coverage

# Run locally (local in-memory state + local hands fallback)
make local-build
make local-run
```

## Branching and PR workflow

Do not commit or push directly to `main`. Route every change through a feature or fix branch and a Pull Request.

For larger changes or architectural work, open a GitHub issue first outlining the scope, rationale, and design choices, then link the PR to it. For smaller fixes or chores, branch directly and open a PR.

## Pre-push checklist

Run `make check` before pushing a branch or updating a PR, and wait until formatting, `go vet`, and all race-enabled tests pass locally:

```bash
make check
```

## Deployment rules

Use the Makefile targets for cloud infrastructure setup and deployments instead of running ad-hoc `gcloud run deploy` or `gcloud builds submit` commands directly:

```bash
make setup-infra      # Enable APIs, create Artifact Registry & GEAP Agent Runtime, grant Agent Identity IAM
make setup-all        # Alias for make setup-infra
make build            # Build and push Brain & Hands images to Artifact Registry
make deploy           # Deploy Cloud Run service (functional-type=agent, agent-identity, 0..1 scale)
make register-skills  # Register sample runtime skills in Agent Registry
make smoke-test       # Run end-to-end API curl smoke test (10-day weather sample)
make clean            # Delete deployed Cloud Run service in GCP
```

## Before writing code

1. Read `.agent/skills/concise-code/SKILL.md`, `.agent/skills/codebase-design/SKILL.md`, `.agent/skills/unit-testing/SKILL.md`, and `.agent/skills/code-coverage/SKILL.md`.
2. Review `docs/spec/01-functional.md` and `docs/spec/03-contracts.md` before changing HTTP endpoints, SSE event envelopes, or Go seam interfaces. Update the spec first so code and docs stay aligned.
3. Add an ADR under `docs/adr/` whenever you introduce a new dependency, change a storage backend, alter a security boundary, or pick between real design alternatives.

## Security and architectural invariants

1. Keep Brain and Hands strictly separate. The Brain container (`agy acp` plus the Go control plane) denies host shell execution from the ACP harness. Untrusted commands and scripts run only through `HandsExecutor` inside Cloud Run Sandbox.
2. Keep Hands credential-free. Never pass model API keys, ADC credentials, or cloud-admin tokens into Cloud Run Sandbox containers or their environment variables.
3. Confine per-session workspaces. Each session writes only inside its own resolved `subPath` directory under the shared memory volume, and Hands rejects any `..` path traversal.
4. Keep vendor clients out of core packages. `internal/brain` must not import Agent Registry or GEAP REST clients directly; depend only on seam interfaces.
5. Keep secrets out of git. Never commit tokens, service-account JSON keys, or `.env` files; inject them at runtime or through Secret Manager.

## Conventions

- Write conventional commits (`feat:`, `fix:`, `docs:`, `refactor:`, `test:`, `chore:`).
- Emit structured JSON logs with Go's `log/slog`, attaching `session_id` and `request_id`.
- Finish every `SKILL.md` under `/skills` (no TODO placeholders) before registering it in Agent Registry.
