# AGENTS.md

Instructions for any AI coding agent (Antigravity, Claude Code, or similar)
working in this repository. Human contributors should read this too.

## What this repo is

A minimal, headless Go REST + SSE agent harness deployed on Cloud Run. It
implements a **Brain and Hands** architecture:

- **Brain:** A Go HTTP/SSE control plane in the main Cloud Run container
  (`sandboxLauncher: true`) driving an **ACP (Agent Client Protocol)** agent
  harness over stdio (`agy acp` by default, behind a swappable interface so
  harnesses like Pi can plug in later). The Brain manages model calls,
  planning, sessions, and memory. Host shell execution is blocked on the Brain.
- **Hands:** Ephemeral **Cloud Run Sandboxes** executing skill scripts, shell
  commands, and code in isolated per-session `subPath` workspaces with zero
  model or cloud-admin credentials.
- **Pluggable Providers & State:** Clean Go interfaces decouple the core from
  `agy`, **Agent Registry** (dynamic tools and skills alongside static/local
  configs), and **GEAP Sessions & Memory Bank** (with local in-memory fallback
  for offline dev and testing).

Read [`docs/spec/00-overview.md`](docs/spec/00-overview.md),
[`docs/spec/02-architecture.md`](docs/spec/02-architecture.md), and
[`docs/adr/`](docs/adr/) before making non-trivial changes.

## Two different "skills" folders

- **`/skills`** holds runtime skills for the *deployed agent harness itself*
  (for example, the minimal 10-day weather proving sample). These are loaded
  locally as predetermined skills or registered with Agent Registry for dynamic
  discovery. Changes here affect product behavior and must trace back to
  `docs/spec/01-functional.md`.
- **`/.agent/skills`** holds engineering-practice skills for *you*, the coding
  agent working on this repo. Read these before writing code. They cover
  concise Go code, module design, unit testing, coverage expectations, and
  two-axis code review.

## Target repo map

```text
cmd/server/        Go entrypoint and dependency wiring (no business logic)
internal/
  api/             HTTP/SSE handlers and request/response DTOs
  brain/           ACP JSON-RPC stdio client, Brain/Hands loop, harness adapters
  hands/           HandsExecutor seam (Cloud Run Sandbox CLI + local fallback) + Hands MCP server
  providers/       SkillProvider & ToolProvider seams (static/local + Agent Registry)
  state/           SessionStore & MemoryStore seams (GEAP Sessions/Memory Bank + in-memory)
skills/            Runtime skills for the deployed harness (minimal weather sample)
deploy/            Dockerfiles (brain + sandbox template) and Cloud Run service YAML
scripts/           Bash/gcloud helpers for setup, skill registration, deploy, and API smoke tests
docs/{spec,adr}/   Spec-driven design and Architecture Decision Records
.agent/skills/     Engineering-practice skills for coding agents
```

## Build, lint, and test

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

## Branching and PR workflow (Mandatory)

- **Never commit or push directly to `main`** once the repository is
  initialized. All changes go through a feature or fix branch and a Pull
  Request.
- **For large changes or architectural features:** Create a GitHub issue first
  outlining scope, rationale, and design decisions, then open a linked Pull
  Request.
- **For smaller changes or bug fixes:** Create a feature branch and open a Pull
  Request directly.

## Pre-push checklist (Mandatory)

**Never push a branch or open/update a PR until all linters and tests pass
locally.** Before running `git push`, always execute:

```bash
make check
```

## Deployment rules

**Always use the Makefile for deployments and infrastructure setup.** Do not
run ad-hoc `gcloud run deploy` or `gcloud builds submit` commands directly.

```bash
make setup-all        # Enable APIs, grant Agent Identity IAM, and provision GEAP state backend
make build            # Build and push Brain & Hands images to Artifact Registry
make deploy           # Deploy Cloud Run service (functional-type=agent, agent-identity, 0..1 scale)
make register-skills  # Register sample runtime skills in Agent Registry
make smoke-test       # Run end-to-end API curl smoke test (10-day weather sample)
make clean            # Delete deployed Cloud Run service in GCP
```

## Before writing code

1. Read `.agent/skills/concise-code/SKILL.md`,
   `.agent/skills/codebase-design/SKILL.md`,
   `.agent/skills/unit-testing/SKILL.md`, and
   `.agent/skills/code-coverage/SKILL.md`.
2. Check `docs/spec/01-functional.md` and `docs/spec/03-contracts.md` before
   changing external API behavior, SSE event envelopes, or Go seam interfaces.
   Update the spec first; do not let code drift from specs silently.
3. For any architectural decision (new dependency, storage backend, security
   boundary change, or tradeoff with real alternatives), add an ADR under
   `docs/adr/` rather than leaving the rationale only in a PR description.

## Core security and architectural invariants

1. **Strict Brain/Hands separation:** The Brain container (`agy acp` + Go API)
   must deny host shell execution from the ACP harness. All untrusted command
   and script execution must flow through the `HandsExecutor` boundary into
   Cloud Run Sandbox.
2. **Zero secrets in Hands:** Never pass model API keys, ADC credentials, or
   cloud-admin tokens into Cloud Run Sandbox containers or sandbox environment
   variables.
3. **Per-session workspace confinement:** Each session writes only to its own
   resolved `subPath` directory under the shared memory volume. Reject any path
   traversal (`..`) at the Hands boundary.
4. **No vendor lock-in in core packages:** `internal/brain` must not import
   Agent Registry or GEAP REST clients directly. Depend only on Go interfaces
   defined at the seam.
5. **No secrets in git:** Never commit tokens, service-account JSON keys, or
   `.env` files. Use environment injection or Secret Manager.

## Conventions

- Conventional commits (`feat:`, `fix:`, `docs:`, `refactor:`, `test:`, `chore:`)
- Structured JSON logging via Go `log/slog` with `session_id` and `request_id`
- Every runtime skill in `/skills` must have a complete `SKILL.md` (no TODOs)
  before registration in Agent Registry
