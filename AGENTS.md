# AGENTS.md

Working instructions for AI coding agents and human contributors in this repository.

## What this repo is

Agent Harness is a headless Go REST and SSE agent server for Cloud Run built around a Brain and Hands split.

The Brain runs in the main Cloud Run container (`sandboxLauncher: true`). It is a Go HTTP/SSE control plane driving an Agent Client Protocol (ACP) harness over stdio (`agy acp` by default, behind a swappable interface so harnesses like Pi can plug in later). The Brain handles model calls, planning, sessions, and memory while blocking host shell execution.

Hands run inside ephemeral distroless Python 3 Cloud Run Sandboxes (no `/bin/sh`). Each sandbox executes Python skill scripts and code inside an isolated per-session `subPath` workspace with zero model or cloud-admin credentials.

Go interfaces decouple the core packages from `agy`, Agent Registry (dynamic tools and skills alongside local static configs), and GEAP Sessions and Memory Bank (with an in-memory fallback for local development and tests). Read [`docs/spec/00-overview.md`](docs/spec/00-overview.md), [`docs/spec/02-architecture.md`](docs/spec/02-architecture.md), and [`docs/adr/`](docs/adr/) before making larger changes.

## Two skills folders

This repository has two separate `skills` directories with different audiences:

- `/skills` holds runtime skills for the deployed agent harness, such as the 10-day weather proving sample. These load locally or register in Agent Registry for dynamic discovery. Any change here changes product behavior and should trace back to `docs/spec/01-functional.md`.
- `/.agent/skills` holds engineering guidelines for coding agents working in this repo. Read them before writing code; they cover concise Go style, module design, unit testing, coverage expectations, and two-axis code review.

## Repository map

```text
cmd/server/        Go entrypoint and dependency wiring (no business logic)
cmd/gchat-adapter/ Optional Google Chat Workspace Add-on companion adapter entrypoint (ADR-0021)
agents/            Declarative Markdown agent profiles (default.md)
internal/
  api/             Thin HTTP/SSE and A2A v1.0 transport handlers
  auth/            Pluggable OBOTokenProvider seam (Auth Manager, RFC 8693 STS, fakes)
  brain/           Harness seam + generic ACP adapter (acp/) + agy wrapper (agy/)
  config/          Validated env configuration loader
  coordinator/     Transport-agnostic session lifecycle, turn loop, Plan-Execute-Review, trajectories
  eval/            Deterministic + sampled GEAP LLM-as-judge evaluators and reviewers
  gchat/           Optional Google Chat Workspace Add-on handler, A2A v1.0 client, Card v2 renderers (ADR-0021)
  gcpauth/         ADC token source helper, metadata ID token provider, pure-Go OIDC/IAP JWKS verifiers
  guardrails/      Guardrail seam + Model Armor REST client (modelarmor/)
  hands/           HandsExecutor seam (Cloud Run Sandbox CLI + *os.Root local), Hands MCP server, Firestore WorkspaceStore (ADR-0026)
  mcpproxy/        Loopback MCP Auth Proxy (dual-identity credential brokering, $defs inliner, ADR-0022 Registry schema enforcement)
  outputschema/    Configurable Draft 2020-12 JSON Schema structured output validator (ADR-0020)
  providers/       SkillProvider & ToolProvider seams (static/local + Agent Registry bindings & TOOL_SPEC)
  state/           SessionStore & MemoryStore seams (GEAP Sessions/Memory Bank + TTLs ADR-0025, in-memory, statetest/)
  telemetry/       OpenTelemetry GenAI & harness spans, metrics, and Cloud Logging trace correlation
  version/         Build-time semantic version
skills/            Runtime skills for the deployed harness (minimal weather sample)
deploy/            Dockerfiles (brain, hands, gchat), Cloud Build configs, Cloud Run YAML templates, MCP configs, monitoring dashboard
scripts/           Bash/gcloud helpers (setup_infra, setup_iap, setup_maps_mcp, build*, deploy*, configure_gchat_app, register_skills, smoke_test, simulate_gchat, clean)
docs/{spec,adr}/   Spec-driven design and ADRs (0001–0022, 0025–0026; 0023–0024 reserved)
.agent/skills/     Engineering-practice skills for coding agents
```

## Build and test

```bash
# Full verification (format check, go vet, race-enabled tests) - MUST pass before push
make check

# Linting only
make lint          # gofmt check, go vet ./..., and golangci-lint run ./... (.golangci.yaml)

# Tests with race detector and coverage
make test          # go test -race ./...
make coverage      # generates coverage.out and prints per-function coverage

# License header check
make license-check # verify Apache-2.0 headers with addlicense

# Run locally (local in-memory state + local hands fallback)
make local-build
make local-run
make local-run-stub  # zero GCP / zero agy offline stub
make local-run-gchat # optional Google Chat adapter on :8081 targeting localhost:8080
make local-clean     # remove bin/ and coverage artifacts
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
make setup-infra      # Enable APIs, create Artifact Registry, GEAP Agent Runtime, Model Armor, Firestore TTL & Agent Identity IAM
make setup-all        # Alias for make setup-infra
make setup-iap        # Provision native Cloud Run IAP access and smoke-test Service Account
make setup-maps-mcp   # Provision restricted Google Maps API key, Auth Manager provider & Agent Registry binding
make build            # Build and push Brain & Hands images (plus gchat when GCHAT_ENABLED=true) to Artifact Registry
make deploy           # Deploy Cloud Run service (functional-type=agent, agent-identity, 0..1 scale; plus gchat when GCHAT_ENABLED=true)
make register-skills  # Register sample runtime skills in Agent Registry
make smoke-test       # Run end-to-end API curl smoke test (10-day weather sample + Model Armor checks)
make gchat-build      # Build and push optional Google Chat companion adapter image (ADR-0021)
make gchat-deploy     # Deploy optional private Google Chat companion adapter service
make gchat-configure  # Provision or update Google Workspace Add-on Chat app config via gcloud
make gchat-smoke-test # Simulate Workspace Add-on Chat interactions against deployed adapter
make clean            # Delete deployed Cloud Run service(s) in GCP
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
