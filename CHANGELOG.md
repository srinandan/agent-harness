# Changelog

Notable changes to this repository are tracked here using [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Conventional Commits](https://www.conventionalcommits.org/).

## [Unreleased]

## [v0.2] - 2026-12-05

### Added
- **Model Armor dual-layer guardrails (`ADR-0008`, #19, #20)**:
  - Pluggable `internal/guardrails` seam (`Guardrail` interface + `Noop` fallback) and pure-Go Model Armor v1 REST client (`internal/guardrails/modelarmor`) reusing `internal/gcpauth.TokenProvider` with zero extra SDK dependencies.
  - Strict zero-leak prompt and response screening in `internal/api/server.go`: screens user prompts before `SessionStore`/`Harness.RunTurn`, buffers `text_delta` while streaming `thought`/`tool_call`/`tool_result` live, emits SSE `guardrail_block` on policy hit or fail-closed error (`MODEL_ARMOR_FAIL_CLOSED=true`), and skips persistence on block.
  - Automated Layer 1 (project-wide Floor Settings across `AI_PLATFORM` and `GOOGLE_MCP_SERVER`) and Layer 2 (regional Cloud DLP inspect template `agent-harness-secrets` with canary regex + regional Model Armor template `agent-harness`) provisioning in `scripts/setup_infra.sh`, plus `roles/modelarmor.user` IAM binding.
  - OpenTelemetry child `guardrail.check` spans, `harness.guardrail.checks` and `harness.guardrail.duration` metrics, `model_armor_enabled` on `GET /v1/health`, and live prompt + split-canary zero-leak response checks in `scripts/smoke_test.sh`.
- **Forkable agent profiles and custom system prompts (`ADR-0009`, #21, #22)**:
  - Declarative non-coding Markdown agent profile (`agents/default.md`, `tools: []`, `inheritMcp: true`, `inheritCustomizations: true`) configurable via `HARNESS_AGENT_FILE` (or `none` to opt out), baked into `/app/agents/` in `deploy/Dockerfile.brain`.
  - Pure-Go `brain.LoadAgentProfile` loader (`internal/brain/profile.go`), ACP `session/close` support (`internal/brain/acp`), automatic `$HOME/.gemini/config/agents/<name>.md` staging with `agy acp --process-per-session --agent <name>`, and bounded LRU worker eviction (`HARNESS_MAX_ACTIVE_SESSIONS`, default `2`) in `internal/brain/agy`.
  - Active `"agent"` profile reported on `GET /v1/health`.
  - Step-by-step forking guide (`docs/forking.md`), updated `README.md` architecture diagram, and a dedicated **Security posture** section in `README.md`.

## [v0.1] - 2026-12-05

### Added
- OpenTelemetry logs, metrics, and traces in Go (`internal/telemetry`) emitting GenAI semantic conventions (`gen_ai.*`) directly to Google Cloud Telemetry (`https://telemetry.googleapis.com`) with Cloud Logging trace correlation and opt-in content capture (`ADR-0007`).
- Configurable `agy` model selection via `HARNESS_MODEL` (default `auto`), GEAP-persisted per-session `model`, and per-turn `model` overrides over ACP `session/set_model`.
- Distroless Brain container (`gcr.io/distroless/base-debian12:nonroot`, UID `65532`, zero shell) with matching Hands sandbox UID/GID parity and `GET /v1/health`.
- Phase 5: 10-day weather proving skills (`skills/weather-briefing`, `skills/open-meteo-forecast` with optional `--lat`/`--lon` flags), Brain and Hands Dockerfiles (`deploy/Dockerfile.brain`, `deploy/Dockerfile.hands`), Cloud Build config, Cloud Run Sandbox service template (`deploy/service.yaml.tmpl` with `functional-type=AGENT`, `agent-identity`, `0..1` scaling, and `sandboxLauncher: true`), and infra, deploy, and smoke-test scripts (`scripts/`).
- Phase 4: GEAP Sessions and Memory Bank REST state adapter (`internal/state/geap`) alongside the local in-memory fallback.
- Phase 3: Pluggable `SkillProvider` and `ToolProvider` seams with lazy Agent Registry MCP discovery (`https://agentregistry.googleapis.com/mcp`), a control-plane `stage_skill` bridge on loopback Hands MCP, and read-only registry permission guardrails (`ADR-0003`).
- Phase 2: Bidirectional ACP JSON-RPC 2.0 stdio client, fail-closed Brain/Hands permission gate, and swappable `agy acp` Brain adapter (`internal/brain/acp`, `internal/brain/agy`).
- Phase 1: Headless Go HTTP/SSE control plane (`internal/api`), config loader (`internal/config`), in-memory state store (`internal/state`), and Hands confinement plus loopback Streamable HTTP MCP server (`internal/hands`).
- Bootstrap: Repository scaffolding, SDLC engineering skills (`.agent/skills/`), `AGENTS.md`, `README.md`, specifications (`docs/spec/00-03`), Architecture Decision Records (`docs/adr/0001-0006`), `Makefile`, and GitHub Actions CI and security workflows.
