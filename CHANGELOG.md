# Changelog

Notable changes to this repository are tracked here using [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Conventional Commits](https://www.conventionalcommits.org/).

## [Unreleased]

### Added
- Phase 5: 10-day weather proving skills (`skills/weather-briefing`, `skills/open-meteo-forecast`), Brain and Hands Dockerfiles (`deploy/Dockerfile.brain`, `deploy/Dockerfile.hands`), Cloud Build config, Cloud Run Sandbox service template (`deploy/service.yaml.tmpl` with `functional-type=AGENT`, `agent-identity`, `0..1` scaling, and `sandboxLauncher: true`), and infra, deploy, and smoke-test scripts (`scripts/`).
- Phase 4: GEAP Sessions and Memory Bank REST state adapter (`internal/state/geap`) alongside the local in-memory fallback.
- Phase 3: Pluggable `SkillProvider` and `ToolProvider` seams with lazy Agent Registry MCP discovery (`https://agentregistry.googleapis.com/mcp`), a control-plane `stage_skill` bridge on loopback Hands MCP, and read-only registry permission guardrails (`ADR-0003`).
- Phase 2: Bidirectional ACP JSON-RPC 2.0 stdio client, fail-closed Brain/Hands permission gate, and swappable `agy acp` Brain adapter (`internal/brain/acp`, `internal/brain/agy`).
- Phase 1: Headless Go HTTP/SSE control plane (`internal/api`), config loader (`internal/config`), in-memory state store (`internal/state`), and Hands confinement plus loopback Streamable HTTP MCP server (`internal/hands`).
- Bootstrap: Repository scaffolding, SDLC engineering skills (`.agent/skills/`), `AGENTS.md`, `README.md`, specifications (`docs/spec/00-03`), Architecture Decision Records (`docs/adr/0001-0006`), `Makefile`, and GitHub Actions CI and security workflows.
