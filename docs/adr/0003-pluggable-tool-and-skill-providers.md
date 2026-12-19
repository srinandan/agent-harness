# ADR-0003: Pluggable tool and skill providers with lazy Agent Registry MCP discovery

## Status

Accepted (updated for Brain-driven lazy discovery via Agent Registry MCP and control-plane `stage_skill` materialization).

## Context

The harness needs two ways to supply capabilities (MCP servers for tools and `SKILL.md` bundles for skills): predetermined local files bundled at deploy time, and dynamic discovery from Agent Registry at runtime without redeploying the container.

Downloading every skill archive in Agent Registry eagerly during `POST /v1/sessions` does not scale to larger catalogs and bloats the Brain's initial prompt. At the same time, the hosted Agent Registry MCP server (`https://agentregistry.googleapis.com/mcp`) returns metadata and revision names rather than unzipped payloads, and Hands containers hold zero GCP credentials (`ADR-0002`), so Hands cannot fetch archives on their own.

Because this harness is a reusable foundation, its core packages also must not insist on Agent Registry.

## Decision

Combine Brain-driven lazy discovery over MCP with control-plane materialization behind pluggable Go interfaces:

1. Define `SkillProvider` (`ListSkills`, `GetSkill`) and `ToolProvider` (`ListMCPServers`) in `internal/providers`, composed with `CompositeSkillProvider` and `CompositeToolProvider` (later providers override earlier ones on name collision). `StaticSkillProvider` and `StaticToolProvider` load local bundles (`STATIC_SKILLS_DIR`) and optional static MCP configs (`STATIC_MCP_CONFIG`). `AgentRegistryProvider` resolves individual skills (`GetSkill`), caches immutable `?alt=media` ZIP archives with Zip Slip and symlink checks, and supplies an ADC-authenticated `MCPServerSpec` for `https://agentregistry.googleapis.com/mcp`.
2. When `AGENT_REGISTRY_ENABLED=true`, attach the hosted Agent Registry MCP server (`agentregistry`) with a fresh ADC bearer token to the ACP session so the Brain searches lazily via `search_skills` and `search_mcp_servers`.
3. Expose `stage_skill(skill_id)` on the loopback Hands MCP server. The Go control plane handles the call, fetches and validates the chosen skill through `SkillProvider`, writes its files into `/workspaces/<session_id>/.agents/skills/<name>/`, and returns `SKILL.md` plus the staged file list to the Brain. Hands then executes any staged script inside Cloud Run Sandbox with zero GCP credentials.
4. Restrict `agentregistry` tool calls in the ACP permission gate to read-only operations (`list_*`, `get_*`, `search_*`, `fetch_*`), denying mutating registry calls from untrusted prompts.

## Alternatives considered

Eagerly downloading every Agent Registry skill at session creation is simple for one or two skills, yet adds startup latency and context bloat as a catalog grows.

Giving Hands GCP credentials to pull skill archives directly would break `ADR-0002` (zero secrets in Hands). Hard-coding Agent Registry MCP directly into `internal/brain` would break offline development and block non-GCP registries.

## Consequences

This pattern pairs Agent Registry MCP (`search_skills`) with Brain and Hands isolation (`stage_skill` into `sandbox_exec`). Only skills chosen by the Brain get downloaded and extracted into the session workspace, while offline tests and local development continue working through `StaticSkillProvider` with no GCP calls.

Lazy discovery adds one extra tool turn (`search_skills` followed by `stage_skill`) the first time a session uses a dynamic skill. Callers that want zero extra turns can still pre-stage named skills at session creation via `POST /v1/sessions` (`"skills": [...]`). For the full turn-level sequence combining lazy skill discovery with up-front MCP bindings and multi-skill prompts, see [`docs/discovery-flow.md`](../discovery-flow.md).
