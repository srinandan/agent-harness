# ADR-0003: Pluggable tool and skill providers with Agent Registry

## Status
Accepted.

## Context
The harness must support two ways of supplying capabilities (tools via MCP
servers and skills via `SKILL.md` bundles):

1. **Predetermined:** Bundled in the repository (`skills/`) or configured via
   environment/config files at deploy time.
2. **Dynamically fetched:** Discovered at runtime without redeploying the
   container, supporting live demos of **Agent Registry**.

However, the harness is a reusable foundational lego block. Hard-coding Agent
Registry into the core planner or ACP client would prevent offline development,
unit testing, and reuse in environments without Agent Registry.

## Decision
Define decoupled Go interfaces (`providers.SkillProvider` and
`providers.ToolProvider`) in `internal/providers`, combined through a
`CompositeProvider`:

- **`StaticProvider`:** Loads predetermined `SKILL.md` bundles from
  `STATIC_SKILLS_DIR` and static MCP server entries from `STATIC_MCP_CONFIG`.
- **`AgentRegistryProvider`:** Queries Agent Registry via REST (using ADC) when
  `AGENT_REGISTRY_ENABLED=true`, fetches authorized skills and MCP server
  endpoints dynamically, and materializes skill files into the session's
  isolated workspace directory.

Core packages (`internal/brain`, `internal/api`) depend only on the interfaces
and never import Agent Registry types directly.

## Alternatives Considered
- **Require Agent Registry everywhere:** Simplifies wiring slightly, but breaks
  offline local development and locks the lego block to a single registry.
- **Static config only:** Misses the core dynamic discovery and Agent Registry
  demo capability.

## Consequences
- **Positive:** Agent Registry works as the first-class dynamic provider in
  demos while remaining completely optional architecturally.
- **Positive:** Future providers (for example, per-request URLs or Git-backed
  skill repositories) plug into `CompositeProvider` without touching the Brain
  or HTTP API.
- **Trade-off:** When multiple providers supply a skill or MCP server with the
  same name, deterministic precedence rules (dynamic overrides static, or
  explicit conflict logging) must be enforced and unit-tested.
