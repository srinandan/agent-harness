# ADR-0003: Pluggable tool and skill providers with lazy Agent Registry MCP discovery

## Status
Accepted (updated for Brain-driven lazy discovery via Agent Registry MCP +
control-plane `stage_skill` materialization).

## Context
The harness must support two ways of supplying capabilities (tools via MCP
servers and skills via `SKILL.md` bundles):

1. **Predetermined:** Bundled in the repository (`skills/`) or configured via
   environment/config files at deploy time.
2. **Dynamically fetched:** Discovered at runtime from **Agent Registry**
   without redeploying the container.

Eagerly listing and downloading every skill archive in Agent Registry during
`POST /v1/sessions` does not scale cleanly to larger catalogs and bloats the
Brain's initial context. At the same time, the hosted Agent Registry MCP server
(`https://agentregistry.googleapis.com/mcp`) returns skill metadata and
revision names rather than unzipped archive payloads, and Hands containers hold
zero GCP credentials (`ADR-0002`), so Hands cannot download archives directly.

Finally, the harness is a reusable foundational lego block and must **not**
insist on Agent Registry architecturally.

## Decision
Combine **Brain-driven lazy discovery over MCP** with **control-plane
materialization behind pluggable Go interfaces**:

1. **Go seams (`internal/providers`):** Define `SkillProvider` (`ListSkills`,
   `GetSkill`) and `ToolProvider` (`ListMCPServers`), composed through
   `CompositeSkillProvider` and `CompositeToolProvider` (later providers
   override earlier ones on name collision).
   - `StaticSkillProvider` / `StaticToolProvider`: Loads predetermined local
     `SKILL.md` bundles (`STATIC_SKILLS_DIR`) and optional static MCP configs
     (`STATIC_MCP_CONFIG`).
   - `AgentRegistryProvider`: Resolves individual skills (`GetSkill`) and
     downloads/caches immutable `?alt=media` ZIP archives with Zip Slip and
     symlink validation, and produces an ADC-authenticated `MCPServerSpec` for
     `https://agentregistry.googleapis.com/mcp`.
2. **Lazy discovery + `stage_skill` bridge:**
   - When `AGENT_REGISTRY_ENABLED=true`, the Go control plane attaches the
     hosted **Agent Registry MCP server** (`agentregistry`) with a fresh ADC
     bearer token to the ACP session. The Brain searches the catalog lazily via
     `search_skills` / `search_mcp_servers`.
   - The loopback Hands MCP server exposes **`stage_skill(skill_id)`**, which
     runs in the Go control plane, fetches the chosen skill via `SkillProvider`,
     safely stages its files into `/workspaces/<session_id>/.agents/skills/<name>/`,
     and returns the `SKILL.md` content and file list to the Brain.
   - Hands then executes any staged scripts inside Cloud Run Sandbox with zero
     GCP credentials.
3. **Read-only Agent Registry guardrail:** The ACP permission gate permits
   read-only `agentregistry` discovery calls (`list_*`, `get_*`, `search_*`,
   `fetch_*`) and denies mutating registry calls from untrusted prompts.

## Alternatives Considered
- **Eagerly download all Agent Registry skills at session start:** Simple for
  1-2 skills, but adds startup latency and context bloat as catalogs grow.
- **Give Hands GCP credentials to download skills directly:** Violates
  `ADR-0002` (zero secrets in Hands).
- **Hard-code Agent Registry MCP everywhere:** Breaks offline dev/testing and
  prevents plugging in non-GCP registries.

## Consequences
- **Positive:** Showcases Agent Registry MCP (`search_skills`) working hand in
  hand with Brain/Hands isolation (`stage_skill` -> `sandbox_exec`).
- **Positive:** Only the skills actually chosen by the Brain are downloaded and
  unzipped into the session workspace.
- **Positive:** Offline tests and local dev work cleanly using
  `StaticSkillProvider` with zero Agent Registry dependency.
- **Trade-off:** Lazy discovery adds one tool turn (`search_skills` ->
  `stage_skill`) on the first use of a dynamic skill; callers needing zero
  extra turns can still pre-stage named skills via `POST /v1/sessions`
  (`"skills": [...]`).
