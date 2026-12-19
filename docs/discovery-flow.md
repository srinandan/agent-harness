# Runtime skill and MCP discovery flow

This document traces what happens when a user prompt arrives in Agent Harness: how skills and MCP servers are discovered, where the Go control plane ends and the Brain LLM begins, how multi-skill prompts work, and which guarantees are enforced in code versus by the system prompt.

For Go interfaces and component boundaries, see [`docs/spec/02-architecture.md`](spec/02-architecture.md). For auth modes and API behavior, see [`docs/spec/01-functional.md`](spec/01-functional.md). For design rationale, see [ADR-0003](adr/0003-pluggable-tool-and-skill-providers.md) and [ADR-0022](adr/0022-registry-authoritative-mcp-tool-schemas.md).

## Short mental model

- **Skills are discovered lazily by the Brain LLM during the turn.** Agent Harness does not run a pre-LLM router that queries Agent Registry before invoking the model.
- **MCP servers are attached up front by the Go control plane.** The control plane attaches static MCP configs and Agent Registry Bindings (`bindings:fetchAvailable`) before the Brain runs. Skills never attach MCP servers dynamically.
- **Multi-skill prompts have no separate planner or DAG in default `"direct"` mode.** The Brain LLM uses its own tool-calling loop to discover, stage, and sequence multiple skills and MCP tools within `MAX_TOOL_CALLS_PER_TURN` (default `25`) and `TURN_TIMEOUT` (default `240s`).

## Sequence overview

```mermaid
sequenceDiagram
    actor User
    participant CP as Go Control Plane
    participant AR as Agent Registry
    participant Brain as Brain LLM (agy acp)
    participant MCP as Bound Data-Plane MCPs

    User->>CP: Prompt (REST or A2A)
    Note over CP: Screen prompt with Model Armor (if enabled)

    rect rgb(240, 244, 248)
        Note over CP,AR: 1. Before the Brain runs (Go control plane)
        CP->>CP: Stage STATIC_SKILLS_DIR or explicit session skills<br/>(skip DynamicSkills.ListSkills when RegistryMCP is set)
        CP->>AR: bindings:fetchAvailable (60s TTL cache) + pinned TOOL_SPEC
        AR-->>CP: Bound MCP servers, auth provider refs, tool schemas
        CP->>CP: Wrap remote MCPs in loopback mcpproxy<br/>and prune removed targets (PruneSessionTargets)
        CP->>Brain: Run turn (hands + MCP_EAGER_SERVERS eager; others lazy)
    end

    rect rgb(245, 249, 242)
        Note over Brain,AR: 2. Skill discovery and staging (LLM-driven)
        Brain->>AR: search_skills (SEMANTIC/keyword, state=ACTIVE)<br/>via agentregistry MCP (IAM ACL-filtered)
        AR-->>Brain: Ranked authorized skill metadata (1..N)
        loop For each needed skill (parallel or sequential)
            Brain->>CP: hands.stage_skill(skill_id)
            CP->>AR: Fetch immutable revision ZIP (?alt=media)
            CP->>CP: Validate ZIP, extract to .agents/skills/<name>/,<br/>screen SKILL.md with Model Armor
            CP-->>Brain: SKILL.md contents and staged file list
        end
    end

    rect rgb(252, 246, 238)
        Note over Brain,MCP: 3. MCP tool invocation (already-attached servers)
        opt Target MCP server is lazy (not in MCP_EAGER_SERVERS)
            Brain->>CP: hands.get_mcp_tool_schema(server_name, tool_name)
            CP-->>Brain: Cached/pinned inputSchema (no upstream call)
        end
        Brain->>CP: tools/call on bound MCP (via loopback mcpproxy)
        CP->>MCP: Inject Cloud Run IAM + Auth Manager / OBO token<br/>(lazy 3LO consent emits auth_required if missing)
        MCP-->>CP: Tool result (screened by Model Armor if enabled)
        CP-->>Brain: Tool result
    end

    Brain-->>CP: Final response (and optional structured output)
    CP-->>User: Screened response (or auth_required)
```

## 1. Skills: LLM-driven discovery and control-plane staging

### Before the Brain runs

In `resolveAndStageProvidersWithSpecs` ([`internal/coordinator/providers.go`](../internal/coordinator/providers.go)):

- If the caller explicitly passes `"skills": [...]` when calling `POST /v1/sessions`, the control plane fetches and stages those skills before the first turn (`stage_trigger: "session_init"`).
- Otherwise, the control plane loads only static skills from `STATIC_SKILLS_DIR` (if any). It calls `DynamicSkills.ListSkills` only when `c.deps.RegistryMCP == nil`.
- When `AGENT_REGISTRY_ENABLED=true` with the hosted Agent Registry MCP (`AGENT_REGISTRY_MCP_URL`), `RegistryMCP` is attached, so **zero dynamic skills are pre-staged** automatically.
- In [`cmd/server/wiring.go`](../cmd/server/wiring.go), when `RegistryMCP` is enabled, the control plane injects a context hint telling the Brain to pass `parent="projects/<PROJECT_ID>/locations/<AGENT_REGISTRY_LOCATION>"` and prefer `search_skills` over `list_skills` (and `search_mcp_servers` over `list_mcp_servers`).

### During the turn

1. **Search:** Guided by the agent profile (`HARNESS_AGENT_FILE`, default [`agents/default.md`](../agents/default.md)), the Brain calls `search_skills` on the attached `agentregistry` MCP server (for example, with `filter="state=ACTIVE"` and `searchType="SEMANTIC"` or keywords). Agent Registry enforces per-skill IAM ACLs on `search_skills`, returning only authorized skill metadata, descriptions, and resource names (not ZIP payloads).
2. **Read-only permission gate:** The ACP permission policy (`DefaultPermissionPolicyConfig` in [`internal/brain/acp/permission.go`](../internal/brain/acp/permission.go)) limits `agentregistry` tool calls to read-only verb prefixes (`list_`, `get_`, `search_`, `fetch_`), denying mutating registry calls from untrusted prompts.
3. **Stage:** The Brain calls `stage_skill(skill_id=...)` on the loopback `hands` MCP server ([`internal/hands/mcp.go`](../internal/hands/mcp.go)). The Go control plane downloads the immutable revision ZIP via `SkillProvider.GetSkill`, rejects Zip Slip, symlink, and duplicate normalized entry paths, extracts files into `/workspaces/<session_id>/.agents/skills/<name>/`, screens `SKILL.md` with Model Armor `ScreenToolOutput` (when enabled), records provenance (`stage_trigger: "lazy_stage_skill"`), and returns `SKILL.md` plus the staged file list to the Brain.
4. **Integrity across turns and cold starts:** On subsequent turns or after container restarts, `ensureSessionSkillsStaged` ([`internal/coordinator/providers.go`](../internal/coordinator/providers.go)) verifies staged skill digests against the workspace, removes and re-stages missing or tampered skills, and screens `SKILL.md` with Model Armor when guardrails are enabled.

## 2. MCP servers: bound up front, not attached by skills

MCP server discovery is decoupled from skill discovery. A skill never adds a new MCP server to a running session.

### Hard authorization boundary

During turn preparation (`prepareSessionProviders` in [`internal/coordinator/turn_runner.go`](../internal/coordinator/turn_runner.go) calling `buildSessionMCPSpecs` in [`internal/coordinator/providers.go`](../internal/coordinator/providers.go)), the control plane attaches the session's full allowed MCP list:

1. **`hands`** (loopback): `sandbox_exec`, `sandbox_read_file`, `sandbox_write_file`, `stage_skill`, `get_mcp_tool_schema`, plus the optional structured-output tool ([ADR-0020](adr/0020-configurable-structured-output-schemas.md)).
2. **`agentregistry`** (hosted Agent Registry MCP): authenticated with the agent's identity (`platform_adc`).
3. **Static and bound data-plane MCP servers:** entries from `STATIC_MCP_CONFIG` merged with MCP servers discovered from Agent Registry `bindings:fetchAvailable` for the agent's `urn:agent:...` URN (`ListBoundMCPServers` in [`internal/providers/agentregistry.go`](../internal/providers/agentregistry.go)). Binding lookups use a 60-second TTL cache (`defaultBindingsCacheTTL`) unless `refreshProviders` invalidates the cache.

Every remote MCP server routes through the loopback proxy ([`internal/mcpproxy/proxy.go`](../internal/mcpproxy/proxy.go)) so raw OAuth, API-key, ID-token, or user OBO credentials never reach `agy acp` or Hands ([ADR-0014](adr/0014-on-behalf-of-mcp-auth-and-loopback-proxy.md)). Removed targets are dropped via `PruneSessionTargets`.

Under [ADR-0022](adr/0022-registry-authoritative-mcp-tool-schemas.md) (Tier 1), `mcpproxy` serves pinned tool schemas (`Service.mcpServerSpec` `TOOL_SPEC` or `McpServer.tools[].inputSchema`) from Agent Registry during `tools/list` without contacting the upstream server. Upstream initialization, Auth Manager or OBO token injection, and lazy 3LO consent (`auth_required` in SSE or `TASK_STATE_AUTH_REQUIRED` in A2A) happen only on `tools/call`.

### Eager versus lazy tool schemas

In `newSessionMetaBuilder` ([`internal/brain/agy/adapter.go`](../internal/brain/agy/adapter.go)):

- `hands` is always placed in `eagerMcpServers`, alongside any server named in `MCP_EAGER_SERVERS`.
- All other attached MCP servers default to **lazy** loading to stay within `agy`'s customization token budget. The Brain inspects a lazy tool's schema with `hands.get_mcp_tool_schema(server_name, tool_name)` before invoking `call_mcp_tool`.

### No dynamic MCP attachment

Agent Harness exposes no `attach_mcp_server` tool. Even if the Brain calls `search_mcp_servers` (which supports keyword search only and does not apply per-resource IAM ACL filtering) and locates an unbound catalog server, it cannot attach or call it.

## 3. Handling prompts that need more than one skill

In default `"direct"` mode, Agent Harness does not run a deterministic skill planner or evaluate a `requires`/`produces` dependency graph. Instead, the Brain handles multi-skill prompts inside its own tool-calling loop in three ways:

1. **Multiple hits from one `search_skills` call:** A broad query returns multiple ranked skills, and the Brain calls `stage_skill` for each needed skill (in parallel or sequentially).
2. **Multiple `search_skills` calls:** The Brain splits a compound prompt into sub-topics, runs separate `search_skills` queries, and stages each matching skill as needed.
3. **Prose cross-references inside `SKILL.md`:** A skill's `SKILL.md` can state that it depends on or runs after another skill. If the Brain stages the downstream skill first, reading it prompts the Brain to discover and stage the prerequisite.

### Related control-plane patterns

- **Opt-in `plan_execute_review` mode ([ADR-0013](adr/0013-opt-in-plan-execute-review-mode.md)):** During the read-only planning phase, read-only catalog discovery (`search_skills`) is allowed while `stage_skill` is denied ([`internal/hands/mcp.go`](../internal/hands/mcp.go)). The Brain produces an ordered plan with acceptance criteria, calls `stage_skill` during the execute phase, and runs through an independent reviewer pass.
- **Deterministic governance gates:** When a workflow must guarantee an independent step (such as mandatory compliance review or human approval before a mutating action), do not rely on the Brain choosing a skill. Emit a structured output artifact ([ADR-0020](adr/0020-configurable-structured-output-schemas.md)) and enforce the gate in the calling control plane or BFF (for example, invoking a separate reviewer agent over A2A and running deterministic checks before proceeding).

## 4. How the Brain picks MCP servers and tools

Inside the hard boundary of already-attached bound MCP servers, tool selection relies on three layers:

1. **Staged `SKILL.md` instructions:** Each skill names the MCP server(s) and tool(s) to invoke. A single skill may reference tools across multiple bound MCP servers, and multiple skills staged in the same turn share the same attached server set.
2. **Agent profile guidance (`HARNESS_AGENT_FILE`):** System-prompt rules can map user intents to bound MCP servers and highlight preferred tools.
3. **Pinned tool schemas:** Tool names, descriptions, and JSON `inputSchema` definitions served by `mcpproxy` (loaded up front for `MCP_EAGER_SERVERS`, or fetched on demand via `get_mcp_tool_schema` for lazy servers).

## 5. Tradeoffs and scaling considerations

| Dimension | Current behavior | Implication and mitigation |
|---|---|---|
| Skill discovery enforcement | Prompt-driven via `HARNESS_AGENT_FILE`, not enforced in Go | When domain MCP servers are in `MCP_EAGER_SERVERS`, the Brain already sees their tool schemas and can call them directly without calling `search_skills` or `stage_skill`. Pair clear profile instructions with evals, or pre-stage required skills via `POST /v1/sessions` (`"skills": [...]`). |
| Compound-query recall | Depends on the Brain's `search_skills` query wording | A single semantic query on a multi-part prompt can surface top-K results for only one half of the request. Encourage splitting compound queries in the profile and adding explicit prerequisite references in `SKILL.md`. |
| Skill-to-MCP coupling | Decoupled `Skill` and `Binding` resources in Agent Registry | An agent receives the union of MCP servers required by all of its skills rather than attaching an MCP server when a skill is staged. For small tool sets (a few MCP servers), `MCP_EAGER_SERVERS` avoids extra schema-lookup turns. At larger scale (dozens of bound MCP servers), keep them out of `MCP_EAGER_SERVERS` so schemas load lazily via `get_mcp_tool_schema`. |
| Revocation and freshness | Skills checked live on search/get; bindings cached for 60s | Revoking a skill in Agent Registry takes effect immediately for subsequent `search_skills` and `GetSkill` calls (and on cold-start or digest re-stage). Adding or removing a binding takes effect once `defaultBindingsCacheTTL` (`60s`) expires or `refreshProviders` invalidates the cache, at which point `PruneSessionTargets` drops removed servers. |

See [`docs/forking.md`](forking.md) for downstream profile rules, `MCP_EAGER_SERVERS` configuration, and binding setup examples.
