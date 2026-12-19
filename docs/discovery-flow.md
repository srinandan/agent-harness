# Runtime skill and MCP discovery flow

When a prompt arrives in Agent Harness, the Go control plane prepares bound MCP servers before the turn, and the Brain LLM discovers skills during the turn. Understanding that split helps you write predictable agent profiles, tune eager versus lazy tool loading, and place mandatory governance gates in the right layer.

See the [architecture spec](spec/02-architecture.md) for Go interfaces, the [functional spec](spec/01-functional.md) for API flows and auth modes, and [ADR-0003](adr/0003-pluggable-tool-and-skill-providers.md) plus [ADR-0022](adr/0022-registry-authoritative-mcp-tool-schemas.md) for design rationale.

## Turn sequence and overview

**The Go control plane attaches MCP servers up front, while the Brain LLM discovers skills lazily during the turn.**

- The Brain discovers and stages skills during the turn rather than relying on a pre-LLM router that queries Agent Registry beforehand.
- The control plane attaches static MCP configs and Agent Registry bindings before the Brain runs; skills do not attach MCP servers dynamically.
- In default direct mode, the Brain handles multi-skill prompts inside its own tool-calling loop, bounded by `MAX_TOOL_CALLS_PER_TURN` (default 25) and `TURN_TIMEOUT` (four minutes, 240s).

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

## Dynamic skill discovery and staging

**Agent Harness leaves dynamic skills unstaged at session start when the hosted Agent Registry MCP server is enabled.**

During setup, [`resolveAndStageProvidersWithSpecs`](../internal/coordinator/providers.go) chooses which skills to stage before the first turn:

- Callers that pass an explicit `skills` list to `POST /v1/sessions` get those skills fetched and staged immediately, recorded with `session_init` provenance.
- When callers omit `skills`, the control plane loads local bundles from `STATIC_SKILLS_DIR` and invokes `DynamicSkills.ListSkills` only when no hosted Agent Registry MCP server is configured.
- With `AGENT_REGISTRY_ENABLED` set to true and `AGENT_REGISTRY_MCP_URL` pointing to the hosted registry MCP server, the control plane attaches `agentregistry` and stages zero dynamic skills ahead of time.
- Server wiring in [`cmd/server/wiring.go`](../cmd/server/wiring.go) adds a context hint instructing the Brain to pass `parent` set to `projects/<PROJECT_ID>/locations/<AGENT_REGISTRY_LOCATION>` and prefer `search_skills` over `list_skills` (and `search_mcp_servers` over `list_mcp_servers`).

Four steps run for skill discovery and integrity during active turns:

1. Following `HARNESS_AGENT_FILE` (default [`agents/default.md`](../agents/default.md)), the Brain calls `search_skills` on `agentregistry` using `SEMANTIC` or keyword search filtered to active state. Agent Registry enforces per-skill IAM ACLs on that call and returns only authorized metadata, descriptions, and resource names without ZIP payloads.
2. The ACP permission policy in [`DefaultPermissionPolicyConfig`](../internal/brain/acp/permission.go) restricts `agentregistry` calls to read-only verb prefixes (`list_`, `get_`, `search_`, and `fetch_`) and blocks mutating registry calls from untrusted prompts.
3. The Brain calls `stage_skill` on the loopback `hands` server in [`internal/hands/mcp.go`](../internal/hands/mcp.go). The control plane fetches the immutable revision ZIP through `SkillProvider.GetSkill`, rejects Zip Slip, symlink, and duplicate normalized paths, and extracts files into `/workspaces/<session_id>/.agents/skills/<name>/`. It screens `SKILL.md` with Model Armor `ScreenToolOutput` when guardrails are enabled, records `lazy_stage_skill` provenance, and returns the instructions plus staged file list.
4. On later turns or after container restarts, [`ensureSessionSkillsStaged`](../internal/coordinator/providers.go) checks staged file digests against the workspace, removes and re-stages missing or tampered skills, and re-screens `SKILL.md` with Model Armor when guardrails are enabled.

## Bound MCP server attachment

**The control plane defines the hard MCP authorization boundary up front, and skills cannot attach new servers during a session.**

During turn preparation, [`prepareSessionProviders`](../internal/coordinator/turn_runner.go) calls `buildSessionMCPSpecs` to attach three groups of MCP servers.

| Server group | Transport and auth | Role |
|---|---|---|
| **`hands`** | Loopback MCP server; zero external credentials | Exposes `sandbox_exec`, `sandbox_read_file`, `sandbox_write_file`, `stage_skill`, `get_mcp_tool_schema`, and the optional structured-output tool ([ADR-0020](adr/0020-configurable-structured-output-schemas.md)). |
| **`agentregistry`** | Loopback proxy using `platform_adc` | Proxies the hosted Agent Registry MCP server for read-only catalog search. |
| **Static and bound MCPs** | Loopback proxy with per-server auth mode | Merges `STATIC_MCP_CONFIG` entries with bindings returned by `bindings:fetchAvailable` in [`ListBoundMCPServers`](../internal/providers/agentregistry.go) for the agent URN. |

The control plane caches binding lookups for one minute (60s via `defaultBindingsCacheTTL`) unless a provider refresh invalidates the cache. It routes all remote MCP traffic through [`mcpproxy`](../internal/mcpproxy/proxy.go) so raw OAuth, API-key, ID-token, and user OBO credentials stay out of `agy acp` and Hands ([ADR-0014](adr/0014-on-behalf-of-mcp-auth-and-loopback-proxy.md)). `PruneSessionTargets` drops servers removed from the active list.

Under ADR-0022 Tier 1, `mcpproxy` answers `tools/list` from pinned Agent Registry schemas (`Service.mcpServerSpec` or `McpServer.tools`) without contacting the upstream server. Upstream initialization, Auth Manager or OBO token injection, and lazy 3LO consent (`auth_required` in SSE or `TASK_STATE_AUTH_REQUIRED` in A2A) run only when the Brain invokes `tools/call`.

[`newSessionMetaBuilder`](../internal/brain/agy/adapter.go) controls schema visibility:

- The adapter places `hands` and any server listed in `MCP_EAGER_SERVERS` into `eagerMcpServers` and loads their tool schemas up front.
- All other attached MCP servers default to lazy loading to stay within `agy`'s customization token budget; the Brain inspects a lazy schema with `get_mcp_tool_schema` before invoking `call_mcp_tool`.
- Agent Harness exposes no dynamic server-attachment tool. Even when `search_mcp_servers` (keyword-only, without per-resource IAM ACL filtering) finds an unbound catalog server, the Brain cannot attach or call it.

## Multi-skill prompts and tool selection

**Default direct mode has no separate skill planner or dependency graph; the Brain coordinates multiple skills and tools inside its own loop.**

The Brain handles prompts requiring more than one skill in three ways:

1. A single broad `search_skills` call returns multiple ranked skills, and the Brain calls `stage_skill` for each one in parallel or sequentially.
2. The Brain splits a compound prompt into sub-topics, runs separate `search_skills` queries, and stages matching skills as needed.
3. A staged skill's prose instructions state that it runs after another skill, which prompts the Brain to discover and stage the prerequisite if it loaded the downstream skill first.

Two control-plane mechanisms add stronger ordering when direct mode is not enough:

1. In opt-in `plan_execute_review` mode ([ADR-0013](adr/0013-opt-in-plan-execute-review-mode.md)), the read-only planning phase allows `search_skills` while denying `stage_skill`. The Brain writes an ordered plan with acceptance criteria, calls `stage_skill` during the execute phase, and goes through an independent reviewer pass.
2. For mandatory governance gates such as compliance review or human approval before a mutating action, do not rely on the Brain picking a skill. Emit a structured output artifact under ADR-0020 and enforce the gate in the calling control plane or BFF, for example by calling a separate reviewer agent over A2A.

Inside the attached bound MCP servers, tool selection draws from three layers:

1. Staged skill instructions name the target MCP server and tool names; a single skill can span multiple bound MCP servers, and multiple skills share the same attached server set.
2. The agent profile (`HARNESS_AGENT_FILE`) can map user intents to bound MCP servers and specify preferred tools.
3. Pinned tool schemas from `mcpproxy` supply tool names, descriptions, and JSON `inputSchema` definitions, either loaded eagerly or fetched via `get_mcp_tool_schema`.

## Tradeoffs and scaling considerations

**Prompt-driven skill discovery and decoupled Agent Registry bindings keep the control plane small, at the cost of softer orchestration guarantees.**

The table below pairs each architectural choice with its operational effect and recommended mitigation.

| Dimension | Current behavior | Implication and mitigation |
|---|---|---|
| **Discovery enforcement** | Prompt-driven via `HARNESS_AGENT_FILE`, not enforced in Go | When domain MCP servers sit in `MCP_EAGER_SERVERS`, the Brain sees their schemas and can call them without staging a skill first. Pair clear profile instructions with evals, or pre-stage required skills via `POST /v1/sessions`. |
| **Compound-query recall** | Depends on the Brain's `search_skills` query wording | A single semantic query on a multi-part prompt can return top-K matches for only one half of the request. Instruct the Brain to split compound queries and add explicit prerequisite notes in skill prose. |
| **Skill-to-MCP coupling** | Decoupled skill and binding resources in Agent Registry | An agent receives the union of MCP servers needed across its skills rather than attaching a server when staging a skill. Keep small tool sets in `MCP_EAGER_SERVERS` to skip lookup turns, and leave larger sets (dozens of servers) lazy via `get_mcp_tool_schema`. |
| **Revocation and freshness** | Skills checked live; bindings cached for one minute (60s) | Revoking a skill in Agent Registry takes effect immediately for subsequent `search_skills` and `GetSkill` calls, plus cold-start or digest re-stage. Binding changes apply once `defaultBindingsCacheTTL` expires or a refresh clears the cache, when `PruneSessionTargets` removes dropped servers. |

See the [forking guide](forking.md) for downstream profile rules, `MCP_EAGER_SERVERS` configuration, and binding setup steps.
