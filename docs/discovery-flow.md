# Runtime skill and MCP discovery flow

When a prompt arrives in Agent Harness, two separate paths run: the control plane attaches allowed MCP servers before the turn, and the Brain discovers skills during the turn. Separating the logic from the Go wiring below lets you understand how prompts, skills, and tools interact without reading source code first.

## Two operating modes at a glance

**Agent Harness supports a dynamic mode backed by Agent Registry and a static mode backed by local files.**

The two modes share the same control plane, loopback MCP proxy, sandbox isolation, and optional guardrails. They differ in where skills and remote MCP servers come from, and when the harness fetches them.

| Behavior | With Agent Registry | Without Agent Registry |
|---|---|---|
| **Skill source** | Agent Registry catalog (plus any local skills) | Local skills directory bundled with the server |
| **When skills stage** | Lazily during the turn after the Brain searches the catalog | Up front at session start, before the first turn |
| **Remote MCP source** | Agent Registry bindings granted to the agent (plus any static config) | Static MCP configuration file only |
| **Tool schema source** | Pinned schemas stored in Agent Registry (offline listing) | Fetched directly from each upstream MCP server |
| **Catalog search tool** | Attached in read-only mode | Not attached |

**With Agent Registry**

```mermaid
sequenceDiagram
    actor User
    participant CP as Control Plane
    participant AR as Agent Registry
    participant Brain as Brain
    participant Hands as Hands MCP
    participant Proxy as Loopback MCP Proxy
    participant MCP as Remote MCP Servers

    User->>CP: Send prompt
    CP->>CP: Screen prompt (optional guardrails)
    CP->>AR: Read MCP bindings and pinned schemas
    AR-->>CP: Allowed servers, auth refs, schemas
    CP->>Proxy: Register allowed remote MCP targets
    CP->>Brain: Start turn (no dynamic skills staged yet)

    Brain->>AR: Search active skills (via proxy, read-only)
    AR-->>Brain: Ranked authorized skills
    loop For each needed skill
        Brain->>Hands: Request skill staging
        Hands->>CP: Fetch, validate, extract, screen skill
        CP-->>Brain: Return skill instructions and file list
    end

    opt Lazy MCP server
        Brain->>Hands: Look up tool input schema
        Hands-->>Brain: Cached pinned schema
    end
    Brain->>Proxy: Call tool on bound MCP server
    Proxy->>MCP: Inject credentials and forward call
    MCP-->>Proxy: Return result
    Proxy-->>Brain: Return screened result
    Brain-->>CP: Return answer
    CP-->>User: Send screened answer
```

**Without Agent Registry**

```mermaid
sequenceDiagram
    actor User
    participant CP as Control Plane
    participant Brain as Brain
    participant Hands as Hands MCP
    participant Proxy as Loopback MCP Proxy
    participant MCP as Remote MCP Servers

    User->>CP: Send prompt
    CP->>CP: Screen prompt (optional guardrails)
    CP->>CP: Stage and screen all local skills
    CP->>Proxy: Register static remote MCP targets
    CP->>Brain: Start turn (local skills already staged)

    opt Lazy MCP server
        Brain->>Hands: Look up tool input schema
        Hands-->>Brain: Cached upstream schema
    end
    Brain->>Proxy: Call tool on static MCP server
    Proxy->>MCP: Inject credentials and forward call
    MCP-->>Proxy: Return result
    Proxy-->>Brain: Return screened result
    Brain-->>CP: Return answer
    CP-->>User: Send screened answer
```

## Core components and their roles

**Seven components divide orchestration, reasoning, execution, and credential handling across clear trust boundaries.**

| Component | Function |
|---|---|
| **Control plane** | The Go HTTP server that receives prompts, manages sessions and turn budgets, runs guardrails, prepares attached MCP servers, and stages skills. |
| **Brain** | The LLM reasoning engine driven by an agent profile. It searches for skills, chooses tools, writes answers, and holds zero raw remote credentials. |
| **Hands and Hands MCP** | An isolated execution sandbox paired with a local loopback MCP server. The Brain calls Hands MCP to stage skills, inspect lazy tool schemas, read or write workspace files, run sandboxed scripts, and emit optional structured outputs. |
| **Loopback MCP proxy** | A local proxy inside the control plane that sits between the Brain and all remote MCP servers. It serves cached or pinned tool schemas, injects fresh per-request credentials, handles user consent interrupts, and removes revoked servers. |
| **Agent Registry** | The managed catalog storing skills, MCP server tool schemas, and bindings that authorize an agent to call specific MCP servers. It also exposes a read-only catalog MCP server for live search. |
| **Skills** | Versioned instruction bundles (plus optional helper scripts) that teach the Brain how to run a specific workflow. Staging a skill extracts its files into the session workspace and returns its instructions to the Brain. |
| **MCP bindings** | Explicit links in Agent Registry connecting one agent identity to one target MCP server and its authentication provider. Bindings define which remote servers the control plane attaches to a session. |

Optional **guardrails** (Model Armor) wrap prompts, staged skill instructions, tool outputs, and final answers. Optional **user-delegated auth** (such as Auth Manager or OBO token exchange) supplies per-user tokens to the loopback MCP proxy when a remote MCP server accesses private user data.

## What happens to a prompt

**The control plane fixes the security perimeter before the turn, and the Brain performs all dynamic skill and tool decisions inside that perimeter.**

### Preparing the turn

When a prompt arrives, the control plane screens the text with guardrails (if enabled) and configures the session before waking the Brain:

1. The control plane decides which skills to stage ahead of time. If the caller requested specific skills when creating the session, it stages those immediately. Otherwise, without Agent Registry it stages all local skills; with Agent Registry enabled, it stages only local skills (if any) and leaves dynamic catalog skills unstaged.
2. The control plane verifies any skills already staged in the session workspace against recorded file digests. If a container restarted or a file changed unexpectedly, it removes the copy, stages a fresh one, and screens it again when guardrails are enabled.
3. The control plane builds the allowed MCP server list by combining Hands MCP, any static remote MCP servers, and (when enabled) the hosted Agent Registry MCP server plus all MCP bindings granted to the agent. It caches binding lookups for one minute unless a caller triggers a refresh.
4. The control plane registers each remote server behind the loopback MCP proxy and drops any server whose binding was removed. The Brain cannot see or bypass this proxy, so raw tokens and API keys stay inside the control plane.
5. The control plane marks Hands MCP and any configured eager servers as eager and loads their tool schemas into the Brain context right away. All other attached MCP servers stay lazy to preserve context budget.

### Discovering and staging skills

Without Agent Registry, the harness skips this phase because the control plane already staged all local skills in the workspace. With Agent Registry enabled, the control plane runs no pre-LLM router; instead, the Brain drives discovery during the turn:

1. Following the instructions in its agent profile, the Brain queries Agent Registry to search active skills using semantic or keyword search. Agent Registry applies per-skill IAM access controls and returns only authorized metadata and descriptions, not full skill archives.
2. The control plane restricts calls to the catalog MCP server to read-only operations and blocks mutating registry calls from untrusted prompts.
3. For each skill the Brain wants to use, it asks Hands MCP to stage that skill. The control plane downloads the immutable archive from Agent Registry, checks it for unsafe paths or duplicate entries, extracts it into the session workspace, screens the instructions with guardrails, and returns the instructions plus the staged file list.

### Invoking MCP tools

Skills do not attach MCP servers to a session. The control plane attaches every remote MCP server the Brain can call during turn preparation. No tool exists to attach an unbound server mid-turn; even if the Brain searches the MCP catalog (which supports keyword search only, without per-resource IAM filtering) and finds another server, it cannot connect to or call it.

When the Brain chooses a tool on a lazy server, it first calls Hands MCP to inspect the cached input schema, then calls the tool through the loopback MCP proxy. Under Agent Registry mode, the proxy answers tool-list requests from pinned registry schemas without touching the upstream server.

The proxy opens the upstream call, injects credentials, and requests user consent only when the Brain invokes a tool that needs it. If the user has not yet granted consent, the turn pauses and returns an authorization prompt to the caller.

### Handling prompts with multiple skills

In default direct mode, Agent Harness runs no separate skill planner or dependency graph. The Brain coordinates multiple skills inside its own tool-calling loop (bounded by turn timeout and tool-call limits) in three ways:

1. A single broad catalog search returns multiple ranked skills, and the Brain stages each one in parallel or in sequence.
2. The Brain breaks a compound prompt into sub-topics, runs separate catalog searches, and stages matching skills as it goes.
3. A staged skill's instructions state that it runs after another skill, which prompts the Brain to search for and stage the prerequisite if it loaded the downstream skill first.

Two control-plane patterns add stronger ordering when direct mode is not enough:

1. In opt-in plan-execute-review mode, the Brain first drafts an ordered plan with acceptance criteria under a read-only policy that allows catalog search while blocking skill staging. It then stages skills during execution, and an independent reviewer checks the finished result.
2. For mandatory governance checks such as compliance review or human approval before a mutating action, do not rely on the Brain picking a skill. Have the Brain emit a structured output artifact and enforce the gate in the calling application or backend, such as routing the proposal to a separate reviewer agent.

### Choosing which MCP server and tool to use

Inside the boundary of already-attached MCP servers, the Brain selects tools from three layered signals:

1. Staged skill instructions name the target MCP server and tool names. One skill can use tools from multiple attached MCP servers, and multiple skills share the same attached server set.
2. The agent profile can map user intents to specific attached MCP servers and specify preferred tools.
3. Cached or pinned tool schemas supply tool names, descriptions, and input definitions, either loaded eagerly up front or fetched on demand for lazy servers.

## Tradeoffs and scaling considerations

**Prompt-driven skill discovery and decoupled MCP bindings keep the control plane small, at the cost of softer orchestration guarantees.**

| Dimension | Current behavior | Implication and mitigation |
|---|---|---|
| **Discovery enforcement** | Prompt-driven through the agent profile, not enforced by the control plane | When domain MCP servers are eager, the Brain already sees their schemas and can call them without staging a skill first. Pair clear profile rules with evaluations, or pre-stage required skills at session creation. |
| **Compound-query recall** | Depends on the Brain's search query wording | One semantic query on a multi-part prompt can return matches for only one half of the request. Instruct the Brain to split compound queries and list prerequisites inside skill prose. |
| **Skill-to-MCP coupling** | Skills and bindings are separate resources in Agent Registry | An agent holds the union of MCP servers needed across its skills rather than attaching a server when staging a skill. Keep small server sets eager to save lookup turns, and leave larger sets (dozens of servers) lazy. |
| **Revocation and freshness** | Skills query live; bindings cache for one minute | Revoking a skill takes effect on the next search or staging call (and on restart or digest checks). Binding changes apply once the one-minute cache expires or a refresh runs, when the proxy drops removed servers. |

## Implementation wiring reference

Readers who only need the conceptual flow can stop here. This table maps each concept above to its Go implementation, configuration knob, and design record.

| Concept or step | Code location | Configuration or default | Reference |
|---|---|---|---|
| **Session skill staging** | `resolveAndStageProvidersWithSpecs` in [`providers.go`](../internal/coordinator/providers.go) | `STATIC_SKILLS_DIR`, `POST /v1/sessions` `skills` field, `AGENT_REGISTRY_ENABLED`, `AGENT_REGISTRY_MCP_URL` | [ADR-0003](adr/0003-pluggable-tool-and-skill-providers.md) |
| **Registry search hint** | Context hint wiring in [`wiring.go`](../cmd/server/wiring.go) | `GOOGLE_CLOUD_PROJECT`, `AGENT_REGISTRY_LOCATION` | [ADR-0003](adr/0003-pluggable-tool-and-skill-providers.md) |
| **Read-only catalog gate** | `DefaultPermissionPolicyConfig` in [`permission.go`](../internal/brain/acp/permission.go) | Allows `list_`, `get_`, `search_`, and `fetch_` prefixes | [ADR-0003](adr/0003-pluggable-tool-and-skill-providers.md) |
| **Lazy skill staging tool** | `stage_skill` in [`mcp.go`](../internal/hands/mcp.go) | Extracts to `/workspaces/<session_id>/.agents/skills/<name>/`; `lazy_stage_skill` provenance | [ADR-0003](adr/0003-pluggable-tool-and-skill-providers.md) |
| **Digest and restart checks** | `ensureSessionSkillsStaged` in [`providers.go`](../internal/coordinator/providers.go) | Re-stages missing or modified files; re-screens via Model Armor | [ADR-0008](adr/0008-model-armor-dual-layer-guardrails.md) |
| **Turn MCP assembly** | `prepareSessionProviders` in [`turn_runner.go`](../internal/coordinator/turn_runner.go) and `buildSessionMCPSpecs` in [`providers.go`](../internal/coordinator/providers.go) | `STATIC_MCP_CONFIG`, `AGENT_REGISTRY_BINDINGS_LOCATION` | [Architecture](spec/02-architecture.md) |
| **Binding lookup and cache** | `ListBoundMCPServers` in [`agentregistry.go`](../internal/providers/agentregistry.go) | `defaultBindingsCacheTTL` (60s); cleared on `refreshProviders` | [ADR-0014](adr/0014-on-behalf-of-mcp-auth-and-loopback-proxy.md) |
| **Loopback MCP proxy** | [`proxy.go`](../internal/mcpproxy/proxy.go) (`PruneSessionTargets`) | Pinned `Service.mcpServerSpec` or `McpServer.tools`; lazy 3LO consent (`auth_required`) | [ADR-0022](adr/0022-registry-authoritative-mcp-tool-schemas.md) |
| **Eager vs. lazy schemas** | `newSessionMetaBuilder` in [`adapter.go`](../internal/brain/agy/adapter.go) | `hands` plus `MCP_EAGER_SERVERS` in `eagerMcpServers`; lookup via `get_mcp_tool_schema` | [Forking guide](forking.md) |
| **Turn budgets and profile** | [`config.go`](../internal/config/config.go) | `MAX_TOOL_CALLS_PER_TURN` (25), `TURN_TIMEOUT` (four minutes, 240s), `HARNESS_AGENT_FILE` ([`default.md`](../agents/default.md)) | [Functional spec](spec/01-functional.md) |
| **Plan-execute-review** | Coordinator turn loop; planning denies `stage_skill` in [`mcp.go`](../internal/hands/mcp.go) | `execution_mode` set to `plan_execute_review` | [ADR-0013](adr/0013-opt-in-plan-execute-review-mode.md) |
| **Structured outputs** | Loopback Hands output tool | Optional or required Draft 2020-12 JSON Schema | [ADR-0020](adr/0020-configurable-structured-output-schemas.md) |
