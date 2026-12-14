# ADR-0009: Forkable agent profiles and custom system prompts

## Status

Accepted.

## Context

By default, `agy acp` launches with a coding-assistant system prompt (covering diffs, terminal workflows, git, and IDE conventions) and a full set of built-in host coding tools (`run_command`, `edit_file`, `write_file`, `read_file`, etc.). When Agent Harness runs headless on Cloud Run, that default profile is a poor fit:

1. Typical Cloud Run workloads execute business processes, call MCP tools, and follow domain `SKILL.md` instructions (such as the weather-briefing proving sample, or downstream forks like `portfolio-copilot`), rather than editing a local source repository.
2. Shipping the default coding system prompt and coding tool declarations wastes input tokens on every turn and adds latency.
3. Relying solely on the ACP permission gate (ADR-0002) denies host coding tools *after* the model attempts to call them, rather than removing those tools from the model's tool schema up front.
4. Forking Agent Harness into a new domain agent should require swapping a declarative agent profile file (and domain skills/MCP configs), not editing Go control-plane code.

Empirical testing against `agy v1.5.25` confirmed how `agy acp` handles custom profiles:

- Neither `agy` nor `agy acp` has a built-in CLI "knowledge work" mode (Jetski Web's Knowledge Work layout is UI-only).
- Custom Markdown agents placed under `$HOME/.gemini/config/agents/<name>.md` (compatible with the distroless Brain container's `HOME=/tmp`) replace the default coding system prompt via `#` H1 sections, preserve the standard `mcp_servers` and `skills` prompt sections, and strip all built-in host coding tools when `tools: []` is set.
- Dynamic ACP `session/new` MCP servers (`hands`, `agentregistry`) require **both** `inheritMcp: true` in the agent frontmatter **and** the `--process-per-session` flag on `agy acp`. Without `--process-per-session`, ACP passes session MCP servers in a per-turn overlay that conflicts with a custom agent's `CustomizationDiscovery` (`server hands is not allowed in this context`).
- Because `--process-per-session` spawns a worker process per active ACP session, the Go ACP adapter must bound active ACP sessions and call `session/close` when evicting idle sessions so the 2 GiB Cloud Run container cannot leak worker processes.

## Decision

Introduce a declarative, forkable agent profile mechanism wired behind the existing `brain.Harness` seam:

1. **Repo-level agent profile (`agents/default.md`)**:
   - Ship a default non-coding Markdown profile at `agents/default.md` tailored to the weather-briefing proving scenario (`name: agent-harness-default`, `tools: []`, `inheritMcp: true`, `inheritCustomizations: false` so untrusted workspace `.agents/` files cannot inject host customizations while the Go control plane explicitly stages and exposes skills through Hands).
   - Split `deploy/Dockerfile.brain` into a clean reusable `base` target (`agent-harness-brain-base`, with an empty `/app/agents/` and `/app/skills/` for downstream `FROM` consumers) and a default `demo` target that bakes `agents/`, `skills/weather-briefing/`, and `deploy/mcp-maps.json` via the `demo-assets` stage. Forking Agent Harness to a new domain requires extending the `base` image with a custom `/app/agents/*.md` profile (or editing `agents/default.md` in a full fork and setting `HARNESS_AGENT_FILE`) without changing Go code.
2. **Configuration (`internal/config`)**:
   - Add `HARNESS_AGENT_FILE` (path to the Markdown agent profile; when unset or empty, auto-discovers `./agents/default.md` if present, or `/app/agents/default.md` in the Brain container; setting it explicitly to `none` disables profile loading and reverts to the default `agy` agent).
   - Add `HARNESS_MAX_ACTIVE_SESSIONS` (integer, default `2` when `--process-per-session` is active) to bound concurrent ACP worker processes inside the container.
   - Surface the active profile name as `"agent"` in `GET /v1/health` (and log it at startup).
3. **Native `agy` profile staging & bounded worker lifecycle (`internal/brain/agy`, `internal/brain/acp`)**:
   - Parse the profile's YAML frontmatter (`name`, `description`) and Markdown body in `internal/brain/profile.go` (pure stdlib parser, zero new dependencies).
   - On `agy.Adapter.Start`, stage the profile into `$HOME/.gemini/config/agents/<name>.md` and ensure `HARNESS_ARGS` always includes `--process-per-session` (even when `HARNESS_AGENT_FILE=none`, logging a warning if no profile is loaded) plus `--agent <name>` when a profile is configured.
   - Add `Client.CloseSession(ctx, sessionID)` (`session/close`) to `internal/brain/acp`.
   - Maintain a bounded LRU of active logical sessions in `agy.Adapter`: before opening a new ACP session beyond `MaxActiveSessions` (or on `RefreshSession`), close the oldest ACP session via `session/close`. Because `SessionStore` persists turn history and `BuildHydratedPrompt` re-hydrates cold-start sessions, worker eviction is transparent to callers.
   - Keep the existing ACP permission gate (ADR-0002) active as defense-in-depth even though built-in host coding tools are stripped from the model schema.
4. **Harness portability**:
   - Expose `SystemPrompt` on `brain.TurnRequest` / adapter options (parsed from the Markdown body of `HARNESS_AGENT_FILE`) so future non-`agy` ACP adapters (such as `pi-acp`) reuse the same profile file without adopting `agy`-specific frontmatter.

## Alternatives considered

1. **Passing `_meta.antigravity.systemPrompt.append` on ACP `session/new`**: `agy acp` supports appending a prompt section on the default agent, which avoids `--process-per-session`. However, it only *appends* onto the default coding persona and leaves all built-in host coding tools declared to the model, losing the token, latency, and schema-hardening benefits.
2. **Prepending persona instructions in `BuildHydratedPrompt` user messages**: Portable across harnesses, but puts persona instructions in the user turn rather than the system prompt, still pays for the full default coding prompt, and still exposes built-in host coding tools.
3. **Using `excludeDefaultComponents: true` in the custom agent**: Strips *all* default prompt sections including `mcp_servers` and `skills`, requiring manual re-specification of MCP and skill prompt glue. Keeping `excludeDefaultComponents: false` with `tools: []` and `inheritMcp: true` strips all host coding tools while retaining native MCP and skill prompt wiring.

## Consequences

- Setting `tools: []` removes built-in host coding tools (`run_command`, `read_file`, `write_file`, `edit_file`) from the model's function-calling schema so prompt injection cannot invoke them even before the ACP permission gate runs. Paired with `--process-per-session`, each active session runs in an isolated `agy` worker process alongside the existing ACP permission gate, distroless Brain container, and credential-free Hands sandboxes.
- Replacing the default coding prompt and removing ~10 to 15 coding tool schemas cuts input tokens on every model call and avoids wasted round-trips debating or retrying denied host tools.
- `--process-per-session` adds a one-time worker spawn cost on the first turn of a cold ACP session. Multi-turn conversations reuse warm workers (up to `HARNESS_MAX_ACTIVE_SESSIONS`, default `2`), while idle workers evict via `session/close` to keep memory bounded inside the 2 GiB Cloud Run container.
- Forking Agent Harness for a new domain agent becomes a single-file persona change (`agents/default.md`) plus domain skills and MCP servers.
