# ADR-0020: Configurable structured output schemas

## Status

Accepted. Extended by [ADR-0021](0021-optional-google-chat-adapter.md) (Card v2 rendering of A2A `DataPart` artifacts in the optional Google Chat companion adapter).

## Context

Downstream agents built on `agent-harness` frequently need typed JSON outputs rather than free-flowing Markdown alone:

- **Deterministic machine-to-machine agents** (such as independent compliance reviewers, classifiers, or triage workers) must emit a validated JSON object on every turn.
- **Mixed-mode conversational agents** (such as a portfolio copilot) stream ordinary Markdown prose for general Q&A ("what can you do?"), and conditionally emit a typed structured payload (such as a trade proposal card) alongside narrative prose when an action is warranted.

Without platform support, every downstream application has to prompt-engineer fenced JSON blocks inside `agents/*.md`, maintain regex extractors and fence-strippers in its BFF, handle validation only after the turn finishes, and forego standard A2A v1.0 `DataPart` interoperability.

Because `agy acp` does not currently expose Gemini's `generationConfig.responseSchema` parameter over ACP JSON-RPC, enforcement must live in the Go control plane in a way that stays harness-agnostic across `agy` and future ACP backends.

## Decision

Add an opt-in, environment-configured JSON Schema output contract in `internal/outputschema` enforced through a synthetic loopback Hands MCP tool, Coordinator repair/guardrail hooks, and A2A v1.0 `DataPart` artifacts. When `HARNESS_OUTPUT_SCHEMA_FILE` is unset, `agent-harness` preserves its existing free-flowing text behavior with zero token or protocol overhead.

1. **Configuration surface (environment variables + standalone `.schema.json`):**
   - `HARNESS_OUTPUT_SCHEMA_FILE`: path to a JSON Schema (Draft 2020-12) file (`<= 128 KiB`, root `"type": "object"`). Compiled and validated fail-fast at startup using `github.com/google/jsonschema-go/jsonschema` (Google-maintained, zero third-party transitive dependencies). External `$ref`/`$dynamicRef` URIs are rejected before compilation to prevent SSRF or host file reads.
   - `HARNESS_OUTPUT_SCHEMA_MODE`: `"optional"` (default when schema file is set, enabling mixed-mode conversational + conditional structured turns) or `"required"` (enforcing a valid structured payload on every completed turn). Setting mode without a schema file fails startup.
   - `HARNESS_OUTPUT_ARTIFACT_NAME` (default `structured_output`), `HARNESS_OUTPUT_TOOL_NAME` (default `emit_structured_output`, rejecting collisions with built-in Hands tools), `HARNESS_OUTPUT_MAX_RETRIES` (default `1`, max `2`), and `HARNESS_OUTPUT_MAX_BYTES` (default `32768`, range `1024..49152`).
2. **Loopback Hands MCP tool & ACP permission allowlist:**
   - When configured, `internal/hands.MCPServer` advertises the structured output tool in `tools/list` with the configured JSON Schema as its `inputSchema`, validates calls synchronously against payload size and schema constraints, returns exact field-level errors (`isError: true`) so the model self-corrects inside the same turn, and records the canonical validated JSON via `TurnBindingOptions.OnStructuredOutput` (last valid call wins; invalid calls do not clobber a prior valid capture).
   - Calls are denied during Plan-Execute-Review's read-only planning phase (`ReadOnly: true`) and remain subject to `BeforeToolCall` (`MAX_TOOL_CALLS_PER_TURN`).
   - `cmd/server/main.go` appends the configured `ToolName` to `acp.DefaultPermissionPolicyConfig().HandsAllowedTools` only when an output schema is active, preserving strict `kind` checks and rejecting unknown `hands` tools.
3. **Coordinator enforcement, Model Armor screening & persistence:**
   - The control plane injects a concise `ContextHint` matching `optional` or `required` mode.
   - In `required` mode, text deltas are buffered until a valid output is captured; if the model finishes without calling the output tool, the Coordinator runs up to `HARNESS_OUTPUT_MAX_RETRIES` bounded repair turns (respecting `TURN_TIMEOUT` margin and token/tool budgets). If still unsatisfied, it evicts the warm ACP session, skips persisting the failed assistant turn, and fails closed with `ErrCode: "output_schema_violation"`.
   - In `finishTurn`, Model Armor `StageModelResponse` screens both `FinalText` (when non-empty) and the canonical serialized JSON payload so structured outputs cannot bypass output guardrails.
   - When `FinalText` is empty in strict mode, a bounded summary of the structured output is stored in assistant session history so multi-turn context stays coherent.
4. **Transport & discovery contracts:**
   - **A2A v1.0:** Completed turns with a captured output emit a named `a2aArtifact` carrying a `DataPart` (`data` + `mediaType: "application/json"`) plus `metadata.schema_id` and `metadata.schema_sha256`, alongside the `"response"` `TextPart` artifact whenever narrative text is non-empty (and on `Status.Message.Parts` if `FinalText` is empty). Streaming `SendStreamingMessage` emits each artifact via `artifactUpdate`. `output_schema_violation` maps to `TASK_STATE_FAILED` with `metadata.error_code = "output_schema_violation"`. `sanitizeA2ATaskForStorage` bounds oversized `Data` parts inside the 64 KiB persisted task limit.
   - **Agent Card & Health:** `/.well-known/agent-card.json` advertises `application/json` in `defaultOutputModes` when configured (`application/json` first in `required` mode). `GET /v1/health` reports `output_schema_mode` and `output_artifact_name`.
   - **REST + SSE:** Emits a `structured_output` SSE event before `done` and includes `structured_output` on the `done` payload.
   - **Observability:** Records `harness.output_schema.*` span attributes and trajectory fields (`output_schema_mode`, `output_emitted`, `output_validation_errors`, `output_repair_attempts`).

## Alternatives considered

- **Declaring schema configuration inside `agents/*.md` YAML frontmatter:** `stageAgentProfile` writes `profile.Raw` verbatim to `~/.gemini/config/agents/<name>.md` for `agy`. Custom frontmatter would require a YAML rewriter/stripper and break compatibility with standalone `agy`. Environment variables pointing to a `.schema.json` file match `HARNESS_AGENT_FILE` and `STATIC_MCP_CONFIG`.
- **Post-turn regex / JSON fence extraction in the control plane:** Brittle against model formatting drift, forces prose buffering even in optional chat mode, and lacks in-turn schema error feedback.
- **Second LLM formatter call using native Gemini `responseSchema`:** Adds latency, cost, and direct Vertex SDK coupling to the core turn path, and risks a second model distorting authoritative numbers produced by tool calls.

## Consequences

- Downstream applications built on `agent-harness-brain-base` (Option A) can delete custom regex fence extractors and JSON-formatting prompt boilerplate while preserving domain-level trust-boundary validation in their BFF.
- Unconfigured deployments (including the default weather demo) behave identically to prior releases with zero additional tool declarations or runtime overhead.
- Adds one focused Go module dependency (`github.com/google/jsonschema-go`) with zero third-party transitive dependencies.
- Multi-schema manifests and per-request schema overrides remain deferred; because each schema already emits a named A2A artifact, extending to multiple schemas later is purely additive.
