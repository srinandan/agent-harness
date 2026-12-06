# ADR-0011: Agent trajectory completeness and skill revision provenance

## Status

Accepted (implemented in #48, closes #44).

## Context

ADR-0007 introduced OpenTelemetry GenAI observability (`invoke_agent`, `execute_tool`, `harness.sandbox.*`, `guardrail.check`, and token accounting). That foundation covers operational health, but four gaps prevent faithful trajectory reconstruction, skill auditability, and downstream evaluation:

1. **Missing skill revision and UID traceability**: Agent Registry `Skill` resources carry an immutable system-assigned `uid` (UUID), a canonical `skillId` URN, and an immutable `defaultRevision` resource name (`projects/.../locations/.../skills/<id>/revisions/rev-<id>`). Today, `internal/providers/agentregistry.go` does not unmarshal `uid` or `skillId`, `providers.Skill` and `hands.StagedSkillResult` omit `UID`, and neither session pre-staging nor lazy `stage_skill` MCP calls emit trace spans or structured log records capturing which exact skill revision executed during a turn. When a skill rolls to a new revision in Agent Registry, operators cannot correlate quality changes, failures, or audit queries back to the exact skill `uid` and revision used.
2. **Dropped tool arguments**: `internal/api/server.go` passes tool call arguments into `telemetry.GenAI.StartToolCall`, but `StartToolCall` never records them on spans or OTel log events. Without tool inputs, trajectory reviewers and evaluators cannot determine whether a failure came from a bad tool invocation or a broken tool.
3. **Detached loopback Hands MCP spans**: Loopback requests to `internal/hands/mcp.go` (`sandbox_exec`, `stage_skill`, `sandbox_read_file`, and `tool_output` guardrail screening) derive their span context from the incoming loopback HTTP request rather than the active turn's `invoke_agent` span, leaving sandbox and tool-output spans orphaned in Cloud Trace.
4. **No canonical turn `Trajectory` and dropped ACP `plan` updates**: `internal/brain/acp/client.go` ignores ACP `sessionUpdate: "plan"` notifications, and `executeTurn` streams events without assembling an in-memory structured `Trajectory` record that downstream components (sampled online eval in ADR-0012, Plan-Execute-Review in ADR-0013) can consume.

## Decision

Extend the control plane, skill providers, Hands MCP server, and OpenTelemetry GenAI instrumentation to capture a complete, trace-correlated turn trajectory with immutable skill provenance:

1. **Skill provenance across providers, Hands, traces, and logs**:
   - Extend `providers.Skill` and `hands.StagedSkillResult` with `UID`, `SkillID`, and `RevisionID` (the short revision segment parsed from `Revision`), alongside existing `Name`, `Revision`, and `Source`.
   - Unmarshal `uid` and `skillId` from Agent Registry `Skill` responses in `internal/providers/agentregistry.go`.
   - For static local skills (`internal/providers/static.go`), compute a deterministic `sha256:<hex>` content digest over the sorted skill bundle files as `Revision` (with `Source: "static"` and empty `UID`) so local and registry skills share one provenance contract.
   - Emit a `skill.stage` child span (when a turn is active) and a structured `slog` record (`skill_staged`) on both session pre-staging (`stage_trigger: "session_init"`) and lazy `stage_skill` MCP invocations (`stage_trigger: "lazy_stage_skill"`), recording:
     - `harness.skill.name`
     - `harness.skill.uid`
     - `harness.skill.skill_id`
     - `harness.skill.revision` (full resource name or `sha256:...` digest)
     - `harness.skill.revision_id` (short `rev-...` ID or truncated digest)
     - `harness.skill.source` (`"agent-registry"` or `"static"`)
   - Attach staged skill provenance entries (`name`, `uid`, `revision_id`, `source`) to the turn's `invoke_agent` span events and canonical `Trajectory` record so Cloud Trace, Cloud Logging, and downstream evaluation scores can be filtered directly by skill `uid` and revision.

2. **Complete tool and plan telemetry**:
   - In `telemetry.GenAI.StartToolCall`, record bounded/truncated tool arguments on a `gen_ai.tool.call.arguments` OTel log event (or span attribute) gated behind `OTEL_GENAI_CAPTURE_CONTENT=true`, matching the existing privacy gate used for `gen_ai.user.message`, `gen_ai.assistant.message`, and `gen_ai.tool.message`.
   - Map ACP `sessionUpdate: "plan"` notifications in `internal/brain/acp/client.go` into a canonical `brain.EventPlan` event (`event: plan`) rather than dropping them.

3. **Loopback Hands MCP trace correlation**:
   - Register the active turn's `trace.SpanContext` per `session_id` on `hands.MCPServer` for the duration of `executeTurn` (safe because PR #38 serializes turns per session). When a loopback `/mcp/{session_id}` request arrives without an inbound W3C `traceparent` header, attach the active turn's span context so `stage_skill`, `sandbox_exec`, and `tool_output` guardrail checks nest cleanly under `invoke_agent`.

4. **Canonical per-turn `Trajectory` record**:
   - Assemble an in-memory `Trajectory` struct inside `executeTurn` containing: `TraceID`, `SessionID`, `Scope`, `RequestModel`, `ResponseModel`, `UserMessage`, `MemoriesInjected`, `StagedSkills` (with `Name`, `UID`, `Revision`, `RevisionID`, `Source`), ordered `Steps` (`thought`, `plan`, `tool_call` with args, `tool_result` with status/output/latency, `guardrail`), `FinalText`, `Usage`, `Duration`, and terminal `Status`/`Error`.
   - Keep `SessionStore` focused on conversational turn history (`user` / `assistant`) to avoid bloating GEAP session state with large raw tool payloads; trajectory artifacts are consumed in memory by telemetry, online evaluation (ADR-0012), and Plan-Execute-Review verification (ADR-0013).

## Alternatives considered

1. **Relying only on Agent Registry audit logs to infer skill revisions**: Cloud Audit Logs record which revision was fetched at a timestamp, but cannot reliably link a specific `GET .../revisions/rev-...` download (especially when served from the 64-entry LRU cache in `AgentRegistryProvider`) to an individual `invoke_agent` trace or evaluation score.
2. **Storing full tool outputs and thoughts in GEAP `SessionStore`**: Persisting multi-kilobyte tool outputs and raw thoughts inside `SessionStore` would increase GEAP payload size, slow session hydration on cold starts, and duplicate telemetry storage. Keeping an in-memory `Trajectory` plus correlated OTel spans/logs avoids state bloat while preserving full observability.
3. **Forcing W3C `traceparent` injection inside `agy` subprocess flags**: `agy acp` does not expose a generic per-turn outbound HTTP header hook for loopback MCP calls without recreating the MCP session. Correlating by `session_id` inside the same Go control-plane process is zero-overhead, harness-agnostic, and works identically for future adapters like `pi-acp`.

## Consequences

- **End-to-end skill traceability**: Every trace, structured log, and online evaluation score can be sliced by exact Agent Registry skill `uid` and immutable `revision`, enabling immediate root-cause analysis when a skill revision introduces a regression or policy issue.
- **Unified trace trees**: Cloud Trace displays `invoke_agent` -> `execute_tool` -> `stage_skill` / `sandbox_exec` -> `guardrail.check` in one unbroken hierarchy without orphaned loopback spans.
- **Privacy preserved by default**: Tool arguments and message contents remain gated behind `OTEL_GENAI_CAPTURE_CONTENT=true`, while structural metadata (skill `uid`, skill `revision`, tool names, statuses, latencies, and guardrail verdicts) is always captured safely.
- **Foundation for eval and plan mode**: The canonical `Trajectory` struct unlocks ADR-0012 (online eval) and ADR-0013 (Plan-Execute-Review) with zero extra hot-path network calls.
