# ADR-0018: Per-turn guardrail budgets and cancellation

## Status

Accepted.

## Context

Autonomous agents running multi-step tool loops and Plan-Execute-Review iterations can stall on slow upstreams, loop on failing tools, or burn unbounded model tokens. A Cloud Run service bounded to `maxScale: 1` also needs deterministic cancellation when an A2A caller invokes `CancelTask`, when an HTTP client disconnects, or when a turn exceeds its time or cost budget.

Without strict synchronization around cancellation, late tool invocations from an abandoned ACP turn can keep executing in Hands or the MCP Auth Proxy, and late text output from a timed-out ACP session can bleed into the caller's next turn.

## Decision

Enforce bounded per-turn wall-clock, tool-call, and token budgets in `internal/coordinator` (`turnBudget`) and coordinate end-to-end cancellation across ACP, Hands MCP, and the loopback MCP Auth Proxy:

1. **Configurable per-turn budgets**:
   - `TURN_TIMEOUT` (default `240s`) starts counting only after `acp.Adapter` acquires a worker slot (`OnSessionAcquired`) so queued sessions are not penalized for slot wait time.
   - `MAX_TOOL_CALLS_PER_TURN` (default `25`; `0` disables) enforces an atomic pre-execution check inside `HandsBridge` and `MCPProxyBridge` (`BeforeToolCall`) before spawning a sandbox or forwarding an upstream MCP call.
   - `MAX_TOKENS_PER_TURN` (default `0`, unlimited) cancels the turn mid-flight when per-turn context token growth from ACP `usage_update` notifications exceeds the threshold, and re-checks final turn totals before returning a response.
2. **Hardened cancellation and session eviction**:
   - Canceling a turn context (via client disconnect, A2A `CancelTask`, or a budget breach) sends ACP `session/cancel`, waits briefly for cancel acknowledgment, and evicts the warm ACP session (or restarts the subprocess if cancel/close hangs) so the next turn re-hydrates cleanly from durable `SessionStore` history.
   - `HandsMCP` and `MCPProxy` reject tool execution once a turn binding is canceled or unbound, preventing orphaned sandbox commands or outbound MCP calls.
3. **Graceful degradation in Plan-Execute-Review mode**:
   - When a later revision iteration exhausts a budget, hits the 15-second plan-mode deadline margin, or hits a transient error after at least one completed candidate exists, the coordinator returns the last verified candidate (still subject to Model Armor response screening) instead of discarding all work.
   - Model Armor response screening runs on its own bounded screening context (`>= 20s`, above Model Armor's 15s client timeout) before the separate 5s detached `context.WithoutCancel` persistence phase (`AppendEvent`, pending plan cleanup), so slow guardrails never fail finished turns or starve persistence.

## Alternatives considered

- **Post-hoc tool counting only**: Allowing tools to execute and canceling after the ACP event arrives permits an extra side effect past `MAX_TOOL_CALLS_PER_TURN`; rejected in favor of pre-execution gating inside `HandsBridge` and `MCPProxyBridge`.
- **Sharing a single 5s post-turn context for screening and persistence**: Caused slow Model Armor responses to trigger spurious fail-closed blocks or `state_error` on finished turns; separated into distinct screening and persistence contexts.

## Consequences

- Operators gain predictable latency, tool-execution, and token cost ceilings configurable via environment variables without modifying agent prompts.
- Evicting canceled ACP sessions trades one warm cache hit on the next turn for deterministic isolation against stale ACP output.
- Budget breaches emit structured `budget_exceeded` errors over SSE (`event: error`) and A2A (`state: "TASK_STATE_FAILED"`, `metadata.error_code: "budget_exceeded"`).
