# ADR-0018: Per-turn guardrail budgets and cancellation

## Status

Accepted.

## Context

Autonomous agents running multi-step tool loops and Plan-Execute-Review iterations can stall on slow upstreams, loop on failing tools, or burn unbounded model tokens. A Cloud Run service bounded to `maxScale: 1` also needs deterministic cancellation when an A2A caller invokes `tasks/cancel`, when an HTTP client disconnects, or when a turn exceeds its time or cost budget.

Without strict synchronization around cancellation, late tool invocations from an abandoned ACP turn can keep executing in Hands or the MCP Auth Proxy, and late text output from a timed-out ACP session can bleed into the caller's next turn.

## Decision

Enforce bounded per-turn wall-clock, tool-call, and token budgets in `internal/coordinator` (`turnBudget`) and coordinate end-to-end cancellation across ACP, Hands MCP, and the loopback MCP Auth Proxy:

1. **Configurable per-turn budgets**:
   - `TURN_TIMEOUT` (default `240s`) starts counting only after `acp.Adapter` acquires a worker slot (`OnSessionAcquired`) so queued sessions are not penalized for slot wait time.
   - `MAX_TOOL_CALLS_PER_TURN` (default `0`, unlimited) enforces an atomic pre-execution check inside `HandsBridge` and `MCPProxyBridge` (`BeforeToolCall`) before spawning a sandbox or forwarding an upstream MCP call.
   - `MAX_TOKENS_PER_TURN` (default `0`, unlimited) cancels the turn mid-flight when ACP streams `usage_update` notifications exceeding the threshold and re-checks final turn totals before returning a response.
2. **Hardened cancellation and session eviction**:
   - Canceling a turn context (via client disconnect, A2A `tasks/cancel`, or a budget breach) sends ACP `session/cancel`, waits briefly for cancel acknowledgment, and evicts the warm ACP session so the next turn re-hydrates cleanly from durable `SessionStore` history.
   - `HandsMCP` and `MCPProxy` reject tool execution once a turn binding is canceled or unbound, preventing orphaned sandbox commands or outbound MCP calls.
3. **Graceful degradation in Plan-Execute-Review mode**:
   - When a later revision iteration exhausts a budget or hits a transient error after at least one completed candidate exists, the coordinator returns the last verified candidate (still subject to Model Armor response screening) instead of discarding all work.
   - Post-turn state persistence (`AppendEvent`, pending plan cleanup) and telemetry flushes run on a short-timeout `context.WithoutCancel` context so durable session records stay consistent even if the client disconnects as the turn finishes.

## Consequences

- Operators gain predictable latency, tool-execution, and token cost ceilings configurable via environment variables without modifying agent prompts.
- Evicting canceled ACP sessions trades one warm cache hit on the next turn for deterministic isolation against stale ACP output.
- Budget breaches emit structured `budget_exceeded` errors over SSE (`event: error`) and A2A (`state: "failed"`, `metadata.error_code: "budget_exceeded"`).
