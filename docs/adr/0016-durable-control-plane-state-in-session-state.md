# ADR-0016: Durable control plane state in sessionState

## Status

Accepted. Supersedes the in-memory-only task tracking trade-off in [ADR-0010](0010-a2a-protocol-endpoint-and-agent-card.md).

## Context

Cloud Run scales Agent Harness to zero when idle and can replace container instances between user turns. Early releases kept paused Plan-Execute-Review plans, A2A task records, and pending 3LO OAuth consent state only in process memory. When a container restarted between turns, a caller attempting to approve a pending plan, poll `tasks/get`, cancel a paused task, or finalize a 3LO consent callback lost state.

Adding a second database alongside GEAP Sessions would complicate setup, credentials, and operational footprint for every fork. GEAP Sessions already exposes a mutable `sessionState` JSON map on each session resource.

## Decision

Persist durable control plane workflow state inside `state.Session.State` (backed by GEAP `sessionState` via `UpdateSessionState` and mirrored by `InMemoryStore` locally):

1. **Reserved metadata protection**: `state.IsReservedStateKey` protects immutable session metadata (`scope`, `owner_subject`, `model`, `use_registry`, `execution_mode`, `loaded_skills`, `loaded_mcp_servers`) so callers cannot overwrite ownership or configuration through `UpdateSessionState`.
2. **Per-session serialized patches and explicit key deletion**: `geap.Client.UpdateSessionState` serializes concurrent patches per session ID to avoid read-modify-write races, sends explicit JSON `null` values for keys set to `nil` so deletion works under both merge and replace semantics, and surfaces GEAP 8 MiB payload limit errors clearly.
3. **Control plane keys**:
   - `pending_plan` holds paused Plan-Execute-Review plans (`Plan`, original goal, model, max iterations) across cold starts until approved, revised, rejected, or canceled.
   - `a2a_tasks` stores up to 20 sanitized recent A2A tasks per session (each capped at 64 KiB). `sanitizeA2ATaskForStorage` strips inline file bytes (preserving `workspace_path`, `size_bytes`, and `sha256` references) and strips single-use consent secrets (`consent_url`, `consent_nonce`, `uid`). Harness-minted task IDs embed the owning `session_id` so `tasks/get` and `tasks/cancel` resolve in one lookup after cold starts, with a bounded negative miss cache and owner-scoped `ListSessions` fallback for custom caller task IDs.
   - `pending_consent` binds an outstanding 3LO consent nonce, Auth Manager UID, and auth provider ID to the session owner until `POST /v1/auth/finalize` or `GET /v1/auth/callback` completes.
4. **Pagination and multi-tenant listing**: `ListSessions` filters by `owner_subject` and optional `scope`, using composite cursors (`pageToken` + item offset) in `geap.Client` so filtered pages never skip or duplicate sessions.

## Consequences

- Paused plans, A2A tasks, and pending 3LO consent records survive Cloud Run scale-to-zero and instance replacement without provisioning an external database.
- `InMemoryStore` and `geap.Client` share a conformance test suite (`internal/state/statetest`) verifying parity across `CreateSession`, `GetSession`, `ListSessions`, `UpdateSessionState`, `AppendEvent`, and `DeleteSession`.
- Storing workflow metadata in `sessionState` requires strict payload hygiene (no raw file blobs, no consent secrets, bounded task history) to stay well under GEAP's 8 MiB session state limit.
