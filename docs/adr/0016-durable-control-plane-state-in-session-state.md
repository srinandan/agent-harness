# ADR-0016: Durable control plane state in sessionState

## Status

Accepted. Supersedes the in-memory-only task tracking trade-off in [ADR-0010](0010-a2a-protocol-endpoint-and-agent-card.md). Extended by [ADR-0019](0019-geap-owner-subject-userid-filtering.md) (GEAP `userId` server-side filtering), [ADR-0025](0025-configurable-geap-session-and-memory-bank-ttl.md) (configurable session TTLs), and [ADR-0026](0026-firestore-text-only-workspace-persistence.md) (opt-in Cloud Firestore persistence for UTF-8 text workspace files alongside GEAP `sessionState`).

## Context

Cloud Run scales Agent Harness to zero when idle and can replace container instances between user turns. Early releases kept paused Plan-Execute-Review plans, A2A task records, and pending 3LO OAuth consent state only in process memory. When a container restarted between turns, a caller attempting to approve a pending plan, poll `GetTask`, cancel a paused task, or finalize a 3LO consent callback lost state.

Adding a second database alongside GEAP Sessions would complicate setup, credentials, and operational footprint for every fork. GEAP Sessions already exposes a mutable `sessionState` JSON map on each session resource.

## Decision

Persist durable control plane workflow state inside `state.Session.State` (backed by GEAP `sessionState` via `UpdateSessionState` and mirrored by `InMemoryStore` locally):

1. **Reserved metadata protection**: `state.IsReservedStateKey` protects immutable session metadata (`scope`, `owner_subject`, `model`, `use_registry`, `execution_mode`, `require_plan_approval`, `loaded_skills`, `loaded_mcp_servers`) so callers cannot overwrite ownership or configuration through `CreateSession` `State` or `UpdateSessionState`.
2. **Per-session serialized state-delta appends and explicit key deletion**: `geap.Client.UpdateSessionState` applies updates via GEAP's `:appendEvent` `actions.stateDelta` endpoint (GEAP rejects direct `PATCH` on `sessionState`), serializes concurrent writes per session ID within the single Cloud Run instance (`maxScale: 1`, evicting idle per-session locks via ref-counting), sends explicit JSON `null` values for keys set to `nil` so `sessionFromDTO` omits cleared keys on subsequent reads, filters state-delta-only `system` events out of `listEvents`, caps list responses at 8 MiB (`pageSize <= 20`), and allows single-session reads up to 16 MiB so oversized sessions remain readable and deletable.
3. **Control plane keys**:
   - `pending_plan` holds paused Plan-Execute-Review plans (`Plan`, original goal, model, max iterations) across cold starts until approved, revised, rejected, or canceled.
   - `a2a_tasks` stores up to 20 sanitized recent A2A tasks per session, strictly capped at 64 KiB each (re-checking serialized size after text trimming and dropping bulky `plan`/`review` metadata when necessary). A compact `TASK_STATE_WORKING` record is persisted before turn execution starts so `GetTask` sees in-flight tasks and reports orphaned records after an instance crash or restart as `TASK_STATE_FAILED` (`error_code: "turn_interrupted"`). `sanitizeA2ATaskForStorage` strips inline file bytes (preserving `workspace_path`, `size_bytes`, and `sha256` references) and strips single-use consent secrets (`consent_url`, `consent_nonce`, `uid`). The warm in-memory task cache applies `sanitizeA2ATaskForCache` with the same inline-byte stripping and 64 KiB per-task cap (16 MiB total across up to 256 entries), retaining only `auth_required` recovery metadata for the session owner while `GetTask` re-hydrates workspace files on demand. Transient `harness_busy` errors are not persisted.
   - `pending_consent` binds an outstanding 3LO consent nonce, Auth Manager UID, and auth provider ID to the session owner until `POST /v1/auth/finalize` completes.
4. **Pagination and multi-tenant listing**: `ListSessions` filters by `owner_subject` and optional `scope`. `InMemoryStore` uses stable `(created_at, session_id)` keyset cursors (`mem1:...`) so concurrent inserts never duplicate rows; `geap.Client` writes `owner_subject` to GEAP `userId` and filters server-side with `filter=user_id="..."` (see [ADR-0019](0019-geap-owner-subject-userid-filtering.md)) alongside `pageSize <= 20` and per-call ID deduplication.

## Alternatives considered

- **Provisioning Firestore or Cloud SQL alongside GEAP**: Adds a second database, IAM role set, and migration surface to every fork; rejected to keep Agent Harness zero-dependency beyond GEAP Sessions.
- **In-memory-only task and consent storage**: Loses paused plans, consent nonces, and task history on every Cloud Run scale-to-zero event; rejected.

## Consequences

- Paused plans, A2A tasks, and pending 3LO consent records survive Cloud Run scale-to-zero and instance replacement without provisioning an external database (within the single-instance `maxScale: 1` serialization model).
- `InMemoryStore` and `geap.Client` share a conformance test suite (`internal/state/statetest`) verifying parity across `CreateSession`, `GetSession`, `ListSessions`, `UpdateSessionState`, `AppendEvent`, and `DeleteSession`.
- Storing workflow metadata in `sessionState` requires strict payload hygiene (no raw file blobs, no consent secrets, strict 64 KiB task cap, bounded task history) so paginated list responses stay well under the client's 8 MiB read cap.
