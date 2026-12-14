# ADR-0019: GEAP `userId` as `owner_subject` with server-side filtering

## Status

Accepted. Extends [ADR-0004](0004-geap-sessions-and-memory-bank-with-local-fallback.md) and [ADR-0016](0016-durable-control-plane-state-in-session-state.md); extended by [ADR-0025](0025-configurable-geap-session-and-memory-bank-ttl.md) (configurable GEAP TTLs) and [ADR-0026](0026-firestore-text-only-workspace-persistence.md) (owner-scoped Firestore text workspace persistence).

## Context

Prior to `v0.8.0`, `geap.Client.CreateSession` stored `scope` (for example `"default"`) in GEAP's native `userId` field and stored the verified caller identity (`owner_subject`) only inside `sessionState["owner_subject"]`. As a result, `geap.Client.ListSessions` fetched unfiltered pages across all users and discarded foreign sessions client-side.

That design caused three operational problems:

1. **Cross-owner scan amplification (`D-1`, `D-6`):** One caller's `GET /v1/sessions` scanned through hundreds of other owners' sessions, burning up to 10 upstream calls per request and returning empty pages when a caller's sessions sat behind another owner's sessions.
2. **Oversized list payloads (`D-1`):** Fetching full `sessionState` blobs for unrelated owners magnified response sizes against the client's 8 MiB list read cap.
3. **Offset-cursor duplicates (`D-11`):** Skipping unowned items inside a page forced mid-page index cursors that could repeat a row when another owner created a session between pages.

## Decision

1. **Store `owner_subject` in GEAP `userId`:** When `sess.OwnerSubject` is non-empty, `geap.Client.CreateSession` writes `userId = sess.OwnerSubject` (in addition to `sessionState["owner_subject"]` and `sessionState["scope"]`). In unverified local/dev mode where `owner_subject` is empty, `userId` falls back to `scope`.
2. **Filter server-side on `ListSessions`:** When `opts.OwnerSubject` is non-empty, `geap.Client.ListSessions` passes `filter=user_id="<owner_subject>"` on the GEAP `GET /sessions` query string so GEAP returns only that owner's sessions before pagination.
3. **Retain defense-in-depth client checks and deduplication:** `geap.Client.ListSessions` still checks `sess.OwnerSubject == opts.OwnerSubject` on every returned session and deduplicates seen session IDs across pages within a call.
4. **Clean cutover for pre-`v0.8.0` dev sessions:** Existing dev sessions created before `v0.8.0` with `userId = scope` are not matched by `filter=user_id="<owner_subject>"` in `ListSessions`. Direct `GetSession(sessionID)` and `DeleteSession(sessionID)` continue to work for those sessions because ownership checks read `sessionState["owner_subject"]`. No dual-query migration shim is added.

## Alternatives considered

- **Dual-query fallback (filtered query plus unfiltered scan for legacy sessions):** Preserves legacy dev sessions in `GET /v1/sessions`, but re-introduces the exact cross-owner scan DoS and payload amplification that this change removes.
- **Secondary index store (Firestore or Cloud SQL):** Adds a second database and IAM boundary to every fork; unnecessary because GEAP natively indexes `user_id` on sessions.

## Consequences

- `GET /v1/sessions` only reads the requesting caller's own GEAP sessions, eliminating cross-owner scan amplification and foreign-session payload exposure.
- Pre-`v0.8.0` dev sessions disappear from `GET /v1/sessions` after upgrading; operators running existing dev environments should start fresh sessions or delete legacy ones by ID.
- Note for live verification: confirm GEAP's exact `filter=user_id="..."` syntax against the target GCP project during `v0.8.0` rollout.
