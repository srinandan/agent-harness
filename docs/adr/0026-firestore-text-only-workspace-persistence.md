# ADR-0026: Firestore-backed text-only workspace persistence

## Status

Accepted. Extends [ADR-0002](0002-brain-and-hands-cloud-run-sandbox.md), [ADR-0004](0004-geap-sessions-and-memory-bank-with-local-fallback.md), [ADR-0017](0017-confined-workspace-file-io-and-a2a-file-parts.md), and [ADR-0019](0019-geap-owner-subject-userid-filtering.md).

## Context

Each session workspace in Cloud Run lives on an in-memory `emptyDir` volume mounted at `/workspaces/<session_id>` and shared with ephemeral Cloud Run Sandboxes via `subPath`. While GEAP Sessions preserves conversation history and durable control-plane state across scale-to-zero cold starts and replica switches, files written inside `/workspaces/<session_id>` (such as generated Markdown drafts, CSV tables, JSON artifacts, Python helper scripts, and uploaded text inputs) disappear whenever the container scales to zero or another replica handles a follow-up turn.

Multi-turn workflows — including Plan-Execute-Review pauses (`require_plan_approval: true`), 3-legged OAuth consent pauses (`TASK_STATE_AUTH_REQUIRED`), and iterative document or code drafting — expect small text files created in turn 1 to remain readable in turn 2 and downloadable via `GET /v1/sessions/{id}/files/{path...}` or A2A `GetTask` even after a container restart.

At the same time, the harness must keep its dependency footprint minimal (no new Go client SDKs), preserve strict tenant isolation (`ownerSubject`), keep Hands credential-free, avoid persisting large binary artifacts or `.agents/` skill bundles, and screen untrusted workspace content through Model Armor before writing it to durable storage.

## Decision

Introduce a `hands.WorkspaceStore` seam (`internal/hands/workspace_store.go`) with two implementations: `NoopWorkspaceStore` (ephemeral fallback) and `FirestoreWorkspaceStore` (`internal/hands/firestore_store.go`) calling the Cloud Firestore REST API v1 directly over Go's stdlib `net/http` and `internal/gcpauth`.

1. **Enabled by default on Cloud Run with automatic local fallback:**
   - `WORKSPACE_PERSISTENCE_ENABLED` defaults to `true`.
   - `config.Config.WorkspacePersistenceActive()` enables `FirestoreWorkspaceStore` only when `WORKSPACE_PERSISTENCE_ENABLED=true`, `STATE_STORE_MODE=geap`, and `GOOGLE_CLOUD_PROJECT` is set.
   - Local development (`STATE_STORE_MODE=memory`) and offline unit tests automatically fall back to `NoopWorkspaceStore` with zero GCP configuration. Setting `WORKSPACE_PERSISTENCE_ENABLED=false` explicitly disables Firestore persistence in all environments.
2. **Firestore REST v1 layout and zero new dependencies:**
   - Base URL defaults to `https://firestore.googleapis.com/v1` (overridable via `WORKSPACE_FIRESTORE_BASE_URL` for tests).
   - Document path: `projects/{project}/databases/{database}/documents/{collection}/{sessionID}/files/{fileID}`, where `database` defaults to `(default)`, `collection` defaults to `workspaces`, and `fileID` is the lowercase hex SHA-256 of the canonical slash-separated relative path (avoiding Firestore path-segment collisions and special-character issues).
   - Document fields store `path` (`stringValue`), `ownerSubject` (`stringValue`), `content` (`stringValue`), `sha256` (`stringValue`), `sizeBytes` (`integerValue`), `updatedAt` (`timestampValue`), and optional `expireAt` (`timestampValue` = `now + WORKSPACE_FIRESTORE_TTL`, omitted when `WORKSPACE_FIRESTORE_TTL=0`).
   - `WORKSPACE_FIRESTORE_TTL` defaults to `1440h` (60 days), pairing with a native Firestore TTL policy on collection group `files`, field `expireAt`, provisioned by `scripts/setup_infra.sh`.
3. **Text-only scope, bounded caps, and dirty-only flushing:**
   - Only regular, valid UTF-8 text files containing zero NUL bytes are persisted. Non-UTF-8 / binary files (for example PNG charts or PDFs) and symlinks are skipped with structured `slog.Warn` logs so sandbox artifacts do not break turns, while `.agents/` staged skill directories are always excluded.
   - Per-file size defaults to `WORKSPACE_PERSIST_MAX_FILE_BYTES=262144` (256 KiB, capped at 512 KiB strictly below Firestore's 1 MiB document limit). Per-session file count defaults to `WORKSPACE_PERSIST_MAX_FILES=50` (bounded `1..500`). Cap violations fail deterministically with `ErrWorkspaceFileTooLarge` and `ErrWorkspaceFileCountExceeded`.
   - `Hydrate` returns a `WorkspaceSnapshot` mapping canonical relative paths to SHA-256 digests. `Flush` compares local files against that baseline so unchanged files incur zero Firestore writes and zero Model Armor calls, created or modified files are written, and files removed during the turn are deleted from Firestore.
4. **Security invariants:**
   - **Tenant ownership (`ownerSubject`):** Enforced on `Hydrate`, `Flush`, and `Delete`. Any mismatch fails closed with `ErrWorkspaceTenantMismatch` before writing local files or mutating Firestore.
   - **Path confinement:** `Hydrate` validates every persisted `path` via `hands.ResolvePath` (rejecting `..`, absolute paths, NUL bytes, symlink escapes, and `.agents/`) and writes atomically through `*os.Root`.
   - **Model Armor screening before persistence:** Every created or modified file passes through `ContentScreener` (backed by `Guardrail.ScreenToolOutput` in `Coordinator`) before any Firestore write is issued. Policy matches or fail-closed screening errors abort the flush with `ErrWorkspaceContentBlocked` without writing blocked content to Firestore.
   - **Least-privilege IAM:** `scripts/setup_infra.sh` enables `firestore.googleapis.com` and grants `roles/datastore.user` to the Cloud Run Agent Identity only when `WORKSPACE_PERSISTENCE_ENABLED=true`. Hands sandboxes remain strictly credential-free; all Firestore I/O runs exclusively in the Brain control plane.
5. **Coordinator lifecycle integration:**
   - `RunTurn` hydrates persisted files into `/workspaces/<session_id>` before `BeforeExecute` (so A2A inline attachments layer cleanly on top) and flushes dirty changes before completing a turn, pausing for plan approval, or pausing for 3LO OBO consent.
   - `WriteSessionFile` hydrates before quota check and flushes after writing; `ReadSessionFile` hydrates when no turn is active on the session so cold replicas serve persisted files without racing in-flight sandbox writes.
   - `DeleteSession` deletes persisted workspace files via `WorkspaceStore.Delete` alongside local workspace cleanup.

## Alternatives considered

- **Cloud Storage (GCS) bucket per deployment:** Supports arbitrary binary blobs and multi-gigabyte artifacts, but requires globally unique bucket names, lifecycle management, and blob IAM/CORS setup for every fork. Deferred for forks that need durable large binary artifact storage.
- **Storing workspace files inside GEAP `sessionState`:** Would bloat `GetSession` and `ListSessions` payloads, collide with GEAP's per-session state size ceilings, and couple file reads/writes to conversation event logs.
- **Adding `cloud.google.com/go/firestore` and gRPC client dependencies:** Pulls in a large transitive dependency tree and binary size increase for a handful of document GET/PATCH/DELETE calls already served cleanly by Firestore REST API v1 and `internal/gcpauth`.

## Consequences

- Multi-turn text workspaces survive Cloud Run scale-to-zero restarts, plan-approval pauses, OBO consent handoffs, and multi-replica routing out of the box on Cloud Run (`STATE_STORE_MODE=geap`).
- Local development (`STATE_STORE_MODE=memory`) and offline tests remain zero-dependency and fast via automatic fallback to `NoopWorkspaceStore`.
- Binary artifacts (such as generated images or archives) and files exceeding `WORKSPACE_PERSIST_MAX_FILE_BYTES` remain ephemeral in the container's `emptyDir` volume for the active instance; forks needing durable binary storage can implement a custom `hands.WorkspaceStore` adapter backed by GCS.
- `GET /v1/health` exposes `workspace_persistence_enabled` so operators and smoke tests can verify active persistence status at runtime.
