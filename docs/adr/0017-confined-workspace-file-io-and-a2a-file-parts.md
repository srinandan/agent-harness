# ADR-0017: Confined workspace file I/O and A2A file parts

## Status

Accepted. Extended by [ADR-0026](0026-firestore-text-only-workspace-persistence.md) (opt-in Cloud Firestore persistence for UTF-8 text workspace files across container restarts and replicas, while binary files remain ephemeral).

## Context

Data analysis, document processing, and code generation agents need callers to upload input files (such as CSV datasets) into the session workspace before a turn and download generated artifacts (such as charts or reports) after the turn completes. Callers using A2A expect inline `FilePart` attachments on `SendMessage` and file artifacts in task responses.

Exposing workspace file I/O directly on the control plane introduces path traversal, symlink escape, FIFO blocking, memory exhaustion, cross-tenant leakage, and skill tampering risks if callers could overwrite `.agents/skills/`.

## Decision

Expose owner-scoped workspace file endpoints and A2A file part staging through `Coordinator.WriteSessionFile` and `Coordinator.ReadSessionFile`, backed by `*os.Root` confinement in `internal/hands`:

1. **REST workspace file endpoints**:
   - `PUT /v1/sessions/{session_id}/files/{path...}` writes a file up to 10 MiB (`MaxWorkspaceFileBytes`) under the session's confined workspace directory.
   - `GET /v1/sessions/{session_id}/files/{path...}` streams a workspace file with `Content-Disposition: attachment` and `X-Content-Type-Options: nosniff`.
2. **A2A binary `Part` staging and output artifacts**:
   - `SendMessage` and `SendStreamingMessage` accept up to 5 inline base64 A2A v1.0 binary `Part` attachments (`raw`, `filename`, `mediaType`; 5 MiB decoded each, inside a 36 MiB JSON-RPC request body cap), reject remote `url` references (zero server-side fetches), sanitize filenames, and stage files under `uploads/<filename>` before the turn begins.
   - Callers can list workspace paths in `metadata.output_files` to return completed workspace outputs as base64 A2A v1.0 binary `Part` artifacts alongside `workspace_path`, `size_bytes`, and `sha256` metadata. Persisted A2A tasks omit `raw` bytes and re-hydrate file bytes on demand during `GetTask`, flagging `workspace_file_status: "missing"` or `"modified"` (with `actual_sha256`) if the file vanished or changed on disk.
3. **Security boundaries**:
   - Both reads and writes verify session ownership (`owner_subject`) before reading upload bodies or accessing disk. Writes (`WriteSessionFile`) acquire the per-session turn lock and enforce `MAX_WORKSPACE_BYTES_PER_SESSION` (default 50 MiB, returning `413 workspace_quota_exceeded`) so file mutations never race in-flight turns or exhaust the shared memory volume. Reads (`ReadSessionFile`) run lock-free against atomically renamed files so downloads are not blocked by long turns.
   - `sanitizeWorkspaceRelPath` rejects empty paths, absolute paths, `..` traversal segments, and writes under `.agents/` so callers cannot inject malicious skills or alter staged `SKILL.md` files.
   - `internal/hands` opens files through `*os.Root` with `O_NONBLOCK`, enforces regular-file checks (blocking FIFOs and device nodes), caps reads at `MaxWorkspaceFileBytes`, and writes atomically via short random temporary file names renamed into place.

## Alternatives considered

- **Storing uploaded files in Cloud Storage (GCS) buckets**: Provides durability across restarts, but adds bucket provisioning, lifecycle policies, and signed-URL complexity to every fork; kept out of core so forks can layer GCS when long-term artifact archival is required.
- **Accepting remote `url` file parts in A2A**: Introduces SSRF risks against internal services and metadata endpoints; rejected in favor of inline base64 parts and authenticated `PUT` uploads.

## Consequences

- REST and A2A callers can exchange binary and text artifacts with sandboxed Hands without mounting external buckets or loosening Brain/Hands isolation.
- Persisted `sessionState` stays compact because A2A tasks record workspace file references rather than base64 payloads.
- Files live in the Cloud Run `emptyDir` workspace volume and remain ephemeral across container restarts; durable artifact archival belongs to an explicit external store if a fork needs long-term retention.
