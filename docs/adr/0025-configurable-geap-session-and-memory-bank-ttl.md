# ADR-0025: Configurable TTL for GEAP Sessions and Memory Bank entries

## Status

Accepted.

## Context

`agent-harness` persists conversation history in GEAP Sessions and long-term user facts in GEAP Memory Bank (`STATE_STORE_MODE=geap`), backed by a local in-memory store (`STATE_STORE_MODE=memory`) for offline development and unit tests (see [ADR-0004](0004-geap-sessions-and-memory-bank-with-local-fallback.md)).

Previously, `geap.Client` created sessions and generated memories without setting retention windows:

- Sessions accumulated indefinitely on the passive `ReasoningEngine`, consuming storage and requiring manual cleanup.
- Memory Bank entries had no default expiration configured on the `ReasoningEngine`, and generated memory revisions retained Vertex AI's default 365-day window.
- Downstream agents with different compliance or data-minimization policies (for example, 30-day financial sessions versus disabled retention for archival assistants) had no declarative way to override retention per deployment or per agent profile.

Vertex AI `v1beta1` exposes distinct TTL mechanics for Sessions versus Memory Bank:

- `POST .../sessions` accepts `ttl` directly as a ProtoJSON `google.protobuf.Duration` (for example `"5184000s"`), enforcing a minimum of `24h` when non-zero, and returns `expireTime` on session reads.
- `POST .../memories:generate` does **not** accept a per-request memory `ttl`; it only accepts `revisionTtl` (ProtoJSON duration for revision history). Memory expiration is governed by the `ReasoningEngine`'s `contextSpec.memoryBankConfig.ttlConfig.defaultTtl` or by issuing `PATCH .../memories/{id}?updateMask=ttl` on generated memory resources.

## Decision

Introduce configurable TTLs for both Sessions and Memory Bank entries with a **2-month (`1440h` = 60 days = `5184000s`) default**, per-profile YAML frontmatter overrides, a hybrid Memory Bank enforcement strategy, and full parity in `InMemoryStore`.

1. **Configuration surface and validation (`internal/state`, `internal/config`, `internal/brain`):**
   - `SESSION_TTL` (Go `time.Duration`, default `1440h`, `0` disables expiration): non-zero values must be at least `24h` (`state.MinSessionTTL`) to match GEAP `Session.ttl` validation. Negative or `< 24h` non-zero values fail startup fast.
   - `MEMORY_BANK_TTL` (Go `time.Duration`, default `1440h`, `0` disables expiration): negative values fail startup fast.
   - `GEAP_SYNC_MEMORY_BANK_TTL` (boolean, default `false`): opt-in best-effort startup reconciliation calling `geap.Client.SyncMemoryBankTTL`.
   - **Per-profile frontmatter overrides (`agents/*.md`):** `brain.AgentProfile` supports optional `session_ttl` and `memory_bank_ttl` keys stored as `*time.Duration` pointers so an explicit `"0"` / `"0s"` disables the global `1440h` default while omitted keys inherit the environment default. `AgentProfile.StagedRaw()` strips these control-plane-only keys before staging `~/.gemini/config/agents/<name>.md` for `agy`.

2. **GEAP Sessions TTL (`internal/state/geap`):**
   - `CreateSession` attaches `"ttl": "<seconds>s"` when the effective session TTL is positive (honoring optional `CreateSessionRequest.TTL` / `state.Session.TTL` overrides over the client default) and omits `"ttl"` when `0`.
   - `GetSession`, `GetSessionMetadata`, and `ListSessions` decode `expireTime` into `state.Session.ExpiresAt`.

3. **GEAP Memory Bank hybrid TTL strategy (`scripts/setup_infra.sh`, `internal/state/geap`, `cmd/server`):**
   - **Engine-level default (`defaultTtl`):** `scripts/setup_infra.sh` configures `contextSpec.memoryBankConfig.ttlConfig.defaultTtl` (default `5184000s`, driven by `MEMORY_BANK_TTL` or `MEMORY_BANK_TTL_SECONDS`; skipped when `0`) both on initial `ReasoningEngine` creation and via `PATCH ...?updateMask=contextSpec.memoryBankConfig.ttlConfig` when reconciling an existing engine.
   - **Optional startup sync:** When `GEAP_SYNC_MEMORY_BANK_TTL=true` and `MEMORY_BANK_TTL > 0`, `cmd/server` calls `geap.Client.SyncMemoryBankTTL` inside a bounded 10-second context. Because the Cloud Run runtime Agent Identity only holds `roles/aiplatform.user` and `roles/aiplatform.agentContextEditor` (not `aiplatform.reasoningEngines.update`), sync errors log a warning and never fail startup.
   - **Revision TTL on every generation:** Whenever the effective Memory Bank TTL is positive, `GenerateMemories` sets `"revisionTtl": "<seconds>s"` on `POST .../memories:generate` so memory revision history expires alongside its parent memories.
   - **Targeted LRO poll + per-memory `PATCH` only on profile override:** On the common path (inheriting `MEMORY_BANK_TTL`, matching it, or disabling TTL with `0`), `GenerateMemories` returns immediately after `POST .../memories:generate` with zero extra LRO polling or round trips. Only when an agent profile overrides `memory_bank_ttl` to a positive duration that differs from `MEMORY_BANK_TTL` does `GenerateMemories` poll the LRO on the background worker path (`internal/coordinator/workers.go`) and issue `PATCH .../memories/{id}?updateMask=ttl` for each `CREATED` or `UPDATED` memory.
   - `RetrieveMemories` decodes `expireTime` into `state.Memory.ExpiresAt`.

4. **Local in-memory parity and conformance (`internal/state`, `internal/state/statetest`):**
   - `state.NewInMemoryStoreWithOptions` accepts `SessionTTL`, `MemoryBankTTL`, and an injectable `Now` clock.
   - Expired sessions are lazily evicted and return `state.ErrNotFound` across `GetSession`, `GetSessionMetadata`, `UpdateSessionState`, `AppendEvent`, and `DeleteSession`, are omitted from `ListSessions`, and allow the session ID to be recreated.
   - Expired memories are evicted and omitted from `RetrieveMemories` and may be re-recorded by `GenerateMemories`.
   - `statetest.RunSessionStoreTTLConformance` verifies expiration and zero-TTL parity across both `InMemoryStore` and `geap.Client`.

## Alternatives considered

- **Polling the `GenerateMemories` LRO and patching every memory unconditionally:** Adds LRO poll latency and extra `PATCH` RPCs on every turn even when every agent uses the engine default. Relying on `contextSpec.memoryBankConfig.ttlConfig.defaultTtl` for the common path and polling only when a profile overrides `memory_bank_ttl` avoids unnecessary overhead.
- **Unconditionally running `SyncMemoryBankTTL` at container startup:** Would emit `403 Permission Denied` warnings on least-privilege Cloud Run deployments whose Agent Identity lacks `aiplatform.reasoningEngines.update`, or force granting overly broad engine-admin permissions to the runtime identity. Provisioning `defaultTtl` in `scripts/setup_infra.sh` keeps runtime IAM least-privilege while leaving `GEAP_SYNC_MEMORY_BANK_TTL=true` available for environments that grant update access.
- **Leaving TTL disabled (`0`) by default:** Leaves unbounded session and memory growth unless operators remember to tune extra variables. A 60-day (`1440h`) default balances multi-week conversational continuity with bounded retention while remaining one env var or frontmatter line away from custom windows or `0` (disabled).

## Consequences

- Fresh deployments provisioned via `make setup-infra` and `make deploy` automatically enforce a 60-day retention window on GEAP Sessions, Memory Bank entries, and memory revisions.
- Re-running `make setup-infra` reconciles `contextSpec.memoryBankConfig.ttlConfig.defaultTtl` on existing `ReasoningEngine` resources without recreating them.
- Downstream agents built on `agent-harness-brain-base` (Option A) can declare `session_ttl` and `memory_bank_ttl` directly in `agents/*.md` without modifying Go code or leaking unknown YAML keys to `agy`.
- Profile-level `memory_bank_ttl` overrides differing from the engine default incur LRO polling plus one `PATCH` per created or updated memory inside the asynchronous memory worker (bounded by `asyncMemoryTimeout`).
