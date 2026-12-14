# ADR-0004: GEAP Sessions and Memory Bank with local in-memory fallback

## Status

Accepted. Extended by [ADR-0016](0016-durable-control-plane-state-in-session-state.md) (durable control-plane state in `sessionState`), [ADR-0019](0019-geap-owner-subject-userid-filtering.md) (GEAP `userId` server-side filtering), [ADR-0025](0025-configurable-geap-session-and-memory-bank-ttl.md) (configurable session and Memory Bank TTLs), and [ADR-0026](0026-firestore-text-only-workspace-persistence.md) (opt-in Cloud Firestore persistence for UTF-8 text workspace files).

## Context

Cloud Run instances are ephemeral and can scale to zero or shift across revisions between turns. The Brain needs durable storage for two kinds of state: chronological turn history so conversations survive container restarts, and long-term semantic memory so preferences and facts carry across sessions.

We compared Firestore against GEAP Sessions and Memory Bank accessed over REST using a passive Agent Runtime resource.

## Decision

Define `state.SessionStore` and `state.MemoryStore` Go interfaces in `internal/state` with two v1 implementations:

1. `geap.Store` (`STATE_STORE_MODE=geap`) calls GEAP Sessions (`CreateSession`, `AppendEvent`, `ListEvents`) and Memory Bank (`GenerateMemories`, `RetrieveMemories`) over REST using ADC tokens and a configured `GEAP_AGENT_ENGINE_ID`.
2. `MemoryStore` (`STATE_STORE_MODE=memory`) provides a zero-dependency in-memory backend for unit tests and offline local development.

Firestore stays deferred for v1 and can plug in behind the same interfaces later if a downstream app needs structured domain queries.

## Alternatives considered

Firestore has a mature Go SDK and fits relational or document tables well, yet long-term memory would still require building custom LLM fact extraction, consolidation, and vector search pipelines.

Local container disk or GCS FUSE persists raw files across restarts, without providing structured turn logs or semantic memory extraction.

## Consequences

LLM-driven memory extraction, consolidation, and semantic recall come built in without maintaining separate embedding infrastructure. Compute stays decoupled from state, so Cloud Run deploys and scale-to-zero events do not drop history or memories, and local CI tests run without GCP credentials.

Calling GEAP Sessions and Memory Bank through a thin `net/http` REST client avoids pulling in a heavy framework SDK, though it relies on contract tests against `httptest` fakes to catch wire drift. When a fresh Cloud Run instance picks up an existing session, the Session Coordinator hydrates a new ACP session with recent turn history and retrieved memories.
