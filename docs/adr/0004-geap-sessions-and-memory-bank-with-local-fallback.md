# ADR-0004: GEAP Sessions and Memory Bank with local in-memory fallback

## Status
Accepted.

## Context
Cloud Run containers are ephemeral and can scale to zero or scale out across
revisions. The Brain needs durable storage for two distinct kinds of state:

1. **Short-term session history:** Chronological user/assistant turns and
   session metadata so conversations survive container restarts.
2. **Long-term semantic memory:** Cross-session preferences and extracted facts
   recalled by similarity search.

We compared **Firestore** against **GEAP Sessions and Memory Bank** (accessed
standalone via REST API against an empty Agent Runtime resource).

## Decision
Define decoupled `state.SessionStore` and `state.MemoryStore` Go interfaces in
`internal/state` with two v1 implementations:

1. **`GEAPStore` (`STATE_STORE_MODE=geap`):** Calls GEAP Sessions
   (`CreateSession`, `AppendEvent`, `ListEvents`) and Memory Bank
   (`GenerateMemories`, `RetrieveMemories`) over REST using ADC tokens and a
   configured `GEAP_AGENT_ENGINE_ID`.
2. **`MemoryStore` (`STATE_STORE_MODE=memory`):** Zero-dependency in-memory
   implementation for unit tests and offline local development.

Firestore is deferred for v1 but can be added later behind the same interfaces
if downstream apps require structured domain queries.

## Alternatives Considered
- **Firestore first:** Mature Go SDK and strong for structured domain tables,
  but requires building custom LLM fact-extraction, consolidation, and
  embedding/vector search pipelines for long-term memory.
- **Local container disk / GCS FUSE only:** Survives restarts for raw files,
  but lacks structured event logs and semantic memory extraction.

## Consequences
- **Positive:** Automatic LLM-driven memory extraction, consolidation, and
  semantic recall come out of the box without custom embedding infrastructure.
- **Positive:** Clean decoupled compute-to-state Cloud Run pattern (blue/green
  Cloud Run deploys do not lose session history or memories).
- **Positive:** Local development and CI tests run with zero GCP credentials
  via the in-memory fallback.
- **Trade-off:** Go calls GEAP Sessions & Memory Bank through a thin `net/http`
  REST client rather than a heavy framework SDK; contract tests against
  `httptest` fakes keep the REST client reliable.
- **Trade-off:** When a new Cloud Run instance picks up an existing session,
  the Session Coordinator hydrates context by injecting retrieved memories and
  recent session history into the newly spawned ACP session.
