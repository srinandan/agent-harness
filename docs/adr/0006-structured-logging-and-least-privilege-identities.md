# ADR-0006: Structured logging and Agent Identity on Cloud Run

## Status

Accepted. Extended by [ADR-0008](0008-model-armor-dual-layer-guardrails.md) (`roles/modelarmor.user`), [ADR-0016](0016-durable-control-plane-state-in-session-state.md) (resource-scoped `roles/aiplatform.agentContextEditor` on the passive `ReasoningEngine`), [ADR-0021](0021-optional-google-chat-adapter.md) (dedicated runtime SA for the optional Google Chat companion adapter), and [ADR-0026](0026-firestore-text-only-workspace-persistence.md) (`roles/datastore.user` when Firestore workspace persistence is enabled).

## Context

Each turn spans HTTP and SSE handling, ACP stdio JSON-RPC, Agent Registry lookups, GEAP Sessions and Memory Bank REST calls, and Cloud Run Sandbox execution. Debugging failures on Cloud Run requires correlated structured logs, running untrusted scripts requires strict IAM separation, and Cloud Run's default `max-instances=100` is too high for a personal prototyping foundation.

## Decision

Adopt four operational defaults across the service and infrastructure scripts:

1. Emit structured JSON logs to `stdout` using Go's `log/slog` with Cloud Logging severity fields and correlation attributes (`request_id`, `session_id`, `harness`, `hands_mode`, `duration_ms`). Never log raw secrets, bearer tokens, or credential headers.
2. Deploy the Cloud Run service with `--functional-type=agent` and `--identity-type=agent-identity`, and provision the backing GEAP Agent Runtime with `identityType: AGENT_IDENTITY`. Both Cloud Run flags are immutable after creation; Cloud Run registers the service in Agent Registry automatically and binds a system-managed SPIFFE Agent Identity principal (`principal://agents.global.org-<ORG_ID>.system.id.goog/resources/run/projects/<PROJECT_NUMBER>/locations/<REGION>/services/<SERVICE_NAME>`). Grant that identity only minimum required roles: `roles/aiplatform.user`, `roles/agentregistry.viewer`, `roles/mcp.toolUser`, `roles/logging.logWriter`, `roles/telemetry.writer`, and `roles/serviceusage.serviceUsageConsumer`.
3. Bound Cloud Run scaling to `minScale: "0"` and `maxScale: "1"`, keeping scale-to-zero idle cost while capping peak instances at one instead of 100.
4. Run Cloud Run Sandbox templates (`hands-python`) without GCP credentials, `GEMINI_API_KEY`, or Brain environment variables.

## Alternatives considered

A user-managed Cloud Run service account works for regular services, yet is incompatible with `--functional-type=agent`, which requires `--identity-type=agent-identity`.

Leaving Cloud Run at default scaling (`max=100`) risks unexpected billing spikes during prototyping, whereas fixed manual scaling (`manualInstanceCount: 1`) removes scale-to-zero and incurs idle charges.

## Consequences

Every turn traces end to end across Brain, Providers, State, and Hands in Cloud Logging. Cloud Run automatically registers the deployed harness in Agent Registry with a verifiable Agent Identity, while peak instance count stays capped at one and idle cost drops to zero.

Because `--functional-type=agent` and `--identity-type=agent-identity` are immutable, they must be set on initial deployment, and foundational IAM and GEAP setup must run first through `make setup-infra`.
