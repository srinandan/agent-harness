# ADR-0006: Structured logging, Agent Identity, and bounded Cloud Run scaling

## Status
Accepted.

## Context
The harness coordinates multi-step asynchronous flows across HTTP/SSE requests,
ACP stdio subprocesses, Agent Registry lookups, GEAP Sessions/Memory Bank REST
calls, and Cloud Run Sandbox executions. Debugging failures on Cloud Run
requires correlated structured logs, running untrusted code demands strict IAM
separation, and default Cloud Run scaling (`max-instances=100`) is excessive
for a personal prototyping lego block.

## Decision
1. **Structured JSON logging (`log/slog`):** Emit JSON logs to `stdout` with
   Cloud Logging severity fields and standard correlation attributes
   (`request_id`, `session_id`, `harness`, `hands_mode`, `duration_ms`). Never
   log raw secrets, bearer tokens, or full credential headers.
2. **Cloud Run Agent auto-registration and SPIFFE Agent Identity:** Deploy the
   Cloud Run service with `--functional-type=agent` and
   `--identity-type=agent-identity` (both flags are immutable once created).
   This automatically registers the harness as an Agent in Agent Registry and
   assigns a system-managed SPIFFE Agent Identity principal:
   `principal://agents.global.org-<ORG_ID>.system.id.goog/resources/run/projects/<PROJECT_NUMBER>/locations/<REGION>/services/<SERVICE_NAME>`.
   Grant only minimum required roles to that Agent Identity:
   - `roles/aiplatform.user` (model inference, Sessions, Memory Bank)
   - `roles/agentregistry.viewer` (dynamic skill and MCP server discovery)
   - `roles/logging.logWriter` (Cloud Logging)
3. **Bounded scaling (0 to max 1):** Configure Cloud Run scaling with minimum
   instances `0` and maximum instances `1` (`minScale: "0"`, `maxScale: "1"`),
   preserving scale-to-zero idle cost while capping peak instances to 1 instead
   of Cloud Run's default of 100.
4. **Zero credentials in Hands:** Cloud Run Sandbox templates run without GCP
   credentials, `GEMINI_API_KEY`, or Brain environment variables.

## Alternatives Considered
- **User-managed Cloud Run service account:** Supported for standard services,
  but incompatible with `--functional-type=agent`, which requires
  `--identity-type=agent-identity`.
- **Cloud Run default scaling (`max=100`):** Risk of unintended concurrent
  billing spikes during personal prototyping.
- **Cloud Run fixed manual scaling (`manualInstanceCount: 1`):** Eliminates
  scale-to-zero, incurring idle compute charges when unused.

## Consequences
- **Positive:** Every turn can be traced end-to-end across Brain, Providers,
  State, and Hands in Cloud Logging.
- **Positive:** The Cloud Run harness automatically registers itself in Agent
  Registry with a verifiable Agent Identity.
- **Positive:** Peak Cloud Run concurrency/cost is bounded to at most 1 active
  instance while still scaling to 0 when idle.
- **Trade-off:** Because `--functional-type=agent` and
  `--identity-type=agent-identity` are immutable, they must be set on initial
  deployment, and IAM roles must be bound to the assigned Agent Identity
  principal via `make setup-all`.
