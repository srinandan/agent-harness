# ADR-0006: Structured logging and least-privilege Cloud Run identities

## Status
Accepted.

## Context
The harness coordinates multi-step asynchronous flows across HTTP/SSE requests,
ACP stdio subprocesses, Agent Registry lookups, GEAP Sessions/Memory Bank REST
calls, and Cloud Run Sandbox executions. Debugging failures on Cloud Run
requires correlated structured logs, and running untrusted code demands strict
IAM separation.

## Decision
1. **Structured JSON logging (`log/slog`):** Emit JSON logs to `stdout` with
   Cloud Logging severity fields and standard correlation attributes
   (`request_id`, `session_id`, `harness`, `hands_mode`, `duration_ms`). Never
   log raw secrets, bearer tokens, or full credential headers.
2. **Least-privilege Cloud Run service account:** Provision a dedicated service
   account for the Cloud Run service rather than using the default Compute
   Engine service account. Grant only the minimum required roles:
   - Vertex AI / GEAP user (model inference, Sessions, Memory Bank)
   - Agent Registry viewer (dynamic skill and MCP server discovery)
   - Cloud Logging writer
3. **Zero credentials in Hands:** Cloud Run Sandbox templates run without GCP
   service account keys, `GEMINI_API_KEY`, or Brain environment variables.

## Alternatives Considered
- **Plain `log.Printf` text logs:** Harder to filter by `session_id` or
  `request_id` in Cloud Logging.
- **Default Compute Engine service account:** Over-privileged (`roles/editor`
  on many projects) and violates least-privilege posture.

## Consequences
- **Positive:** Every turn can be traced end-to-end across Brain, Providers,
  State, and Hands in Cloud Logging.
- **Positive:** Dedicated IAM setup is reproducible via `scripts/` and
  `Makefile`.
- **Trade-off:** Initial project provisioning requires running `make setup-all`
  before first Cloud Run deployment.
