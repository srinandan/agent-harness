# ADR-0007: OpenTelemetry GenAI observability

## Status

Accepted.

## Context

Each harness turn crosses multiple boundaries: HTTP and SSE handling, ACP stdio planning in `agy`, dynamic skill discovery in Agent Registry, Cloud Run Sandbox execution in Hands, and GEAP Sessions and Memory Bank calls. Structured JSON logs alone do not show span nesting, per-tool latency distributions, or model-level performance across turns.

Google Cloud provides a unified Telemetry OTLP API (`https://telemetry.googleapis.com`) that accepts OpenTelemetry traces (`/v1/traces`), metrics (`/v1/metrics`), and logs (`/v1/logs`) directly over HTTPS with Application Default Credentials. OpenTelemetry also defines GenAI semantic conventions (`gen_ai.*`) for agent invocations, tool executions, model selection, latency histograms, and opt-in prompt/response events.

## Decision

Add a dedicated `internal/telemetry` package built on the official OpenTelemetry Go SDK (`go.opentelemetry.io/otel`, `sdk/trace`, `sdk/metric`, `sdk/log`, and `exporters/otlp/*http`):

1. Configure export via `OTEL_MODE` (`noop` default locally, `stdout` for local inspection, `otlp` on Cloud Run). In `otlp` mode against `telemetry.googleapis.com`, attach ADC Bearer tokens and `x-goog-user-project` through a custom `http.RoundTripper` backed by `gcpauth.TokenProvider` and populate the required Google Cloud resource attributes (`gcp.project_id`, `service.name`, `service.namespace`, `service.instance.id`, `cloud.region`, `cloud.platform`).
2. Emit GenAI semantic attributes across traces, metrics, and logs:
   - Traces: HTTP server root span (with W3C `traceparent` propagation), `invoke_agent antigravity-harness` span per turn (`gen_ai.operation.name`, `gen_ai.provider.name`, `gen_ai.agent.name`, `gen_ai.conversation.id`, `gen_ai.request.model`, `gen_ai.response.model`), child `execute_tool <tool>` spans (`gen_ai.tool.name`, `gen_ai.tool.call.id`, `gen_ai.tool.type`), and sandbox execution spans carrying template, exit code, and timeout metadata.
   - Metrics: `gen_ai.client.operation.duration` histogram with standard GenAI bucket boundaries, `gen_ai.agent.invocations` counter, `gen_ai.tool.executions` counter, `gen_ai.tool.duration` histogram, and `antigravity.sandbox.executions` / `antigravity.sandbox.duration`.
   - Logs: Fan-out `log/slog` handler writing trace-correlated JSON (`logging.googleapis.com/trace`, `logging.googleapis.com/spanId`) to `stdout` while forwarding records and GenAI events (`gen_ai.client.inference.operation.details`, plus opt-in `gen_ai.user.message` and `gen_ai.assistant.message` gated behind `OTEL_GENAI_CAPTURE_CONTENT=true`) to the OTel `LoggerProvider`.
3. Grant the Cloud Run Agent Identity `roles/telemetry.writer` and `roles/serviceusage.serviceUsageConsumer` in `scripts/setup_infra.sh` and enable `telemetry.googleapis.com`.

## Alternatives considered

Running the Google-built OpenTelemetry Collector as a Cloud Run sidecar container adds a second container image, a Secret Manager config secret, and extra memory overhead on a `0..1` instance service. Direct OTLP/HTTP export from Go keeps the Brain container self-contained and distroless while remaining compatible with any external collector when `OTEL_EXPORTER_OTLP_ENDPOINT` points to a local or custom endpoint.

Exporting only traces without metrics or OTLP logs would leave tool latency distributions and GenAI structured events disconnected from Cloud Monitoring and Cloud Logging.

## Consequences

Cloud Trace, Cloud Monitoring, and Cloud Logging receive correlated agent, tool, and sandbox telemetry with zero sidecar containers. Local development and unit tests default to `OTEL_MODE=noop` (with in-memory SDK readers in tests) so offline runs never require GCP credentials or network access.

Adding the OpenTelemetry Go SDK increases compiled binary size slightly and requires graceful provider shutdown on `SIGTERM` to flush buffered spans, metrics, and log batches before Cloud Run terminates the instance.
