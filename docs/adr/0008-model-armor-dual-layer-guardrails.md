# ADR-0008: Model Armor dual-layer guardrails

## Status

Accepted. Extended by [ADR-0014](0014-on-behalf-of-mcp-auth-and-loopback-proxy.md) and [ADR-0022](0022-registry-authoritative-mcp-tool-schemas.md) (Model Armor screening of remote MCP responses and Tier 2/3 live `tools/list` schemas), [ADR-0020](0020-configurable-structured-output-schemas.md) (screening of structured JSON output payloads), and [ADR-0026](0026-firestore-text-only-workspace-persistence.md) (screening of UTF-8 text workspace files before Firestore persistence).

## Context

Agent Harness accepts free-form user prompts over HTTP and streams model responses from an ACP Brain (`agy acp`) that calls GEAP models and hosted MCP servers. Without dedicated prompt and response screening, jailbreak attempts, malicious URIs, unsafe content, and leaked cloud credentials or PII can enter the Brain or leave the API response uninspected.

Google Cloud Model Armor (`modelarmor.googleapis.com`) exposes two complementary primitives:

1. Project-wide Floor Settings (`projects/{project}/locations/global/floorSetting`) that automatically inspect or block traffic across integrated services (`AI_PLATFORM` and `GOOGLE_MCP_SERVER`) and emit Cloud Logging audit records.
2. Regional Model Armor Templates (`projects/{project}/locations/{location}/templates/{template}` on `modelarmor.{location}.rep.googleapis.com`) that screen individual user prompts (`:sanitizeUserPrompt`) and model responses (`:sanitizeModelResponse`) with stricter or domain-specific filters, including advanced Sensitive Data Protection (SDP) backed by a Cloud DLP inspect template.

## Decision

Adopt a two-layer Model Armor design with a vendor-neutral Go guardrail seam and strict zero-leak response enforcement:

1. Provision Layer 1 (Floor Settings) and Layer 2 (regional template) in `scripts/setup_infra.sh` (`make setup-infra`):
   - Enable `modelarmor.googleapis.com` and `dlp.googleapis.com`, and grant the Cloud Run Agent Identity `roles/modelarmor.user`.
   - Patch `projects/{project}/locations/global/floorSetting` across `AI_PLATFORM` and `GOOGLE_MCP_SERVER` with Cloud Logging enabled, RAI filters (`HATE_SPEECH`, `DANGEROUS`, `SEXUALLY_EXPLICIT`, `HARASSMENT` at `HIGH`), prompt injection and jailbreak detection (`MEDIUM_AND_ABOVE`), malicious URI filtering, basic SDP, and multi-language detection (`SETUP_MODEL_ARMOR=true` default, mode configurable via `MODEL_ARMOR_FLOOR_MODE`).
   - Provision a regional Cloud DLP inspect template (`agent-harness-secrets`) covering developer credentials and PII (`GCP_API_KEY`, `GCP_CREDENTIALS`, `AUTH_TOKEN`, `JSON_WEB_TOKEN`, `AWS_CREDENTIALS`, `US_SOCIAL_SECURITY_NUMBER`, `CREDIT_CARD_NUMBER`) plus a deterministic canary pattern (`AGENT_HARNESS_CANARY_SECRET` matching `HARNESS-SECRET-[A-Z0-9]{8,}`) that Floor Settings does not enforce, then attach it to the regional Model Armor template (`agent-harness`) alongside floor-conforming RAI, PI/jailbreak, and malicious URI filters.
2. Add a pluggable `internal/guardrails` package with a `Guardrail` interface (`Enabled() bool`, `ScreenUserPrompt`, `ScreenModelResponse`), a `Noop` implementation, and a pure Go REST client (`internal/guardrails/modelarmor`) reusing `internal/gcpauth.TokenProvider` with zero extra SDK dependencies.
3. Default `MODEL_ARMOR_ENABLED` to `true` so end-to-end protection works by default when a template is configured (`MODEL_ARMOR_TEMPLATE`, or `GOOGLE_CLOUD_PROJECT` + `MODEL_ARMOR_LOCATION` + `MODEL_ARMOR_TEMPLATE_ID`). Setting `MODEL_ARMOR_ENABLED=false` (or leaving the template unset in offline `make local-run`) selects the `Noop` guardrail with zero overhead. Screening API failures fail closed by default (`MODEL_ARMOR_FAIL_CLOSED=true`).
4. Enforce strict zero-leak screening in `internal/api/server.go`:
   - Screen user prompts before writing to `SessionStore` or invoking `Harness.RunTurn`. On block, emit SSE `guardrail_block` (`stage: "user_prompt"`) and stop immediately.
   - Screen model responses before sending answer text to the caller or persisting to GEAP Sessions and Memory Bank. While `Guardrail.Enabled()` is true, `thought`, `tool_call`, and `tool_result` events still stream live while `text_delta` chunks buffer until `ScreenModelResponse` approves `FinalText`. On block, emit SSE `guardrail_block` (`stage: "model_response"`), skip persistence, and deliver zero unsafe `text_delta` bytes.
5. Instrument every check in `internal/telemetry` with child `guardrail.check` spans and `harness.guardrail.checks` / `harness.guardrail.duration` OTLP metrics, and surface `model_armor_enabled` on `GET /v1/health`.

## Alternatives considered

Relying on Floor Settings alone avoids Go control-plane changes, but blocks occur outside the control plane without an in-band `guardrail_block` SSE event, cannot run custom DLP inspect templates for harness credentials or canary verification, and cannot stop poisoned turns from being recorded in GEAP Sessions and Memory Bank.

Streaming `text_delta` live and screening only after the turn reduces time-to-first-token on the final answer, but leaks unsafe tokens to the caller before the block fires. Buffering only `text_delta` while continuing to stream `thought` and `tool_call` progress events keeps the stream responsive while enforcing strict zero-leak output control.

Screening Hands `sandbox_exec` tool outputs for indirect prompt injection is intentionally deferred from v0.2 so this change stays focused on the user prompt and model response boundary; the `Guardrail` interface can add `ScreenToolOutput` in a follow-up without breaking callers.

## Consequences

Every deployed turn gets defense-in-depth across project-wide Floor Settings and per-request regional Model Armor templates, with verifiable prompt and response blocking and correlated OpenTelemetry traces and metrics. Callers who do not want Model Armor can disable it with `MODEL_ARMOR_ENABLED=false` and keep direct `text_delta` streaming.

Enabling strict response screening adds one regional HTTPS round-trip per prompt and one per completed response before answer text flushes to the client.
