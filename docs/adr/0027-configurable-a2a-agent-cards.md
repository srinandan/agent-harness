# ADR-0027: Configurable A2A Agent Card and Extended Agent Card templates

## Status

Accepted. Extends [ADR-0010](0010-a2a-protocol-endpoint-and-agent-card.md).

## Context

Under [ADR-0010](0010-a2a-protocol-endpoint-and-agent-card.md), `internal/api/agentcard.go` derives `name` and `description` from `HARNESS_AGENT_FILE` and `skills` from `STATIC_SKILLS_DIR`, while hardcoding the remaining A2A v1.0 Agent Card fields. That works for the built-in weather demo, but creates gaps for downstream domain agents built `FROM agent-harness-brain-base` (Option A in `docs/forking.md`):

- `version` is compiled into `internal/version.Version` (the harness version), so thin container consumers cannot publish their own agent version without recompiling Go.
- Agents that discover skills dynamically from Agent Registry leave `STATIC_SKILLS_DIR` empty and collapse to a single generic fallback skill (`id == agentName`, `tags: ["agent-harness", "general"]`).
- Every generated skill carries the hardcoded `"agent-harness"` tag.
- `internal/brain/profile.go` constrains profile `name` to `^[a-z0-9][a-z0-9_-]{0,63}$` for `agy acp --agent`, preventing human-readable display names on the card (and in downstream consumers such as the optional Google Chat adapter's `/help` output).
- Optional A2A v1.0 fields (`provider`, `documentationUrl`, `iconUrl`, custom `defaultInputModes`, `capabilities.extensions`, per-skill `examples` and `securityRequirements`, and non-HTTP `securitySchemes`) cannot be configured.
- The Extended Agent Card unconditionally appends an `agent-runtime-capabilities` skill disclosing internal runtime fields (`harness`, `default_model`, `hands_mode`, `state_mode`, `model_armor`, `dynamic_discovery`) and hardcodes extended skill `inputModes`/`outputModes` to `["text/plain"]`.

At the same time, downstream Dockerfiles cannot know the deployed endpoint URL at build time, because Cloud Run assigns URLs per environment and custom domains vary across deployments.

## Decision

Add two optional environment-configured JSON template paths in `internal/api/agentcard_template.go` (wired from `internal/config` and `cmd/server/wiring.go`), matching the `HARNESS_OUTPUT_SCHEMA_FILE` pattern from [ADR-0020](0020-configurable-structured-output-schemas.md):

1. **Optional configuration with sane defaults:**
   - `HARNESS_AGENT_CARD_FILE`: path to an endpoint-agnostic A2A v1.0 public Agent Card JSON template (`<= 128 KiB`).
   - `HARNESS_EXTENDED_AGENT_CARD_FILE`: path to an endpoint-agnostic A2A v1.0 Extended Agent Card JSON template (`<= 128 KiB`).
   - Both default to empty. When neither is set, `GET /.well-known/agent-card.json`, `GET /extendedAgentCard`, and JSON-RPC `GetExtendedAgentCard` preserve the exact existing auto-generated behavior.
   - Both load in `cmd/server/wiring.go` regardless of `HARNESS_BIN` (including `stub` mode for offline testing).
2. **Runtime-injected `supportedInterfaces` (platform-owned):**
   - `agent-harness` always injects `supportedInterfaces` at request time before serving `GET /.well-known/agent-card.json`, `GET /extendedAgentCard`, and JSON-RPC `GetExtendedAgentCard`, using `resolveA2AEndpointURL` (`PUBLIC_BASE_URL` when set, otherwise `X-Forwarded-Proto` and `Host`, plus `/a2a`), `protocolBinding: "JSONRPC"`, and `protocolVersion: "1.0"`.
   - Template files must omit `supportedInterfaces` and `signatures`. Startup rejects `supportedInterfaces` so teams never accidentally bake in a stale URL or assume an unsupported binding (`GRPC`, `HTTP+JSON`) is served, and rejects pre-computed JWS `signatures` because runtime interface injection would invalidate them.
3. **Fail-fast A2A v1.0 startup validation:**
   - Templates must be regular files `<= 128 KiB` containing a single JSON object with no trailing content, no unknown fields, no explicit `null` top-level fields, and no deprecated A2A v0.3 top-level fields (`protocolVersion`, `url`, `preferredTransport`, `additionalInterfaces`, `supportsAuthenticatedExtendedCard`, `security`).
   - Capabilities enforce harness truth: `pushNotifications: true` and `streaming: false` are rejected, and `capabilities.extendedAgentCard: false` on the public card is rejected when `HARNESS_EXTENDED_AGENT_CARD_FILE` is also configured.
   - Explicit empty `skills: []`, duplicate skill IDs, missing required skill fields (`id`, `name`, `description`, `tags`), invalid URLs (including non-HTTPS `oauth2MetadataUrl`), malformed `securitySchemes` (must set exactly one of the five A2A v1.0 oneof variants), and dangling `securityRequirements` references are rejected.
   - When `HARNESS_OUTPUT_SCHEMA_FILE` is configured, an explicit `defaultOutputModes` that omits `application/json` is rejected.
4. **Field fallback, extended card disclosure, and auth invariants:**
   - Unspecified fields fall back in order: extended template (for extended requests only), then public template, then profile/harness defaults (`HARNESS_AGENT_FILE` `name`/`description`, `version.Version`, `STATIC_SKILLS_DIR` or profile fallback skill, `defaultOutputModes()`).
   - When a template defines `skills`, the harness preserves them verbatim without injecting the `"agent-harness"` tag or overwriting `inputModes`/`outputModes`.
   - When `HARNESS_EXTENDED_AGENT_CARD_FILE` is configured, the harness omits the synthetic `agent-runtime-capabilities` skill so the downstream agent controls authenticated disclosure, and advertises `capabilities.extendedAgentCard: true` on the public card.
   - `GET /extendedAgentCard` and JSON-RPC `GetExtendedAgentCard` remain strictly authenticated regardless of template contents. If a template declares `securitySchemes`, those are served instead of runtime header-scheme synthesis; otherwise the existing runtime behavior (omit unauthenticated, synthesize when authenticated) applies.
   - Every response deep-clones template slices and maps so concurrent requests cannot alias or mutate loaded state.

## Alternatives considered

- **Storing Agent Card metadata in `agents/*.md` YAML frontmatter:** Rejected because `internal/brain/profile.go` uses a minimal line-based parser and strips control-plane-only keys before staging into `agy`. Separate JSON files keep standalone `agy` compatibility, cleanly separate public and extended cards, and avoid adding a YAML dependency.
- **Accepting placeholder `supportedInterfaces` and silently overwriting it at serve time:** Rejected in favor of failing fast when `supportedInterfaces` is present, preventing silent confusion when a file contains a staging URL or non-JSON-RPC binding.

## Consequences

- Thin downstream Docker images (`FROM agent-harness-brain-base`) can ship custom display names, versions, curated domain skills, provider metadata, security schemes, and separate authenticated extended cards via `COPY` + `ENV` (or Cloud Run volume mounts) with zero forked Go code.
- Unconfigured deployments continue working unchanged with zero required files or variables.
- Downstream cards that use dynamic Agent Registry skills represent curated advertised capabilities and do not automatically reflect runtime skill revocation; runtime authorization remains enforced per turn by Agent Registry IAM and `internal/mcpproxy`.
