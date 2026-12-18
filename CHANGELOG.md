# Changelog

Notable changes to this repository are tracked here using [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Conventional Commits](https://www.conventionalcommits.org/).

## [v0.9.10] - 2026-12-18

### Added
- **Multi-user per-caller 3LO OBO in standalone `gchat-adapter` (#208, #209):** Added `GCHAT_USER_ASSERTION_MODE` (`sa_jwt` via IAM Credentials `signJwt` with a bounded LRU cache and self-granted resource-level `roles/iam.serviceAccountTokenCreator`, or `user_id_token`), per-caller `OBO_TRUSTED_ASSERTION_CALLERS` (`iap`, `oidc`, `sa_jwt`) on Brain for BFF and Chat coexistence, allowlisted per-turn `X-Auth-Continue-URI` (`OBO_ALLOWED_CONTINUE_URIS` / `GCHAT_AUTH_CONTINUE_URI`), `OBO_DIRECT_CALLER_CALLBACK_ONLY` to restrict direct IAP users to `/v1/auth/callback` and `/v1/auth/finalize`, `gcpauth.NoRedirectClient`, per-user `SessionStore` keying and `privateMessageViewer` scoping in shared Spaces, fail-closed `sa_jwt` + `cloud_run_iam` and simulator deploy guards (`GCHAT_ALLOW_SA_JWT_WITH_CLOUD_RUN_IAM`, `GCHAT_ALLOW_SIMULATOR_WITH_SA_JWT`), and `internal/auth/` copying in `deploy/Dockerfile.gchat`.
- **OpenTelemetry tracing and propagation in `gchat-adapter` (#213):** Reused `internal/telemetry` inside `cmd/gchat-adapter` with zero new Go dependencies (default `OTEL_MODE=noop` locally; `OTEL_MODE=otlp` to `https://telemetry.googleapis.com` in `deploy/gchat-service.yaml.tmpl`). Added `"/"` to `canonicalRoute`, OTel config/validation (`OTEL_MODE`, `OTEL_EXPORTER_OTLP_ENDPOINT`, `OTEL_SERVICE_NAME`, `GOOGLE_CLOUD_PROJECT`, `GOOGLE_CLOUD_LOCATION`), `tel.Logger` (secret redaction, `otelslog` bridge, and trace-correlated `*Context` handler logs), `telemetry.HTTPMiddleware` with post-`POST` flushing (skipping `GET /v1/health`), detached `SpanContext` propagation into async `gchat.turn` and Chat REST contexts, `SpanKindClient` spans and W3C `traceparent` injection on `HTTPA2AClient` and `RESTChatClient`, `internal/telemetry/` and `internal/version/` copying in `deploy/Dockerfile.gchat`, and telemetry IAM bindings (`roles/telemetry.writer`, `roles/logging.logWriter`, `roles/serviceusage.serviceUsageConsumer`) in `scripts/deploy_gchat.sh`.

### Changed
- Bumped `internal/version.Version` and `docs/spec/03-contracts.md` example version to `0.9.10`.

### Fixed
- **Non-interactive `gcloud` probes in `scripts/deploy_gchat.sh` (#211):** Passed `--quiet` to stderr-suppressed `gcloud` probes so deploys do not hang on interactive prompts (for example, when `gsuiteaddons.googleapis.com` is disabled on `GCHAT_CHAT_PROJECT_ID`).
- **OAuth callback `Referrer-Policy` header blocking Chrome form submission (#210, #212):** Overrode the global `Referrer-Policy: no-referrer` header strictly to `same-origin` on the `200 OK` HTML confirmation page rendered by `GET /v1/auth/callback` so browsers send the real same-origin `Origin` header instead of `Origin: null` on `POST /v1/auth/finalize`. Kept `no-referrer` on all other routes and callback error responses, kept `normalizeOrigin` rejecting `Origin: null` with `403 cross_origin_denied`, added `TestAuthCallbackReferrerPolicyAndFinalizeOrigin`, updated `docs/spec/03-contracts.md`, and documented `PUBLIC_BASE_URL` and cross-org custom IAP OAuth client setup in `docs/forking.md`.

## [v0.9.9] - 2026-12-18

### Changed
- Bumped `internal/version.Version` and `docs/spec/03-contracts.md` example version to `0.9.9`.

### Fixed
- **Numeric project numbers in Agent Registry `RuntimeReference` URIs (#203, #204):** Updated `AgentRegistryProvider` (`extractServiceResourceName` and `matchesExactServiceAgent`) to accept either `ProjectID` or a verified numeric `ProjectNumber` via a shared `matchesProject` helper while continuing to reject unrelated project IDs and numbers, keeping `Service.mcpServerSpec` (`TOOL_SPEC`) Tier 1 classification working when Agent Registry emits numeric project numbers. Added `GOOGLE_CLOUD_PROJECT_NUMBER` validation (`internal/config`, `internal/providers`), `gcpauth.IsProjectNumber` and `gcpauth.MetadataProjectNumber` (verifying `/project/project-id` matches `GOOGLE_CLOUD_PROJECT` before returning `/project/numeric-project-id`), automatic Cloud Run metadata resolution at startup when `K_SERVICE` is set, warning/debug logging on rejected `RuntimeReference` URIs (with a `GOOGLE_CLOUD_PROJECT_NUMBER` hint when unset), and deploy wiring across `.env.example`, `Makefile`, `scripts/deploy.sh`, and `deploy/service.yaml.tmpl`.
- **Google Chat `card_refresh` button-click thread authorization (#205, #206):** Skipped the strict `threadName != rec.ThreadName` check in `gchat.Handler.handleButtonClicked` for `card_refresh` mode (where Google Chat posts synchronous `createMessageAction` replies to top-level messages and DMs under a fresh `thread.name`, and follow-up `updateMessageAction` clicks remain in that thread) and for 1:1 DMs (`singleUserBotDm`) or `UNTHREADED_MESSAGES` spaces (`ThreadingUnthreaded`). Kept strict `owner` and `space` authorization everywhere, kept strict `thread` matching in threaded `chat_api` spaces, and added a non-PII `reason` attribute (`owner`, `space`, or `thread`) to `denied unauthorized button click` warnings.

## [v0.9.8] - 2026-12-18

### Added
- **Memory Bank list and delete APIs (#192):** Added `GET /v1/memories`, `DELETE /v1/memories/{memory_id}`, and `DELETE /v1/memories` (all requiring JWT or IAP caller verification, returning `403 caller_verification_required` when disabled), along with `ListMemories`, `DeleteMemory`, `DeleteMemories`, and `ValidateMemoryID` on `state.MemoryStore` (`InMemoryStore` and `geap.Client`). GEAP listing uses `POST .../memories:retrieve` with `simpleRetrievalParams` for exact-match scope isolation; single-memory deletion verifies exact scope ownership before deleting (returning uniform not-found on `404` or mismatch); bulk deletion paginates up to 100 pages (10,000 IDs) with cycle detection and concurrent deletes; returned scopes strip internal `owner:<hash>:` prefixes. `DELETE /v1/sessions/{session_id}` continues to leave cross-session memories intact.
- **Lazy MCP loading and `get_mcp_tool_schema` (#187):** Kept `hands` eager and defaulted other attached MCP servers to lazy loading via `_meta.antigravity.eagerMcpServers` on `session/new`, avoiding silent tool eviction when combined schemas exceed `agy`'s 20,000-token (60 KB) customization budget. Added optional comma-separated `MCP_EAGER_SERVERS` to opt small servers into eager loading, per-session `tools/list` schema caching in `internal/mcpproxy`, the `get_mcp_tool_schema(server_name, tool_name)` loopback tool on `hands`, and a strict `call_mcp_tool` rule in `acp.PermissionPolicy`.
- **Dependabot automation (#193):** Added `.github/dependabot.yml` for weekly Monday updates of `github-actions` (`/`) and `docker` (`/deploy`).

### Changed
- Bumped `internal/version.Version` and `docs/spec/03-contracts.md` example version to `0.9.8`.
- **`agy` CLI upgrade and Agent Registry MCP search (#187, #188):** Upgraded `agy` to `1.5.32` (SHA-512 pinned) in `deploy/Dockerfile.brain`. Updated `indexMCPServersByURN` in `internal/providers/agentregistry.go` to query `POST .../mcpServers:search` with batched `mcpServerId` filters (falling back to `GET .../mcpServers` on `404`/`405`/`501` or unsafe URN characters), and clarified in `docs/forking.md`, `agents/default.md`, and the runtime context hint that `search_mcp_servers` is keyword-only and does not enforce per-resource IAM filtering (unlike `search_skills`).
- **Weather proving sample on Google Maps MCP (#186):** Replaced `skills/open-meteo-forecast/` (which experienced TLS handshake timeouts from Cloud Run Sandbox shared egress IPs) with `lookup_weather` on the Google Maps MCP server plus `skills/weather-forecast-summary/` (offline Python summary script with unit tests run in CI). Defaulted `SANDBOX_ALLOW_EGRESS` to `false` in `Makefile` and `scripts/deploy.sh`, excluded `__pycache__`, `*.pyc`, and test files from `scripts/register_skills.sh` ZIP archives, and updated `scripts/smoke_test.sh` and docs.
- **Supply-chain digest updates (#194, #195, #196, #197):** Updated `actions/checkout` (`4.4.0` to `7.0.1`), `actions/setup-go` (`5.6.0` to `7.1.0`), `gcr.io/distroless/python3-debian13` (`a776eb5` to `ea9e345`), and `gcr.io/distroless/base-debian13` (`b829eaf` to `90ec1ff`).

### Security
- **Read-only MCP proxy enforcement during planning (#198):** Propagated `TurnBinding.ReadOnly` from `coordinator.runBoundHarnessPhase` so the planning phase of `plan_execute_review` keeps `tools/list` open while restricting `tools/call` (before credential lookup or upstream forwarding) to servers constrained by `AllowedToolPrefixes` and tools annotated with boolean `readOnlyHint: true` in an authoritative Tier 1 Agent Registry spec. Mutating, unannotated, non-boolean, Tier 2/3, and direct/static server tools return a JSON-RPC `isError` response with `read_only_denied` schema telemetry.
- **Guardrail screening, prompt framing, and non-`agy` harness isolation (#200):** Deferred memory retrieval until after `StageUserPrompt` screening passes (and after pending-plan rejection); staged and screened eager, cold-start, and recovery `SKILL.md` files one by one via `ScreenToolOutput` (removing blocked skills and halting before later unscreened skills); restricted streamed `EventToolCall` and `EventToolResult` `name` fields to `^[a-zA-Z0-9][a-zA-Z0-9_.:/-]{0,63}$` when guardrails are enabled (replacing invalid values with `"tool"`); delimited hydrated memories, history, and user messages in `BuildHydratedPrompt` with data-only framing and escaped `&`, `<`, and `>`; truncated and escaped `req.Goal` in `buildReviewPrompts` (2,000 bytes before escaping); and enabled `IsolateSessionHome: true` on the default `acp.NewAdapter` wiring (per-session subprocess and mode-`0700` `HOME`/`TMPDIR`).
- **Error sanitization, HTTP security headers, and telemetry hardening (#199):** Returned generic error messages for unexpected non-`*coordinator.Error` failures across REST, SSE, and A2A (including `harness_error`, `harness_busy`, and `stageA2AInputFiles`) and stopped echoing caller-supplied `req.Method` in A2A JSON-RPC `-32601` responses. Added `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`, `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'`, and HTTPS-only `Strict-Transport-Security: max-age=63072000; includeSubDomains` to both `api.Server` and `gchat.Handler` (preserving SSE `no-cache`, `/v1/auth/callback` CSP, and unauthenticated Agent Card caching keyed by `Vary`). Filtered `otelslog` records by `LOG_LEVEL`, added `redactHandler` for sensitive keys, inline `Bearer` tokens, and compact JWTs (with 4 KiB truncation on `error`/`line`), dropped raw `url.path` from `HTTPMiddleware` spans, removed `propagation.Baggage{}`, routed `GenAI` span errors through `recordSpanError` (omitting raw messages unless `CaptureContent` is enabled), and truncated upstream HTTP error bodies to 1 KiB.
- **ACP permission and MCP proxy fail-closed checks (#187, #189):** Required `allow_once` instead of falling back to `allow_always` in `acp.PermissionPolicy`. Excluded denied write tools from `tools/list` and `LookupToolSchema` via `AllowedToolPrefixes`, enforced `AllowedToolPrefixes` on `tools/call` before credential lookup or upstream forwarding, and failed closed on restricted `tools/list` responses with unsupported `Content-Encoding`/`Content-Type`, non-200 2xx non-empty bodies, payloadless SSE streams, or malformed JSON missing `result`/`tools` (preserving JSON-RPC `error` passthrough).
- **Reserved tool, ZIP deduplication, and root-scoped cleanup (#190):** Added `get_mcp_tool_schema` to `reservedHandsTools`, rejected duplicate normalized ZIP entry paths (such as `SKILL.md` vs `./SKILL.md`) before reading, removed the unused `stageAgentProfile` wrapper, created local workspace roots with mode `0o700` when `K_SERVICE` is unset (keeping `0o755` on Cloud Run), and switched `RemoveSessionDir` and `removeIsolatedTree` to `os.OpenRoot`-scoped removal.
- **Supply-chain pinning and digest-pinned deploys (#193):** Pinned GitHub Actions in `ci.yml` and `codeql.yml` to 40-character commit SHAs (with `persist-credentials: false` on `actions/checkout` and narrowed `codeql.yml` permissions to `contents: read`), pinned `golang:1.27.5` and `gcr.io/cloud-builders/docker` to `@sha256:` digests, and added `resolve_image_digest` to `scripts/deploy.sh` and `scripts/deploy_gchat.sh` so image tags resolve to immutable `@sha256:` digests before deploy.

### Fixed
- **Warm A2A task cache bounds and `output_files` deduplication (#191):** Stripped inline raw bytes from cached A2A task artifacts/messages, enforced a 64 KiB per-task cap (preserving `auth_required` metadata within budget) and a 16 MiB total cache byte cap alongside the 256-task limit, updated `taskBytes` accounting on overwrite/eviction/removal/cleanup, deduplicated `output_files` paths in `parseA2AOutputFiles` and `loadA2AOutputArtifacts`, and documented the contract in `ADR-0016`.
- **Empty tool name in A2A status updates (#200):** Emitted `"Executing tool"` instead of `"Executing tool: "` when a tool event's `name` is empty.

## [v0.9.7] - 2026-12-16

### Changed
- Bumped `internal/version.Version` and `docs/spec/03-contracts.md` example version to `0.9.7`.

### Fixed
- **Google Chat simulator error detection:** Updated `scripts/simulate_gchat.sh` to exit non-zero when step 4 receives an adapter error/blocked/canceled/auth-disabled reply (with opt-in `SIM_ALLOW_AUTH_DISABLED=true` for shared-SA 3LO-blocked deployments) or when `card_refresh` polling exhausts with a pending `task_id`, and added explicit `curl` connect/max timeouts without following redirects on `POST` requests.

## [v0.9.6] - 2026-12-16

### Added
- **Configurable A2A v1.0 Agent Card templates (`ADR-0027`, #166, #167):** Added `HARNESS_AGENT_CARD_FILE` and `HARNESS_EXTENDED_AGENT_CARD_FILE` (`<= 128 KiB` endpoint-agnostic JSON templates) with startup validation, inheritance onto profile/harness defaults, and runtime `supportedInterfaces` injection from `PUBLIC_BASE_URL` or `X-Forwarded-Proto` + `Host`.
- **IAP ES256 `X-User-Assertion` verification (#171):** Added `OBO_USER_ASSERTION_MODE` (`oidc` | `iap`) supporting ES256 IAP assertions from trusted callers and failing closed when `X-User-Assertion` is omitted on protected routes.
- **Opt-in per-target MCP `forward_headers` allowlist (#176):** Added `forward_headers` validation and per-turn forwarding in `STATIC_MCP_CONFIG`, `internal/auth`, and `internal/mcpproxy` so callers can pass out-of-band scoped headers without embedding secrets in model prompts or JSON-RPC arguments.

### Changed
- Bumped `internal/version.Version` and `docs/spec/03-contracts.md` example version to `0.9.6`.
- **Google Chat adapter shared-SA 3LO guard (#172):** Blocked `TASK_STATE_AUTH_REQUIRED` 3LO flows by default in `gchat-adapter` when sharing a service account (`GCHAT_ALLOW_SHARED_SA_3LO`, default `false`).
- **Model Armor BYO template docs (#175):** Marked the bundled `agent-harness` Model Armor template as test-only and documented the BYO Layer 2 template requirement in `docs/forking.md`.
- **README and forking docs (#165):** Aligned `README.md` and `docs/forking.md` with `v0.9.3` to `v0.9.5` features.
- **Test suite reorganization and CI hygiene (#180, #181, #182, #183):** Reorganized Go test files to mirror production files 1:1 (117 -> 99 files, -2,513 lines), removed sprint/finding-ID/umbrella filenames and test names, consolidated duplicated fakes, fixed false-positive/flaky/sleep-based tests, updated `.agent/skills/unit-testing/SKILL.md` (v0.2.0), hardened `scripts/smoke_test.sh`, and enabled a full-tree test-filename check in `.github/workflows/ci.yml`.

### Fixed
- **Staged skill integrity and sandbox workspace quota (#173):** Mounted `/workspace/.agents` read-only via `subPath: $(SESSION_DIR)/.agents`, verified and re-staged skills with SHA-256 on turn start, and enforced `MaxWorkspaceBytesPerSession`.
- **Google Chat invoker IAM (#174):** Dropped the dead `X-Serverless-Authorization` check, switched `scripts/deploy_gchat.sh` to declarative `roles/run.invoker` with `etag`, and added startup warnings/docs for `cloud_run_iam`.
- **Auth, OBO, and extended Agent Card guards (#177):** Required `GOOGLE_CLOUD_PROJECT` for `auth_manager`, required pending consent on JSON `POST /v1/auth/finalize`, failed closed on `/extendedAgentCard` without a caller verifier, and rejected `OBO_ALLOW_UNVERIFIED_CALLER=true` on Cloud Run or non-loopback `LISTEN_ADDR` (removing it from deploy templates/scripts).
- **Brain sandbox/home isolation, transactional workspace flush, and telemetry gating (#178):** Enforced `agy` `--sandbox` unless `HARNESS_ALLOW_UNSANDBOXED=true`, isolated per-session `HOME`/`TMPDIR` with read-only `0400`/`0500` staged profiles while preserving `--process-per-session`, wrapped `FirestoreWorkspaceStore.Flush` in Firestore REST v1 read-write transactions with `currentDocument` preconditions and `409 workspace_conflict`, and gated/truncated tool names, sandbox command binaries, and `tool_loop_free` explanations on `OTEL_GENAI_CAPTURE_CONTENT`.
- **Endpoint schemes, drift-audit pagination, and plan execution guards (#179):** Enforced `https://` (or loopback `http://`) across outbound/JWKS/OTLP endpoints, restricted `adcRoundTripper` to `https://*.googleapis.com`, failed closed on `MAX_SESSIONS_PER_OWNER` lookup errors, paginated Tier 1 drift audits (`cursor`/`nextCursor`, cap 20, cycle guard), and added `PendingPlan.Executing` (`409 plan_already_executing`) protection.
- **Security bug-fix batches (#168, #169, #170):** Remediated security audit bugs across `mcpproxy`, `providers`, `guardrails`, `api`, `auth`, `gchat`, `brain`, `hands`, and `coordinator`.

## [v0.9.5] - 2026-12-15

### Changed
- Bumped `internal/version.Version` to `0.9.5`.

### Fixed
- **Google Chat 1:1 DM per-thread session isolation (#162, #163):** Updated `SessionStore` (`makeSessionKey` in `internal/gchat/store.go`) to partition sessions by `(tenant, space, thread)` by default in both 1:1 DMs and multi-user Spaces (falling back to `(tenant, space, "")` when `thread.name` is omitted) so replies inside a DM thread continue that thread's A2A `contextId` while each new question outside the thread starts a fresh session without leaking prior thread context, while keeping per-user GEAP Memory Bank scope (`gchat:<user.Name>`) across DM threads; scoped `/new` and `/status` per DM thread and updated `ADR-0021`. Thanks to @rajeshjadhavx for reporting #162!

## [v0.9.4] - 2026-12-15

### Changed
- Bumped `internal/version.Version` to `0.9.4`.

### Fixed
- **Google Chat Workspace Add-on whole-number `appCommandId` decoding (#158, #159, #160):** Updated `AppCommandMetadata.UnmarshalJSON` in `internal/gchat/types.go` to accept whole-number JSON floats and float strings (such as `3.0` and `"1.0"`) emitted by Google Workspace Add-on Chat events while preserving exact 64-bit integer parsing for ProtoJSON strings/integers and rejecting fractional values, non-finite values (`NaN`/`±Inf`), Go-specific underscore/hex float literals, and floats with magnitude `>= 2^53`; expanded unit and handler test coverage across `/new`, `/help`, `/status`, and boundary cases. Thanks to @rajeshjadhavx for reporting and fixing #158!

## [v0.9.3] - 2026-12-15

### Added
- **Registry-authoritative MCP tool schemas (`ADR-0022`, #141, #148):** Implemented 3-tier Registry-authoritative MCP tool schema enforcement in `internal/providers` and `internal/mcpproxy` (`AGENT_REGISTRY_FETCH_SERVICE_SPECS`, `MCP_SCHEMA_EMPTY_SPEC_POLICY`, `MCP_SCHEMA_AUDIT_DRIFT`) with Tier 1 offline `tools/list` + lazy upstream initialization from `Service.mcpServerSpec.content` (`TOOL_SPEC`) or `McpServer.tools[].inputSchema`, Tier 2 `McpServer.tools[]` allowlisting + description/annotation pinning + Model Armor screening, Tier 3 configurable empty-spec fallback/deny, OTel counters (`harness.mcp.schema.decisions`, `harness.mcp.schema.drift`), and Cloud Monitoring dashboard tiles.
- **Opt-in Cloud Firestore text-only workspace persistence (`ADR-0026`, #145, #147):** Added `hands.WorkspaceStore` and `FirestoreWorkspaceStore` (`WORKSPACE_PERSISTENCE_*` / `WORKSPACE_FIRESTORE_*` env vars; active by default in GEAP mode with automatic ephemeral no-op fallback in `memory` mode) persisting Model Armor-screened UTF-8 text workspace files across container restarts and replicas with `owner_subject` enforcement and Firestore `expireAt` TTL provisioning in `scripts/setup_infra.sh`.
- **Configurable GEAP Session & Memory Bank TTLs (`ADR-0025`, #144, #146):** Added `SESSION_TTL`, `MEMORY_BANK_TTL` (default `1440h` / 60 days; `0` disables), `GEAP_SYNC_MEMORY_BANK_TTL`, and per-profile `session_ttl`/`memory_bank_ttl` frontmatter overrides across `internal/state`, `internal/state/geap`, `internal/brain`, and `scripts/setup_infra.sh`.
- **Cloud Run health probes & CI checks (#149):** Added `startupProbe` and `livenessProbe` on `/v1/health` to `deploy/service.yaml.tmpl` and `deploy/gchat-service.yaml.tmpl`, added `deploy/Dockerfile.gchat`, `deploy/Dockerfile.brain --target base`, and `bash -n scripts/*.sh` checks to `.github/workflows/ci.yml`, tightened `.golangci.yaml` `depguard` `brain-isolation` rules, and expanded `.dockerignore` (`.jj`, `__pycache__`, `.env*`, `*-key.json`).

### Changed
- **Architecture refactoring, decoupling, and performance (#151, #152):** Split `internal/mcpproxy/proxy.go` (`1,711 → 645` LOC into `jsonrpc.go`, `ssrf.go`, `token_cache.go`, `screening.go`) and `cmd/server/main.go` (`wiring.go` sharing one `gcpauth.TokenProvider` and `*http.Transport`); batched Firestore `Flush`/`Delete`/`CleanLeftover` via REST v1 `documents:commit`, added single-doc `HydrateFile`, skipped unchanged SHA-256 rewrites, and bounded-parallelized workspace screening; added singleflight + worker pools to `AgentRegistryProvider` and mtime caching to static providers; decoupled `internal/api` from `internal/hands` and `internal/providers` (moving `ValidateSessionID` to `internal/state` and `AgentCardSkills` to `Coordinator`); budgeted `SIGTERM` shutdown inside Cloud Run's 10s window (`9s` parent context) in both `cmd/server` and `cmd/gchat-adapter`; lifted `cmd/gchat-adapter` test coverage to 87.3% and `cmd/server` to 81.2%; cut `internal/mcpproxy` `-race` test runtime from ~14.2s to ~2s.
- **Deploy, `.env.example`, and documentation parity (#149):** Wired `HARNESS_OUTPUT_*` (ADR-0020), `EVAL_SAMPLE_ON_ANOMALY`, and `ASYNC_MEMORY_GENERATION` through `Makefile`, `scripts/deploy.sh`, `deploy/service.yaml.tmpl`, and `.env.example`; reconciled code/doc contradictions across `docs/adr/0002`, `0009`, `0021`, `0022`, `docs/spec/01-functional.md`, `02-architecture.md`, `03-contracts.md`, `README.md`, `AGENTS.md`, and `agents/default.md`; added cross-reference status notes on older ADRs (`0004`, `0006`, `0008`, `0016`, `0017`, `0019`, `0020`).
- Bumped `internal/version.Version` to `0.9.3`.

### Fixed
- **MCP proxy security, Tier 1 zero-consent lazy startup, and bounds (#151, #154, #155, #156):** Added strict token-walking JSON-RPC parser rejecting duplicate/case-colliding keys and forwarding canonical JSON; fixed Tier 2 `"error": null` filter bypass, SSE envelope parsing, and recursive `$ref` stripping; preserved Tier 1 `lazyStates` across unchanged warm turns with 401/403 token retry, ABA-safe reset, `WaitGroup`-tracked drift audits, and LRU/TTL map bounds; handled uninitialized Tier 1 `server/discover` (`-32601`), `GET` (`405`), `notifications/*` (including `notifications/roots/list_changed` → `202`), `ping`/`resources/list`/`prompts/list`, and `DELETE` (`204`) locally so 3LO OBO consent triggers lazily only on `tools/call`.
- **Hands workspace persistence, sandbox traversal, and `$defs` inlining (#152, #153):** Restored `0o755` (+ `os.Chmod`) in `hands.EnsureSessionDir` so Cloud Run Sandbox `subPath` mounts can traverse staged scripts (`#153`); acquired turn lock in `ReadSessionFile` (`ReadSessionFileLocked` for A2A `AfterExecute`); added `CleanLeftover` owner checks on `CreateSession`, pre-disk upload screening, oversized-file skip, and aborted-turn workspace reconciliation; inlined `#/$defs/...` in `handsToolSchemas` for `agy acp` structured output compatibility; fixed `removeA2ATask` `taskOrder` leak, UTF-8 rune-safe truncation across 6 packages, `acp.Adapter` `startMu` locking, and GEAP LRO exponential backoff + anchored resource-name regex validation.
- **Google Chat adapter & ADC token hardening (#150, #151):** Passed `context.Background()` to `google.DefaultTokenSource` in `ADCTokenProvider` and `ChatBotTokenProvider`; gated `GCHAT_OIDC_VERIFY=cloud_run_iam` on `K_SERVICE != ""` and validated JWT `alg == "RS256"`; applied `SanitizeMarkdownEcho` to agent outputs (preventing `<users/all>` mention injection); enforced shared-Space pending plan/consent owner checks on plain-text replies; fixed `PurgeSpace` races, duplicate card-button clicks, and bounded `SessionStore` with LRU/TTL.
- **Shell script hardening (`scripts/*.sh`, #149, #153):** Replaced unescaped YAML template string replacement with YAML-safe quoting (`json.dumps`) in `scripts/deploy.sh`, `scripts/deploy_gchat.sh`, and `scripts/configure_gchat_app.sh`; replaced raw shell variable interpolation inside `python3 -c` with environment variables in `scripts/setup_infra.sh`, `scripts/deploy.sh`, and `scripts/setup_maps_mcp.sh`; checked HTTP `404` explicitly before creating DLP/Model Armor templates in `scripts/setup_infra.sh`; added `trap` temp-file cleanup in `scripts/deploy_gchat.sh`; deleted `${GCHAT_SERVICE_NAME}` when `GCHAT_ENABLED=true` in `scripts/clean.sh`; and hardened `scripts/smoke_test.sh` assertions and step numbering.

## [v0.9.2] - 2026-12-14

### Changed
- Bumped `internal/version.Version` to `0.9.2`.

### Fixed
- **Google Chat A2A scope isolation across DMs, shared Spaces, and `HISTORY_OFF` turns (#137, #139):** Added `resolveA2AScope` in `internal/gchat/handler.go` so each Google Chat turn passes an isolated A2A `metadata["scope"]` instead of falling back to Brain's shared `"default"` scope under the adapter's service account: `gchat:<user.Name>` for 1:1 DMs (trimmed, falling back to `gchat:<space.Name>` if blank), `gchat:<space.Name>` for multi-user Spaces (preventing private DM memories from leaking into or being polluted by shared Spaces), and `gchat:ephemeral:<localTaskID>` for `HISTORY_OFF` turns; preserves caller-supplied non-empty `metadata["scope"]` without mutating caller-owned maps.

## [v0.9.1] - 2026-12-14

### Added
- **Optional Google Chat companion adapter (`ADR-0021`, #127, #128, #129):** Added an opt-in, deployment-toggled (`GCHAT_ENABLED=true`, default `false`) companion Cloud Run service (`cmd/gchat-adapter`, `internal/gchat`, `deploy/Dockerfile.gchat`, `deploy/cloudbuild-gchat.yaml`, `deploy/gchat-service.yaml.tmpl`, `deploy/chat_app_config.yaml.tmpl`, `scripts/{build,deploy,configure,simulate}_gchat*.sh`) speaking pure A2A v1.0 to Brain with zero changes to `agent-harness-brain-base`, featuring Google Workspace Add-on OIDC verification (`strict_oidc` and `cloud_run_iam` modes), Agent Card auto-discovery, `/new`/`/help`/`/status` commands and threaded Space isolation, `chat_api` and `card_refresh` (15s default sync budget with elapsed-time **Check result** card) delivery modes, Card v2 renderers for `auth_required`, Plan-Execute-Review, `DataPart`, and `FilePart`, and an end-to-end simulator (`make gchat-smoke-test`); documented in `ADR-0021`, `docs/forking.md`, and `README.md`.

### Changed
- Bumped `internal/version.Version` to `0.9.1`.

### Fixed
- **Google Chat ProtoJSON `appCommandId` decoding & decode error logging (#130, #131):** Added `AppCommandMetadata.UnmarshalJSON` accepting `appCommandId` as either a ProtoJSON string (`"1"`) or JSON integer (`1`), logged a `WARN` with decode errors on `400 invalid json payload` without logging raw request bodies, and updated `scripts/simulate_gchat.sh` to send string IDs.
- **Google Chat `chat_api` in-thread acknowledgement (#133, #134):** Posted `chat_api` acknowledgements via `ChatPoster.CreateMessage` (with thread targeting) while returning `{}` to the webhook, replacing the acknowledgement in place via `PatchMessage` when the turn completes (falling back cleanly to sync ack or new message creation on REST errors).
- **Static MCP server isolation & per-skill IAM `403` fallback (#132, #135):** Listed `StaticTools` and `BoundTools` independently once each in `Coordinator.buildSessionMCPSpecs` so a failed Agent Registry bindings lookup (such as HTTP 403 `agentregistry.agents.list` under per-skill IAM) logs a warning without dropping `STATIC_MCP_CONFIG` servers, and updated `AgentRegistryProvider.GetSkill` to continue to `skills/private-<id>` when `skills/<id>` returns HTTP 403 while preserving fail-closed 403 errors if no candidate succeeds.

## [v0.9.0] - 2026-12-13

### Added
- **Configurable JSON Schema structured outputs (`ADR-0020`, #121, #122, #123):** Added opt-in Draft 2020-12 JSON Schema enforcement (`internal/outputschema` backed by `github.com/google/jsonschema-go v0.4.4`, `HARNESS_OUTPUT_SCHEMA_*` env vars) via a synthetic loopback Hands MCP tool, supporting both `optional` (mixed-mode conversational) and `required` (deterministic) modes with Coordinator validation/repair retries, Model Armor screening on structured JSON payloads, A2A v1.0 `DataPart` artifacts, REST `structured_output` SSE events, Agent Card capability advertisement, and telemetry/trajectory recording; documented in `ADR-0020`, `docs/spec/03-contracts.md`, `docs/forking.md`, and `README.md`.
- **`golangci-lint` v2 and Apache-2.0 license-header CI checks (#124, #125):** Added `.golangci.yaml` (`version: "2"`) enabling `bodyclose`, `depguard` (enforcing `internal/brain` isolation from vendor provider/state/guardrail clients), `gosec`, `misspell`, `noctx`, and `gofmt` via `golangci/golangci-lint-action@v9` (`v2.16.0`), plus `make license-check` (`addlicense@v1.2.0 -check`) in `.github/workflows/ci.yml`.

### Changed
- **Static analysis, security, and Go 1.27 / OTel 1.48 cleanups (#124, #125):** Hardened `StaticSkillProvider` directory loading in `internal/providers/static.go` with root-scoped `os.OpenRoot` + `fs.WalkDir` + `root.ReadFile` (eliminating symlink TOCTOU), tightened staged agent profile and session workspace directory/file permissions to `0o750`/`0o600`, migrated deprecated `ecdsa.PublicKey.{X,Y}` and OTel `log/global` / `attribute.Value.Emit` calls to `ecdsa.ParseUncompressedPublicKey` / `pub.Bytes()`, `otel.SetLoggerProvider`, and `Value.String()`, switched loopback listeners to `(*net.ListenConfig).Listen`, and added Apache-2.0 headers to `osv-scanner.toml`, `Makefile`, and `deploy/Dockerfile.{brain,hands}`.
- Bumped `internal/version.Version` to `0.9.0`.

## [v0.8.4] - 2026-12-12

### Added
- **Metadata-only session lookups (`state.SessionMetadataStore`) (#118):** Added optional `GetSessionMetadata` on `SessionStore` (implemented by `geap.Client` and `InMemoryStore`) so metadata-only callers (`DeleteSession`, `CreateSession` pre-check, `CancelSessionTask`, `ResolvePendingConsent`, file I/O, and A2A task helpers) skip fetching `/events`, and bounded `geap.Client.listEvents` with `pageSize=10` and `maxSingleSessionBytes` (16 MiB).

### Changed
- **Go toolchain and dependency updates (#119):** Upgraded Go stdlib/toolchain in `go.mod` and `deploy/Dockerfile.brain` to `1.27.5` and `golang.org/x/net` to `v0.64.0`.
- **Docs, specs, ADRs, and operational defaults (#117, #118):** Documented Option A dedicated GEAP `ReasoningEngine` isolation and BFF/OAuth/skill-discovery checklist in `docs/forking.md`, fixed `demo-assets` Dockerfile stage references and `bigquery_googleapis_com` OneMCP naming, reconciled `docs/spec/01-functional.md`, `02-architecture.md`, `03-contracts.md`, `ADR-0009`, and `ADR-0014`, exported `EVAL_*` variables in `Makefile`, and refreshed `.env.example`.
- Bumped `internal/version.Version` to `0.8.4`.

### Fixed
- **`StaticToolProvider` `google_id_token` support (#118):** Delegated `auth_mode` validation in `internal/providers/static.go` to `auth.NormalizeMode` so `STATIC_MCP_CONFIG` accepts `"google_id_token"`.
- **Model Armor MCP screening hardening (#118, #119):** Inspected all `Content-Encoding` header lines and comma-separated tokens (decoding `identity` + `gzip` and failing closed on stacked/unsupported encodings), included non-empty JSON object keys in `collectJSONStrings`, and removed the `HTTP 202 Accepted` bypass so `202` responses carrying bodies are screened while empty `202` acks continue skipping guardrail RPCs.
- **MCP auth header validation, redaction, and SSRF hardening (#119):** Consolidated `ParseCredentialHeader` and added RFC 7230 + protected-header denylist validation (`ValidateCredentialHeaderName`) across `TokenResult.Apply`, `AuthManagerProvider`, and `mcpproxy.EndpointForSession`; defaulted `Bearer` only for `Authorization`; extended `sanitizeErrorMessage` to redact `Bearer`, `Basic`, `Token`, `ApiKey`, and `DPoP`; normalized trailing dots on upstream hostnames, blocked CGNAT/benchmark/IPv4-mapped IPv6 ranges and Cloud Run loopback upstreams, stripped `Metadata-Flavor`, and added dial-time resolved IP checks (`newSafeProxyTransport`).
- **Session isolation, 3LO callback, and A2A edge cases (#118):** Always passed `--process-per-session` in `agy.Adapter` (with a warning when `AgentProfile == nil`); required an active caller-owned `pending_consent` record on `GET /v1/auth/callback` (`409 Conflict` on unsolicited callbacks); reused existing `TASK_STATE_INPUT_REQUIRED` tasks when A2A `plan_decision` supplies `contextId` without `taskId`; mapped `KindTooManyRequests` to JSON-RPC `-31029`; and aligned A2A unauthenticated error messages with the active IAP/Bearer verifier.

## [v0.8.3] - 2026-12-10

### Fixed
- **Auth Manager `"Authorization: Bearer"` header parsing (#113, #114):** Parsed `"<HeaderName>: <Scheme>"` values returned in Auth Manager `success.header` into separate `HeaderName` and `TokenType` fields in `AuthManagerProvider` (with defense-in-depth in `TokenResult.Apply`), fixing immediate HTTP 502 failures from Go's `http.DefaultTransport` rejecting invalid header field names on 2LO/3LO OAuth MCP calls, and logged sanitized transport errors (`sanitizeErrorMessage(err)`) on `mcpproxy.roundTrip` failures.

### Changed
- Bumped `internal/version.Version` to `0.8.3`.

## [v0.8.2] - 2026-12-10

### Added
- **Private Cloud Run IAM (`X-Serverless-Authorization`) & IAP (`google_id_token`) MCP auth (#107, #110):** Added `gcpauth.IDTokenProvider` / `MetadataIDTokenProvider` (zero new dependencies, JWT `exp`-aware caching), `auth.ModeGoogleIDToken` for IAP-fronted MCP servers, orthogonal `CloudRunIAM` / `CloudRunAudience` fields on `MCPServerConfig` and `mcpproxy.UpstreamSpec`, automatic `CloudRunIAM: true` detection for Agent Registry-bound `*.run.app` MCP servers (so GFE validates `X-Serverless-Authorization` while forwarding `Authorization: Bearer <OBO/Auth Manager token>` intact), inbound/static `X-Serverless-Authorization` stripping, active-turn enforcement, and single-retry 401/403 ID-token refresh.

### Changed
- **Forking docs (`docs/forking.md`) (#108, #109, #110):** Updated Step 3c to use the built-in global OneMCP BigQuery URN instead of creating a duplicate `bigquery-mcp` Service, clarified `--mcp-server-spec-type=tool-spec` for custom Cloud Run MCP servers, and documented the private Cloud Run dual-header (`X-Serverless-Authorization` + Auth Manager OBO) and IAP (`google_id_token`) MCP auth patterns.
- Bumped `internal/version.Version` to `0.8.2`.

## [v0.8.1] - 2026-12-09

### Added
- **Clean `agent-harness-brain-base` runtime target (#104, #105):** Split `deploy/Dockerfile.brain` into a clean reusable `base` target (`agent-harness-brain-base`, zero demo profiles/skills/MCP configs, empty `/app/agents/` and `/app/skills/`, `STATIC_SKILLS_DIR=/app/skills`) and default `demo` target (`agent-harness-brain`, layering the weather-briefing proving sample), updated `deploy/cloudbuild.yaml` and `scripts/build.sh` to build, push, and export SLSA provenance + SPDX SBOMs for both images, added startup verification for empty `STATIC_SKILLS_DIR` + downstream `HARNESS_AGENT_FILE` in `cmd/server/main_test.go`, and documented thin `FROM agent-harness-brain-base` consumption in `docs/forking.md`.

### Changed
- **Simplified `README.md` (#102):** Tightened the Capabilities table, Security posture bullets, architecture diagram, and Quickstart comments to focus on high-level behavior and remove stale/low-level details.
- Bumped `internal/version.Version` to `0.8.1`.

### Fixed
- **Deploy env knobs, OTel route cardinality, and owner session quota paging (#103):** Wired `ALLOWED_ORIGINS`, `MAX_WORKSPACE_BYTES_PER_SESSION`, and `MAX_SESSIONS_PER_OWNER` through `Makefile`, `scripts/deploy.sh`, and `deploy/service.yaml.tmpl`; explicitly matched registered routes and mapped unrecognized/404 paths to `"/*"` in `internal/telemetry/slog.go`; and updated `Coordinator.countOwnerSessions` to page at `Limit: 100` with a `capLimit`-scaled page budget so `MAX_SESSIONS_PER_OWNER > 200` is enforced.

## [v0.8.0] - 2026-12-08

### Added
- **A2A v1.0.1 wire compliance (#89, #98):** Server-generated `taskId`s (`§3.4.2`, eliminating `ListSessions` fallback scans on unknown task IDs), initial `Task` frame on `SendStreamingMessage` (`§3.1.2`), `-32004` rejection on terminal tasks (`§3.1.1`), `contextId` validation and inference (`§3.4.3`), `-32003` for unsupported push notification methods (`§3.3.4`), mandatory JSON-RPC `"id"` on every error response, and non-reserved server auth error codes (`-31001` unauthenticated, `-31003` forbidden, `§9.5`).
- **Durability & graceful lifecycle (#90, #99):** Pre-execution `TASK_STATE_WORKING` persistence with cold-start orphan reconciliation (`TASK_STATE_FAILED`, `error_code: "turn_interrupted"`), automatic cold-start `loaded_skills` re-staging when `/workspaces` resets, graceful `SIGTERM` cancellation via `http.Server.BaseContext`, and bounded cold-start history replay (20 events / 32 KiB cap).
- **GEAP server-side owner filtering (`ADR-0019`, #91):** Stores `owner_subject` in GEAP `userId` and passes `filter=user_id="<owner_subject>"` on `ListSessions` with per-call ID deduplication, eliminating cross-owner scans and foreign-session payload amplification.
- **Per-owner and per-session quotas (#86, #95):** Configurable `MAX_SESSIONS_PER_OWNER` (default `100`, `429 session_quota_exceeded`), `MAX_WORKSPACE_BYTES_PER_SESSION` (default `50 MiB`, `413 workspace_quota_exceeded`), and fail-fast startup validation for `STATIC_MCP_CONFIG` and explicitly configured `STATIC_SKILLS_DIR`.

### Changed
- **Coordinator boundary cleanup (#91):** Moved A2A task cancellation orchestration (`CancelSessionTask`) and task state writes (`PersistA2ATasksLocked`) behind `internal/coordinator`, unexported lock-requiring `prepareTurn`/`executeTurn`/`updateSessionState`, and enforced fail-fast validation on required `coordinator.New` dependencies.
- **Auth, CSRF & 3LO callback confirmation (#83, #92):** Fail-closed startup on partial BFF `X-User-Assertion` config, canonicalized Google OIDC subjects (`accounts.google.com:<sub>`), `Origin` and strict JSON `Content-Type` enforcement across all modes (`ALLOWED_ORIGINS`), one-click HTML confirmation on `GET /v1/auth/callback` with double-submit CSRF cookie posting to `POST /v1/auth/finalize`, `email_verified: true` allowlist enforcement, and minimal unauthenticated `/v1/health`.
- **MCP proxy & ACP boundary hardening (#84, #93):** Full JSON-RPC batch/resource/SSE/GET screening in `internal/mcpproxy` with SSRF private-IP blocking (`DNS` resolution checks), removal of heuristic remote MCP read/write policy from `mcpproxy` (delegated to AI Perimeter Policy / Agent Gateway), per-session isolated `0500` ACP working directories, strict `kind` allowlist in `acp.PermissionPolicy`, and deploy warning when `SANDBOX_ALLOW_EGRESS=true`.
- **Store conformance parity & regression wiring tests (#87, #96):** Stable `(created_at, session_id)` keyset cursor pagination (`mem1:...`) in `InMemoryStore`, reserved-key stripping on `CreateSession`, context-cancellation parity, merge-semantics GEAP conformance fake, and HTTP-level wiring tests in `cmd/server/main_test.go`.
- Bumped `internal/version.Version` to `0.8.0`.

### Fixed
- **GEAP `UpdateSessionState` via `:appendEvent` `actions.stateDelta`:** Switched `geap.Client.UpdateSessionState` from `PATCH ?updateMask=sessionState` (which live GEAP `SessionService` rejects with HTTP 400 `"you can only update it by appending an event"`) to `POST .../sessions/{id}:appendEvent` with `actions.stateDelta`, filtered state-only `system` events out of `listEvents`, and logged underlying backend errors in `coordinator.updateSessionState`.
- **Reliability & streaming regressions (#85, #94):** Dedicated `>= 20s` response-screening context separate from the 5s persistence deadline, reader-side final text accumulation and tool counting in ACP event dispatch, `Unwrap()` on `telemetry.statusRecorder` so SSE write deadlines work under telemetry middleware, per-turn token delta tracking against warm session occupancy, 15s plan-mode deadline margin on `turnBudget`, ACP subprocess recycle on hung cancel/close, short random atomic temp filenames (fixing 234–255 byte names), process-group kill on local `sandbox_exec` timeouts, and `CancelTask` error propagation (`-32603` on store failure, #86/#95).
- **Worked example, specs, ADRs, and CLI secret hygiene (#88, #97):** Fixed `docs/forking.md` asset staging (`/out/assets/`), `SMOKE_SA`, `SERVICE_URL`, `bigquery_mcp` naming, and `Makefile` `PROJECT_ID`/`REGION` precedence; updated `sandbox_exec` description for distroless Python 3 Hands; reconciled `ADR-0013` through `ADR-0018`; and replaced secret CLI flags in `scripts/setup_maps_mcp.sh` and `docs/forking.md` with `0600` `--flags-file` inputs.

## [v0.7] - 2026-12-07

### Added
- Native Cloud Run IAP caller authentication (`IAP_ENABLED=true`, pure-Go ES256 `X-Goog-IAP-JWT-Assertion` verifier, `make setup-iap`, smoke-test Service Account impersonation, `ADR-0015`, #74).
- Optional `OBO_USER_ASSERTION_JWT_AUDIENCE` verification wiring for multi-user BFF `X-User-Assertion` delegation (#77).

### Changed
- **A2A v1.0 JSON-RPC 2.0 protocol support:** Migrated `POST /a2a` and Agent Card (`protocolVersion: "1.0"`) to the A2A v1.0 ProtoJSON wire format (`SendMessage`, `SendStreamingMessage`, `GetTask`, `CancelTask`, `GetExtendedAgentCard`, `SendMessageResponse`, `StreamResponse`, `ROLE_USER`/`ROLE_AGENT`, `TASK_STATE_*` including `TASK_STATE_AUTH_REQUIRED`, unified `Part` without `kind` discriminators, `A2A-Version` negotiation with `-32009`, and `-32002 TaskNotCancelableError`), removing deprecated A2A v0.3 methods and schemas.
- **Distroless Python 3 Hands image (#82):** Migrated `deploy/Dockerfile.hands` to digest-pinned `gcr.io/distroless/python3-debian13:nonroot` (removing `/bin/sh` from the default Cloud Run Hands container; `sandbox_exec` runs `python3` commands directly).
- **Batch 4b architecture, tests & ADRs (#79):** Split `internal/coordinator` into focused files (`budget.go`, `consent.go`, `files.go`, `providers.go`, `screening.go`, `turn_runner.go`, `workers.go`), decoupled `coordinator` from `net/http` via typed `ErrorKind`, unified direct and Plan-Execute-Review turn runners, slimmed `internal/api.Dependencies` to transport-only fields backed by `Coordinator.RunTurn`, split `internal/api/a2a.go` into `agentcard.go`, `a2a_mapping.go`, and `a2a.go`, moved `SanitizedHarnessEnv` into `internal/brain/acp`, removed dead helpers, lifted every `internal/` package above 80% statement coverage with a shared `SessionStore` conformance suite and testable `cmd/server.buildServer`, and added `ADR-0016`, `ADR-0017`, and `ADR-0018`.
- Bumped `internal/version.Version` to `0.7.0`.

### Fixed
- **Batch 1 stability & Extended Agent Card (#76):** Persist workspace file references instead of raw base64 bytes in A2A `sessionState` with explicit GEAP 8 MiB overflow detection (`D-1`); synchronize ACP callbacks, coordinator teardown, and SSE writers (`C-1`); enforce `O_NONBLOCK` regular-file and bounded reads on workspace downloads and `sandbox_read_file` (`C-2`); source `/extendedAgentCard` runtime fields from `Coordinator.Health()` (`A-1`).
- **Batch 2 security boundaries (#77):** Refuse unverified `GET /v1/sessions` and task list fallback (`I-1`), default-deny `X-User-Assertion` without allowlist/verifier (`I-2`), enforce exact session owner matching and reserved state keys (`I-3`), namespace A2A tasks by `(owner, taskID)` and strip consent secrets from durable task storage (`I-4`, `D-2`), enforce kind-first `PermissionPolicy` (`H-1`), isolate ACP session `cwd` and set `inheritCustomizations: false` (`H-2`), default local listen to `127.0.0.1` with Origin/Content-Type guards (`H-3`), gate remote MCP `tools/call` during read-only planning (`H-5`), bind proxy HMAC tokens per `(session, server)` and block `..`/3xx redirects (`H-6`), always strip `Accept-Encoding` and screen SSE/gzip/fail-closed `>2 MiB` MCP responses plus `stage_skill` and plan text (`G-1`), and harden 3LO consent finalization & Auth Manager redirect query params (`O-1` to `O-4`).
- **Batch 3 reliability, budgets & docs (#78):** Wait for ACP cancel acknowledgment and evict cancelled ACP sessions while refusing unbound/cancelled tool calls in Hands MCP and proxy (`B-1`), preserve last completed candidate in Plan-Execute-Review (`B-2`), enforce tool caps pre-execution and mid-turn token caps via ACP `usage_update` (`B-3`), defer `TURN_TIMEOUT` until ACP slot acquisition (`B-4`), persist post-turn state on a detached context and surface append/clear errors (`B-5`), add composite cursor paging (`D-3`), per-session GEAP state locks (`D-4`), negative task miss caching & error surfacing (`D-6`, `D-8`), explicit `null` key deletion (`D-7`), buffered per-turn ACP event dispatch & SSE write deadlines (`C-3`), HTTP read/idle timeouts (`C-4`), unconditional ACP process-group cleanup & late `session/new` closure (`C-5`), lock-serialized atomic file writes (`C-6`), and reconcile `docs/forking.md`, `README.md`, and specs (`X-1` to `X-5`).
- Brain image static asset permissions under restrictive `umask` (#73), 5xx coordinator error logging, and least-privilege `roles/aiplatform.agentContextEditor` binding on passive GEAP `ReasoningEngine` (#75).

## [v0.6] - 2026-12-06

### Added
- Transport-agnostic `internal/coordinator` extraction and generic `internal/brain/acp.Adapter` with portable cold-start `SystemPrompt`, parameterized `PermissionPolicyConfig`, cached Agent Registry bindings, `make local-run-stub`, and starter Cloud Monitoring dashboard (#67, #69).
- Durable `ListSessions` / `UpdateSessionState` (`pending_plan` and `a2a_tasks` in GEAP `sessionState`), `GET /v1/sessions`, A2A `tasks/cancel`, and structured `plan_decision` (#63, #70).
- 3LO consent finalization (`POST /v1/auth/finalize`, `GET /v1/auth/callback`, `AuthManagerProvider.Finalize`) and Retail Data Analyst walkthrough in `docs/forking.md` (#65, #71).
- Workspace file upload/download (`PUT`/`GET /v1/sessions/{id}/files/{path...}`), A2A inline `FilePart` inputs & `metadata.output_files`, and per-turn guardrail budgets (`TURN_TIMEOUT`, `MAX_TOOL_CALLS_PER_TURN`, `MAX_TOKENS_PER_TURN`) (#66, #72).

## [v0.5.1] - 2026-12-06

### Fixed
- Security, multi-tenancy, and reliability hardening across `acp.PermissionPolicy`, `agy.SanitizedHarnessEnv`, Memory Bank owner namespacing, loopback HMAC auth, `*os.Root` workspace confinement, process-group kills, and fail-closed startup validation (#57 to #62, #64, #68).

## [v0.5] - 2026-12-06

### Added
- On-Behalf-Of (OBO) MCP auth, loopback MCP Auth Proxy (`internal/mcpproxy`), and pluggable `internal/auth.OBOTokenProvider` seam supporting Google Cloud Agent Identity Auth Manager (`OBO_PROVIDER=auth_manager`) and RFC 8693 STS (`OBO_PROVIDER=sts`), with out-of-band Agent Registry Binding discovery (`bindings:fetchAvailable`), declarative API-key header mapping (`deploy/mcp-api-key-headers.json`), local JSON Schema `$defs`/`$ref` inlining on `tools/list`, caller JWT verification (`CALLER_VERIFY_JWT_AUDIENCE`) with `owner_subject` enforcement, 3LO `auth_required` SSE / A2A `input-required` consent handoff, and the Google Maps MCP reference provisioning script (`make setup-maps-mcp`) (`ADR-0014`, #52, #53, #54).
- Canonical per-turn `Trajectory` capture, immutable Agent Registry skill `uid`/`revision` provenance on `skill.stage` spans and logs, and loopback Hands MCP trace correlation (`ADR-0011`, #44, #47, #48).
- Pluggable online evaluation seam (`internal/eval`) with deterministic trajectory checks and sampled async GEAP LLM-as-judge (`internal/eval/vertex`, defaulting to `gemini-4-hydrogen` at `locations/global` with `LOW` thinking) emitting OTel `gen_ai.evaluation.result` events and metrics (`ADR-0012`, #45, #47, #49, #51).
- Opt-in control-plane `execution_mode: "plan_execute_review"` with read-only Hands planning enforcement, bounded iterate-and-review loop via `eval.Reviewer`, and optional interactive plan approval (`plan_pending_approval` SSE / A2A `input-required`) (`ADR-0013`, #46, #47, #50).

### Changed
- Bumped `internal/version.Version` to `0.5.0` (#55).

## [v0.4] - 2026-12-06

### Added
- Optional pure-Go Google OIDC RS256 JWT verification (`A2A_VERIFY_JWT_AUDIENCE`) against Google's JWKS (`https://www.googleapis.com/oauth2/v3/certs`) with cached key rotation for `GET /.well-known/agent-card.json`, `GET /extendedAgentCard`, and `POST /a2a` (#40).

### Fixed
- Scoped `GET /extendedAgentCard` and `GetExtendedAgentCard` strictly to this agent's own skills and runtime capabilities (removing the external Agent Registry catalog dump) to match A2A v1.0 semantics.
- Bounded `AgentRegistryProvider` in-memory revision ZIP cache with a 64-entry LRU cap.
- Unified agent/MCP/ACP version strings into `internal/version.Version` and reported the real sandbox template name (e.g., `hands-python`) in OpenTelemetry `sandbox_exec` spans/metrics.
- Serialized concurrent turns per `session_id` in the HTTP/A2A control plane and pinned in-flight ACP sessions in `agy.Adapter` so LRU eviction never closes an active turn under `containerConcurrency: 8` (#34).
- Persisted `use_registry` on `state.Session` (in-memory and GEAP `sessionState`, with backwards-compatible fallback) and honored it during turn execution and provider refresh instead of hardcoding `true` (#35).
- Disabled Cloud Run request-based CPU throttling (`run.googleapis.com/cpu-throttling: "false"` / `--no-cpu-throttling`) so `ASYNC_MEMORY_GENERATION=true` background workers complete reliably between turns (#36).
- Added automatic warm ACP session TTL refresh (`HARNESS_SESSION_MAX_AGE`, default `45m`) in `agy.Adapter` so long-lived sessions transparently refresh short-lived OAuth2 Bearer tokens attached to Agent Registry MCP headers (#37).

### Changed
- Optimized Cloud Build container builds with BuildKit inline layer caching (`--cache-from` + `:latest` and a dedicated Brain `:builder` dependency stage), parallel Brain/Hands image builds, improved `Dockerfile.brain` layer ordering so Go code edits never invalidate `agy` CLI or `go mod download`, and a `.dockerignore` file.

## [v0.3] - 2026-12-05

### Added
- A2A protocol endpoint and Agent Card (`ADR-0010`, #26, #29):
  - Added `GET /.well-known/agent-card.json` serving a strict A2A v1.0 Agent Card compliant with Agent Registry schema validation (plain card when unauthenticated; advertises A2A v1.0 `securitySchemes`, `securityRequirements`, and `capabilities.extendedAgentCard: true` when an `Authorization` header is present).
  - Added Authenticated Extended Agent Card support via `GET /extendedAgentCard` and JSON-RPC `GetExtendedAgentCard` / `agent/getAuthenticatedExtendedCard` (merging dynamic skills alongside static skills for authenticated callers).
  - Added JSON-RPC 2.0 `POST /a2a` supporting both A2A v0.3 (`message/send`, `message/stream`, `tasks/get`) and v1.0 (`SendMessage`, `SendStreamingMessage`, `GetTask`) over the shared control-plane turn coordinator, Model Armor zero-leak guardrails, OTel telemetry, and GEAP state seams.
- ACP token usage -> OpenTelemetry GenAI metrics & SSE `done` (#24, #29):
  - Parsed per-turn `usage` (`inputTokens`, `outputTokens`, `cachedReadTokens`, `cachedWriteTokens`, `thoughtTokens`, `totalTokens`) from ACP `PromptResult` and context window occupancy (`used`, `size`) from `usage_update` notifications.
  - Emitted `gen_ai.client.token.usage` histograms, `gen_ai.usage.*` span attributes, and optional `usage` payloads on SSE `done` and A2A task metadata.
- Model Armor `ScreenToolOutput` for indirect prompt injection on Hands MCP (#25, #29):
  - Extended `guardrails.Guardrail` with `ScreenToolOutput` (`stage: "tool_output"`), implemented in `modelarmor.Client` via `:sanitizeUserPrompt` so prompt-injection, SDP, RAI, and malicious-URI filters screen untrusted `sandbox_exec` and `sandbox_read_file` outputs before they enter Brain context (`MODEL_ARMOR_SCREEN_TOOL_OUTPUT=true`, `MODEL_ARMOR_TOOL_TEMPLATE`).
- Async memory generation & `DELETE /v1/sessions/{id}` cleanup (#27, #29):
  - Added `DELETE /v1/sessions/{session_id}` (`204 No Content`), backed by `SessionStore.DeleteSession` (in-memory + GEAP REST), traversal/symlink-safe `Hands.RemoveWorkspace`, and optional `brain.SessionCloser` (`session/close`) on `agy.Adapter`.
  - Added bounded async `GenerateMemories` worker (`ASYNC_MEMORY_GENERATION=true`) drained on server shutdown (`Server.Close`).
- Verified container supply chain (#28, #29):
  - Added `options.requestedVerifyOption: VERIFIED` to `deploy/cloudbuild.yaml` for Cloud Build SLSA Build Level 3 in-toto provenance.
  - Enabled `containerscanning.googleapis.com` in `scripts/setup_infra.sh` (`SETUP_SUPPLY_CHAIN=true`) and automatic signed SPDX 2.3 SBOM export in `scripts/build.sh` (`EXPORT_SBOM=true`).

### Changed
- Raised Cloud Run `containerConcurrency` from `1` to `8` (keeping `maxScale: 1`) so health checks, Agent Card, and session endpoints never queue/429 behind an active turn (#31).
- Switched the Cloud Run deploy default `HARNESS_MODEL` in `Makefile` and `scripts/deploy.sh` from `auto` (`gemini-4-carbon-medium`) to `gemini-4-hydrogen-medium` for faster everyday turns (callers can still override per session or per turn).
- Added Apache-2.0 license headers across all Go, shell, Python, and YAML source files via `addlicense` (#30).

## [v0.2] - 2026-12-05

### Added
- Model Armor dual-layer guardrails (`ADR-0008`, #19, #20):
  - Pluggable `internal/guardrails` seam (`Guardrail` interface + `Noop` fallback) and pure-Go Model Armor v1 REST client (`internal/guardrails/modelarmor`) reusing `internal/gcpauth.TokenProvider` with zero extra SDK dependencies.
  - Strict zero-leak prompt and response screening in `internal/api/server.go`: screens user prompts before `SessionStore`/`Harness.RunTurn`, buffers `text_delta` while streaming `thought`/`tool_call`/`tool_result` live, emits SSE `guardrail_block` on policy hit or fail-closed error (`MODEL_ARMOR_FAIL_CLOSED=true`), and skips persistence on block.
  - Automated Layer 1 (project-wide Floor Settings across `AI_PLATFORM` and `GOOGLE_MCP_SERVER`) and Layer 2 (regional Cloud DLP inspect template `agent-harness-secrets` with canary regex + regional Model Armor template `agent-harness`) provisioning in `scripts/setup_infra.sh`, plus `roles/modelarmor.user` IAM binding.
  - OpenTelemetry child `guardrail.check` spans, `harness.guardrail.checks` and `harness.guardrail.duration` metrics, `model_armor_enabled` on `GET /v1/health`, and live prompt + split-canary zero-leak response checks in `scripts/smoke_test.sh`.
- Forkable agent profiles and custom system prompts (`ADR-0009`, #21, #22):
  - Declarative non-coding Markdown agent profile (`agents/default.md`, `tools: []`, `inheritMcp: true`, `inheritCustomizations: true`) configurable via `HARNESS_AGENT_FILE` (or `none` to opt out), baked into `/app/agents/` in `deploy/Dockerfile.brain`.
  - Pure-Go `brain.LoadAgentProfile` loader (`internal/brain/profile.go`), ACP `session/close` support (`internal/brain/acp`), automatic `$HOME/.gemini/config/agents/<name>.md` staging with `agy acp --process-per-session --agent <name>`, and bounded LRU worker eviction (`HARNESS_MAX_ACTIVE_SESSIONS`, default `2`) in `internal/brain/agy`.
  - Active `"agent"` profile reported on `GET /v1/health`.
  - Step-by-step forking guide (`docs/forking.md`), updated `README.md` architecture diagram, and a dedicated Security posture section in `README.md`.

## [v0.1] - 2026-12-05

### Added
- OpenTelemetry logs, metrics, and traces in Go (`internal/telemetry`) emitting GenAI semantic conventions (`gen_ai.*`) directly to Google Cloud Telemetry (`https://telemetry.googleapis.com`) with Cloud Logging trace correlation and opt-in content capture (`ADR-0007`).
- Configurable `agy` model selection via `HARNESS_MODEL` (default `auto`), GEAP-persisted per-session `model`, and per-turn `model` overrides over ACP `session/set_model`.
- Distroless Brain container (`gcr.io/distroless/base-debian12:nonroot`, UID `65532`, zero shell) with matching Hands sandbox UID/GID parity and `GET /v1/health`.
- Phase 5: 10-day weather proving skills (`skills/weather-briefing`, `skills/open-meteo-forecast` with optional `--lat`/`--lon` flags), Brain and Hands Dockerfiles (`deploy/Dockerfile.brain`, `deploy/Dockerfile.hands`), Cloud Build config, Cloud Run Sandbox service template (`deploy/service.yaml.tmpl` with `functional-type=AGENT`, `agent-identity`, `0..1` scaling, and `sandboxLauncher: true`), and infra, deploy, and smoke-test scripts (`scripts/`).
- Phase 4: GEAP Sessions and Memory Bank REST state adapter (`internal/state/geap`) alongside the local in-memory fallback.
- Phase 3: Pluggable `SkillProvider` and `ToolProvider` seams with lazy Agent Registry MCP discovery (`https://agentregistry.googleapis.com/mcp`), a control-plane `stage_skill` bridge on loopback Hands MCP, and read-only registry permission guardrails (`ADR-0003`).
- Phase 2: Bidirectional ACP JSON-RPC 2.0 stdio client, fail-closed Brain/Hands permission gate, and swappable `agy acp` Brain adapter (`internal/brain/acp`, `internal/brain/agy`).
- Phase 1: Headless Go HTTP/SSE control plane (`internal/api`), config loader (`internal/config`), in-memory state store (`internal/state`), and Hands confinement plus loopback Streamable HTTP MCP server (`internal/hands`).
- Bootstrap: Repository scaffolding, SDLC engineering skills (`.agent/skills/`), `AGENTS.md`, `README.md`, specifications (`docs/spec/00-03`), Architecture Decision Records (`docs/adr/0001-0006`), `Makefile`, and GitHub Actions CI and security workflows.
