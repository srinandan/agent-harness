# ADR-0021: Optional Google Chat companion adapter

## Status

Accepted (tracked in #127).

## Context

`agent-harness` is intentionally headless ([`docs/spec/00-overview.md`](../spec/00-overview.md)). Validating multi-turn GEAP sessions, Memory Bank recall, dynamic Agent Registry skills, Model Armor guardrails, Plan-Execute-Review ([ADR-0013](0013-opt-in-plan-execute-review-mode.md)), OBO 3LO flows ([ADR-0014](0014-on-behalf-of-mcp-auth-and-loopback-proxy.md)), confined file I/O ([ADR-0017](0017-confined-workspace-file-io-and-a2a-file-parts.md)), and structured outputs ([ADR-0020](0020-configurable-structured-output-schemas.md)) currently requires `curl` scripts or a custom frontend.

Chat is a primary interaction surface for AI agents, and the protocol plumbing between Google Chat and an A2A v1.0 agent is largely domain-agnostic: authenticating Google Workspace Add-on requests, mapping spaces and threads to A2A `contextId` sessions, handling Google Chat's 30-second synchronous webhook deadline, and rendering standard A2A states (`auth_required`, plan approvals, structured `DataPart` artifacts, and Markdown responses).

At the same time, embedding Google Chat directly inside the Brain container (`cmd/server` / `agent-harness-brain-base`) would conflict with existing architectural boundaries:

1. **Ingress and IAP boundary:** Brain runs behind Cloud Run IAP or service-to-service IAM ([ADR-0015](0015-cloud-run-iap-caller-verification.md)). Google Chat HTTP webhooks cannot pass IAP, so hosting them on Brain would weaken Brain's edge protection or require split authentication paths inside the Brain server.
2. **Identity separation:** Brain runs with `--identity-type=agent-identity` ([ADR-0006](0006-structured-logging-and-least-privilege-identities.md)). Sending asynchronous Chat REST API replies requires a standard service account authorized with the `https://www.googleapis.com/auth/chat.bot` scope.
3. **Downstream image hygiene:** Applications inheriting `FROM agent-harness-brain-base` should pay zero dependency, configuration, or attack-surface cost for Chat integrations they do not use.
4. **Domain trust boundaries:** Consuming applications with a dedicated BFF (for example, custom HITL trade tickets, independent reviewer checks, and domain audit logs) must keep domain-specific Chat UX in front of their BFF rather than bypassing it directly to the Brain.

## Decision

Add an optional, deployment-toggled Google Chat companion adapter (`cmd/gchat-adapter` + `internal/gchat`) packaged as a separate container image (`deploy/Dockerfile.gchat`) and optional Cloud Run service (`deploy/gchat-service.yaml.tmpl`). When `GCHAT_ENABLED` is `false` (default), `agent-harness` builds, deploys, and runs identically to prior releases with zero changes to `agent-harness-brain-base`.

1. **Strict A2A v1.0 client boundary & zero persona duplication:**
   - `cmd/gchat-adapter` communicates with Brain exclusively over HTTPS using A2A v1.0 (`/.well-known/agent-card.json`, `SendStreamingMessage`, `SendMessage`). It imports no Brain, ACP, or Coordinator internals.
   - Domain persona, instructions, and skills remain exclusively in Brain (`agents/*.md`). At startup (and with TTL refresh), the adapter fetches Brain's A2A Agent Card (`name`, `description`, `skills`) to populate the onboarding welcome message, `/help` output, and Card v2 headers. Optional `GCHAT_WELCOME_MESSAGE` and `GCHAT_CARD_TITLE` environment variables allow overrides without introducing a separate persona config file.
   - Brain targeting (`A2A_TARGET_URL`, `A2A_IAP_AUDIENCE`) works identically whether the adapter and Brain live in the same GCP project or across separate projects. When targeting an IAP-protected Brain, the adapter's runtime service account authenticates using the programmatic SA-to-IAP flow from [ADR-0015](0015-cloud-run-iap-caller-verification.md) (`roles/iap.httpsResourceAccessor` + `programmaticClients`).

2. **Google Workspace Add-ons framework (extending Google Chat):**
   - Implement the Google Workspace Add-ons Chat event contract (`commonEventObject`, `chat.messagePayload`, `chat.addedToSpacePayload`, `chat.removedFromSpacePayload`, `chat.buttonClickedPayload`, `chat.appCommandPayload`) and wrap synchronous HTTP replies in `hostAppDataAction` (`createMessageAction` / `updateMessageAction`).
   - Emit replies with `markupSyntax: "MARKUP_SYNTAX_MARKDOWN"` (CommonMark) and include `fallbackText` on card messages.
   - Extract user prompts from `message.argumentText` first (stripping leading `@AppName` mentions), falling back to `message.text`.
   - Handle `addedToSpacePayload.interactionAdd == true` by returning `{}` (`200 OK`) to avoid duplicate replies when added via `@mention` or slash command.
   - Provision the Chat app declaratively during deploy via `gcloud beta workspace-add-ons chat-app-config update` using a rendered `deploy/chat_app_config.yaml.tmpl` driven by Make/env variables (`GCHAT_CHAT_PROJECT_ID`, `GCHAT_APP_NAME`, `GCHAT_APP_DESCRIPTION`, `GCHAT_TEST_USERS`, `GCHAT_MULTIUSER_SPACES=false` default).

3. **Private Cloud Run ingress & request verification:**
   - Deploy `gchat-adapter` with `--no-allow-unauthenticated`, `--no-cpu-throttling`, IAP disabled on the adapter service, and a dedicated least-privilege runtime service account (`--service-account`).
   - Grant `roles/run.invoker` on the adapter service strictly to the Chat project's Workspace Add-on service agent (`service-${CHAT_PROJECT_NUMBER}@gcp-sa-gsuiteaddons.iam.gserviceaccount.com`, retrieved via `gcloud workspace-add-ons get-authorization`) and, when running automated smoke tests, the dedicated smoke-test service account (`GCHAT_SIMULATOR_SA`). `scripts/deploy_gchat.sh` reconciles `roles/run.invoker` declaratively via read-modify-write (preserving `etag`, `version`, `auditConfigs`, and unrelated bindings), so omitting `GCHAT_SIMULATOR_SA` on redeploy revokes its invoker binding automatically.
   - Reject non-`POST` requests on webhook routes with `405 Method Not Allowed`.
   - Support an explicit `GCHAT_OIDC_VERIFY` setting:
     - `cloud_run_iam` (default on private Cloud Run): Cloud Run GFE validates the OIDC Bearer signature and IAM binding before replacing the JWT signature segment with `SIGNATURE_REMOVED_BY_GOOGLE` ([ADR-0015](0015-cloud-run-iap-caller-verification.md)); the adapter validates `email`, `email_verified: true`, and `aud` (`GCHAT_HTTP_ENDPOINT`) against `GCHAT_ALLOWED_CALLER_EMAILS`. Because Cloud Run IAM (`roles/run.invoker` / `run.routes.invoke`) is the trust boundary, and GFE strips `X-Serverless-Authorization` before forwarding while leaving `Authorization` untouched, `cloud_run_iam` does not isolate against another `run.routes.invoke` holder sending `X-Serverless-Authorization` with a forged `Authorization: Bearer ...SIGNATURE_REMOVED_BY_GOOGLE` token. Avoid granting project-level `roles/run.invoker` to untrusted principals.
     - `strict_oidc` (local dev, non-IAM deployments, or behind `invoker-iam-disabled` when sharing a project with untrusted `run.routes.invoke` principals): performs full RS256 JWKS verification via `internal/gcpauth` in addition to claim checks.
   - Enforce output and log hygiene: sanitize echoed user text/display names to block `<chat-user ...>` / `<users/...>` mention injection, HTML-escape untrusted values interpolated into `cardsV2`, validate dynamic `openLink.url` targets as `https://`-only, authorize `buttonClickedPayload` actions server-side via `event.chat.user` (never storing secrets or role flags in `action.parameters`), and never log raw tokens, headers, full event payloads, or `authorizationEventObject`.

4. **Session routing, privacy, and slash commands:**
   - **1:1 DMs (`space.singleUserBotDm == true`):** Partition A2A sessions by `(tenant, space.name, thread.name)` (`tenant` = `space.customer`, falling back to `event.chat.user.domainId`; messages without a `thread.name` fall back to `(tenant, space.name, "")`). Replies inside a thread continue that thread's A2A `contextId`, while each new top-level question outside the thread starts a fresh A2A session; long-term GEAP Memory Bank scope remains per-user (`gchat:<user.Name>`) across DM threads. Register `/new` (reset the active A2A `contextId` for the current thread), `/help` (display Agent Card summary and commands), and `/status` (show active session ID and target agent). Always inspect `appCommandMetadata.appCommandId` explicitly.
   - **Multi-user Spaces (opt-in via `GCHAT_MULTIUSER_SPACES=true`):** Map `(space.customer, space.name, thread.name)` directly to an isolated A2A `contextId` and include `thread.name` on replies so parallel Space threads stay isolated.
   - **Threaded replies:** Every outgoing reply populates `message.thread` when `thread.name` is present. Note that Google Chat's synchronous `createMessageAction` (`card_refresh`) replies in-thread for events originating inside a thread but posts top-level replies for brand-new top-level messages; use `GCHAT_ASYNC_MODE=chat_api` (which calls `spaces.messages.create` with `messageReplyOption=REPLY_MESSAGE_FALLBACK_TO_NEW_THREAD` and patches in place) to guarantee threaded replies on top-level messages.
   - **Lifecycle & history privacy:** Respect `space.spaceHistoryState == "HISTORY_OFF"` by avoiding durable session mapping persistence, and purge stored space/session mappings on `removedFromSpacePayload`.

5. **Handling Google Chat's 30-second deadline (`GCHAT_ASYNC_MODE`):**
   - Agent turns involving sandbox execution, skill staging, or multi-step reasoning routinely exceed Google Chat's 30-second synchronous webhook timeout. The adapter supports two delivery modes:
     - `card_refresh` (default; zero-config and cross-project friendly): waits up to `GCHAT_SYNC_BUDGET` (default `15s`) for Brain to complete synchronously. If Brain finishes in time, returns the complete `createMessageAction` directly. If still running, keeps the A2A turn alive in the background (`--no-cpu-throttling`) and returns a Card v2 status message with a **"Check result"** button carrying only the opaque `task_id` in `action.parameters`. Clicking the button triggers `buttonClickedPayload` (authorized against the originating `event.chat.user`) and returns `updateMessageAction` with progress or the final answer.
     - `chat_api` (opt-in for same-project Workspace deployments): immediately acknowledges the webhook (`{}` after posting a brief `"Thinking..."` message in-thread) and posts/updates the final reply via the Google Chat REST API (`spaces.messages.create` / `spaces.messages.patch`) using ADC with the `https://www.googleapis.com/auth/chat.bot` scope.

6. **Generic A2A v1.0 protocol rendering in Card v2:**
   - **Standard turns:** CommonMark `TextPart` response via `MARKUP_SYNTAX_MARKDOWN`.
   - **OBO 3LO (`auth_required`, ADR-0014):** Card v2 with an `https://`-validated sign-in button pointing to the authorization URL plus a **"Continue after sign-in"** action button to resume the A2A task.
   - **Plan-Execute-Review (ADR-0013):** Card v2 rendering the proposed plan with **Approve** and **Reject** action buttons mapped to A2A task resume/cancel.
   - **Structured outputs (`DataPart`, ADR-0020):** Formatted key-value or bounded JSON summary card alongside narrative prose when both are present.
   - **Workspace files (`FilePart`, ADR-0017):** Bounded text/code preview or file summary (respecting Chat's 32 KiB card size limit).

7. **Verification & simulator:**
   - Go unit and loopback integration tests covering both `chat_api` (via overridable `GCHAT_API_BASE_URL`) and `card_refresh` delivery, both `GCHAT_OIDC_VERIFY` modes, DM `/new` and threaded Space isolation, `interactionAdd` deduplication, `HISTORY_OFF` / `removedFromSpacePayload` cleanup, Card v2 actions, and XSS/mention sanitization.
   - A live simulator (`make gchat-smoke-test`) that mints an OIDC ID token for the smoke-test service account and sends authentic Google Workspace Add-on JSON envelopes (`messagePayload`, `appCommandPayload`, `buttonClickedPayload`) to the deployed `gchat-adapter` Cloud Run URL, verifying end-to-end execution through the live Brain and validating the returned `hostAppDataAction` payloads.

## Alternatives considered

- **Embedding a `/v1/gchat` handler inside `cmd/server` (Brain):** Rejected. Forces either disabling IAP on Brain or maintaining dual edge auth models, mixes `chat.bot` credentials with `--identity-type=agent-identity`, bypasses real A2A v1.0 serialization during testing, and bloats `agent-harness-brain-base` for every downstream consumer.
- **Putting the Chat adapter exclusively in consuming repositories (e.g., `portfolio-copilot`):** Rejected for generic protocol capabilities. Every consumer or demo would duplicate Workspace Add-on envelope parsing, OIDC verification, 30-second timeout handling, DM `/new` session management, and A2A `auth_required`/plan-approval cards. Domain-specific Card v2 workflows and BFF trust boundaries still belong in consuming repositories.
- **Using the legacy non-add-on Google Chat app schema (`event.type == "MESSAGE"` / top-level `{"text": "..."}`):** Rejected. `gcloud beta workspace-add-ons chat-app-config` provisions a Google Workspace Add-on extending Chat, which sends `commonEventObject` + `chat.*Payload` and requires `hostAppDataAction` synchronous envelopes.
- **Pub/Sub-only transport instead of HTTP endpoint:** Deferred as a potential follow-up transport mode. HTTP Workspace Add-ons support synchronous card updates and interactive dialogs natively, require no public `allUsers` ingress when paired with `--no-allow-unauthenticated` + the per-project add-on service agent, and cover the primary deployment topology cleanly. A Pub/Sub push ingress mode for `run.allowedIngress: internal` environments can be added later without changing the A2A client or renderer.
- **Requiring a separate domain config file for the adapter:** Rejected. Brain's A2A Agent Card already serves the authoritative agent `name`, `description`, and `skills`; reading it dynamically plus supporting minimal env var overrides keeps configuration DRY.

## Consequences

- Operators and developers can toggle `GCHAT_ENABLED=true` to test Brain sessions, Memory Bank, Agent Registry skills, Model Armor, Plan-Execute-Review, structured outputs, and 3LO OBO flows directly in Google Chat or via `make gchat-smoke-test`.
- `agent-harness-brain-base` remains completely unchanged when `GCHAT_ENABLED=false` (default).
- `card_refresh` mode allows immediate end-to-end testing in cross-project or minimal-IAM setups without failing on Google Chat's 30-second deadline, while `chat_api` mode provides seamless asynchronous updates for same-project Workspace deployments.
- Single-instance in-memory task tracking in `card_refresh` mode assumes `maxScale: 1` (matching Brain's default `service.yaml.tmpl`); multi-instance scaling in `card_refresh` mode later would require backing in-flight task state with a shared store (such as Firestore or Cloud Tasks).
- Consuming applications that enforce domain business rules in a BFF (such as custom approval gates or multi-agent review) must not point the generic adapter directly at Brain if doing so would bypass their BFF; they should either front their BFF with an A2A-compatible façade or implement domain-specific Chat cards against their BFF.
