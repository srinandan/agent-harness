# ADR-0015: Native Cloud Run IAP Caller Verification (ES256 `X-Goog-IAP-JWT-Assertion`)

- **Status:** Accepted
- **Date:** 2026-12-06

## Context

Agent Harness requires cryptographic caller identity verification (`owner_subject` on `state.Session`, owner-namespaced Memory Bank scopes, and per-user 3LO consent binding) whenever `OBO_PROVIDER` is enabled (`auth_manager` or `sts`).

When deployed on Cloud Run with `--no-allow-unauthenticated` (Cloud Run IAM), Google Front End (GFE) validates incoming Google OIDC ID tokens in `Authorization: Bearer <jwt>` and replaces the cryptographic signature segment with `SIGNATURE_REMOVED_BY_GOOGLE` before forwarding the request to the container. Because the signature is stripped, in-container RS256 verification (`CALLER_VERIFY_JWT_AUDIENCE`) rejects every request arriving via Cloud Run IAM with `401 invalid_token`.

We evaluated four options for combining edge protection with cryptographic caller verification inside the container:

1. **Native Cloud Run IAP (`--iap`) with ES256 `X-Goog-IAP-JWT-Assertion` verification (chosen, opt-in alongside existing OIDC Bearer verification):** Cloud Run enables IAP directly on the service (`run.googleapis.com/iap-enabled: "true"`). IAP authenticates browser users and programmatic Service Account callers at the edge, then injects a freshly signed ES256 JWT in `X-Goog-IAP-JWT-Assertion` (`iss: https://cloud.google.com/iap`, `aud: /projects/<PROJECT_NUMBER>/locations/<REGION>/services/<SERVICE_NAME>`). The container verifies the ES256 signature against Google's IAP JWKS (`https://www.gstatic.com/iap/verify/public_key-jwk`) using pure Go stdlib (`crypto/ecdsa` + `crypto/ecdh`).
2. **Trusting `SIGNATURE_REMOVED_BY_GOOGLE` payloads from `Authorization` (rejected):** Relies solely on Cloud Run infrastructure configuration rather than cryptographic proof inside the container. If `--allow-unauthenticated` is ever toggled on or the container runs outside Cloud Run IAM, any caller can forge an arbitrary `sub` or `email`.
3. **Container-only auth (`--allow-unauthenticated` + `CALLER_VERIFY_JWT_AUDIENCE`) (supported as an alternative, not the Cloud Run default):** Forwards `Authorization` intact so RS256 verification succeeds, but removes edge IAM protection (often prohibited by GCP org policies forbidding `allUsers`) and exposes `/v1/health` and unauthenticated traffic directly to the container.
4. **Requiring IAP unconditionally for every deployment (rejected):** Forces every fork to provision IAP permissions and Service Account impersonation before running the default quickstart smoke test, and adds friction for external A2A orchestrators expecting plain OIDC Bearer tokens.

## Decision

1. **Add a pure-Go ES256 IAP verifier (`internal/gcpauth/iap.go`):**
   - `IAPVerifier` verifies `X-Goog-IAP-JWT-Assertion` tokens using ECDSA P-256 (`ES256`, raw 64-byte `r || s` signature), validating curve membership via `crypto/ecdh`, strict `ES256` algorithm enforcement, the Google Cloud IAP issuer (`https://cloud.google.com/iap`), configured `aud`, `exp`, optional `nbf`, and non-empty `sub`.
   - Fetches and caches keys from `https://www.gstatic.com/iap/verify/public_key-jwk` (overridable via `IAP_JWKS_URL` for tests) with singleflight refresh coalescing and `Cache-Control: max-age` TTL bounds.
   - Keeps zero external JWT dependencies and stays strictly separated from `GoogleOIDCVerifier` (RS256) to prevent algorithm confusion.
2. **Wire opt-in IAP verification into config and HTTP/A2A handlers:**
   - Add `IAP_VERIFY_JWT_AUDIENCE` and `IAP_JWKS_URL` to `internal/config`.
   - Satisfy the fail-closed OBO startup requirement when either `CALLER_VERIFY_JWT_AUDIENCE` or `IAP_VERIFY_JWT_AUDIENCE` is configured.
   - In `internal/api`, when `IAPTokenVerifier` is configured, extract and verify `X-Goog-IAP-JWT-Assertion` first (failing closed on invalid tokens). When `IAPTokenVerifier` is the only verifier configured, require a valid `X-Goog-IAP-JWT-Assertion` on all authenticated REST and A2A routes.
   - Strip `X-Goog-IAP-JWT-Assertion`, `X-Goog-Authenticated-User-Email`, and `X-Goog-Authenticated-User-Id` in `internal/mcpproxy` so IAP assertions never leak to upstream MCP servers.
3. **Provide opt-in Cloud Run IAP deployment and Service Account smoke testing:**
   - Wire `IAP_ENABLED` (`false` by default) in `Makefile`, `scripts/deploy.sh`, and `deploy/service.yaml.tmpl` (`run.googleapis.com/iap-enabled: "${IAP_ENABLED}"`). When `IAP_ENABLED=true`, `scripts/deploy.sh` automatically resolves `IAP_VERIFY_JWT_AUDIENCE=/projects/${PROJECT_NUMBER}/locations/${REGION}/services/${SERVICE_NAME}` unless explicitly overridden.
   - Add `scripts/setup_iap.sh` (`make setup-iap`) that enables `iap.googleapis.com` and `iamcredentials.googleapis.com`, provisions the smoke-test Service Account, grants `roles/iap.httpsResourceAccessor` on the Cloud Run service to both the smoke-test SA and the deploying developer, grants `roles/iam.serviceAccountTokenCreator` on the smoke-test SA to the developer, and registers the smoke-test SA's `oauth2ClientId` in IAP `accessSettings.oauthSettings.programmaticClients` (avoiding manual Console OAuth client setup).
   - Update `scripts/smoke_test.sh` to mint an SA-impersonated OIDC ID token (`gcloud auth print-identity-token --impersonate-service-account=... --audiences=<sa-oauth2-client-id> --include-email`) when `SMOKE_IMPERSONATE_SA` is set.

## Consequences

### Positive
- Operators get defense-in-depth edge authentication (`--iap`) and cryptographic in-container `owner_subject` verification (`X-Goog-IAP-JWT-Assertion`) with zero signature-stripping conflicts.
- Browser-based UIs hosted behind the same origin/LB (and browser redirects to `GET /v1/auth/callback` for 3LO OAuth) receive verified human `sub` and `email` claims automatically with no frontend login code.
- BFFs calling an IAP-protected agent authenticate with a Service Account and forward verified Google OIDC end-user assertions via `X-User-Assertion` with both `OBO_TRUSTED_ASSERTION_SUBJECTS` and `OBO_USER_ASSERTION_JWT_AUDIENCE` configured (startup fails if only one is set; verified Google OIDC subjects are canonicalized to `accounts.google.com:<sub>` to match direct IAP subjects).
- Default non-IAP quickstarts (`IAP_ENABLED=false`, `OBO_PROVIDER=none`) remain unchanged and lightweight.

### Negative and Trade-offs
- Under native Cloud Run IAP, CLI and CI programmatic callers (including `make smoke-test`) cannot use human `gcloud auth print-identity-token` credentials and must authenticate through a Service Account (or impersonation) with `roles/iap.httpsResourceAccessor`.
- Cross-origin pure browser SPAs (without a BFF or shared Load Balancer/origin) cannot call an IAP-protected `*.run.app` URL directly due to third-party cookie blocking and interactive login redirects.
- External A2A orchestrators targeting an IAP-protected service must hold `roles/iap.httpsResourceAccessor` and mint OIDC tokens for the IAP audience.
