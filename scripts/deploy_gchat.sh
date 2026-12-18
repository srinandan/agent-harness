#!/usr/bin/env bash
# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

# Deploys the optional Google Chat companion adapter (ADR-0021) as a private
# Cloud Run service speaking A2A v1.0 to the Agent Harness Brain service.
set -euo pipefail

PROJECT_ID="${1:-${GOOGLE_CLOUD_PROJECT:-}}"
REGION="${2:-${GOOGLE_CLOUD_LOCATION:-us-central1}}"
SERVICE_NAME="${3:-${SERVICE_NAME:-agent-harness}}"
GCHAT_SERVICE_NAME="${GCHAT_SERVICE_NAME:-${SERVICE_NAME}-gchat}"
GCHAT_CHAT_PROJECT_ID="${GCHAT_CHAT_PROJECT_ID:-${PROJECT_ID}}"
AR_REPO="${AR_REPO:-agent-harness}"
TAG="${_COMMIT_SHA:-latest}"
A2A_TARGET_URL="${A2A_TARGET_URL:-}"
A2A_IAP_AUDIENCE="${A2A_IAP_AUDIENCE:-}"
A2A_USE_CLOUD_RUN_IAM="${A2A_USE_CLOUD_RUN_IAM:-false}"
A2A_REQUEST_TIMEOUT="${A2A_REQUEST_TIMEOUT:-240s}"
IAP_ENABLED="${IAP_ENABLED:-false}"
GCHAT_OIDC_VERIFY="${GCHAT_OIDC_VERIFY:-cloud_run_iam}"
GCHAT_ASYNC_MODE="${GCHAT_ASYNC_MODE:-card_refresh}"
GCHAT_SYNC_BUDGET="${GCHAT_SYNC_BUDGET:-15s}"
GCHAT_MULTIUSER_SPACES="${GCHAT_MULTIUSER_SPACES:-false}"
GCHAT_ALLOW_SHARED_SA_3LO="${GCHAT_ALLOW_SHARED_SA_3LO:-false}"
GCHAT_USER_ASSERTION_MODE="${GCHAT_USER_ASSERTION_MODE:-}"
GCHAT_USER_ASSERTION_HEADER="${GCHAT_USER_ASSERTION_HEADER:-}"
GCHAT_USER_ASSERTION_AUDIENCE="${GCHAT_USER_ASSERTION_AUDIENCE:-}"
GCHAT_USER_ASSERTION_TTL="${GCHAT_USER_ASSERTION_TTL:-}"
GCHAT_AUTH_CONTINUE_URI="${GCHAT_AUTH_CONTINUE_URI:-}"
GCHAT_ALLOW_SA_JWT_WITH_CLOUD_RUN_IAM="${GCHAT_ALLOW_SA_JWT_WITH_CLOUD_RUN_IAM:-false}"
GCHAT_ALLOW_SIMULATOR_WITH_SA_JWT="${GCHAT_ALLOW_SIMULATOR_WITH_SA_JWT:-false}"
GCHAT_GRANT_SELF_TOKEN_CREATOR="${GCHAT_GRANT_SELF_TOKEN_CREATOR:-true}"
GCHAT_WELCOME_MESSAGE="${GCHAT_WELCOME_MESSAGE:-}"
GCHAT_CARD_TITLE="${GCHAT_CARD_TITLE:-}"
GCHAT_ALLOWED_CALLER_EMAILS="${GCHAT_ALLOWED_CALLER_EMAILS:-}"
GCHAT_SIMULATOR_SA="${GCHAT_SIMULATOR_SA:-}"

if [[ -z "${PROJECT_ID}" ]]; then
  echo "Usage: $0 <PROJECT_ID> [REGION] [SERVICE_NAME]" >&2
  exit 1
fi

ASSERTION_MODE_LOWER="$(printf '%s' "${GCHAT_USER_ASSERTION_MODE}" | tr '[:upper:]' '[:lower:]')"
OIDC_VERIFY_LOWER="$(printf '%s' "${GCHAT_OIDC_VERIFY}" | tr '[:upper:]' '[:lower:]')"
if [[ "${ASSERTION_MODE_LOWER}" == "sa_jwt" ]]; then
  if [[ -n "${GCHAT_SIMULATOR_SA}" && "${GCHAT_ALLOW_SIMULATOR_WITH_SA_JWT}" != "true" ]]; then
    echo "ERROR: Refusing to deploy GCHAT_USER_ASSERTION_MODE=sa_jwt with GCHAT_SIMULATOR_SA set (the simulator SA can mint assertions for any users/<digits>). Omit GCHAT_SIMULATOR_SA, or pass GCHAT_ALLOW_SIMULATOR_WITH_SA_JWT=true for isolated testing." >&2
    exit 1
  fi
  if [[ "${OIDC_VERIFY_LOWER}" == "cloud_run_iam" && "${GCHAT_ALLOW_SA_JWT_WITH_CLOUD_RUN_IAM}" != "true" ]]; then
    echo "ERROR: Refusing to deploy GCHAT_USER_ASSERTION_MODE=sa_jwt with GCHAT_OIDC_VERIFY=cloud_run_iam by default. Under cloud_run_iam, any principal with run.routes.invoke (including inherited project/folder roles) can forge event.chat.user.name and mint sa_jwt assertions for any user. Use GCHAT_OIDC_VERIFY=strict_oidc (with invoker-iam-disabled) or set GCHAT_ALLOW_SA_JWT_WITH_CLOUD_RUN_IAM=true when this project has no untrusted run.routes.invoke principals." >&2
    exit 1
  fi
fi

TMP_FILES=()
cleanup() {
  if (( ${#TMP_FILES[@]} > 0 )); then
    rm -f "${TMP_FILES[@]}"
  fi
}
trap cleanup EXIT

resolve_image_digest() {
  local ref="$1"
  if [[ "${ref}" == *@sha256:* ]]; then
    printf '%s\n' "${ref}"
    return 0
  fi
  local repo="${ref%:*}"
  local digest
  digest="$(gcloud artifacts docker images describe "${ref}" \
    --project="${PROJECT_ID}" \
    --format='value(image_summary.digest)' \
    --quiet 2>/dev/null || true)"
  if [[ -z "${digest}" ]]; then
    echo "ERROR: Could not resolve immutable digest for ${ref}. Run 'make gchat-build' first or pass a pinned @sha256: image." >&2
    return 1
  fi
  printf '%s@%s\n' "${repo}" "${digest}"
}

GCHAT_IMAGE="$(resolve_image_digest "${GCHAT_IMAGE:-${REGION}-docker.pkg.dev/${PROJECT_ID}/${AR_REPO}/${SERVICE_NAME}-gchat:${TAG}}")"
GCHAT_SA_NAME="${GCHAT_SA_NAME:-${GCHAT_SERVICE_NAME}-sa}"
GCHAT_RUNTIME_SA="${GCHAT_SA_NAME}@${PROJECT_ID}.iam.gserviceaccount.com"

echo "==> [1/5] Ensuring dedicated least-privilege runtime SA ${GCHAT_RUNTIME_SA}"
if ! gcloud iam service-accounts describe "${GCHAT_RUNTIME_SA}" --project="${PROJECT_ID}" --quiet >/dev/null 2>&1; then
  gcloud iam service-accounts create "${GCHAT_SA_NAME}" \
    --project="${PROJECT_ID}" \
    --display-name="Agent Harness Google Chat Adapter" \
    --description="Least-privilege runtime identity for the optional Google Chat companion adapter"
fi
for role in roles/telemetry.writer roles/logging.logWriter roles/serviceusage.serviceUsageConsumer; do
  gcloud projects add-iam-policy-binding "${PROJECT_ID}" \
    --member="serviceAccount:${GCHAT_RUNTIME_SA}" \
    --role="${role}" \
    --condition=None \
    --quiet >/dev/null
done
echo "    Granted telemetry export roles (telemetry.writer, logging.logWriter, serviceusage.serviceUsageConsumer) to ${GCHAT_RUNTIME_SA}"
if [[ "${ASSERTION_MODE_LOWER}" == "sa_jwt" && "${GCHAT_GRANT_SELF_TOKEN_CREATOR}" == "true" ]]; then
  gcloud iam service-accounts add-iam-policy-binding "${GCHAT_RUNTIME_SA}" \
    --project="${PROJECT_ID}" \
    --member="serviceAccount:${GCHAT_RUNTIME_SA}" \
    --role="roles/iam.serviceAccountTokenCreator" \
    --quiet >/dev/null
  echo "    Granted resource-level roles/iam.serviceAccountTokenCreator on ${GCHAT_RUNTIME_SA} to itself for sa_jwt signing"
fi

if [[ -z "${A2A_TARGET_URL}" ]]; then
  A2A_TARGET_URL="$(gcloud run services describe "${SERVICE_NAME}" \
    --project="${PROJECT_ID}" \
    --region="${REGION}" \
    --format='value(status.url)')"
fi
if [[ -z "${A2A_TARGET_URL}" ]]; then
  echo "ERROR: A2A_TARGET_URL could not be resolved. Deploy Brain first or set A2A_TARGET_URL." >&2
  exit 1
fi

echo "==> [2/5] Granting adapter access to Brain (${A2A_TARGET_URL})"
BRAIN_IAP="$(gcloud run services describe "${SERVICE_NAME}" \
  --project="${PROJECT_ID}" \
  --region="${REGION}" \
  --format='value(metadata.annotations["run.googleapis.com/iap-enabled"])' \
  --quiet 2>/dev/null || true)"

if [[ "${IAP_ENABLED}" == "true" || "${BRAIN_IAP}" == "true" ]]; then
  ADAPTER_CLIENT_ID="$(gcloud iam service-accounts describe "${GCHAT_RUNTIME_SA}" \
    --project="${PROJECT_ID}" \
    --format='value(oauth2ClientId)')"
  if [[ -z "${A2A_IAP_AUDIENCE}" ]]; then
    A2A_IAP_AUDIENCE="${ADAPTER_CLIENT_ID}"
  fi
  gcloud beta iap web add-iam-policy-binding \
    --project="${PROJECT_ID}" \
    --resource-type=cloud-run \
    --region="${REGION}" \
    --service="${SERVICE_NAME}" \
    --member="serviceAccount:${GCHAT_RUNTIME_SA}" \
    --role="roles/iap.httpsResourceAccessor" \
    --quiet >/dev/null

  IAP_SETTINGS_JSON="$(gcloud beta iap settings get \
    --project="${PROJECT_ID}" \
    --resource-type=cloud-run \
    --region="${REGION}" \
    --service="${SERVICE_NAME}" \
    --format=json)"
  IAP_TMP="$(mktemp -t gchat-iap-XXXXXX.json)"
  TMP_FILES+=("${IAP_TMP}")
  IAP_SETTINGS_JSON="${IAP_SETTINGS_JSON}" ADAPTER_CLIENT_ID="${ADAPTER_CLIENT_ID}" python3 - <<'PY' > "${IAP_TMP}"
import json, os
doc = json.loads(os.environ["IAP_SETTINGS_JSON"])
doc.pop("name", None)
oauth = doc.setdefault("accessSettings", {}).setdefault("oauthSettings", {})
clients = list(oauth.get("programmaticClients") or [])
cid = os.environ["ADAPTER_CLIENT_ID"]
if cid not in clients:
    clients.append(cid)
oauth["programmaticClients"] = clients
print(json.dumps(doc, indent=2))
PY
  gcloud beta iap settings set "${IAP_TMP}" \
    --project="${PROJECT_ID}" \
    --resource-type=cloud-run \
    --region="${REGION}" \
    --service="${SERVICE_NAME}" >/dev/null
  rm -f "${IAP_TMP}"
  echo "    Configured Brain IAP access for ${GCHAT_RUNTIME_SA} (clientId=${ADAPTER_CLIENT_ID})"
else
  A2A_USE_CLOUD_RUN_IAM="true"
  gcloud run services add-iam-policy-binding "${SERVICE_NAME}" \
    --project="${PROJECT_ID}" \
    --region="${REGION}" \
    --member="serviceAccount:${GCHAT_RUNTIME_SA}" \
    --role="roles/run.invoker" \
    --quiet >/dev/null
  echo "    Granted Cloud Run IAM roles/run.invoker on ${SERVICE_NAME} to ${GCHAT_RUNTIME_SA}"
fi

echo "==> [3/5] Resolving Workspace Add-on service agent for ${GCHAT_CHAT_PROJECT_ID}"
ADDON_SA="$(gcloud workspace-add-ons get-authorization \
  --project="${GCHAT_CHAT_PROJECT_ID}" \
  --format='value(serviceAccountEmail)' \
  --quiet 2>/dev/null || true)"
if [[ -z "${ADDON_SA}" ]]; then
  CHAT_PROJECT_NUMBER="$(gcloud projects describe "${GCHAT_CHAT_PROJECT_ID}" --format='value(projectNumber)')"
  ADDON_SA="service-${CHAT_PROJECT_NUMBER}@gcp-sa-gsuiteaddons.iam.gserviceaccount.com"
fi
echo "    Workspace Add-on SA: ${ADDON_SA}"

# Assemble GCHAT_ALLOWED_CALLER_EMAILS (Add-on SA + optional simulator SA + any user overrides).
CALLERS="${ADDON_SA}"
if [[ -n "${GCHAT_SIMULATOR_SA}" ]]; then
  if [[ -n "${GCHAT_USER_ASSERTION_MODE}" ]]; then
    echo "    WARNING: GCHAT_SIMULATOR_SA is set while GCHAT_USER_ASSERTION_MODE=${GCHAT_USER_ASSERTION_MODE}; omit GCHAT_SIMULATOR_SA on redeploy in production so only the Workspace Add-on SA can assert users." >&2
  fi
  CALLERS="${CALLERS},${GCHAT_SIMULATOR_SA}"
fi
if [[ -n "${GCHAT_ALLOWED_CALLER_EMAILS}" ]]; then
  CALLERS="${CALLERS},${GCHAT_ALLOWED_CALLER_EMAILS}"
fi
GCHAT_ALLOWED_CALLER_EMAILS="${CALLERS}"

EXISTING_URL="$(gcloud run services describe "${GCHAT_SERVICE_NAME}" \
  --project="${PROJECT_ID}" \
  --region="${REGION}" \
  --format='value(status.url)' \
  --quiet 2>/dev/null || true)"
GCHAT_HTTP_ENDPOINT="${EXISTING_URL:-https://pending.invalid}"

render_and_replace() {
  local rendered
  rendered="$(mktemp -t gchat-service-XXXXXX.yaml)"
  TMP_FILES+=("${rendered}")
  export PROJECT_ID REGION GCHAT_SERVICE_NAME GCHAT_RUNTIME_SA GCHAT_IMAGE A2A_TARGET_URL A2A_IAP_AUDIENCE A2A_USE_CLOUD_RUN_IAM A2A_REQUEST_TIMEOUT GCHAT_OIDC_VERIFY GCHAT_HTTP_ENDPOINT GCHAT_ALLOWED_CALLER_EMAILS GCHAT_ASYNC_MODE GCHAT_SYNC_BUDGET GCHAT_MULTIUSER_SPACES GCHAT_ALLOW_SHARED_SA_3LO GCHAT_USER_ASSERTION_MODE GCHAT_USER_ASSERTION_HEADER GCHAT_USER_ASSERTION_AUDIENCE GCHAT_USER_ASSERTION_TTL GCHAT_AUTH_CONTINUE_URI GCHAT_ALLOW_SA_JWT_WITH_CLOUD_RUN_IAM GCHAT_WELCOME_MESSAGE GCHAT_CARD_TITLE
  python3 - <<'PY' > "${rendered}"
import json, os, re

with open("deploy/gchat-service.yaml.tmpl", "r", encoding="utf-8") as f:
    text = f.read()

keys = {
    "PROJECT_ID",
    "REGION",
    "GCHAT_SERVICE_NAME",
    "GCHAT_RUNTIME_SA",
    "GCHAT_IMAGE",
    "A2A_TARGET_URL",
    "A2A_IAP_AUDIENCE",
    "A2A_USE_CLOUD_RUN_IAM",
    "A2A_REQUEST_TIMEOUT",
    "GCHAT_OIDC_VERIFY",
    "GCHAT_HTTP_ENDPOINT",
    "GCHAT_ALLOWED_CALLER_EMAILS",
    "GCHAT_ASYNC_MODE",
    "GCHAT_SYNC_BUDGET",
    "GCHAT_MULTIUSER_SPACES",
    "GCHAT_ALLOW_SHARED_SA_3LO",
    "GCHAT_USER_ASSERTION_MODE",
    "GCHAT_USER_ASSERTION_HEADER",
    "GCHAT_USER_ASSERTION_AUDIENCE",
    "GCHAT_USER_ASSERTION_TTL",
    "GCHAT_AUTH_CONTINUE_URI",
    "GCHAT_ALLOW_SA_JWT_WITH_CLOUD_RUN_IAM",
    "GCHAT_WELCOME_MESSAGE",
    "GCHAT_CARD_TITLE",
}

def replace_var(match):
    key = match.group(1) or match.group(2)
    if key not in keys:
        return match.group(0)
    return json.dumps(os.environ.get(key, ""))

text = re.sub(r'"\$\{([A-Z0-9_]+)\}"|\$\{([A-Z0-9_]+)\}', replace_var, text)
print(text, end="")
PY
  gcloud run services replace "${rendered}" \
    --project="${PROJECT_ID}" \
    --region="${REGION}" \
    --quiet
  rm -f "${rendered}"
}

echo "==> [4/5] Deploying private Cloud Run service ${GCHAT_SERVICE_NAME}"
render_and_replace

DEPLOYED_URL="$(gcloud run services describe "${GCHAT_SERVICE_NAME}" \
  --project="${PROJECT_ID}" \
  --region="${REGION}" \
  --format='value(status.url)')"

if [[ "${GCHAT_HTTP_ENDPOINT}" != "${DEPLOYED_URL}" ]]; then
  echo "    Updating GCHAT_HTTP_ENDPOINT=${DEPLOYED_URL}"
  GCHAT_HTTP_ENDPOINT="${DEPLOYED_URL}"
  render_and_replace
fi

# Reconcile roles/run.invoker declaratively via read-modify-write so stale
# invokers are removed while preserving etag, version, auditConfigs, and all
# unrelated role bindings. Omitting GCHAT_SIMULATOR_SA automatically revokes
# its roles/run.invoker binding on the next deploy.
echo "==> [5/5] Reconciling least-privilege roles/run.invoker on ${GCHAT_SERVICE_NAME}"
POLICY_JSON="$(gcloud run services get-iam-policy "${GCHAT_SERVICE_NAME}" \
  --project="${PROJECT_ID}" \
  --region="${REGION}" \
  --format=json \
  --quiet)"
POLICY_TMP="$(mktemp -t gchat-iam-policy-XXXXXX.json)"
TMP_FILES+=("${POLICY_TMP}")
POLICY_JSON="${POLICY_JSON}" ADDON_SA="${ADDON_SA}" GCHAT_SIMULATOR_SA="${GCHAT_SIMULATOR_SA}" python3 - <<'PY' > "${POLICY_TMP}"
import json
import os
import sys

raw_policy = os.environ["POLICY_JSON"].strip()
if not raw_policy:
    raise SystemExit("ERROR: get-iam-policy returned empty output")
policy = json.loads(raw_policy)
if not isinstance(policy, dict):
    raise SystemExit("ERROR: unexpected IAM policy JSON (expected object)")

addon_sa = os.environ["ADDON_SA"].strip()
sim_sa = os.environ.get("GCHAT_SIMULATOR_SA", "").strip()
desired_members = sorted({
    f"serviceAccount:{sa}" for sa in (addon_sa, sim_sa) if sa
})
if not desired_members:
    raise SystemExit("ERROR: ADDON_SA is empty; refusing to clear roles/run.invoker")

kept_bindings = []
for binding in policy.get("bindings") or []:
    if isinstance(binding, dict) and binding.get("role") == "roles/run.invoker":
        cond = binding.get("condition")
        if cond:
            title = cond.get("title") if isinstance(cond, dict) else None
            print(
                f"    WARNING: replacing conditional roles/run.invoker binding ({title or 'unnamed'})",
                file=sys.stderr,
            )
        continue
    kept_bindings.append(binding)

kept_bindings.append({
    "role": "roles/run.invoker",
    "members": desired_members,
})
policy["bindings"] = kept_bindings
print(json.dumps(policy, indent=2))
PY
gcloud run services set-iam-policy "${GCHAT_SERVICE_NAME}" "${POLICY_TMP}" \
  --project="${PROJECT_ID}" \
  --region="${REGION}" \
  --quiet >/dev/null
rm -f "${POLICY_TMP}"
echo "    Set roles/run.invoker to serviceAccount:${ADDON_SA}"
if [[ -n "${GCHAT_SIMULATOR_SA}" && "${GCHAT_SIMULATOR_SA}" != "${ADDON_SA}" ]]; then
  echo "    Set roles/run.invoker to serviceAccount:${GCHAT_SIMULATOR_SA}"
fi

echo ""
echo "Deployed ${GCHAT_SERVICE_NAME}:"
echo "  URL:              ${DEPLOYED_URL}"
echo "  Target Brain:     ${A2A_TARGET_URL}"
echo "  Async Mode:       ${GCHAT_ASYNC_MODE}"
echo "  Workspace Add-on: ${ADDON_SA}"
