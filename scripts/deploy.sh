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

# Deploys Agent Harness to Cloud Run with:
#   - --functional-type=agent & --identity-type=agent-identity (immutable on create)
#   - sandboxLauncher: true + hands-python Cloud Run Sandbox template (subPath isolation)
#   - scaling bounded to min=0 .. max=1 instance
set -euo pipefail

PROJECT_ID="${1:-${GOOGLE_CLOUD_PROJECT:-}}"
REGION="${2:-${GOOGLE_CLOUD_LOCATION:-us-central1}}"
SERVICE_NAME="${3:-${SERVICE_NAME:-agent-harness}}"
AR_REPO="${AR_REPO:-agent-harness}"
TAG="${_COMMIT_SHA:-latest}"
AGENT_REGISTRY_LOCATION="${AGENT_REGISTRY_LOCATION:-global}"
HARNESS_MODEL="${HARNESS_MODEL:-gemini-4-hydrogen-medium}"
HARNESS_AGENT_FILE="${HARNESS_AGENT_FILE:-/app/agents/default.md}"
HARNESS_AGENT_CARD_FILE="${HARNESS_AGENT_CARD_FILE:-}"
HARNESS_EXTENDED_AGENT_CARD_FILE="${HARNESS_EXTENDED_AGENT_CARD_FILE:-}"
HARNESS_OUTPUT_SCHEMA_FILE="${HARNESS_OUTPUT_SCHEMA_FILE:-}"
HARNESS_OUTPUT_SCHEMA_MODE="${HARNESS_OUTPUT_SCHEMA_MODE:-}"
HARNESS_OUTPUT_ARTIFACT_NAME="${HARNESS_OUTPUT_ARTIFACT_NAME:-structured_output}"
HARNESS_OUTPUT_TOOL_NAME="${HARNESS_OUTPUT_TOOL_NAME:-emit_structured_output}"
HARNESS_OUTPUT_MAX_RETRIES="${HARNESS_OUTPUT_MAX_RETRIES:-1}"
HARNESS_OUTPUT_MAX_BYTES="${HARNESS_OUTPUT_MAX_BYTES:-32768}"
HARNESS_MAX_ACTIVE_SESSIONS="${HARNESS_MAX_ACTIVE_SESSIONS:-2}"
TURN_TIMEOUT="${TURN_TIMEOUT:-240s}"
MAX_TOOL_CALLS_PER_TURN="${MAX_TOOL_CALLS_PER_TURN:-25}"
MAX_TOKENS_PER_TURN="${MAX_TOKENS_PER_TURN:-0}"
MAX_WORKSPACE_BYTES_PER_SESSION="${MAX_WORKSPACE_BYTES_PER_SESSION:-52428800}"
MAX_SESSIONS_PER_OWNER="${MAX_SESSIONS_PER_OWNER:-100}"
WORKSPACE_PERSISTENCE_ENABLED="${WORKSPACE_PERSISTENCE_ENABLED:-true}"
WORKSPACE_FIRESTORE_DATABASE="${WORKSPACE_FIRESTORE_DATABASE:-(default)}"
WORKSPACE_FIRESTORE_COLLECTION="${WORKSPACE_FIRESTORE_COLLECTION:-workspaces}"
WORKSPACE_FIRESTORE_TTL="${WORKSPACE_FIRESTORE_TTL:-1440h}"
WORKSPACE_PERSIST_MAX_FILE_BYTES="${WORKSPACE_PERSIST_MAX_FILE_BYTES:-262144}"
WORKSPACE_PERSIST_MAX_FILES="${WORKSPACE_PERSIST_MAX_FILES:-50}"
ENGINE_DISPLAY_NAME="${GEAP_ENGINE_DISPLAY_NAME:-agent-harness-state}"
SESSION_TTL="${SESSION_TTL:-1440h}"
MEMORY_BANK_TTL="${MEMORY_BANK_TTL:-1440h}"
GEAP_SYNC_MEMORY_BANK_TTL="${GEAP_SYNC_MEMORY_BANK_TTL:-false}"
MODEL_ARMOR_ENABLED="${MODEL_ARMOR_ENABLED:-true}"
MODEL_ARMOR_TEMPLATE_ID="${MODEL_ARMOR_TEMPLATE_ID:-agent-harness}"
MODEL_ARMOR_FAIL_CLOSED="${MODEL_ARMOR_FAIL_CLOSED:-true}"
ASYNC_MEMORY_GENERATION="${ASYNC_MEMORY_GENERATION:-true}"
EVAL_ENABLED="${EVAL_ENABLED:-false}"
EVAL_SAMPLE_RATE="${EVAL_SAMPLE_RATE:-0.0}"
EVAL_SAMPLE_ON_ANOMALY="${EVAL_SAMPLE_ON_ANOMALY:-true}"
EVAL_JUDGE_MODEL="${EVAL_JUDGE_MODEL:-gemini-4-hydrogen}"
EVAL_JUDGE_LOCATION="${EVAL_JUDGE_LOCATION:-global}"
EVAL_JUDGE_THINKING_LEVEL="${EVAL_JUDGE_THINKING_LEVEL:-LOW}"
OBO_PROVIDER="${OBO_PROVIDER:-none}"
OBO_AUTH_MANAGER_DEFAULT_PROVIDER="${OBO_AUTH_MANAGER_DEFAULT_PROVIDER:-}"
OBO_AUTH_MANAGER_CONTINUE_URI="${OBO_AUTH_MANAGER_CONTINUE_URI:-}"
OBO_STS_TOKEN_ENDPOINT="${OBO_STS_TOKEN_ENDPOINT:-}"
OBO_STS_AUDIENCE="${OBO_STS_AUDIENCE:-}"
OBO_STS_CLIENT_ID="${OBO_STS_CLIENT_ID:-}"
OBO_STS_SUBJECT_TOKEN_TYPE="${OBO_STS_SUBJECT_TOKEN_TYPE:-}"
OBO_TRUSTED_ASSERTION_SUBJECTS="${OBO_TRUSTED_ASSERTION_SUBJECTS:-}"
OBO_USER_ASSERTION_JWT_AUDIENCE="${OBO_USER_ASSERTION_JWT_AUDIENCE:-}"
OBO_USER_ASSERTION_MODE="${OBO_USER_ASSERTION_MODE:-oidc}"
OBO_TRUSTED_ASSERTION_CALLERS="${OBO_TRUSTED_ASSERTION_CALLERS:-}"
OBO_ALLOWED_CONTINUE_URIS="${OBO_ALLOWED_CONTINUE_URIS:-}"
OBO_DIRECT_CALLER_CALLBACK_ONLY="${OBO_DIRECT_CALLER_CALLBACK_ONLY:-false}"
CALLER_VERIFY_JWT_AUDIENCE="${CALLER_VERIFY_JWT_AUDIENCE:-}"
IAP_ENABLED="${IAP_ENABLED:-false}"
IAP_VERIFY_JWT_AUDIENCE="${IAP_VERIFY_JWT_AUDIENCE:-}"
PUBLIC_BASE_URL="${PUBLIC_BASE_URL:-}"
ALLOWED_ORIGINS="${ALLOWED_ORIGINS:-}"
SANDBOX_ALLOW_EGRESS="${SANDBOX_ALLOW_EGRESS:-false}"
if [[ "${SANDBOX_ALLOW_EGRESS}" == "true" ]]; then
  echo "WARNING: SANDBOX_ALLOW_EGRESS=true enables outbound network access from Cloud Run Sandboxes (see issue #39 for governed egress)." >&2
fi
AGENT_REGISTRY_ENABLED="${AGENT_REGISTRY_ENABLED:-true}"
AGENT_REGISTRY_FETCH_SERVICE_SPECS="${AGENT_REGISTRY_FETCH_SERVICE_SPECS:-true}"
MCP_SCHEMA_EMPTY_SPEC_POLICY="${MCP_SCHEMA_EMPTY_SPEC_POLICY:-fallback_screened}"
MCP_SCHEMA_AUDIT_DRIFT="${MCP_SCHEMA_AUDIT_DRIFT:-false}"
MCP_EAGER_SERVERS="${MCP_EAGER_SERVERS:-}"
STATIC_MCP_CONFIG="${STATIC_MCP_CONFIG:-}"
MCP_API_KEY_HEADERS_CONFIG="${MCP_API_KEY_HEADERS_CONFIG:-/app/deploy/mcp-api-key-headers.json}"

if [[ -z "${PROJECT_ID}" ]]; then
  echo "Usage: $0 <PROJECT_ID> [REGION] [SERVICE_NAME]" >&2
  exit 1
fi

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
    --format='value(image_summary.digest)' 2>/dev/null || true)"
  if [[ -z "${digest}" ]]; then
    echo "ERROR: Could not resolve immutable digest for ${ref}. Run 'make build' first or pass a pinned @sha256: image." >&2
    return 1
  fi
  printf '%s@%s\n' "${repo}" "${digest}"
}

BRAIN_IMAGE="$(resolve_image_digest "${BRAIN_IMAGE:-${REGION}-docker.pkg.dev/${PROJECT_ID}/${AR_REPO}/${SERVICE_NAME}-brain:${TAG}}")"
HANDS_IMAGE="$(resolve_image_digest "${HANDS_IMAGE:-${REGION}-docker.pkg.dev/${PROJECT_ID}/${AR_REPO}/${SERVICE_NAME}-hands:${TAG}}")"

if [[ -z "${GEAP_AGENT_ENGINE_ID:-}" ]]; then
  TOKEN="$(gcloud auth application-default print-access-token 2>/dev/null || gcloud auth print-access-token)"
  ENGINE_NAME="$(curl -fsSL \
    -H "Authorization: Bearer ${TOKEN}" \
    -H "x-goog-user-project: ${PROJECT_ID}" \
    "https://${REGION}-aiplatform.googleapis.com/v1beta1/projects/${PROJECT_ID}/locations/${REGION}/reasoningEngines" \
    | ENGINE_DISPLAY_NAME="${ENGINE_DISPLAY_NAME}" python3 -c '
import json, os, sys
target = os.environ["ENGINE_DISPLAY_NAME"]
data = json.load(sys.stdin)
for item in data.get("reasoningEngines", []):
    if item.get("displayName") == target:
        print(item.get("name", ""))
        break
')"
  GEAP_AGENT_ENGINE_ID="${ENGINE_NAME##*/}"
fi

if [[ -z "${GEAP_AGENT_ENGINE_ID:-}" ]]; then
  echo "GEAP_AGENT_ENGINE_ID not found. Run 'make setup-infra' first." >&2
  exit 1
fi

# Bootstrap immutable --functional-type=agent & --identity-type=agent-identity on initial creation.
if ! gcloud beta run services describe "${SERVICE_NAME}" \
  --project="${PROJECT_ID}" \
  --region="${REGION}" >/dev/null 2>&1; then
  echo "==> Bootstrapping Cloud Run service ${SERVICE_NAME} with --functional-type=agent --identity-type=agent-identity (0..1 scale)"
  gcloud beta run deploy "${SERVICE_NAME}" \
    --project="${PROJECT_ID}" \
    --region="${REGION}" \
    --image="${BRAIN_IMAGE}" \
    --functional-type=agent \
    --identity-type=agent-identity \
    --sandbox-launcher \
    --min-instances=0 \
    --max-instances=1 \
    --concurrency=8 \
    --no-cpu-throttling \
    --cpu=2 \
    --memory=2Gi \
    --set-env-vars="GOOGLE_CLOUD_PROJECT=${PROJECT_ID},GOOGLE_CLOUD_LOCATION=global,GEAP_LOCATION=${REGION},GEAP_AGENT_ENGINE_ID=${GEAP_AGENT_ENGINE_ID},AGENT_REGISTRY_LOCATION=${AGENT_REGISTRY_LOCATION},HARNESS_AGENT_FILE=${HARNESS_AGENT_FILE},HARNESS_MAX_ACTIVE_SESSIONS=${HARNESS_MAX_ACTIVE_SESSIONS},MODEL_ARMOR_ENABLED=${MODEL_ARMOR_ENABLED},MODEL_ARMOR_LOCATION=${REGION},MODEL_ARMOR_TEMPLATE_ID=${MODEL_ARMOR_TEMPLATE_ID},MODEL_ARMOR_FAIL_CLOSED=${MODEL_ARMOR_FAIL_CLOSED}" \
    --no-allow-unauthenticated \
    --quiet
fi

PROJECT_NUMBER=""
if [[ "${IAP_ENABLED}" == "true" ]]; then
  PROJECT_NUMBER="$(gcloud projects describe "${PROJECT_ID}" --format='value(projectNumber)')"
  if [[ -z "${IAP_VERIFY_JWT_AUDIENCE}" ]]; then
    IAP_VERIFY_JWT_AUDIENCE="/projects/${PROJECT_NUMBER}/locations/${REGION}/services/${SERVICE_NAME}"
  fi
elif [[ -z "${CALLER_VERIFY_JWT_AUDIENCE}" && -z "${IAP_VERIFY_JWT_AUDIENCE}" ]]; then
  echo "WARNING: deploying without IAP_ENABLED=true or CALLER_VERIFY_JWT_AUDIENCE; caller identity verification is disabled (single-user/dev only)." >&2
fi
GOOGLE_CLOUD_PROJECT_NUMBER="${GOOGLE_CLOUD_PROJECT_NUMBER:-${PROJECT_NUMBER}}"
if [[ -z "${GOOGLE_CLOUD_PROJECT_NUMBER}" && "${AGENT_REGISTRY_ENABLED}" == "true" ]]; then
  GOOGLE_CLOUD_PROJECT_NUMBER="$(gcloud projects describe "${PROJECT_ID}" --format='value(projectNumber)' 2>/dev/null || true)"
fi

RENDERED="$(mktemp -t agent-harness-service-XXXXXX.yaml)"
trap 'rm -f "${RENDERED}"' EXIT

export PROJECT_ID GOOGLE_CLOUD_PROJECT_NUMBER REGION SERVICE_NAME BRAIN_IMAGE HANDS_IMAGE AGENT_REGISTRY_ENABLED AGENT_REGISTRY_FETCH_SERVICE_SPECS AGENT_REGISTRY_LOCATION MCP_SCHEMA_EMPTY_SPEC_POLICY MCP_SCHEMA_AUDIT_DRIFT MCP_EAGER_SERVERS GEAP_AGENT_ENGINE_ID SESSION_TTL MEMORY_BANK_TTL GEAP_SYNC_MEMORY_BANK_TTL HARNESS_MODEL HARNESS_AGENT_FILE HARNESS_AGENT_CARD_FILE HARNESS_EXTENDED_AGENT_CARD_FILE HARNESS_OUTPUT_SCHEMA_FILE HARNESS_OUTPUT_SCHEMA_MODE HARNESS_OUTPUT_ARTIFACT_NAME HARNESS_OUTPUT_TOOL_NAME HARNESS_OUTPUT_MAX_RETRIES HARNESS_OUTPUT_MAX_BYTES HARNESS_MAX_ACTIVE_SESSIONS TURN_TIMEOUT MAX_TOOL_CALLS_PER_TURN MAX_TOKENS_PER_TURN MAX_WORKSPACE_BYTES_PER_SESSION MAX_SESSIONS_PER_OWNER WORKSPACE_PERSISTENCE_ENABLED WORKSPACE_FIRESTORE_DATABASE WORKSPACE_FIRESTORE_COLLECTION WORKSPACE_FIRESTORE_TTL WORKSPACE_PERSIST_MAX_FILE_BYTES WORKSPACE_PERSIST_MAX_FILES MODEL_ARMOR_ENABLED MODEL_ARMOR_TEMPLATE_ID MODEL_ARMOR_FAIL_CLOSED ASYNC_MEMORY_GENERATION EVAL_ENABLED EVAL_SAMPLE_RATE EVAL_SAMPLE_ON_ANOMALY EVAL_JUDGE_MODEL EVAL_JUDGE_LOCATION EVAL_JUDGE_THINKING_LEVEL SANDBOX_ALLOW_EGRESS PUBLIC_BASE_URL ALLOWED_ORIGINS CALLER_VERIFY_JWT_AUDIENCE IAP_ENABLED IAP_VERIFY_JWT_AUDIENCE OBO_PROVIDER OBO_AUTH_MANAGER_DEFAULT_PROVIDER OBO_AUTH_MANAGER_CONTINUE_URI OBO_STS_TOKEN_ENDPOINT OBO_STS_AUDIENCE OBO_STS_CLIENT_ID OBO_STS_SUBJECT_TOKEN_TYPE OBO_TRUSTED_ASSERTION_SUBJECTS OBO_USER_ASSERTION_JWT_AUDIENCE OBO_USER_ASSERTION_MODE OBO_TRUSTED_ASSERTION_CALLERS OBO_ALLOWED_CONTINUE_URIS OBO_DIRECT_CALLER_CALLBACK_ONLY STATIC_MCP_CONFIG MCP_API_KEY_HEADERS_CONFIG
python3 - <<'PY' > "${RENDERED}"
import json, os, re

with open("deploy/service.yaml.tmpl", "r", encoding="utf-8") as f:
    text = f.read()

keys = {
    "PROJECT_ID",
    "GOOGLE_CLOUD_PROJECT_NUMBER",
    "REGION",
    "SERVICE_NAME",
    "BRAIN_IMAGE",
    "HANDS_IMAGE",
    "AGENT_REGISTRY_ENABLED",
    "AGENT_REGISTRY_FETCH_SERVICE_SPECS",
    "AGENT_REGISTRY_LOCATION",
    "MCP_SCHEMA_EMPTY_SPEC_POLICY",
    "MCP_SCHEMA_AUDIT_DRIFT",
    "MCP_EAGER_SERVERS",
    "GEAP_AGENT_ENGINE_ID",
    "SESSION_TTL",
    "MEMORY_BANK_TTL",
    "GEAP_SYNC_MEMORY_BANK_TTL",
    "HARNESS_MODEL",
    "HARNESS_AGENT_FILE",
    "HARNESS_AGENT_CARD_FILE",
    "HARNESS_EXTENDED_AGENT_CARD_FILE",
    "HARNESS_OUTPUT_SCHEMA_FILE",
    "HARNESS_OUTPUT_SCHEMA_MODE",
    "HARNESS_OUTPUT_ARTIFACT_NAME",
    "HARNESS_OUTPUT_TOOL_NAME",
    "HARNESS_OUTPUT_MAX_RETRIES",
    "HARNESS_OUTPUT_MAX_BYTES",
    "HARNESS_MAX_ACTIVE_SESSIONS",
    "TURN_TIMEOUT",
    "MAX_TOOL_CALLS_PER_TURN",
    "MAX_TOKENS_PER_TURN",
    "MAX_WORKSPACE_BYTES_PER_SESSION",
    "MAX_SESSIONS_PER_OWNER",
    "WORKSPACE_PERSISTENCE_ENABLED",
    "WORKSPACE_FIRESTORE_DATABASE",
    "WORKSPACE_FIRESTORE_COLLECTION",
    "WORKSPACE_FIRESTORE_TTL",
    "WORKSPACE_PERSIST_MAX_FILE_BYTES",
    "WORKSPACE_PERSIST_MAX_FILES",
    "MODEL_ARMOR_ENABLED",
    "MODEL_ARMOR_TEMPLATE_ID",
    "MODEL_ARMOR_FAIL_CLOSED",
    "ASYNC_MEMORY_GENERATION",
    "EVAL_ENABLED",
    "EVAL_SAMPLE_RATE",
    "EVAL_SAMPLE_ON_ANOMALY",
    "EVAL_JUDGE_MODEL",
    "EVAL_JUDGE_LOCATION",
    "EVAL_JUDGE_THINKING_LEVEL",
    "SANDBOX_ALLOW_EGRESS",
    "PUBLIC_BASE_URL",
    "ALLOWED_ORIGINS",
    "CALLER_VERIFY_JWT_AUDIENCE",
    "IAP_ENABLED",
    "IAP_VERIFY_JWT_AUDIENCE",
    "OBO_PROVIDER",
    "OBO_AUTH_MANAGER_DEFAULT_PROVIDER",
    "OBO_AUTH_MANAGER_CONTINUE_URI",
    "OBO_STS_TOKEN_ENDPOINT",
    "OBO_STS_AUDIENCE",
    "OBO_STS_CLIENT_ID",
    "OBO_STS_SUBJECT_TOKEN_TYPE",
    "OBO_TRUSTED_ASSERTION_SUBJECTS",
    "OBO_USER_ASSERTION_JWT_AUDIENCE",
    "OBO_USER_ASSERTION_MODE",
    "OBO_TRUSTED_ASSERTION_CALLERS",
    "OBO_ALLOWED_CONTINUE_URIS",
    "OBO_DIRECT_CALLER_CALLBACK_ONLY",
    "STATIC_MCP_CONFIG",
    "MCP_API_KEY_HEADERS_CONFIG",
}

def replace_var(match):
    key = match.group(1) or match.group(2)
    if key not in keys:
        return match.group(0)
    return json.dumps(os.environ[key])

text = re.sub(r'"\$\{([A-Z0-9_]+)\}"|\$\{([A-Z0-9_]+)\}', replace_var, text)
print(text, end="")
PY

echo "==> Applying Cloud Run Sandbox template configuration (min=0, max=1, functional-type=AGENT, agent-identity, iap=${IAP_ENABLED})"
gcloud beta run services replace "${RENDERED}" \
  --project="${PROJECT_ID}" \
  --region="${REGION}" \
  --quiet

if [[ "${IAP_ENABLED}" == "true" ]]; then
  IAP_SERVICE_AGENT="service-${PROJECT_NUMBER}@gcp-sa-iap.iam.gserviceaccount.com"
  gcloud run services add-iam-policy-binding "${SERVICE_NAME}" \
    --project="${PROJECT_ID}" \
    --region="${REGION}" \
    --member="serviceAccount:${IAP_SERVICE_AGENT}" \
    --role="roles/run.invoker" \
    --quiet >/dev/null
fi

SERVICE_URL="$(gcloud run services describe "${SERVICE_NAME}" \
  --project="${PROJECT_ID}" \
  --region="${REGION}" \
  --format='value(status.url)')"

echo ""
echo "Deployed ${SERVICE_NAME}:"
echo "  URL: ${SERVICE_URL}"
echo "  GEAP_AGENT_ENGINE_ID: ${GEAP_AGENT_ENGINE_ID}"
