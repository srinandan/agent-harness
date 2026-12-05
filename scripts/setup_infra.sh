#!/usr/bin/env bash
# Provisions foundational GCP infrastructure for Antigravity Harness:
#   1. Enables required Google Cloud APIs
#   2. Creates the Artifact Registry Docker repository
#   3. Provisions a passive GEAP Agent Runtime (ReasoningEngine) with
#      identityType=AGENT_IDENTITY to back Sessions and Memory Bank
#   4. Grants least-privilege IAM roles to the Cloud Run SPIFFE Agent Identity
set -euo pipefail

PROJECT_ID="${1:-${GOOGLE_CLOUD_PROJECT:-}}"
REGION="${2:-${GOOGLE_CLOUD_LOCATION:-us-central1}}"
SERVICE_NAME="${3:-${SERVICE_NAME:-antigravity-harness}}"
AR_REPO="${AR_REPO:-antigravity}"
ENGINE_DISPLAY_NAME="${GEAP_ENGINE_DISPLAY_NAME:-antigravity-harness-state}"

if [[ -z "${PROJECT_ID}" ]]; then
  echo "Usage: $0 <PROJECT_ID> [REGION] [SERVICE_NAME]" >&2
  exit 1
fi

echo "==> [1/4] Enabling required Google Cloud APIs in ${PROJECT_ID}"
gcloud services enable \
  run.googleapis.com \
  artifactregistry.googleapis.com \
  cloudbuild.googleapis.com \
  aiplatform.googleapis.com \
  agentregistry.googleapis.com \
  apphub.googleapis.com \
  iam.googleapis.com \
  telemetry.googleapis.com \
  cloudtrace.googleapis.com \
  monitoring.googleapis.com \
  --project="${PROJECT_ID}"

echo "==> [2/4] Ensuring Artifact Registry repository ${AR_REPO} in ${REGION}"
if ! gcloud artifacts repositories describe "${AR_REPO}" \
  --project="${PROJECT_ID}" \
  --location="${REGION}" >/dev/null 2>&1; then
  gcloud artifacts repositories create "${AR_REPO}" \
    --project="${PROJECT_ID}" \
    --location="${REGION}" \
    --repository-format=docker \
    --description="Antigravity Harness Brain and Hands container images"
fi

echo "==> [3/4] Provisioning passive GEAP Agent Runtime (identityType=AGENT_IDENTITY) in ${REGION}"
TOKEN="$(gcloud auth application-default print-access-token 2>/dev/null || gcloud auth print-access-token)"
BASE_URL="https://${REGION}-aiplatform.googleapis.com/v1beta1/projects/${PROJECT_ID}/locations/${REGION}"

EXISTING_ENGINE_NAME="$(curl -fsSL \
  -H "Authorization: Bearer ${TOKEN}" \
  -H "x-goog-user-project: ${PROJECT_ID}" \
  "${BASE_URL}/reasoningEngines" \
  | python3 -c "
import json, sys
data = json.load(sys.stdin)
for item in data.get('reasoningEngines', []):
    if item.get('displayName') == '${ENGINE_DISPLAY_NAME}':
        print(item.get('name', ''))
        break
")"

if [[ -n "${EXISTING_ENGINE_NAME}" ]]; then
  ENGINE_ID="${EXISTING_ENGINE_NAME##*/}"
  echo "    Reusing existing GEAP Agent Runtime: ${ENGINE_ID}"
else
  OP_JSON="$(curl -fsSL -X POST \
    -H "Authorization: Bearer ${TOKEN}" \
    -H "x-goog-user-project: ${PROJECT_ID}" \
    -H "Content-Type: application/json" \
    "${BASE_URL}/reasoningEngines" \
    -d "{
      \"displayName\": \"${ENGINE_DISPLAY_NAME}\",
      \"description\": \"Passive GEAP Agent Runtime backing Sessions and Memory Bank for Antigravity Harness\",
      \"spec\": {
        \"identityType\": \"AGENT_IDENTITY\"
      }
    }")"

  OP_NAME="$(printf '%s' "${OP_JSON}" | python3 -c "import json,sys; print(json.load(sys.stdin).get('name',''))")"
  if [[ -z "${OP_NAME}" ]]; then
    echo "Failed to create GEAP Agent Runtime: ${OP_JSON}" >&2
    exit 1
  fi

  echo "    Waiting for Agent Runtime creation operation: ${OP_NAME}"
  for _ in $(seq 1 60); do
    STATUS_JSON="$(curl -fsSL \
      -H "Authorization: Bearer ${TOKEN}" \
      -H "x-goog-user-project: ${PROJECT_ID}" \
      "https://${REGION}-aiplatform.googleapis.com/v1beta1/${OP_NAME}")"
    DONE="$(printf '%s' "${STATUS_JSON}" | python3 -c "import json,sys; print(str(json.load(sys.stdin).get('done', False)).lower())")"
    if [[ "${DONE}" == "true" ]]; then
      ENGINE_NAME="$(printf '%s' "${STATUS_JSON}" | python3 -c "
import json, sys
d = json.load(sys.stdin)
if 'error' in d:
    sys.stderr.write(json.dumps(d['error']) + '\n')
    sys.exit(1)
print(d.get('response', {}).get('name', ''))
")"
      ENGINE_ID="${ENGINE_NAME##*/}"
      break
    fi
    sleep 3
  done

  if [[ -z "${ENGINE_ID:-}" ]]; then
    echo "Timed out waiting for GEAP Agent Runtime creation." >&2
    exit 1
  fi
  echo "    Created GEAP Agent Runtime (AGENT_IDENTITY): ${ENGINE_ID}"
fi

echo "==> [4/4] Granting least-privilege IAM roles to Cloud Run Agent Identity"
PROJECT_NUMBER="$(gcloud projects describe "${PROJECT_ID}" --format='value(projectNumber)')"
ORG_ID="$(gcloud projects get-ancestors "${PROJECT_ID}" --format='json' | python3 -c "
import json, sys
for item in json.load(sys.stdin):
    if item.get('type') == 'organization':
        print(item.get('id', ''))
        break
")"

if [[ -z "${ORG_ID}" ]]; then
  echo "    WARNING: Project ${PROJECT_ID} is not under an Organization; skipping SPIFFE Agent Identity IAM bindings." >&2
else
  AGENT_PRINCIPAL="principal://agents.global.org-${ORG_ID}.system.id.goog/resources/run/projects/${PROJECT_NUMBER}/locations/${REGION}/services/${SERVICE_NAME}"
  echo "    Cloud Run Agent Identity principal: ${AGENT_PRINCIPAL}"
  for role in roles/aiplatform.user roles/agentregistry.viewer roles/mcp.toolUser roles/logging.logWriter roles/telemetry.writer roles/serviceusage.serviceUsageConsumer; do
    gcloud projects add-iam-policy-binding "${PROJECT_ID}" \
      --member="${AGENT_PRINCIPAL}" \
      --role="${role}" \
      --condition=None \
      --quiet >/dev/null
    echo "    Bound ${role}"
  done
fi

echo ""
echo "Foundational infrastructure ready:"
echo "  GOOGLE_CLOUD_PROJECT=${PROJECT_ID}"
echo "  GOOGLE_CLOUD_LOCATION=${REGION}"
echo "  GEAP_AGENT_ENGINE_ID=${ENGINE_ID}"
echo "  SERVICE_NAME=${SERVICE_NAME}"
