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

# Provisions foundational GCP infrastructure for Agent Harness:
#   1. Enables required Google Cloud APIs
#   2. Creates the Artifact Registry Docker repository
#   3. Provisions a passive GEAP Agent Runtime (ReasoningEngine) with
#      identityType=AGENT_IDENTITY to back Sessions and Memory Bank
#   4. Grants least-privilege IAM roles to the Cloud Run SPIFFE Agent Identity
#   5. Configures Model Armor dual-layer guardrails (Layer 1 Floor Settings +
#      Layer 2 sample/test regional DLP inspect template and Model Armor template)
#   6. Ensures Cloud Firestore Native database + expireAt TTL policy for
#      text-only workspace persistence (ADR-0026) when enabled
set -euo pipefail

PROJECT_ID="${1:-${GOOGLE_CLOUD_PROJECT:-}}"
REGION="${2:-${GOOGLE_CLOUD_LOCATION:-us-central1}}"
SERVICE_NAME="${3:-${SERVICE_NAME:-agent-harness}}"
AR_REPO="${AR_REPO:-agent-harness}"
ENGINE_DISPLAY_NAME="${GEAP_ENGINE_DISPLAY_NAME:-agent-harness-state}"
MEMORY_BANK_TTL="${MEMORY_BANK_TTL:-1440h}"
MEMORY_BANK_TTL_SECONDS="${MEMORY_BANK_TTL_SECONDS:-}"
SETUP_MODEL_ARMOR="${SETUP_MODEL_ARMOR:-true}"
SETUP_SUPPLY_CHAIN="${SETUP_SUPPLY_CHAIN:-true}"
WORKSPACE_PERSISTENCE_ENABLED="${WORKSPACE_PERSISTENCE_ENABLED:-true}"
WORKSPACE_FIRESTORE_DATABASE="${WORKSPACE_FIRESTORE_DATABASE:-(default)}"
WORKSPACE_FIRESTORE_LOCATION="${WORKSPACE_FIRESTORE_LOCATION:-${REGION}}"
MODEL_ARMOR_FLOOR_MODE="${MODEL_ARMOR_FLOOR_MODE:-inspect_and_block}"
# The default 'agent-harness' Layer 2 Model Armor template and
# 'agent-harness-secrets' DLP inspect template are sample/test templates for
# standalone agent-harness testing only (not a shared contract). Downstream and
# forked applications must provision their own self-contained Layer 2 template
# (BYO) and pass MODEL_ARMOR_TEMPLATE_ID or MODEL_ARMOR_TEMPLATE.
MODEL_ARMOR_TEMPLATE_ID="${MODEL_ARMOR_TEMPLATE_ID:-agent-harness}"
DLP_INSPECT_TEMPLATE_ID="${DLP_INSPECT_TEMPLATE_ID:-agent-harness-secrets}"

if [[ -z "${PROJECT_ID}" ]]; then
  echo "Usage: $0 <PROJECT_ID> [REGION] [SERVICE_NAME]" >&2
  exit 1
fi

RESOLVED_MEMORY_BANK_TTL_SECONDS="$(MEMORY_BANK_TTL="${MEMORY_BANK_TTL}" MEMORY_BANK_TTL_SECONDS="${MEMORY_BANK_TTL_SECONDS}" python3 - <<'PY'
import os, re, sys

raw_secs = os.environ.get("MEMORY_BANK_TTL_SECONDS", "").strip()
if raw_secs:
    if not re.fullmatch(r"\d+", raw_secs):
        sys.stderr.write(f"Invalid MEMORY_BANK_TTL_SECONDS={raw_secs!r}: must be a non-negative integer\n")
        sys.exit(1)
    print(int(raw_secs))
    sys.exit(0)

raw_dur = os.environ.get("MEMORY_BANK_TTL", "1440h").strip()
if raw_dur in ("0", "0s"):
    print(0)
    sys.exit(0)

units = {"h": 3600, "m": 60, "s": 1}
pos = 0
total = 0
for match in re.finditer(r"(\d+)([hms])", raw_dur):
    if match.start() != pos:
        sys.stderr.write(f"Invalid MEMORY_BANK_TTL={raw_dur!r}: use Go duration units (h, m, s) or 0\n")
        sys.exit(1)
    total += int(match.group(1)) * units[match.group(2)]
    pos = match.end()

if pos == 0 or pos != len(raw_dur):
    sys.stderr.write(f"Invalid MEMORY_BANK_TTL={raw_dur!r}: use Go duration units (h, m, s) or 0\n")
    sys.exit(1)
print(total)
PY
)"

echo "==> [1/6] Enabling required Google Cloud APIs in ${PROJECT_ID}"
APIS=(
  run.googleapis.com
  artifactregistry.googleapis.com
  cloudbuild.googleapis.com
  aiplatform.googleapis.com
  agentregistry.googleapis.com
  apphub.googleapis.com
  iam.googleapis.com
  telemetry.googleapis.com
  cloudtrace.googleapis.com
  monitoring.googleapis.com
  modelarmor.googleapis.com
  dlp.googleapis.com
)
if [[ "${SETUP_SUPPLY_CHAIN}" == "true" ]]; then
  APIS+=(containerscanning.googleapis.com)
fi
if [[ "${WORKSPACE_PERSISTENCE_ENABLED}" == "true" ]]; then
  APIS+=(firestore.googleapis.com)
fi
gcloud services enable "${APIS[@]}" --project="${PROJECT_ID}"

echo "==> [2/6] Ensuring Artifact Registry repository ${AR_REPO} in ${REGION}"
if ! gcloud artifacts repositories describe "${AR_REPO}" \
  --project="${PROJECT_ID}" \
  --location="${REGION}" >/dev/null 2>&1; then
  gcloud artifacts repositories create "${AR_REPO}" \
    --project="${PROJECT_ID}" \
    --location="${REGION}" \
    --repository-format=docker \
    --description="Agent Harness Brain and Hands container images"
fi

echo "==> [3/6] Provisioning passive GEAP Agent Runtime (identityType=AGENT_IDENTITY) in ${REGION}"
TOKEN="$(gcloud auth application-default print-access-token 2>/dev/null || gcloud auth print-access-token)"
BASE_URL="https://${REGION}-aiplatform.googleapis.com/v1beta1/projects/${PROJECT_ID}/locations/${REGION}"

EXISTING_ENGINE_NAME="$(curl -fsSL \
  -H "Authorization: Bearer ${TOKEN}" \
  -H "x-goog-user-project: ${PROJECT_ID}" \
  "${BASE_URL}/reasoningEngines" \
  | ENGINE_DISPLAY_NAME="${ENGINE_DISPLAY_NAME}" python3 -c '
import json, os, sys
target = os.environ["ENGINE_DISPLAY_NAME"]
data = json.load(sys.stdin)
for item in data.get("reasoningEngines", []):
    if item.get("displayName") == target:
        print(item.get("name", ""))
        break
')"

wait_geap_lro() {
  local op_name="$1"
  for _ in $(seq 1 60); do
    local status_json done_flag
    status_json="$(curl -fsSL \
      -H "Authorization: Bearer ${TOKEN}" \
      -H "x-goog-user-project: ${PROJECT_ID}" \
      "https://${REGION}-aiplatform.googleapis.com/v1beta1/${op_name}")"
    done_flag="$(printf '%s' "${status_json}" | python3 -c "import json,sys; print(str(json.load(sys.stdin).get('done', False)).lower())")"
    if [[ "${done_flag}" == "true" ]]; then
      printf '%s' "${status_json}" | python3 -c "
import json, sys
d = json.load(sys.stdin)
if 'error' in d:
    sys.stderr.write(json.dumps(d['error']) + '\n')
    sys.exit(1)
print(d.get('response', {}).get('name', ''))
"
      return 0
    fi
    sleep 3
  done
  return 1
}

if [[ -n "${EXISTING_ENGINE_NAME}" ]]; then
  ENGINE_ID="${EXISTING_ENGINE_NAME##*/}"
  echo "    Reusing existing GEAP Agent Runtime: ${ENGINE_ID}"
  if (( RESOLVED_MEMORY_BANK_TTL_SECONDS > 0 )); then
    echo "    Reconciling Memory Bank defaultTtl=${RESOLVED_MEMORY_BANK_TTL_SECONDS}s on reasoningEngines/${ENGINE_ID}"
    PATCH_JSON="$(curl -fsSL -X PATCH \
      -H "Authorization: Bearer ${TOKEN}" \
      -H "x-goog-user-project: ${PROJECT_ID}" \
      -H "Content-Type: application/json" \
      "${BASE_URL}/reasoningEngines/${ENGINE_ID}?updateMask=contextSpec.memoryBankConfig.ttlConfig" \
      -d "{
        \"contextSpec\": {
          \"memoryBankConfig\": {
            \"ttlConfig\": {
              \"defaultTtl\": \"${RESOLVED_MEMORY_BANK_TTL_SECONDS}s\"
            }
          }
        }
      }")"
    PATCH_OP="$(printf '%s' "${PATCH_JSON}" | python3 -c "import json,sys; print(json.load(sys.stdin).get('name',''))")"
    if [[ "${PATCH_OP}" == *"/operations/"* ]]; then
      if ! wait_geap_lro "${PATCH_OP}" >/dev/null; then
        echo "Timed out waiting for Memory Bank TTL reconciliation on reasoningEngines/${ENGINE_ID}." >&2
        exit 1
      fi
    fi
  else
    echo "    Skipping Memory Bank defaultTtl reconciliation (MEMORY_BANK_TTL disabled)"
  fi
else
  CREATE_PAYLOAD="$(ENGINE_DISPLAY_NAME="${ENGINE_DISPLAY_NAME}" RESOLVED_MEMORY_BANK_TTL_SECONDS="${RESOLVED_MEMORY_BANK_TTL_SECONDS}" python3 - <<'PY'
import json, os

payload = {
    "displayName": os.environ["ENGINE_DISPLAY_NAME"],
    "description": "Passive GEAP Agent Runtime backing Sessions and Memory Bank for Agent Harness",
    "spec": {
        "identityType": "AGENT_IDENTITY",
    },
}
ttl_secs = int(os.environ["RESOLVED_MEMORY_BANK_TTL_SECONDS"])
if ttl_secs > 0:
    payload["contextSpec"] = {
        "memoryBankConfig": {
            "ttlConfig": {
                "defaultTtl": f"{ttl_secs}s",
            }
        }
    }
print(json.dumps(payload))
PY
)"
  OP_JSON="$(curl -fsSL -X POST \
    -H "Authorization: Bearer ${TOKEN}" \
    -H "x-goog-user-project: ${PROJECT_ID}" \
    -H "Content-Type: application/json" \
    "${BASE_URL}/reasoningEngines" \
    -d "${CREATE_PAYLOAD}")"

  OP_NAME="$(printf '%s' "${OP_JSON}" | python3 -c "import json,sys; print(json.load(sys.stdin).get('name',''))")"
  if [[ -z "${OP_NAME}" ]]; then
    echo "Failed to create GEAP Agent Runtime: ${OP_JSON}" >&2
    exit 1
  fi

  echo "    Waiting for Agent Runtime creation operation: ${OP_NAME}"
  ENGINE_NAME="$(wait_geap_lro "${OP_NAME}")" || {
    echo "Timed out waiting for GEAP Agent Runtime creation." >&2
    exit 1
  }
  ENGINE_ID="${ENGINE_NAME##*/}"
  if [[ -z "${ENGINE_ID:-}" ]]; then
    echo "Failed to resolve created GEAP Agent Runtime ID." >&2
    exit 1
  fi
  echo "    Created GEAP Agent Runtime (AGENT_IDENTITY, memoryBank defaultTtl=${RESOLVED_MEMORY_BANK_TTL_SECONDS}s): ${ENGINE_ID}"
fi

echo "==> [4/6] Granting least-privilege IAM roles to Cloud Run Agent Identity"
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
  AGENT_ROLES=(
    roles/aiplatform.user
    roles/agentregistry.viewer
    roles/mcp.toolUser
    roles/modelarmor.user
    roles/logging.logWriter
    roles/telemetry.writer
    roles/serviceusage.serviceUsageConsumer
  )
  if [[ "${WORKSPACE_PERSISTENCE_ENABLED}" == "true" ]]; then
    AGENT_ROLES+=(roles/datastore.user)
  fi
  for role in "${AGENT_ROLES[@]}"; do
    gcloud projects add-iam-policy-binding "${PROJECT_ID}" \
      --member="${AGENT_PRINCIPAL}" \
      --role="${role}" \
      --condition=None \
      --quiet >/dev/null
    echo "    Bound ${role}"
  done

  # Grant least-privilege GEAP Sessions & Memory Bank permissions (including aiplatform.sessions.list)
  # scoped directly to the passive ReasoningEngine resource.
  RE_IAM_BASE="${BASE_URL}/reasoningEngines/${ENGINE_ID}"
  RE_POLICY="$(curl -fsSL -X POST \
    -H "Authorization: Bearer ${TOKEN}" \
    -H "x-goog-user-project: ${PROJECT_ID}" \
    -H "Content-Type: application/json" \
    "${RE_IAM_BASE}:getIamPolicy" \
    -d '{}')"
  UPDATED_RE_POLICY="$(RE_POLICY="${RE_POLICY}" AGENT_PRINCIPAL="${AGENT_PRINCIPAL}" python3 - <<'PY'
import json, os
policy = json.loads(os.environ["RE_POLICY"])
member = os.environ["AGENT_PRINCIPAL"]
role = "roles/aiplatform.agentContextEditor"
bindings = policy.setdefault("bindings", [])
for b in bindings:
    if b.get("role") == role:
        members = b.setdefault("members", [])
        if member not in members:
            members.append(member)
        break
else:
    bindings.append({"role": role, "members": [member]})
print(json.dumps({"policy": policy}))
PY
)"
  curl -fsSL -X POST \
    -H "Authorization: Bearer ${TOKEN}" \
    -H "x-goog-user-project: ${PROJECT_ID}" \
    -H "Content-Type: application/json" \
    "${RE_IAM_BASE}:setIamPolicy" \
    -d "${UPDATED_RE_POLICY}" >/dev/null
  echo "    Bound roles/aiplatform.agentContextEditor on reasoningEngines/${ENGINE_ID}"
fi

MA_TEMPLATE_NAME="projects/${PROJECT_ID}/locations/${REGION}/templates/${MODEL_ARMOR_TEMPLATE_ID}"
if [[ "${SETUP_MODEL_ARMOR}" == "true" ]]; then
  echo "==> [5/6] Provisioning Model Armor dual-layer guardrails (Layer 1 Floor Settings + Layer 2 regional template)"

  case "${MODEL_ARMOR_FLOOR_MODE}" in
    inspect_and_block)
      FLOOR_ENFORCEMENT_FIELD='"inspectAndBlock": true'
      ;;
    inspect_only)
      FLOOR_ENFORCEMENT_FIELD='"inspectOnly": true'
      ;;
    *)
      echo "Invalid MODEL_ARMOR_FLOOR_MODE=${MODEL_ARMOR_FLOOR_MODE} (must be inspect_and_block or inspect_only)" >&2
      exit 1
      ;;
  esac

  echo "    Patching Layer 1 Floor Settings (mode=${MODEL_ARMOR_FLOOR_MODE}) on projects/${PROJECT_ID}/locations/global/floorSetting"
  curl -fsSL -X PATCH \
    -H "Authorization: Bearer ${TOKEN}" \
    -H "x-goog-user-project: ${PROJECT_ID}" \
    -H "Content-Type: application/json" \
    "https://modelarmor.googleapis.com/v1/projects/${PROJECT_ID}/locations/global/floorSetting" \
    -d "{
      \"filterConfig\": {
        \"raiSettings\": {
          \"raiFilters\": [
            {\"filterType\": \"HATE_SPEECH\", \"confidenceLevel\": \"HIGH\"},
            {\"filterType\": \"DANGEROUS\", \"confidenceLevel\": \"HIGH\"},
            {\"filterType\": \"SEXUALLY_EXPLICIT\", \"confidenceLevel\": \"HIGH\"},
            {\"filterType\": \"HARASSMENT\", \"confidenceLevel\": \"HIGH\"}
          ]
        },
        \"piAndJailbreakFilterSettings\": {
          \"filterEnforcement\": \"ENABLED\",
          \"confidenceLevel\": \"MEDIUM_AND_ABOVE\"
        },
        \"maliciousUriFilterSettings\": {
          \"filterEnforcement\": \"ENABLED\"
        },
        \"sdpSettings\": {
          \"basicConfig\": {
            \"filterEnforcement\": \"ENABLED\"
          }
        }
      },
      \"enableFloorSettingEnforcement\": true,
      \"integratedServices\": [\"AI_PLATFORM\", \"GOOGLE_MCP_SERVER\"],
      \"aiPlatformFloorSetting\": {
        ${FLOOR_ENFORCEMENT_FIELD},
        \"enableCloudLogging\": true
      },
      \"googleMcpServerFloorSetting\": {
        ${FLOOR_ENFORCEMENT_FIELD},
        \"enableCloudLogging\": true
      },
      \"floorSettingMetadata\": {
        \"multiLanguageDetection\": {
          \"enableMultiLanguageDetection\": true
        }
      }
    }" >/dev/null

  # Sample/test Layer 2 templates for standalone agent-harness testing only.
  # Downstream and forked applications must provision their own self-contained
  # Layer 2 template (BYO) via MODEL_ARMOR_TEMPLATE_ID or MODEL_ARMOR_TEMPLATE
  # instead of depending on 'agent-harness' or 'agent-harness-secrets'.
  if [[ "${MODEL_ARMOR_TEMPLATE_ID}" == "agent-harness" || "${DLP_INSPECT_TEMPLATE_ID}" == "agent-harness-secrets" ]]; then
    echo "    Note: default 'agent-harness' / 'agent-harness-secrets' templates are sample/test templates for standalone testing only; downstream apps must provision their own Layer 2 template (BYO)."
  fi

  DLP_BASE="https://dlp.googleapis.com/v2/projects/${PROJECT_ID}/locations/${REGION}/inspectTemplates"
  DLP_TEMPLATE_NAME="projects/${PROJECT_ID}/locations/${REGION}/inspectTemplates/${DLP_INSPECT_TEMPLATE_ID}"
  DLP_INSPECT_OBJ='{
    "displayName": "Agent Harness Secrets and PII",
    "description": "Detects cloud credentials, PII, and deterministic canary secrets for Agent Harness Model Armor screening",
    "inspectConfig": {
      "minLikelihood": "POSSIBLE",
      "infoTypes": [
        {"name": "GCP_API_KEY"},
        {"name": "GCP_CREDENTIALS"},
        {"name": "AUTH_TOKEN"},
        {"name": "JSON_WEB_TOKEN"},
        {"name": "AWS_CREDENTIALS"},
        {"name": "US_SOCIAL_SECURITY_NUMBER"},
        {"name": "CREDIT_CARD_NUMBER"}
      ],
      "customInfoTypes": [
        {
          "infoType": {"name": "AGENT_HARNESS_CANARY_SECRET"},
          "likelihood": "VERY_LIKELY",
          "regex": {"pattern": "HARNESS-SECRET-[A-Z0-9]{8,}"}
        }
      ]
    }
  }'

  echo "    Ensuring Layer 2 regional DLP inspect template ${DLP_TEMPLATE_NAME}"
  DLP_STATUS="$(curl -sS -o /dev/null -w '%{http_code}' \
    -H "Authorization: Bearer ${TOKEN}" \
    -H "x-goog-user-project: ${PROJECT_ID}" \
    "${DLP_BASE}/${DLP_INSPECT_TEMPLATE_ID}")"
  if [[ "${DLP_STATUS}" == "200" ]]; then
    curl -fsSL -X PATCH \
      -H "Authorization: Bearer ${TOKEN}" \
      -H "x-goog-user-project: ${PROJECT_ID}" \
      -H "Content-Type: application/json" \
      "${DLP_BASE}/${DLP_INSPECT_TEMPLATE_ID}" \
      -d "{\"inspectTemplate\": ${DLP_INSPECT_OBJ}, \"updateMask\": \"displayName,description,inspectConfig\"}" >/dev/null
  elif [[ "${DLP_STATUS}" == "404" ]]; then
    curl -fsSL -X POST \
      -H "Authorization: Bearer ${TOKEN}" \
      -H "x-goog-user-project: ${PROJECT_ID}" \
      -H "Content-Type: application/json" \
      "${DLP_BASE}" \
      -d "{\"templateId\": \"${DLP_INSPECT_TEMPLATE_ID}\", \"inspectTemplate\": ${DLP_INSPECT_OBJ}}" >/dev/null
  else
    echo "ERROR: Unexpected HTTP ${DLP_STATUS} checking DLP inspect template ${DLP_TEMPLATE_NAME} (expected 200 or 404)" >&2
    exit 1
  fi

  MA_BASE="https://modelarmor.${REGION}.rep.googleapis.com/v1"
  MA_PAYLOAD="{
    \"filterConfig\": {
      \"raiSettings\": {
        \"raiFilters\": [
          {\"filterType\": \"HATE_SPEECH\", \"confidenceLevel\": \"HIGH\"},
          {\"filterType\": \"DANGEROUS\", \"confidenceLevel\": \"HIGH\"},
          {\"filterType\": \"SEXUALLY_EXPLICIT\", \"confidenceLevel\": \"HIGH\"},
          {\"filterType\": \"HARASSMENT\", \"confidenceLevel\": \"HIGH\"}
        ]
      },
      \"piAndJailbreakFilterSettings\": {
        \"filterEnforcement\": \"ENABLED\",
        \"confidenceLevel\": \"MEDIUM_AND_ABOVE\"
      },
      \"maliciousUriFilterSettings\": {
        \"filterEnforcement\": \"ENABLED\"
      },
      \"sdpSettings\": {
        \"advancedConfig\": {
          \"inspectTemplate\": \"${DLP_TEMPLATE_NAME}\"
        }
      }
    },
    \"templateMetadata\": {
      \"logTemplateOperations\": true,
      \"logSanitizeOperations\": true,
      \"multiLanguageDetection\": {
        \"enableMultiLanguageDetection\": true
      }
    }
  }"

  echo "    Ensuring Layer 2 regional Model Armor template ${MA_TEMPLATE_NAME}"
  MA_STATUS="$(curl -sS -o /dev/null -w '%{http_code}' \
    -H "Authorization: Bearer ${TOKEN}" \
    -H "x-goog-user-project: ${PROJECT_ID}" \
    "${MA_BASE}/${MA_TEMPLATE_NAME}")"
  if [[ "${MA_STATUS}" == "200" ]]; then
    curl -fsSL -X PATCH \
      -H "Authorization: Bearer ${TOKEN}" \
      -H "x-goog-user-project: ${PROJECT_ID}" \
      -H "Content-Type: application/json" \
      "${MA_BASE}/${MA_TEMPLATE_NAME}?updateMask=filterConfig,templateMetadata" \
      -d "${MA_PAYLOAD}" >/dev/null
  elif [[ "${MA_STATUS}" == "404" ]]; then
    curl -fsSL -X POST \
      -H "Authorization: Bearer ${TOKEN}" \
      -H "x-goog-user-project: ${PROJECT_ID}" \
      -H "Content-Type: application/json" \
      "${MA_BASE}/projects/${PROJECT_ID}/locations/${REGION}/templates?template_id=${MODEL_ARMOR_TEMPLATE_ID}" \
      -d "${MA_PAYLOAD}" >/dev/null
  else
    echo "ERROR: Unexpected HTTP ${MA_STATUS} checking Model Armor template ${MA_TEMPLATE_NAME} (expected 200 or 404)" >&2
    exit 1
  fi
else
  echo "==> [5/6] Skipping Model Armor provisioning (SETUP_MODEL_ARMOR=${SETUP_MODEL_ARMOR})"
fi

if [[ "${WORKSPACE_PERSISTENCE_ENABLED}" == "true" ]]; then
  echo "==> [6/6] Ensuring Firestore database ${WORKSPACE_FIRESTORE_DATABASE} and expireAt TTL policy (ADR-0026)"
  if ! gcloud firestore databases describe \
    --database="${WORKSPACE_FIRESTORE_DATABASE}" \
    --project="${PROJECT_ID}" >/dev/null 2>&1; then
    gcloud firestore databases create \
      --database="${WORKSPACE_FIRESTORE_DATABASE}" \
      --location="${WORKSPACE_FIRESTORE_LOCATION}" \
      --type=firestore-native \
      --project="${PROJECT_ID}" \
      --quiet
    echo "    Created Firestore Native database ${WORKSPACE_FIRESTORE_DATABASE} in ${WORKSPACE_FIRESTORE_LOCATION}"
  else
    echo "    Reusing existing Firestore database ${WORKSPACE_FIRESTORE_DATABASE}"
  fi

  TTL_STATE="$(gcloud firestore fields describe expireAt \
    --collection-group=files \
    --database="${WORKSPACE_FIRESTORE_DATABASE}" \
    --project="${PROJECT_ID}" \
    --format='value(ttlConfig.state)' 2>/dev/null || true)"
  if [[ "${TTL_STATE}" == "ACTIVE" || "${TTL_STATE}" == "CREATING" ]]; then
    echo "    Firestore TTL policy on files.expireAt is already ${TTL_STATE}"
  else
    gcloud firestore fields ttls update expireAt \
      --collection-group=files \
      --database="${WORKSPACE_FIRESTORE_DATABASE}" \
      --project="${PROJECT_ID}" \
      --enable-ttl \
      --quiet >/dev/null
    echo "    Enabled Firestore TTL policy on collection group 'files' field 'expireAt'"
  fi
else
  echo "==> [6/6] Skipping Firestore workspace persistence provisioning (WORKSPACE_PERSISTENCE_ENABLED=${WORKSPACE_PERSISTENCE_ENABLED})"
fi

echo ""
echo "Foundational infrastructure ready:"
echo "  GOOGLE_CLOUD_PROJECT=${PROJECT_ID}"
echo "  GOOGLE_CLOUD_LOCATION=${REGION}"
echo "  GEAP_AGENT_ENGINE_ID=${ENGINE_ID}"
echo "  MEMORY_BANK_TTL_SECONDS=${RESOLVED_MEMORY_BANK_TTL_SECONDS}"
echo "  SERVICE_NAME=${SERVICE_NAME}"
echo "  WORKSPACE_PERSISTENCE_ENABLED=${WORKSPACE_PERSISTENCE_ENABLED}"
if [[ "${WORKSPACE_PERSISTENCE_ENABLED}" == "true" ]]; then
  echo "  WORKSPACE_FIRESTORE_DATABASE=${WORKSPACE_FIRESTORE_DATABASE}"
fi
if [[ "${SETUP_MODEL_ARMOR}" == "true" ]]; then
  echo "  MODEL_ARMOR_TEMPLATE=${MA_TEMPLATE_NAME}"
fi
