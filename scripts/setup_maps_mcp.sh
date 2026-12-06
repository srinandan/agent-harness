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

# Provisions a batteries-included Google Maps MCP Auth Manager AuthProvider:
#   1. Enables Maps Grounding Lite MCP, API Keys, and Agent Identity APIs
#   2. Provisions (or reuses) an API key restricted to mapstools.googleapis.com
#   3. Creates an Agent Identity Auth Manager API Key AuthProvider (`google-maps`)
#      without printing the secret key or storing it in container env vars
#   4. Grants `roles/agentidentity.user` on the AuthProvider to the Cloud Run
#      service's SPIFFE Agent Identity principal
set -euo pipefail

PROJECT_ID="${1:-${GOOGLE_CLOUD_PROJECT:-}}"
REGION="${2:-${GOOGLE_CLOUD_LOCATION:-us-central1}}"
SERVICE_NAME="${3:-${SERVICE_NAME:-agent-harness}}"
AUTH_PROVIDER_ID="${AUTH_PROVIDER_ID:-google-maps}"
API_KEY_DISPLAY_NAME="${MAPS_API_KEY_DISPLAY_NAME:-agent-harness-maps-mcp}"

if [[ -z "${PROJECT_ID}" ]]; then
  echo "Usage: $0 <PROJECT_ID> [REGION] [SERVICE_NAME]" >&2
  exit 1
fi

echo "==> [1/4] Enabling Maps MCP, API Keys, and Agent Identity APIs in ${PROJECT_ID}"
gcloud services enable \
  mapstools.googleapis.com \
  apikeys.googleapis.com \
  agentidentity.googleapis.com \
  agentidentitycredentials.googleapis.com \
  --project="${PROJECT_ID}"

echo "==> [2/4] Ensuring restricted Google Maps MCP API key (${API_KEY_DISPLAY_NAME})"
EXISTING_KEY_NAME="$(gcloud services api-keys list \
  --project="${PROJECT_ID}" \
  --filter="displayName=${API_KEY_DISPLAY_NAME}" \
  --format="value(name)" \
  --limit=1)"

if [[ -n "${EXISTING_KEY_NAME}" ]]; then
  KEY_NAME="${EXISTING_KEY_NAME}"
  echo "    Reusing existing API key: ${KEY_NAME}"
else
  KEY_NAME="$(gcloud services api-keys create \
    --project="${PROJECT_ID}" \
    --display-name="${API_KEY_DISPLAY_NAME}" \
    --api-target="service=mapstools.googleapis.com" \
    --format="value(response.name)")"
  echo "    Created restricted API key: ${KEY_NAME}"
fi

# Fetch key string into a local variable only; never echo it.
MAPS_API_KEY="$(gcloud services api-keys get-key-string "${KEY_NAME}" \
  --project="${PROJECT_ID}" \
  --format="value(keyString)")"
if [[ -z "${MAPS_API_KEY}" ]]; then
  echo "Failed to retrieve API key string for ${KEY_NAME}" >&2
  exit 1
fi

echo "==> [3/4] Ensuring Agent Identity Auth Manager AuthProvider '${AUTH_PROVIDER_ID}' in ${REGION}"
if gcloud agent-identity auth-providers describe "${AUTH_PROVIDER_ID}" \
  --project="${PROJECT_ID}" \
  --location="${REGION}" >/dev/null 2>&1; then
  echo "    Reusing existing AuthProvider: projects/${PROJECT_ID}/locations/${REGION}/authProviders/${AUTH_PROVIDER_ID}"
else
  gcloud agent-identity auth-providers create "${AUTH_PROVIDER_ID}" \
    --project="${PROJECT_ID}" \
    --location="${REGION}" \
    --api-key="${MAPS_API_KEY}" \
    --description="Google Maps MCP API key for Agent Harness loopback proxy" \
    --quiet >/dev/null
  echo "    Created AuthProvider: projects/${PROJECT_ID}/locations/${REGION}/authProviders/${AUTH_PROVIDER_ID}"
fi
unset MAPS_API_KEY

echo "==> [4/4] Granting roles/agentidentity.user to Cloud Run Agent Identity"
PROJECT_NUMBER="$(gcloud projects describe "${PROJECT_ID}" --format='value(projectNumber)')"
ORG_ID="$(gcloud projects get-ancestors "${PROJECT_ID}" --format='json' | python3 -c "
import json, sys
for item in json.load(sys.stdin):
    if item.get('type') == 'organization':
        print(item.get('id', ''))
        break
")"

if [[ -z "${ORG_ID}" ]]; then
  echo "    WARNING: Project ${PROJECT_ID} is not under an Organization; grant roles/agentidentity.user manually." >&2
else
  AGENT_PRINCIPAL="principal://agents.global.org-${ORG_ID}.system.id.goog/resources/run/projects/${PROJECT_NUMBER}/locations/${REGION}/services/${SERVICE_NAME}"
  gcloud agent-identity auth-providers add-iam-policy-binding "${AUTH_PROVIDER_ID}" \
    --project="${PROJECT_ID}" \
    --location="${REGION}" \
    --member="${AGENT_PRINCIPAL}" \
    --role="roles/agentidentity.user" \
    --quiet >/dev/null
  echo "    Bound roles/agentidentity.user on ${AUTH_PROVIDER_ID} to ${AGENT_PRINCIPAL}"
fi

cat <<EOF

Google Maps MCP Auth Manager setup complete!
Deploy Agent Harness with automatic loopback API-key injection:
  make build
  make deploy OBO_PROVIDER=auth_manager STATIC_MCP_CONFIG=/app/deploy/mcp-maps.json

Zero API keys are injected into the Brain container env, agy acp, or Hands sandboxes.
EOF
