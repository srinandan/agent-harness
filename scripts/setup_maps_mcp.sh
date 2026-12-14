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

# Provisions a batteries-included Google Maps MCP setup wired end-to-end through
# Agent Identity Auth Manager and Agent Registry Bindings:
#   1. Enables Maps Grounding Lite MCP, API Keys, Agent Identity, and Agent Registry APIs
#   2. Provisions (or reuses) an API key restricted to mapstools.googleapis.com
#   3. Creates an Agent Identity Auth Manager API Key AuthProvider (`google-maps`)
#      without printing the secret key or storing it in container env vars
#   4. Grants `roles/agentidentity.user` on the AuthProvider to the Cloud Run
#      service's SPIFFE Agent Identity principal
#   5. Registers `google-maps` as an Agent Registry MCP Server Service and
#      creates an Agent Registry Binding linking:
#      source Agent (urn:agent:...) -> target MCP (urn:mcp:...) -> AuthProvider
set -euo pipefail

PROJECT_ID="${1:-${GOOGLE_CLOUD_PROJECT:-}}"
REGION="${2:-${GOOGLE_CLOUD_LOCATION:-us-central1}}"
SERVICE_NAME="${3:-${SERVICE_NAME:-agent-harness}}"
AUTH_PROVIDER_ID="${AUTH_PROVIDER_ID:-google-maps}"
MCP_SERVICE_ID="${MAPS_MCP_SERVICE_ID:-google-maps}"
BINDING_ID="${MAPS_BINDING_ID:-${SERVICE_NAME}-google-maps}"
API_KEY_DISPLAY_NAME="${MAPS_API_KEY_DISPLAY_NAME:-agent-harness-maps-mcp}"
SOURCE_AGENT_URN="${SOURCE_AGENT_URN:-}"

if [[ -z "${PROJECT_ID}" ]]; then
  echo "Usage: $0 <PROJECT_ID> [REGION] [SERVICE_NAME]" >&2
  exit 1
fi

AUTH_PROVIDER_RESOURCE="projects/${PROJECT_ID}/locations/${REGION}/authProviders/${AUTH_PROVIDER_ID}"

echo "==> [1/6] Enabling Maps MCP, API Keys, Agent Identity, and Agent Registry APIs in ${PROJECT_ID}"
gcloud services enable \
  mapstools.googleapis.com \
  apikeys.googleapis.com \
  agentidentity.googleapis.com \
  agentidentitycredentials.googleapis.com \
  agentregistry.googleapis.com \
  --project="${PROJECT_ID}"

echo "==> [2/6] Ensuring restricted Google Maps MCP API key (${API_KEY_DISPLAY_NAME})"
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
    --format="value(response.name)" 2>/dev/null)"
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

echo "==> [3/6] Ensuring Agent Identity Auth Manager AuthProvider '${AUTH_PROVIDER_ID}' in ${REGION}"
if gcloud agent-identity auth-providers describe "${AUTH_PROVIDER_ID}" \
  --project="${PROJECT_ID}" \
  --location="${REGION}" >/dev/null 2>&1; then
  echo "    Reusing existing AuthProvider: ${AUTH_PROVIDER_RESOURCE}"
else
  # Pass the API key via a private 0600 flags file instead of argv so it does
  # not appear in process listings (X-5).
  OLD_UMASK="$(umask)"
  umask 077
  FLAGS_FILE="$(mktemp)"
  trap 'rm -f "${FLAGS_FILE}"' EXIT
  printf '%s' "${MAPS_API_KEY}" | python3 -c 'import json, sys; print(json.dumps({"--api-key": sys.stdin.read()}))' >"${FLAGS_FILE}"
  umask "${OLD_UMASK}"
  gcloud agent-identity auth-providers create "${AUTH_PROVIDER_ID}" \
    --project="${PROJECT_ID}" \
    --location="${REGION}" \
    --flags-file="${FLAGS_FILE}" \
    --description="Google Maps MCP API key for Agent Harness loopback proxy" \
    --quiet >/dev/null
  rm -f "${FLAGS_FILE}"
  trap - EXIT
  echo "    Created AuthProvider: ${AUTH_PROVIDER_RESOURCE}"
fi
unset MAPS_API_KEY

echo "==> [4/6] Granting roles/agentidentity.user to Cloud Run Agent Identity"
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

echo "==> [5/6] Registering Google Maps MCP server in Agent Registry (${MCP_SERVICE_ID} in ${REGION})"
if gcloud agent-registry services describe "${MCP_SERVICE_ID}" \
  --project="${PROJECT_ID}" \
  --location="${REGION}" >/dev/null 2>&1; then
  echo "    Reusing existing Agent Registry service: ${MCP_SERVICE_ID}"
else
  gcloud agent-registry services create "${MCP_SERVICE_ID}" \
    --project="${PROJECT_ID}" \
    --location="${REGION}" \
    --display-name="Google Maps MCP" \
    --description="Google Maps Grounding Lite remote MCP server" \
    --mcp-server-spec-type=no-spec \
    --interfaces="protocolBinding=jsonrpc,url=https://mapstools.googleapis.com/mcp" \
    --quiet >/dev/null
  echo "    Registered Agent Registry MCP service: ${MCP_SERVICE_ID}"
fi

TARGET_MCP_URN="$(gcloud agent-registry mcp-servers list \
  --project="${PROJECT_ID}" \
  --location="${REGION}" \
  --format="json" | MCP_SERVICE_ID="${MCP_SERVICE_ID}" python3 -c '
import json, os, sys
mcp_service_id = os.environ["MCP_SERVICE_ID"]
items = json.load(sys.stdin)
for item in items:
    name = item.get("name", "")
    urls = [iface.get("url", "") for iface in item.get("interfaces", [])]
    if name.endswith("/" + mcp_service_id) or "https://mapstools.googleapis.com/mcp" in urls:
        print(item.get("mcpServerId", ""))
        break
')"

if [[ -z "${TARGET_MCP_URN}" ]]; then
  echo "    WARNING: Could not resolve urn:mcp:... for ${MCP_SERVICE_ID} yet; skipping Binding creation." >&2
fi

if [[ -z "${SOURCE_AGENT_URN}" ]]; then
  SOURCE_AGENT_URN="$(gcloud agent-registry agents list \
    --project="${PROJECT_ID}" \
    --location="${REGION}" \
    --format="json" | SERVICE_NAME="${SERVICE_NAME}" python3 -c '
import json, os, sys
items = json.load(sys.stdin)
svc = os.environ["SERVICE_NAME"]
for item in items:
    attrs = item.get("attributes", {})
    ref = attrs.get("agentregistry.googleapis.com/system/RuntimeReference", {})
    uri = ref.get("uri", "") if isinstance(ref, dict) else ""
    if uri.rstrip("/").endswith("/services/" + svc) or item.get("displayName") == svc or item.get("name", "").endswith("/" + svc):
        print(item.get("agentId", ""))
        break
')"
fi

echo "==> [6/6] Ensuring Agent Registry Binding '${BINDING_ID}' (Agent -> Google Maps MCP -> Auth Manager)"
if [[ -z "${SOURCE_AGENT_URN}" || -z "${TARGET_MCP_URN}" ]]; then
  echo "    Skipped Binding creation (source_agent_urn='${SOURCE_AGENT_URN}', target_mcp_urn='${TARGET_MCP_URN}')."
  echo "    Deploy the Cloud Run service first ('make deploy'), then re-run 'make setup-maps-mcp' so the"
  echo "    auto-registered Cloud Run agent URN is bound to ${MCP_SERVICE_ID} and ${AUTH_PROVIDER_ID}."
elif gcloud agent-registry bindings describe "${BINDING_ID}" \
  --project="${PROJECT_ID}" \
  --location="${REGION}" >/dev/null 2>&1; then
  echo "    Reusing existing Agent Registry binding: ${BINDING_ID}"
else
  gcloud agent-registry bindings create "${BINDING_ID}" \
    --project="${PROJECT_ID}" \
    --location="${REGION}" \
    --display-name="Agent Harness to Google Maps MCP" \
    --description="Binds ${SERVICE_NAME} to Google Maps MCP using Agent Identity Auth Manager (${AUTH_PROVIDER_ID})" \
    --source-identifier="${SOURCE_AGENT_URN}" \
    --target-identifier="${TARGET_MCP_URN}" \
    --auth-provider-binding="${AUTH_PROVIDER_RESOURCE}" \
    --quiet >/dev/null
  echo "    Created Agent Registry binding: ${BINDING_ID}"
  echo "      source:        ${SOURCE_AGENT_URN}"
  echo "      target:        ${TARGET_MCP_URN}"
  echo "      authProvider:  ${AUTH_PROVIDER_RESOURCE}"
fi

cat <<EOF

Google Maps MCP + Auth Manager + Agent Registry Binding setup complete!
Deploy Agent Harness with native Cloud Run IAP + automatic Agent Registry Binding discovery:
  make setup-iap
  make build
  make deploy IAP_ENABLED=true OBO_PROVIDER=auth_manager

(Or use the static config fallback without Agent Registry bindings:
  make deploy IAP_ENABLED=true OBO_PROVIDER=auth_manager STATIC_MCP_CONFIG=/app/deploy/mcp-maps.json)

Zero API keys are injected into the Brain container env, agy acp, or Hands sandboxes.
EOF
