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

# Provisions native Cloud Run IAP prerequisites and a dedicated smoke-test
# Service Account with IAP access + developer impersonation permissions:
#   1. Enables iap.googleapis.com and iamcredentials.googleapis.com
#   2. Ensures the project's IAP service agent exists (and has roles/run.invoker
#      on the Cloud Run service if already deployed)
#   3. Creates a dedicated smoke-test Service Account (<service>-smoke)
#   4. Grants roles/iam.serviceAccountTokenCreator on the smoke-test SA to the
#      active developer account (or IAP_ADMIN_MEMBER)
#   5. Grants roles/iap.httpsResourceAccessor on the Cloud Run IAP resource to
#      both the smoke-test SA and the developer account
#   6. Registers the smoke-test SA's OAuth2 client ID in IAP programmaticClients
set -euo pipefail

PROJECT_ID="${1:-${GOOGLE_CLOUD_PROJECT:-$(gcloud config get-value project 2>/dev/null || true)}}"
REGION="${2:-${GOOGLE_CLOUD_LOCATION:-us-central1}}"
SERVICE_NAME="${3:-${SERVICE_NAME:-agent-harness}}"
SMOKE_SA_NAME="${SMOKE_SA_NAME:-${SERVICE_NAME}-smoke}"

if [[ -z "${PROJECT_ID}" ]]; then
  echo "Usage: $0 <PROJECT_ID> [REGION] [SERVICE_NAME]" >&2
  exit 1
fi

ACTIVE_ACCOUNT="$(gcloud config get-value account 2>/dev/null || true)"
IAP_ADMIN_MEMBER="${IAP_ADMIN_MEMBER:-${ACTIVE_ACCOUNT:+user:${ACTIVE_ACCOUNT}}}"
SMOKE_SA_EMAIL="${SMOKE_SA_NAME}@${PROJECT_ID}.iam.gserviceaccount.com"
PROJECT_NUMBER="$(gcloud projects describe "${PROJECT_ID}" --format='value(projectNumber)')"
IAP_SERVICE_AGENT="service-${PROJECT_NUMBER}@gcp-sa-iap.iam.gserviceaccount.com"
IAP_JWT_AUDIENCE="/projects/${PROJECT_NUMBER}/locations/${REGION}/services/${SERVICE_NAME}"

echo "==> [1/6] Enabling IAP and IAM Credentials APIs in ${PROJECT_ID}"
gcloud services enable \
  iap.googleapis.com \
  iamcredentials.googleapis.com \
  --project="${PROJECT_ID}"

echo "==> [2/6] Ensuring IAP service agent ${IAP_SERVICE_AGENT}"
gcloud beta services identity create \
  --service=iap.googleapis.com \
  --project="${PROJECT_ID}" >/dev/null 2>&1 || true

if gcloud run services describe "${SERVICE_NAME}" \
  --project="${PROJECT_ID}" \
  --region="${REGION}" >/dev/null 2>&1; then
  gcloud run services add-iam-policy-binding "${SERVICE_NAME}" \
    --project="${PROJECT_ID}" \
    --region="${REGION}" \
    --member="serviceAccount:${IAP_SERVICE_AGENT}" \
    --role="roles/run.invoker" \
    --quiet >/dev/null
  echo "    Granted roles/run.invoker on ${SERVICE_NAME} to ${IAP_SERVICE_AGENT}"
else
  echo "    Cloud Run service ${SERVICE_NAME} does not exist yet; deploy.sh will bind IAP service agent on deploy."
fi

echo "==> [3/6] Ensuring smoke-test Service Account ${SMOKE_SA_EMAIL}"
if ! gcloud iam service-accounts describe "${SMOKE_SA_EMAIL}" \
  --project="${PROJECT_ID}" >/dev/null 2>&1; then
  gcloud iam service-accounts create "${SMOKE_SA_NAME}" \
    --project="${PROJECT_ID}" \
    --display-name="Agent Harness IAP Smoke Tester" \
    --description="Programmatic IAP invoker for Agent Harness smoke testing and CLI checks"
  echo "    Created ${SMOKE_SA_EMAIL}"
else
  echo "    Reusing existing ${SMOKE_SA_EMAIL}"
fi

echo "==> [4/6] Granting Service Account Token Creator for impersonation"
if [[ -n "${IAP_ADMIN_MEMBER}" ]]; then
  gcloud iam service-accounts add-iam-policy-binding "${SMOKE_SA_EMAIL}" \
    --project="${PROJECT_ID}" \
    --member="${IAP_ADMIN_MEMBER}" \
    --role="roles/iam.serviceAccountTokenCreator" \
    --quiet >/dev/null
  echo "    Granted roles/iam.serviceAccountTokenCreator on ${SMOKE_SA_EMAIL} to ${IAP_ADMIN_MEMBER}"
else
  echo "    WARNING: No active gcloud account or IAP_ADMIN_MEMBER set; skipping impersonation binding." >&2
fi

echo "==> [5/6] Granting roles/iap.httpsResourceAccessor on Cloud Run IAP resource"
gcloud beta iap web add-iam-policy-binding \
  --project="${PROJECT_ID}" \
  --resource-type=cloud-run \
  --region="${REGION}" \
  --service="${SERVICE_NAME}" \
  --member="serviceAccount:${SMOKE_SA_EMAIL}" \
  --role="roles/iap.httpsResourceAccessor" \
  --quiet >/dev/null
echo "    Bound roles/iap.httpsResourceAccessor for serviceAccount:${SMOKE_SA_EMAIL}"

if [[ -n "${IAP_ADMIN_MEMBER}" ]]; then
  gcloud beta iap web add-iam-policy-binding \
    --project="${PROJECT_ID}" \
    --resource-type=cloud-run \
    --region="${REGION}" \
    --service="${SERVICE_NAME}" \
    --member="${IAP_ADMIN_MEMBER}" \
    --role="roles/iap.httpsResourceAccessor" \
    --quiet >/dev/null
  echo "    Bound roles/iap.httpsResourceAccessor for ${IAP_ADMIN_MEMBER}"
fi

echo "==> [6/6] Registering smoke-test SA OAuth2 client ID in IAP programmaticClients"
SMOKE_SA_CLIENT_ID="$(gcloud iam service-accounts describe "${SMOKE_SA_EMAIL}" \
  --project="${PROJECT_ID}" \
  --format='value(oauth2ClientId)')"

IAP_SETTINGS_JSON="$(gcloud beta iap settings get \
  --project="${PROJECT_ID}" \
  --resource-type=cloud-run \
  --region="${REGION}" \
  --service="${SERVICE_NAME}" \
  --format=json)"

IAP_SETTINGS_FILE="$(mktemp -t agent-harness-iap-XXXXXX.json)"
trap 'rm -f "${IAP_SETTINGS_FILE}"' EXIT

IAP_SETTINGS_JSON="${IAP_SETTINGS_JSON}" SMOKE_SA_CLIENT_ID="${SMOKE_SA_CLIENT_ID}" python3 - <<'PY' > "${IAP_SETTINGS_FILE}"
import json, os
doc = json.loads(os.environ["IAP_SETTINGS_JSON"])
doc.pop("name", None)
access = doc.setdefault("accessSettings", {})
oauth = access.setdefault("oauthSettings", {})
clients = list(oauth.get("programmaticClients") or [])
cid = os.environ["SMOKE_SA_CLIENT_ID"]
if cid not in clients:
    clients.append(cid)
oauth["programmaticClients"] = clients
print(json.dumps(doc, indent=2))
PY

gcloud beta iap settings set "${IAP_SETTINGS_FILE}" \
  --project="${PROJECT_ID}" \
  --resource-type=cloud-run \
  --region="${REGION}" \
  --service="${SERVICE_NAME}" >/dev/null
echo "    Added programmaticClients entry: ${SMOKE_SA_CLIENT_ID}"

echo ""
echo "Native Cloud Run IAP setup ready:"
echo "  SMOKE_SA_EMAIL=${SMOKE_SA_EMAIL}"
echo "  SMOKE_SA_CLIENT_ID=${SMOKE_SA_CLIENT_ID}"
echo "  IAP_VERIFY_JWT_AUDIENCE=${IAP_JWT_AUDIENCE}"
echo ""
echo "Next steps:"
echo "  make deploy IAP_ENABLED=true OBO_PROVIDER=auth_manager"
echo "  BASE_URL=\"\$(gcloud run services describe ${SERVICE_NAME} --region=${REGION} --format='value(status.url)')\" \\"
echo "    SMOKE_IMPERSONATE_SA=\"${SMOKE_SA_EMAIL}\" make smoke-test"
