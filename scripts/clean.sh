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

# Deletes the deployed Cloud Run service(s) in GCP.
set -euo pipefail

PROJECT_ID="${1:-${GOOGLE_CLOUD_PROJECT:-}}"
REGION="${2:-${GOOGLE_CLOUD_LOCATION:-us-central1}}"
SERVICE_NAME="${3:-${SERVICE_NAME:-agent-harness}}"
GCHAT_ENABLED="${GCHAT_ENABLED:-false}"
GCHAT_SERVICE_NAME="${GCHAT_SERVICE_NAME:-${SERVICE_NAME}-gchat}"

if [[ -z "${PROJECT_ID}" ]]; then
  echo "Usage: $0 <PROJECT_ID> [REGION] [SERVICE_NAME]" >&2
  exit 1
fi

echo "==> Deleting Cloud Run service ${SERVICE_NAME} in ${PROJECT_ID}/${REGION}"
gcloud run services delete "${SERVICE_NAME}" \
  --project="${PROJECT_ID}" \
  --region="${REGION}" \
  --quiet

if [[ "${GCHAT_ENABLED}" == "true" ]]; then
  echo "==> Deleting Google Chat adapter Cloud Run service ${GCHAT_SERVICE_NAME} in ${PROJECT_ID}/${REGION}"
  gcloud run services delete "${GCHAT_SERVICE_NAME}" \
    --project="${PROJECT_ID}" \
    --region="${REGION}" \
    --quiet
fi
