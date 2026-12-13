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

# Builds and pushes the optional Google Chat companion adapter image to
# Artifact Registry using Cloud Build with verified SLSA provenance.
set -euo pipefail

PROJECT_ID="${1:-${GOOGLE_CLOUD_PROJECT:-}}"
REGION="${2:-${GOOGLE_CLOUD_LOCATION:-us-central1}}"
SERVICE_NAME="${3:-${SERVICE_NAME:-agent-harness}}"
AR_REPO="${AR_REPO:-agent-harness}"
TAG="${_COMMIT_SHA:-$(git rev-parse --short HEAD 2>/dev/null || echo dev)}"
if [[ "${TAG}" == "latest" ]]; then
  TAG="$(git rev-parse --short HEAD 2>/dev/null || echo dev)"
fi
EXPORT_SBOM="${EXPORT_SBOM:-true}"
SBOM_STRICT="${SBOM_STRICT:-false}"

if [[ -z "${PROJECT_ID}" ]]; then
  echo "Usage: $0 <PROJECT_ID> [REGION] [SERVICE_NAME]" >&2
  exit 1
fi

GCHAT_REPO_IMAGE="${REGION}-docker.pkg.dev/${PROJECT_ID}/${AR_REPO}/${SERVICE_NAME}-gchat"
GCHAT_IMAGE="${GCHAT_REPO_IMAGE}:${TAG}"

echo "==> Building and pushing Google Chat adapter image via Cloud Build"
echo "    Image: ${GCHAT_IMAGE} (+ :latest)"

gcloud builds submit \
  --project="${PROJECT_ID}" \
  --region="${REGION}" \
  --config=deploy/cloudbuild-gchat.yaml \
  --substitutions="_GCHAT_REPO=${GCHAT_REPO_IMAGE},_TAG=${TAG}" \
  .

if [[ "${EXPORT_SBOM}" == "true" ]]; then
  digest="$(gcloud artifacts docker images describe "${GCHAT_IMAGE}" \
    --project="${PROJECT_ID}" \
    --format='value(image_summary.digest)' 2>/dev/null || true)"
  if [[ -n "${digest}" ]]; then
    pinned="${GCHAT_REPO_IMAGE}@${digest}"
    echo "==> Exporting SPDX SBOM for gchat (${pinned})"
    if ! gcloud artifacts sbom export --uri="${pinned}" --project="${PROJECT_ID}"; then
      if [[ "${SBOM_STRICT}" == "true" ]]; then
        exit 1
      fi
      echo "    WARNING: SBOM export failed for ${pinned}" >&2
    fi
  fi
fi
