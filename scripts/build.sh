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

# Builds and pushes Brain and Hands container images to Artifact Registry using
# Cloud Build with verified SLSA provenance, and optionally exports SPDX SBOMs
# via Artifact Analysis.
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

BRAIN_BASE_REPO_IMAGE="${REGION}-docker.pkg.dev/${PROJECT_ID}/${AR_REPO}/${SERVICE_NAME}-brain-base"
BRAIN_REPO_IMAGE="${REGION}-docker.pkg.dev/${PROJECT_ID}/${AR_REPO}/${SERVICE_NAME}-brain"
HANDS_REPO_IMAGE="${REGION}-docker.pkg.dev/${PROJECT_ID}/${AR_REPO}/${SERVICE_NAME}-hands"
BRAIN_BASE_IMAGE="${BRAIN_BASE_REPO_IMAGE}:${TAG}"
BRAIN_IMAGE="${BRAIN_REPO_IMAGE}:${TAG}"
HANDS_IMAGE="${HANDS_REPO_IMAGE}:${TAG}"

echo "==> Building and pushing Brain (base + demo) and Hands images via Cloud Build (SLSA provenance VERIFIED, layer-cached)"
echo "    Brain Base: ${BRAIN_BASE_IMAGE} (+ :latest)"
echo "    Brain Demo: ${BRAIN_IMAGE} (+ :latest, :builder cache)"
echo "    Hands:      ${HANDS_IMAGE} (+ :latest)"

gcloud builds submit \
  --project="${PROJECT_ID}" \
  --region="${REGION}" \
  --config=deploy/cloudbuild.yaml \
  --substitutions="_BRAIN_BASE_REPO=${BRAIN_BASE_REPO_IMAGE},_BRAIN_REPO=${BRAIN_REPO_IMAGE},_HANDS_REPO=${HANDS_REPO_IMAGE},_TAG=${TAG}" \
  .

if [[ "${EXPORT_SBOM}" == "true" ]]; then
  echo ""
  echo "==> Exporting SPDX SBOMs via Artifact Analysis"
  for pair in "brain-base:${BRAIN_BASE_REPO_IMAGE}:${BRAIN_BASE_IMAGE}" "brain:${BRAIN_REPO_IMAGE}:${BRAIN_IMAGE}" "hands:${HANDS_REPO_IMAGE}:${HANDS_IMAGE}"; do
    label="${pair%%:*}"
    rest="${pair#*:}"
    repo_img="${rest%%:*}"
    tagged_img="${rest#*:}"

    digest="$(gcloud artifacts docker images describe "${tagged_img}" \
      --project="${PROJECT_ID}" \
      --format='value(image_summary.digest)' 2>/dev/null || true)"
    if [[ -z "${digest}" ]]; then
      echo "    WARNING: Could not resolve digest for ${tagged_img}; skipping SBOM export." >&2
      continue
    fi

    pinned="${repo_img}@${digest}"
    echo "    Exporting SBOM for ${label} (${pinned})"
    if ! gcloud artifacts sbom export --uri="${pinned}" --project="${PROJECT_ID}"; then
      if [[ "${SBOM_STRICT}" == "true" ]]; then
        echo "    ERROR: SBOM export failed for ${pinned}" >&2
        exit 1
      fi
      echo "    WARNING: SBOM export failed for ${pinned} (ensure containerscanning.googleapis.com is enabled via 'make setup-infra')." >&2
    fi
  done
fi

echo ""
echo "Supply-chain verification commands:"
echo "  gcloud artifacts docker images describe ${BRAIN_BASE_IMAGE} --project=${PROJECT_ID} --show-provenance"
echo "  gcloud artifacts docker images describe ${BRAIN_IMAGE} --project=${PROJECT_ID} --show-provenance"
echo "  gcloud artifacts docker images describe ${HANDS_IMAGE} --project=${PROJECT_ID} --show-provenance"
echo "  gcloud artifacts sbom list --resource=${BRAIN_BASE_IMAGE} --project=${PROJECT_ID}"
echo "  gcloud artifacts sbom list --resource=${BRAIN_IMAGE} --project=${PROJECT_ID}"
echo "  gcloud artifacts sbom list --resource=${HANDS_IMAGE} --project=${PROJECT_ID}"
