#!/usr/bin/env bash
# Builds and pushes Brain and Hands container images to Artifact Registry using Cloud Build.
set -euo pipefail

PROJECT_ID="${1:-${GOOGLE_CLOUD_PROJECT:-}}"
REGION="${2:-${GOOGLE_CLOUD_LOCATION:-us-central1}}"
SERVICE_NAME="${3:-${SERVICE_NAME:-antigravity-harness}}"
AR_REPO="${AR_REPO:-antigravity}"
TAG="${_COMMIT_SHA:-latest}"

if [[ -z "${PROJECT_ID}" ]]; then
  echo "Usage: $0 <PROJECT_ID> [REGION] [SERVICE_NAME]" >&2
  exit 1
fi

BRAIN_IMAGE="${REGION}-docker.pkg.dev/${PROJECT_ID}/${AR_REPO}/${SERVICE_NAME}-brain:${TAG}"
HANDS_IMAGE="${REGION}-docker.pkg.dev/${PROJECT_ID}/${AR_REPO}/${SERVICE_NAME}-hands:${TAG}"

echo "==> Building and pushing Brain and Hands images via Cloud Build"
echo "    Brain: ${BRAIN_IMAGE}"
echo "    Hands: ${HANDS_IMAGE}"

gcloud builds submit \
  --project="${PROJECT_ID}" \
  --region="${REGION}" \
  --config=deploy/cloudbuild.yaml \
  --substitutions="_BRAIN_IMAGE=${BRAIN_IMAGE},_HANDS_IMAGE=${HANDS_IMAGE}" \
  .
