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

# Packages and registers the dynamic weather-forecast-summary skill in Agent Registry.
set -euo pipefail

PROJECT_ID="${1:-${GOOGLE_CLOUD_PROJECT:-}}"
LOCATION="${2:-${AGENT_REGISTRY_LOCATION:-global}}"
SKILL_ID="weather-forecast-summary"
SKILL_DIR="skills/${SKILL_ID}"

if [[ -z "${PROJECT_ID}" ]]; then
  echo "Usage: $0 <PROJECT_ID> [AGENT_REGISTRY_LOCATION]" >&2
  exit 1
fi

if [[ ! -f "${SKILL_DIR}/SKILL.md" ]]; then
  echo "Missing ${SKILL_DIR}/SKILL.md" >&2
  exit 1
fi

TMP_ZIP="$(mktemp -t "${SKILL_ID}-XXXXXX.zip")"
trap 'rm -f "${TMP_ZIP}"' EXIT

python3 - "${SKILL_DIR}" "${TMP_ZIP}" <<'PY'
import os, sys, zipfile
src, dst = sys.argv[1], sys.argv[2]
with zipfile.ZipFile(dst, "w", compression=zipfile.ZIP_DEFLATED) as zf:
    for root, dirs, files in os.walk(src):
        dirs[:] = sorted(d for d in dirs if not d.startswith(".") and d != "__pycache__")
        for name in sorted(files):
            if name.startswith(".") or name.endswith(".pyc") or name.startswith("test_") or name.endswith("_test.py"):
                continue
            full = os.path.join(root, name)
            rel = os.path.relpath(full, src)
            zf.write(full, arcname=rel)
PY

echo "==> Registering skill '${SKILL_ID}' in Agent Registry (${PROJECT_ID}/${LOCATION})"
EXISTING_ID=""
for candidate in "private-${SKILL_ID}" "${SKILL_ID}"; do
  if gcloud alpha agent-registry skills describe "${candidate}" \
    --project="${PROJECT_ID}" \
    --location="${LOCATION}" >/dev/null 2>&1; then
    EXISTING_ID="${candidate}"
    break
  fi
done

if [[ -n "${EXISTING_ID}" ]]; then
  REV_ID="rev-$(date -u +%Y%m%d%H%M%S)"
  gcloud alpha agent-registry skills revisions create "${REV_ID}" \
    --skill="${EXISTING_ID}" \
    --project="${PROJECT_ID}" \
    --location="${LOCATION}" \
    --payload="${TMP_ZIP}"
  echo "    Waiting for Agent Registry blocking scan on ${REV_ID}..."
  for _ in $(seq 1 30); do
    if gcloud alpha agent-registry skills update "${EXISTING_ID}" \
      --project="${PROJECT_ID}" \
      --location="${LOCATION}" \
      --display-name="Weather Forecast Summary (Offline)" \
      --description="Summarizes daily weather forecast JSON from Google Maps MCP lookup_weather offline inside the Hands sandbox (zero network access)" \
      --default-revision="projects/${PROJECT_ID}/locations/${LOCATION}/skills/${EXISTING_ID}/revisions/${REV_ID}" \
      --target-state=active 2>/dev/null; then
      break
    fi
    sleep 3
  done
else
  gcloud alpha agent-registry skills create "${SKILL_ID}" \
    --project="${PROJECT_ID}" \
    --location="${LOCATION}" \
    --display-name="Weather Forecast Summary (Offline)" \
    --description="Summarizes daily weather forecast JSON from Google Maps MCP lookup_weather offline inside the Hands sandbox (zero network access)" \
    --type=simple \
    --target-state=active \
    --payload="${TMP_ZIP}"
fi
