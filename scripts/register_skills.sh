#!/usr/bin/env bash
# Packages and registers the dynamic open-meteo-forecast skill in Agent Registry.
set -euo pipefail

PROJECT_ID="${1:-${GOOGLE_CLOUD_PROJECT:-}}"
LOCATION="${2:-${AGENT_REGISTRY_LOCATION:-global}}"
SKILL_ID="open-meteo-forecast"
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
    for root, _, files in os.walk(src):
        for name in sorted(files):
            if name.startswith("."):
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
  gcloud alpha agent-registry skills update "${EXISTING_ID}" \
    --project="${PROJECT_ID}" \
    --location="${LOCATION}" \
    --display-name="Open-Meteo 10-Day Forecast" \
    --description="Fetches a 10-day weather forecast and summary stats via Open-Meteo (zero API keys)" \
    --target-state=active
else
  gcloud alpha agent-registry skills create "${SKILL_ID}" \
    --project="${PROJECT_ID}" \
    --location="${LOCATION}" \
    --display-name="Open-Meteo 10-Day Forecast" \
    --description="Fetches a 10-day weather forecast and summary stats via Open-Meteo (zero API keys)" \
    --type=simple \
    --target-state=active \
    --payload="${TMP_ZIP}"
fi
