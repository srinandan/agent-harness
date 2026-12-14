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

# Provisions or updates the Google Workspace Add-on Chat app configuration
# pointing at the deployed gchat-adapter Cloud Run service.
# Requires an active user account in gcloud (chat-app-config does not support SAs).
set -euo pipefail

PROJECT_ID="${1:-${GOOGLE_CLOUD_PROJECT:-}}"
REGION="${2:-${GOOGLE_CLOUD_LOCATION:-us-central1}}"
SERVICE_NAME="${3:-${SERVICE_NAME:-agent-harness}}"
GCHAT_SERVICE_NAME="${GCHAT_SERVICE_NAME:-${SERVICE_NAME}-gchat}"
GCHAT_CHAT_PROJECT_ID="${GCHAT_CHAT_PROJECT_ID:-${PROJECT_ID}}"
GCHAT_APP_NAME="${GCHAT_APP_NAME:-Agent Harness}"
GCHAT_APP_DESCRIPTION="${GCHAT_APP_DESCRIPTION:-Conversational AI assistant}"
GCHAT_MULTIUSER_SPACES="${GCHAT_MULTIUSER_SPACES:-false}"
GCHAT_TEST_USERS="${GCHAT_TEST_USERS:-}"
GCHAT_HTTP_ENDPOINT="${GCHAT_HTTP_ENDPOINT:-}"

if [[ -z "${PROJECT_ID}" ]]; then
  echo "Usage: $0 <PROJECT_ID> [REGION] [SERVICE_NAME]" >&2
  exit 1
fi

ACTIVE_ACCOUNT="$(gcloud config get-value account 2>/dev/null || true)"
if [[ -z "${ACTIVE_ACCOUNT}" || "${ACTIVE_ACCOUNT}" == *.gserviceaccount.com ]]; then
  echo "ERROR: gcloud beta workspace-add-ons chat-app-config requires a user account (active: '${ACTIVE_ACCOUNT}')." >&2
  exit 1
fi

if [[ -z "${GCHAT_HTTP_ENDPOINT}" ]]; then
  GCHAT_HTTP_ENDPOINT="$(gcloud run services describe "${GCHAT_SERVICE_NAME}" \
    --project="${PROJECT_ID}" \
    --region="${REGION}" \
    --format='value(status.url)')"
fi
if [[ -z "${GCHAT_HTTP_ENDPOINT}" ]]; then
  echo "ERROR: Could not resolve GCHAT_HTTP_ENDPOINT. Deploy gchat-adapter first." >&2
  exit 1
fi

if [[ -z "${GCHAT_TEST_USERS}" ]]; then
  GCHAT_TEST_USERS="${ACTIVE_ACCOUNT}"
fi

echo "==> [1/3] Enabling Google Chat and Workspace Add-ons APIs on ${GCHAT_CHAT_PROJECT_ID}"
gcloud services enable chat.googleapis.com gsuiteaddons.googleapis.com \
  --project="${GCHAT_CHAT_PROJECT_ID}" \
  --quiet

echo "==> [2/3] Rendering chat_app_config.yaml and updating ${GCHAT_CHAT_PROJECT_ID}"
CONFIG_TMP="$(mktemp -t chat-app-config-XXXXXX.yaml)"
trap 'rm -f "${CONFIG_TMP}"' EXIT

export GCHAT_APP_NAME GCHAT_APP_DESCRIPTION GCHAT_MULTIUSER_SPACES GCHAT_HTTP_ENDPOINT GCHAT_TEST_USERS
python3 - <<'PY' > "${CONFIG_TMP}"
import json, os, re, sys

with open("deploy/chat_app_config.yaml.tmpl", "r", encoding="utf-8") as f:
    text = f.read()

multiuser_raw = os.environ.get("GCHAT_MULTIUSER_SPACES", "false").strip().lower()
if multiuser_raw not in ("true", "false"):
    sys.stderr.write(f"ERROR: invalid GCHAT_MULTIUSER_SPACES={multiuser_raw!r} (must be true or false)\n")
    sys.exit(1)

users = [u.strip() for u in os.environ.get("GCHAT_TEST_USERS", "").split(",") if u.strip()]
if users:
    lines = ["  allowlistedTestingPrincipals:"]
    for u in users:
        lines.append(f"    - {json.dumps(u)}")
    users_block = "\n".join(lines)
else:
    users_block = ""

replacements = {
    "GCHAT_APP_NAME": json.dumps(os.environ["GCHAT_APP_NAME"]),
    "GCHAT_APP_DESCRIPTION": json.dumps(os.environ["GCHAT_APP_DESCRIPTION"]),
    "GCHAT_MULTIUSER_SPACES": multiuser_raw,
    "GCHAT_HTTP_ENDPOINT": json.dumps(os.environ["GCHAT_HTTP_ENDPOINT"]),
    "GCHAT_TEST_USERS_BLOCK": users_block,
}

def replace_var(match):
    key = match.group(1) or match.group(2)
    if key not in replacements:
        return match.group(0)
    return replacements[key]

text = re.sub(r'"\$\{([A-Z0-9_]+)\}"|\$\{([A-Z0-9_]+)\}', replace_var, text)
print(text, end="")
PY

gcloud beta workspace-add-ons chat-app-config update \
  --project="${GCHAT_CHAT_PROJECT_ID}" \
  --config-file="${CONFIG_TMP}" \
  --quiet

echo "==> [3/3] Verifying Chat app configuration"
gcloud beta workspace-add-ons chat-app-config describe \
  --project="${GCHAT_CHAT_PROJECT_ID}" \
  --quiet
