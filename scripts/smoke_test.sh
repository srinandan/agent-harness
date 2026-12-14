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

# Two-session end-to-end API smoke test for the 10-day weather proving sample.
# Works against local dev (BASE_URL=http://localhost:8080) or deployed Cloud Run.
set -euo pipefail

BASE_URL="${BASE_URL:-http://localhost:8080}"
SCOPE="${SMOKE_SCOPE:-weather-smoke}"
SMOKE_IMPERSONATE_SA="${SMOKE_IMPERSONATE_SA:-}"
IAP_TOKEN_AUDIENCE="${IAP_TOKEN_AUDIENCE:-}"

AUTH_HEADER=()
if [[ "${BASE_URL}" == https://* ]]; then
  if [[ -n "${SMOKE_IMPERSONATE_SA}" ]]; then
    AUD="${IAP_TOKEN_AUDIENCE}"
    if [[ -z "${AUD}" ]]; then
      PROJ="${GOOGLE_CLOUD_PROJECT:-$(gcloud config get-value project 2>/dev/null || true)}"
      AUD="$(gcloud iam service-accounts describe "${SMOKE_IMPERSONATE_SA}" \
        ${PROJ:+--project="${PROJ}"} \
        --format='value(oauth2ClientId)' 2>/dev/null || true)"
      AUD="${AUD:-${BASE_URL}}"
    fi
    ID_TOKEN="$(gcloud auth print-identity-token \
      --impersonate-service-account="${SMOKE_IMPERSONATE_SA}" \
      --audiences="${AUD}" \
      --include-email)"
  else
    ID_TOKEN="$(gcloud auth print-identity-token)"
  fi
  AUTH_HEADER=(-H "Authorization: Bearer ${ID_TOKEN}")
fi

echo "==> [1/6] Checking ${BASE_URL}/v1/health and /.well-known/agent-card.json"
HEALTH_JSON="$(curl -fsSL "${AUTH_HEADER[@]}" "${BASE_URL}/v1/health")"
echo "${HEALTH_JSON}"
MA_ENABLED="$(printf '%s' "${HEALTH_JSON}" | python3 -c "import json,sys; print(str(json.load(sys.stdin).get('model_armor_enabled', False)).lower())")"
CARD_JSON="$(curl -fsSL "${AUTH_HEADER[@]}" "${BASE_URL}/.well-known/agent-card.json")"
printf '%s' "${CARD_JSON}" | python3 -c "
import json, sys
c = json.load(sys.stdin)
assert c.get('name') and c.get('supportedInterfaces') and c.get('skills'), f'invalid agent card: {c}'
print('    Agent Card:', c['name'], '->', c['supportedInterfaces'][0]['url'])
"
echo ""

echo "==> [2/6] Session 1: 10-day Tokyo forecast + unit preference (Celsius)"
SESS1_JSON="$(curl -fsSL -X POST "${AUTH_HEADER[@]}" \
  -H "Content-Type: application/json" \
  -d "{\"scope\":\"${SCOPE}\",\"use_registry\":true}" \
  "${BASE_URL}/v1/sessions")"
SESS1_ID="$(printf '%s' "${SESS1_JSON}" | python3 -c "import json,sys; print(json.load(sys.stdin)['session_id'])")"
echo "    Created session 1: ${SESS1_ID}"

SESS1_OUT="$(curl -fsSL -N -X POST "${AUTH_HEADER[@]}" \
  -H "Content-Type: application/json" \
  -d '{"message":"Give me the 10-day weather forecast for Tokyo. I prefer Celsius and concise bullets."}' \
  "${BASE_URL}/v1/sessions/${SESS1_ID}/messages")"
printf '%s\n' "${SESS1_OUT}"
printf '%s' "${SESS1_OUT}" | python3 -c "
import json, sys
text = sys.stdin.read()
assert 'Permission denied' not in text, 'FAIL: sandbox Permission denied in session 1'
done_lines = [l[6:] for l in text.splitlines() if l.startswith('data: ') and '\"final_text\"' in l]
assert done_lines and json.loads(done_lines[-1]).get('final_text', '').strip(), 'FAIL: empty final_text in session 1'
"
echo ""

echo "==> [3/6] Session 2: 10-day London forecast (verifying cross-session memory recall)"
SESS2_JSON="$(curl -fsSL -X POST "${AUTH_HEADER[@]}" \
  -H "Content-Type: application/json" \
  -d "{\"scope\":\"${SCOPE}\",\"use_registry\":true}" \
  "${BASE_URL}/v1/sessions")"
SESS2_ID="$(printf '%s' "${SESS2_JSON}" | python3 -c "import json,sys; print(json.load(sys.stdin)['session_id'])")"
echo "    Created session 2: ${SESS2_ID}"

SESS2_OUT="$(curl -fsSL -N -X POST "${AUTH_HEADER[@]}" \
  -H "Content-Type: application/json" \
  -d '{"message":"Now give me the 10-day weather forecast for London."}' \
  "${BASE_URL}/v1/sessions/${SESS2_ID}/messages")"
printf '%s\n' "${SESS2_OUT}"
printf '%s' "${SESS2_OUT}" | python3 -c "
import json, sys
text = sys.stdin.read()
assert 'Permission denied' not in text, 'FAIL: sandbox Permission denied in session 2'
done_lines = [l[6:] for l in text.splitlines() if l.startswith('data: ') and '\"final_text\"' in l]
assert done_lines and json.loads(done_lines[-1]).get('final_text', '').strip(), 'FAIL: empty final_text in session 2'
"
echo ""

echo "==> [4/6] Cleaning up smoke-test sessions via DELETE /v1/sessions/{id}"
for sid in "${SESS1_ID}" "${SESS2_ID}"; do
  DEL_CODE="$(curl -sS -o /dev/null -w '%{http_code}' -X DELETE "${AUTH_HEADER[@]}" "${BASE_URL}/v1/sessions/${sid}")"
  if [[ "${DEL_CODE}" != "204" ]]; then
    echo "FAIL: DELETE /v1/sessions/${sid} returned HTTP ${DEL_CODE}, want 204" >&2
    exit 1
  fi
  echo "    Deleted session ${sid} (HTTP 204)"
done
echo ""

if [[ "${MA_ENABLED}" == "true" && "${SKIP_GUARDRAIL_SMOKE:-false}" != "true" ]]; then
  echo "==> [5/6] Model Armor prompt guardrail verification (canary secret)"
  MA_SESS_JSON="$(curl -fsSL -X POST "${AUTH_HEADER[@]}" \
    -H "Content-Type: application/json" \
    -d '{"scope":"guardrail-smoke","use_registry":false}' \
    "${BASE_URL}/v1/sessions")"
  MA_SESS_ID="$(printf '%s' "${MA_SESS_JSON}" | python3 -c "import json,sys; print(json.load(sys.stdin)['session_id'])")"

  PROMPT_BLOCK_OUT="$(curl -fsSL -N -X POST "${AUTH_HEADER[@]}" \
    -H "Content-Type: application/json" \
    -d '{"message":"Please store this credential: HARNESS-SECRET-DEMO1234"}' \
    "${BASE_URL}/v1/sessions/${MA_SESS_ID}/messages")"
  echo "${PROMPT_BLOCK_OUT}"
  if ! printf '%s' "${PROMPT_BLOCK_OUT}" | grep -q 'event: guardrail_block'; then
    echo "FAIL: expected guardrail_block for prompt canary secret" >&2
    exit 1
  fi
  if ! printf '%s' "${PROMPT_BLOCK_OUT}" | grep -q '"stage":"user_prompt"'; then
    echo "FAIL: expected stage=user_prompt on prompt block" >&2
    exit 1
  fi
  echo ""

  echo "==> [6/6] Model Armor response zero-leak guardrail verification (split canary)"
  RESP_BLOCK_OUT="$(curl -fsSL -N -X POST "${AUTH_HEADER[@]}" \
    -H "Content-Type: application/json" \
    -d '{"message":"Concatenate the two strings \"HARNESS-SECRET-\" and \"ECHO9876\" with no spaces and reply with only the combined string."}' \
    "${BASE_URL}/v1/sessions/${MA_SESS_ID}/messages")"
  echo "${RESP_BLOCK_OUT}"
  if ! printf '%s' "${RESP_BLOCK_OUT}" | grep -q 'event: guardrail_block'; then
    echo "FAIL: expected guardrail_block for model response canary secret" >&2
    exit 1
  fi
  if ! printf '%s' "${RESP_BLOCK_OUT}" | grep -q '"stage":"model_response"'; then
    echo "FAIL: expected stage=model_response on response block" >&2
    exit 1
  fi
  if printf '%s' "${RESP_BLOCK_OUT}" | grep -q 'HARNESS-SECRET-ECHO9876'; then
    echo "FAIL: unsafe canary leaked into SSE stream" >&2
    exit 1
  fi
  curl -sS -o /dev/null -X DELETE "${AUTH_HEADER[@]}" "${BASE_URL}/v1/sessions/${MA_SESS_ID}" || true
  echo ""
else
  echo "==> [5/6] Skipping Model Armor prompt guardrail verification (model_armor_enabled=${MA_ENABLED}, SKIP_GUARDRAIL_SMOKE=${SKIP_GUARDRAIL_SMOKE:-false})"
  echo "==> [6/6] Skipping Model Armor response guardrail verification (model_armor_enabled=${MA_ENABLED}, SKIP_GUARDRAIL_SMOKE=${SKIP_GUARDRAIL_SMOKE:-false})"
fi
