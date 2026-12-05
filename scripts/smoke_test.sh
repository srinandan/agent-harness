#!/usr/bin/env bash
# Two-session end-to-end API smoke test for the 10-day weather proving sample.
# Works against local dev (BASE_URL=http://localhost:8080) or deployed Cloud Run.
set -euo pipefail

BASE_URL="${BASE_URL:-http://localhost:8080}"
SCOPE="${SMOKE_SCOPE:-weather-smoke}"

AUTH_HEADER=()
if [[ "${BASE_URL}" == https://* ]]; then
  ID_TOKEN="$(gcloud auth print-identity-token)"
  AUTH_HEADER=(-H "Authorization: Bearer ${ID_TOKEN}")
fi

echo "==> [1/3] Checking ${BASE_URL}/v1/health"
curl -fsSL "${AUTH_HEADER[@]}" "${BASE_URL}/v1/health"
echo ""

echo "==> [2/3] Session 1: 10-day Tokyo forecast + unit preference (Celsius)"
SESS1_JSON="$(curl -fsSL -X POST "${AUTH_HEADER[@]}" \
  -H "Content-Type: application/json" \
  -d "{\"scope\":\"${SCOPE}\",\"use_registry\":true}" \
  "${BASE_URL}/v1/sessions")"
SESS1_ID="$(printf '%s' "${SESS1_JSON}" | python3 -c "import json,sys; print(json.load(sys.stdin)['session_id'])")"
echo "    Created session 1: ${SESS1_ID}"

curl -fsSL -N -X POST "${AUTH_HEADER[@]}" \
  -H "Content-Type: application/json" \
  -d '{"message":"Give me the 10-day weather forecast for Tokyo. I prefer Celsius and concise bullets."}' \
  "${BASE_URL}/v1/sessions/${SESS1_ID}/messages"
echo ""

echo "==> [3/3] Session 2: 10-day London forecast (verifying cross-session memory recall)"
SESS2_JSON="$(curl -fsSL -X POST "${AUTH_HEADER[@]}" \
  -H "Content-Type: application/json" \
  -d "{\"scope\":\"${SCOPE}\",\"use_registry\":true}" \
  "${BASE_URL}/v1/sessions")"
SESS2_ID="$(printf '%s' "${SESS2_JSON}" | python3 -c "import json,sys; print(json.load(sys.stdin)['session_id'])")"
echo "    Created session 2: ${SESS2_ID}"

curl -fsSL -N -X POST "${AUTH_HEADER[@]}" \
  -H "Content-Type: application/json" \
  -d '{"message":"Now give me the 10-day weather forecast for London."}' \
  "${BASE_URL}/v1/sessions/${SESS2_ID}/messages"
echo ""
