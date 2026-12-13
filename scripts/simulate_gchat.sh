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

# Simulates Google Workspace Add-on Chat interactions against a local or deployed
# gchat-adapter Cloud Run service.
#
# Usage:
#   GCHAT_URL=http://localhost:8081 ./scripts/simulate_gchat.sh
#   GCHAT_URL=https://... GCHAT_SIMULATOR_SA=<sa>@<proj>.iam.gserviceaccount.com ./scripts/simulate_gchat.sh
#   GCHAT_URL=... ./scripts/simulate_gchat.sh --interactive
set -euo pipefail

GCHAT_URL="${GCHAT_URL:-http://localhost:8081}"
GCHAT_SIMULATOR_SA="${GCHAT_SIMULATOR_SA:-${SMOKE_IMPERSONATE_SA:-}}"
SIM_SPACE="${SIM_SPACE:-spaces/SIM_DM_1}"
SIM_USER_NAME="${SIM_USER_NAME:-users/sim-user-1}"
SIM_USER_DISPLAY="${SIM_USER_DISPLAY:-Simulator User}"
SIM_DOMAIN="${SIM_DOMAIN:-example.com}"
SIM_PROMPT="${SIM_PROMPT:-Give me a brief 3-day weather summary for Seattle.}"
INTERACTIVE=false

if [[ "${1:-}" == "--interactive" ]]; then
  INTERACTIVE=true
fi

AUTH_HEADER=()
if [[ "${GCHAT_URL}" == https://* ]]; then
  if [[ -n "${GCHAT_SIMULATOR_SA}" ]]; then
    ID_TOKEN="$(gcloud auth print-identity-token \
      --impersonate-service-account="${GCHAT_SIMULATOR_SA}" \
      --audiences="${GCHAT_URL}" \
      --include-email)"
  else
    ID_TOKEN="$(gcloud auth print-identity-token)"
  fi
  AUTH_HEADER=(-H "Authorization: Bearer ${ID_TOKEN}")
fi

post_event() {
  local payload="$1"
  curl -fsSL -X POST "${AUTH_HEADER[@]}" \
    -H "Content-Type: application/json" \
    -d "${payload}" \
    "${GCHAT_URL}/"
}

send_message_and_resolve() {
  local prompt="$1"
  local payload resp task_id text attempt
  payload="$(PROMPT="${prompt}" SPACE="${SIM_SPACE}" USER_NAME="${SIM_USER_NAME}" USER_DISPLAY="${SIM_USER_DISPLAY}" DOMAIN="${SIM_DOMAIN}" python3 - <<'PY'
import json, os
print(json.dumps({
    "commonEventObject": {"hostApp": "CHAT"},
    "chat": {
        "user": {
            "name": os.environ["USER_NAME"],
            "displayName": os.environ["USER_DISPLAY"],
            "domainId": os.environ["DOMAIN"],
        },
        "messagePayload": {
            "space": {"name": os.environ["SPACE"], "singleUserBotDm": True},
            "message": {"text": os.environ["PROMPT"], "argumentText": os.environ["PROMPT"]},
        },
    },
}))
PY
)"
  resp="$(post_event "${payload}")"

  # If card_refresh returned a Check result button, poll via buttonClickedPayload.
  for attempt in 1 2 3 4 5 6 7 8 9 10 11 12; do
    task_id="$(RESP="${resp}" python3 - <<'PY'
import json, os, sys
doc = json.loads(os.environ["RESP"])
act = doc.get("hostAppDataAction", {}).get("chatDataAction", {})
msg = (act.get("createMessageAction") or act.get("updateMessageAction") or {}).get("message", {})
for card in msg.get("cardsV2", []):
    for sec in card.get("card", {}).get("sections", []):
        for w in sec.get("widgets", []):
            for b in w.get("buttonList", {}).get("buttons", []):
                params = {p["key"]: p["value"] for p in b.get("onClick", {}).get("action", {}).get("parameters", [])}
                if params.get("action") == "refresh" and params.get("task_id"):
                    print(params["task_id"])
                    sys.exit(0)
PY
)"
    if [[ -z "${task_id}" ]]; then
      break
    fi
    echo "    [poll ${attempt}] Turn still running (task_id=${task_id}); waiting 5s before clicking Check result..." >&2
    sleep 5
    local click_payload
    click_payload="$(TASK_ID="${task_id}" SPACE="${SIM_SPACE}" USER_NAME="${SIM_USER_NAME}" DOMAIN="${SIM_DOMAIN}" python3 - <<'PY'
import json, os
print(json.dumps({
    "commonEventObject": {
        "hostApp": "CHAT",
        "parameters": {"action": "refresh", "task_id": os.environ["TASK_ID"]},
    },
    "chat": {
        "user": {"name": os.environ["USER_NAME"], "domainId": os.environ["DOMAIN"]},
        "buttonClickedPayload": {"space": {"name": os.environ["SPACE"], "singleUserBotDm": True}},
    },
}))
PY
)"
    resp="$(post_event "${click_payload}")"
  done

  printf '%s' "${resp}"
}

if [[ "${INTERACTIVE}" == "true" ]]; then
  echo "Interactive Google Chat simulator -> ${GCHAT_URL}"
  echo "Type a message, '/new', '/help', '/status', or 'exit' to quit."
  while true; do
    printf "\nyou> "
    IFS= read -r line || break
    if [[ "${line}" == "exit" || "${line}" == "quit" ]]; then
      break
    fi
    case "${line}" in
      /new|/help|/status)
        cmd_id=1
        [[ "${line}" == "/help" ]] && cmd_id=2
        [[ "${line}" == "/status" ]] && cmd_id=3
        out="$(post_event "{\"commonEventObject\":{\"hostApp\":\"CHAT\"},\"chat\":{\"user\":{\"name\":\"${SIM_USER_NAME}\",\"domainId\":\"${SIM_DOMAIN}\"},\"appCommandPayload\":{\"appCommandMetadata\":{\"appCommandId\":\"${cmd_id}\",\"appCommandType\":\"SLASH_COMMAND\"},\"space\":{\"name\":\"${SIM_SPACE}\",\"singleUserBotDm\":true}}}}")"
        ;;
      *)
        out="$(send_message_and_resolve "${line}")"
        ;;
    esac
    OUT="${out}" python3 - <<'PY'
import json, os
doc = json.loads(os.environ["OUT"])
act = doc.get("hostAppDataAction", {}).get("chatDataAction", {})
msg = (act.get("createMessageAction") or act.get("updateMessageAction") or {}).get("message", {})
if msg.get("text"):
    print("\nbot>", msg["text"])
if msg.get("cardsV2"):
    print("\n[cardsV2]", json.dumps(msg["cardsV2"], indent=2))
PY
  done
  exit 0
fi

echo "==> [1/5] Checking ${GCHAT_URL}/v1/health"
curl -fsSL "${AUTH_HEADER[@]}" "${GCHAT_URL}/v1/health"
echo ""

echo "==> [2/5] Simulating addedToSpacePayload (interactionAdd=true -> {} and false -> welcome)"
INTERACT_RESP="$(post_event "{\"commonEventObject\":{\"hostApp\":\"CHAT\"},\"chat\":{\"user\":{\"name\":\"${SIM_USER_NAME}\",\"displayName\":\"${SIM_USER_DISPLAY}\",\"domainId\":\"${SIM_DOMAIN}\"},\"addedToSpacePayload\":{\"space\":{\"name\":\"${SIM_SPACE}\",\"singleUserBotDm\":true},\"interactionAdd\":true}}}")"
if [[ "$(printf '%s' "${INTERACT_RESP}" | tr -d '[:space:]')" != "{}" ]]; then
  echo "FAIL: expected {} on interactionAdd=true, got: ${INTERACT_RESP}" >&2
  exit 1
fi
WELCOME_RESP="$(post_event "{\"commonEventObject\":{\"hostApp\":\"CHAT\"},\"chat\":{\"user\":{\"name\":\"${SIM_USER_NAME}\",\"displayName\":\"${SIM_USER_DISPLAY}\",\"domainId\":\"${SIM_DOMAIN}\"},\"addedToSpacePayload\":{\"space\":{\"name\":\"${SIM_SPACE}\",\"singleUserBotDm\":true}}}}")"
printf '%s' "${WELCOME_RESP}" | python3 -c "import json,sys; d=json.load(sys.stdin); t=d['hostAppDataAction']['chatDataAction']['createMessageAction']['message']['text']; assert t; print('    Welcome:', t.splitlines()[0])"

echo "==> [3/5] Simulating /help slash command (verifies Brain Agent Card auto-discovery)"
HELP_RESP="$(post_event "{\"commonEventObject\":{\"hostApp\":\"CHAT\"},\"chat\":{\"user\":{\"name\":\"${SIM_USER_NAME}\",\"domainId\":\"${SIM_DOMAIN}\"},\"appCommandPayload\":{\"appCommandMetadata\":{\"appCommandId\":\"2\",\"appCommandType\":\"SLASH_COMMAND\"},\"space\":{\"name\":\"${SIM_SPACE}\",\"singleUserBotDm\":true}}}}")"
printf '%s' "${HELP_RESP}" | python3 -c "import json,sys; d=json.load(sys.stdin); t=d['hostAppDataAction']['chatDataAction']['createMessageAction']['message']['text']; assert '/new' in t; print('    /help:', t.splitlines()[0])"

echo "==> [4/5] Simulating messagePayload -> live Brain A2A v1.0 turn"
MSG_RESP="$(send_message_and_resolve "${SIM_PROMPT}")"
MSG_RESP="${MSG_RESP}" python3 - <<'PY'
import json, os
d = json.loads(os.environ["MSG_RESP"])
act = d["hostAppDataAction"]["chatDataAction"]
msg = (act.get("createMessageAction") or act.get("updateMessageAction"))["message"]
assert msg.get("markupSyntax") == "MARKUP_SYNTAX_MARKDOWN", msg
text = msg.get("text", "")
assert text or msg.get("cardsV2"), msg
print("    Reply preview:", (text or msg.get("fallbackText", ""))[:200].replace("\n", " "))
PY

echo "==> [5/5] Simulating /new + removedFromSpacePayload cleanup"
NEW_RESP="$(post_event "{\"commonEventObject\":{\"hostApp\":\"CHAT\"},\"chat\":{\"user\":{\"name\":\"${SIM_USER_NAME}\",\"domainId\":\"${SIM_DOMAIN}\"},\"appCommandPayload\":{\"appCommandMetadata\":{\"appCommandId\":\"1\",\"appCommandType\":\"SLASH_COMMAND\"},\"space\":{\"name\":\"${SIM_SPACE}\",\"singleUserBotDm\":true}}}}")"
printf '%s' "${NEW_RESP}" | python3 -c "import json,sys; d=json.load(sys.stdin); assert 'fresh' in d['hostAppDataAction']['chatDataAction']['createMessageAction']['message']['text']"
REM_RESP="$(post_event "{\"commonEventObject\":{\"hostApp\":\"CHAT\"},\"chat\":{\"user\":{\"name\":\"${SIM_USER_NAME}\",\"domainId\":\"${SIM_DOMAIN}\"},\"removedFromSpacePayload\":{\"space\":{\"name\":\"${SIM_SPACE}\",\"singleUserBotDm\":true}}}}")"
if [[ "$(printf '%s' "${REM_RESP}" | tr -d '[:space:]')" != "{}" ]]; then
  echo "FAIL: expected {} on removedFromSpacePayload, got: ${REM_RESP}" >&2
  exit 1
fi
echo ""
echo "PASS: Google Chat companion adapter simulation succeeded."
