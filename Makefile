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

ifdef PROJECT_ID
GOOGLE_CLOUD_PROJECT := $(PROJECT_ID)
endif
ifdef REGION
GOOGLE_CLOUD_LOCATION := $(REGION)
endif
GOOGLE_CLOUD_PROJECT ?=
GOOGLE_CLOUD_PROJECT_NUMBER ?=
GOOGLE_CLOUD_LOCATION ?= us-central1
AGENT_REGISTRY_LOCATION ?= global
SERVICE_NAME ?= agent-harness
HARNESS_MODEL ?= gemini-4-hydrogen-medium
HARNESS_AGENT_FILE ?= /app/agents/default.md
HARNESS_AGENT_CARD_FILE ?=
HARNESS_EXTENDED_AGENT_CARD_FILE ?=
HARNESS_OUTPUT_SCHEMA_FILE ?=
HARNESS_OUTPUT_SCHEMA_MODE ?=
HARNESS_OUTPUT_ARTIFACT_NAME ?= structured_output
HARNESS_OUTPUT_TOOL_NAME ?= emit_structured_output
HARNESS_OUTPUT_MAX_RETRIES ?= 1
HARNESS_OUTPUT_MAX_BYTES ?= 32768
HARNESS_MAX_ACTIVE_SESSIONS ?= 2
TURN_TIMEOUT ?= 240s
MAX_TOOL_CALLS_PER_TURN ?= 25
MAX_TOKENS_PER_TURN ?= 0
MAX_WORKSPACE_BYTES_PER_SESSION ?= 52428800
MAX_SESSIONS_PER_OWNER ?= 100
SESSION_TTL ?= 1440h
MEMORY_BANK_TTL ?= 1440h
GEAP_SYNC_MEMORY_BANK_TTL ?= false
WORKSPACE_PERSISTENCE_ENABLED ?= true
WORKSPACE_FIRESTORE_DATABASE ?= (default)
WORKSPACE_FIRESTORE_COLLECTION ?= workspaces
WORKSPACE_FIRESTORE_TTL ?= 1440h
WORKSPACE_PERSIST_MAX_FILE_BYTES ?= 262144
WORKSPACE_PERSIST_MAX_FILES ?= 50
MODEL_ARMOR_ENABLED ?= true
MODEL_ARMOR_TEMPLATE_ID ?= agent-harness
MODEL_ARMOR_FAIL_CLOSED ?= true
ASYNC_MEMORY_GENERATION ?= true
EVAL_ENABLED ?= false
EVAL_SAMPLE_RATE ?= 0.0
EVAL_SAMPLE_ON_ANOMALY ?= true
EVAL_JUDGE_MODEL ?= gemini-4-hydrogen
EVAL_JUDGE_LOCATION ?= global
EVAL_JUDGE_THINKING_LEVEL ?= LOW
SETUP_SUPPLY_CHAIN ?= true
EXPORT_SBOM ?= true
AGENT_REGISTRY_ENABLED ?= true
AGENT_REGISTRY_FETCH_SERVICE_SPECS ?= true
MCP_SCHEMA_EMPTY_SPEC_POLICY ?= fallback_screened
MCP_SCHEMA_AUDIT_DRIFT ?= false
MCP_EAGER_SERVERS ?=
SANDBOX_ALLOW_EGRESS ?= false
PUBLIC_BASE_URL ?=
ALLOWED_ORIGINS ?=
CALLER_VERIFY_JWT_AUDIENCE ?=
IAP_ENABLED ?= false
IAP_VERIFY_JWT_AUDIENCE ?=
OBO_PROVIDER ?= none
OBO_ALLOW_UNVERIFIED_CALLER ?= false
OBO_AUTH_MANAGER_DEFAULT_PROVIDER ?=
OBO_AUTH_MANAGER_CONTINUE_URI ?=
OBO_STS_TOKEN_ENDPOINT ?=
OBO_STS_AUDIENCE ?=
OBO_STS_CLIENT_ID ?=
OBO_STS_SUBJECT_TOKEN_TYPE ?=
OBO_TRUSTED_ASSERTION_SUBJECTS ?=
OBO_USER_ASSERTION_JWT_AUDIENCE ?=
OBO_USER_ASSERTION_MODE ?= oidc
OBO_TRUSTED_ASSERTION_CALLERS ?=
OBO_ALLOWED_CONTINUE_URIS ?=
OBO_DIRECT_CALLER_CALLBACK_ONLY ?= false
STATIC_MCP_CONFIG ?=
MCP_API_KEY_HEADERS_CONFIG ?= /app/deploy/mcp-api-key-headers.json
GCHAT_ENABLED ?= false
GCHAT_SERVICE_NAME ?= $(SERVICE_NAME)-gchat
GCHAT_CHAT_PROJECT_ID ?=
GCHAT_OIDC_VERIFY ?= cloud_run_iam
GCHAT_ASYNC_MODE ?= card_refresh
GCHAT_SYNC_BUDGET ?= 15s
GCHAT_MULTIUSER_SPACES ?= false
GCHAT_USER_ASSERTION_MODE ?=
GCHAT_USER_ASSERTION_HEADER ?=
GCHAT_USER_ASSERTION_AUDIENCE ?=
GCHAT_USER_ASSERTION_TTL ?=
GCHAT_AUTH_CONTINUE_URI ?=
GCHAT_ALLOW_SA_JWT_WITH_CLOUD_RUN_IAM ?= false
GCHAT_ALLOW_SIMULATOR_WITH_SA_JWT ?= false
GCHAT_GRANT_SELF_TOKEN_CREATOR ?= true
GCHAT_APP_NAME ?= Agent Harness
GCHAT_APP_DESCRIPTION ?= Conversational AI assistant
GCHAT_TEST_USERS ?=
GCHAT_SIMULATOR_SA ?=
_COMMIT_SHA := $(shell git rev-parse --short HEAD 2>/dev/null || echo local)

export GOOGLE_CLOUD_PROJECT GOOGLE_CLOUD_PROJECT_NUMBER GOOGLE_CLOUD_LOCATION AGENT_REGISTRY_ENABLED AGENT_REGISTRY_FETCH_SERVICE_SPECS AGENT_REGISTRY_LOCATION MCP_SCHEMA_EMPTY_SPEC_POLICY MCP_SCHEMA_AUDIT_DRIFT MCP_EAGER_SERVERS SERVICE_NAME HARNESS_MODEL HARNESS_AGENT_FILE HARNESS_AGENT_CARD_FILE HARNESS_EXTENDED_AGENT_CARD_FILE HARNESS_OUTPUT_SCHEMA_FILE HARNESS_OUTPUT_SCHEMA_MODE HARNESS_OUTPUT_ARTIFACT_NAME HARNESS_OUTPUT_TOOL_NAME HARNESS_OUTPUT_MAX_RETRIES HARNESS_OUTPUT_MAX_BYTES HARNESS_MAX_ACTIVE_SESSIONS TURN_TIMEOUT MAX_TOOL_CALLS_PER_TURN MAX_TOKENS_PER_TURN MAX_WORKSPACE_BYTES_PER_SESSION MAX_SESSIONS_PER_OWNER SESSION_TTL MEMORY_BANK_TTL GEAP_SYNC_MEMORY_BANK_TTL WORKSPACE_PERSISTENCE_ENABLED WORKSPACE_FIRESTORE_DATABASE WORKSPACE_FIRESTORE_COLLECTION WORKSPACE_FIRESTORE_TTL WORKSPACE_PERSIST_MAX_FILE_BYTES WORKSPACE_PERSIST_MAX_FILES MODEL_ARMOR_ENABLED MODEL_ARMOR_TEMPLATE_ID MODEL_ARMOR_FAIL_CLOSED ASYNC_MEMORY_GENERATION EVAL_ENABLED EVAL_SAMPLE_RATE EVAL_SAMPLE_ON_ANOMALY EVAL_JUDGE_MODEL EVAL_JUDGE_LOCATION EVAL_JUDGE_THINKING_LEVEL SETUP_SUPPLY_CHAIN EXPORT_SBOM SANDBOX_ALLOW_EGRESS PUBLIC_BASE_URL ALLOWED_ORIGINS CALLER_VERIFY_JWT_AUDIENCE IAP_ENABLED IAP_VERIFY_JWT_AUDIENCE OBO_PROVIDER OBO_ALLOW_UNVERIFIED_CALLER OBO_AUTH_MANAGER_DEFAULT_PROVIDER OBO_AUTH_MANAGER_CONTINUE_URI OBO_STS_TOKEN_ENDPOINT OBO_STS_AUDIENCE OBO_STS_CLIENT_ID OBO_STS_SUBJECT_TOKEN_TYPE OBO_TRUSTED_ASSERTION_SUBJECTS OBO_USER_ASSERTION_JWT_AUDIENCE OBO_USER_ASSERTION_MODE OBO_TRUSTED_ASSERTION_CALLERS OBO_ALLOWED_CONTINUE_URIS OBO_DIRECT_CALLER_CALLBACK_ONLY STATIC_MCP_CONFIG MCP_API_KEY_HEADERS_CONFIG GCHAT_ENABLED GCHAT_SERVICE_NAME GCHAT_CHAT_PROJECT_ID GCHAT_OIDC_VERIFY GCHAT_ASYNC_MODE GCHAT_SYNC_BUDGET GCHAT_MULTIUSER_SPACES GCHAT_USER_ASSERTION_MODE GCHAT_USER_ASSERTION_HEADER GCHAT_USER_ASSERTION_AUDIENCE GCHAT_USER_ASSERTION_TTL GCHAT_AUTH_CONTINUE_URI GCHAT_ALLOW_SA_JWT_WITH_CLOUD_RUN_IAM GCHAT_ALLOW_SIMULATOR_WITH_SA_JWT GCHAT_GRANT_SELF_TOKEN_CREATOR GCHAT_APP_NAME GCHAT_APP_DESCRIPTION GCHAT_TEST_USERS GCHAT_SIMULATOR_SA _COMMIT_SHA

GO_FILES := $(shell find . -name '*.go' -not -path './.git/*' 2>/dev/null)

.PHONY: help setup-infra setup-all setup-iap setup-maps-mcp build deploy clean register-skills smoke-test \
        gchat-build gchat-deploy gchat-configure gchat-smoke-test \
        local-build local-run local-run-stub local-run-gchat local-clean lint license-check test coverage check

help:
	@echo "Agent Harness Makefile"
	@echo "----------------------------"
	@echo "Cloud Operations (GCP / Cloud Run):"
	@echo "  make setup-infra      - Provision APIs, Artifact Registry, GEAP Agent Runtime, Model Armor guardrails, and IAM"
	@echo "  make setup-all        - Alias for setup-infra"
	@echo "  make setup-iap        - Provision native Cloud Run IAP access and smoke-test Service Account"
	@echo "  make setup-maps-mcp   - Provision restricted Google Maps API key + Agent Identity Auth Manager provider"
	@echo "  make build            - Build & push Brain and Hands container images to Artifact Registry"
	@echo "  make deploy           - Deploy Cloud Run service (functional-type=agent, agent-identity, 0..1)"
	@echo "  make register-skills  - Register sample runtime skills in Agent Registry"
	@echo "  make smoke-test       - Run end-to-end API curl smoke test"
	@echo "  make gchat-build      - Build & push optional Google Chat companion adapter image"
	@echo "  make gchat-deploy     - Deploy optional private Google Chat companion adapter service"
	@echo "  make gchat-configure  - Configure Google Workspace Add-on Chat app via gcloud"
	@echo "  make gchat-smoke-test - Simulate Workspace Add-on Chat interactions against adapter"
	@echo "  make clean            - Delete deployed Cloud Run service in GCP"
	@echo ""
	@echo "Local Development:"
	@echo "  make local-build      - Build Go binaries locally to ./bin/server and ./bin/gchat-adapter"
	@echo "  make local-run        - Run harness locally (in-memory state + local hands + agy)"
	@echo "  make local-run-stub   - Run harness offline with StubHarness (zero GCP / zero agy)"
	@echo "  make local-run-gchat  - Run Google Chat adapter locally on :8081 targeting localhost:8080"
	@echo "  make local-clean      - Remove local build artifacts and coverage files"
	@echo ""
	@echo "Testing & Linting:"
	@echo "  make lint             - Run gofmt check, go vet ./..., and golangci-lint (if installed)"
	@echo "  make license-check    - Verify Apache-2.0 license headers with addlicense"
	@echo "  make test             - Run Go unit tests with race detector"
	@echo "  make coverage         - Run tests with coverage profile and summary"
	@echo "  make check            - Run lint + test (mandatory before git push)"

# --- Cloud Operations ---

setup-infra:
	@proj="$${GOOGLE_CLOUD_PROJECT:-$$(gcloud config get-value project 2>/dev/null)}"; \
	./scripts/setup_infra.sh "$$proj" "$(GOOGLE_CLOUD_LOCATION)" "$(SERVICE_NAME)"

setup-all: setup-infra

setup-iap:
	@proj="$${GOOGLE_CLOUD_PROJECT:-$$(gcloud config get-value project 2>/dev/null)}"; \
	./scripts/setup_iap.sh "$$proj" "$(GOOGLE_CLOUD_LOCATION)" "$(SERVICE_NAME)"

setup-maps-mcp:
	@proj="$${GOOGLE_CLOUD_PROJECT:-$$(gcloud config get-value project 2>/dev/null)}"; \
	./scripts/setup_maps_mcp.sh "$$proj" "$(GOOGLE_CLOUD_LOCATION)" "$(SERVICE_NAME)"

build:
	@proj="$${GOOGLE_CLOUD_PROJECT:-$$(gcloud config get-value project 2>/dev/null)}"; \
	./scripts/build.sh "$$proj" "$(GOOGLE_CLOUD_LOCATION)" "$(SERVICE_NAME)"; \
	if [ "$(GCHAT_ENABLED)" = "true" ]; then \
		./scripts/build_gchat.sh "$$proj" "$(GOOGLE_CLOUD_LOCATION)" "$(SERVICE_NAME)"; \
	fi

deploy:
	@proj="$${GOOGLE_CLOUD_PROJECT:-$$(gcloud config get-value project 2>/dev/null)}"; \
	./scripts/deploy.sh "$$proj" "$(GOOGLE_CLOUD_LOCATION)" "$(SERVICE_NAME)"; \
	if [ "$(GCHAT_ENABLED)" = "true" ]; then \
		./scripts/deploy_gchat.sh "$$proj" "$(GOOGLE_CLOUD_LOCATION)" "$(SERVICE_NAME)"; \
	fi

gchat-build:
	@proj="$${GOOGLE_CLOUD_PROJECT:-$$(gcloud config get-value project 2>/dev/null)}"; \
	./scripts/build_gchat.sh "$$proj" "$(GOOGLE_CLOUD_LOCATION)" "$(SERVICE_NAME)"

gchat-deploy:
	@proj="$${GOOGLE_CLOUD_PROJECT:-$$(gcloud config get-value project 2>/dev/null)}"; \
	./scripts/deploy_gchat.sh "$$proj" "$(GOOGLE_CLOUD_LOCATION)" "$(SERVICE_NAME)"

gchat-configure:
	@proj="$${GOOGLE_CLOUD_PROJECT:-$$(gcloud config get-value project 2>/dev/null)}"; \
	./scripts/configure_gchat_app.sh "$$proj" "$(GOOGLE_CLOUD_LOCATION)" "$(SERVICE_NAME)"

gchat-smoke-test:
	./scripts/simulate_gchat.sh

register-skills:
	@proj="$${GOOGLE_CLOUD_PROJECT:-$$(gcloud config get-value project 2>/dev/null)}"; \
	./scripts/register_skills.sh "$$proj" "$(AGENT_REGISTRY_LOCATION)"

smoke-test:
	./scripts/smoke_test.sh

clean:
	@proj="$${GOOGLE_CLOUD_PROJECT:-$$(gcloud config get-value project 2>/dev/null)}"; \
	./scripts/clean.sh "$$proj" "$(GOOGLE_CLOUD_LOCATION)" "$(SERVICE_NAME)"

# --- Local Development ---

local-build:
	@if [ -z "$(GO_FILES)" ]; then \
		echo "No Go source files yet; skipping local-build."; \
	else \
		mkdir -p bin && go build -o bin/server ./cmd/server && go build -o bin/gchat-adapter ./cmd/gchat-adapter; \
	fi

local-run:
	@test -d cmd/server || (echo "cmd/server not implemented yet." && exit 1)
	HANDS_MODE=local STATE_STORE_MODE=memory AGENT_REGISTRY_ENABLED=false HARNESS_AGENT_FILE=./agents/default.md go run ./cmd/server

local-run-stub:
	@test -d cmd/server || (echo "cmd/server not implemented yet." && exit 1)
	HARNESS_BIN=stub HANDS_MODE=local STATE_STORE_MODE=memory AGENT_REGISTRY_ENABLED=false HARNESS_AGENT_FILE=none go run ./cmd/server

local-run-gchat:
	PORT=8081 A2A_TARGET_URL=http://localhost:8080 GCHAT_OIDC_VERIFY=none GCHAT_ASYNC_MODE=card_refresh go run ./cmd/gchat-adapter

local-clean:
	rm -rf bin/ coverage.out coverage.html

# --- Testing & Linting ---

lint:
	@if [ -z "$(GO_FILES)" ]; then \
		echo "No Go source files yet; skipping lint."; \
	else \
		unformatted=$$(gofmt -l $(GO_FILES)); \
		if [ -n "$$unformatted" ]; then \
			echo "Unformatted Go files:"; echo "$$unformatted"; exit 1; \
		fi; \
		go vet ./...; \
		if [ "$${SKIP_GOLANGCI_LINT:-0}" != "1" ]; then \
			if command -v golangci-lint >/dev/null 2>&1; then \
				golangci-lint run ./...; \
			else \
				echo "golangci-lint not found in PATH; skipping (CI runs golangci-lint v2.16.0)."; \
			fi; \
		fi; \
	fi

license-check:
	go run github.com/google/addlicense@v1.2.0 -check -ignore '.git/**' -ignore 'bin/**' .

test:
	@if [ -z "$(GO_FILES)" ]; then \
		echo "No Go source files yet; skipping tests."; \
	else \
		go test -race ./...; \
	fi

coverage:
	@if [ -z "$(GO_FILES)" ]; then \
		echo "No Go source files yet; skipping coverage."; \
	else \
		go test -race ./... -coverprofile=coverage.out && go tool cover -func=coverage.out; \
	fi

check: lint test
