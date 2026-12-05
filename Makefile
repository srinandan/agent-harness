GOOGLE_CLOUD_LOCATION ?= us-central1
AGENT_REGISTRY_LOCATION ?= global
SERVICE_NAME ?= antigravity-harness
_COMMIT_SHA := $(shell git rev-parse --short HEAD 2>/dev/null || echo local)

export GOOGLE_CLOUD_LOCATION AGENT_REGISTRY_LOCATION SERVICE_NAME _COMMIT_SHA

GO_FILES := $(shell find . -name '*.go' -not -path './.git/*' 2>/dev/null)

.PHONY: help build local lint test coverage check setup-all register-skills deploy smoke-test clean

help:
	@echo "Antigravity Harness Makefile"
	@echo "----------------------------"
	@echo "Local Development:"
	@echo "  make build            - Build Go server binary to ./bin/server"
	@echo "  make local            - Run harness locally (in-memory state + local hands)"
	@echo ""
	@echo "Testing & Linting:"
	@echo "  make lint             - Run gofmt check and go vet ./..."
	@echo "  make test             - Run Go unit tests with race detector"
	@echo "  make coverage         - Run tests with coverage profile and summary"
	@echo "  make check            - Run lint + test (mandatory before git push)"
	@echo ""
	@echo "Cloud Deployment & Ops:"
	@echo "  make setup-all        - Enable APIs, service account, IAM, and GEAP state backend"
	@echo "  make register-skills  - Register sample runtime skills in Agent Registry"
	@echo "  make deploy           - Build brain/sandbox images and deploy Cloud Run service"
	@echo "  make smoke-test       - Run API curl smoke test against the deployed/local server"
	@echo "  make clean            - Remove local build artifacts and coverage files"

build:
	@if [ -z "$(GO_FILES)" ]; then \
		echo "No Go source files yet; skipping build."; \
	else \
		mkdir -p bin && go build -o bin/server ./cmd/server; \
	fi

local:
	@test -d cmd/server || (echo "cmd/server not implemented yet." && exit 1)
	HANDS_MODE=local STATE_STORE_MODE=memory AGENT_REGISTRY_ENABLED=false go run ./cmd/server

lint:
	@if [ -z "$(GO_FILES)" ]; then \
		echo "No Go source files yet; skipping lint."; \
	else \
		unformatted=$$(gofmt -l $(GO_FILES)); \
		if [ -n "$$unformatted" ]; then \
			echo "Unformatted Go files:"; echo "$$unformatted"; exit 1; \
		fi; \
		go vet ./...; \
	fi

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

setup-all:
	@proj="$${GOOGLE_CLOUD_PROJECT:-$$(gcloud config get-value project 2>/dev/null)}"; \
	./scripts/setup_all.sh "$$proj" "$(GOOGLE_CLOUD_LOCATION)"

register-skills:
	@proj="$${GOOGLE_CLOUD_PROJECT:-$$(gcloud config get-value project 2>/dev/null)}"; \
	./scripts/register_skills.sh "$$proj" "$(AGENT_REGISTRY_LOCATION)"

deploy:
	@proj="$${GOOGLE_CLOUD_PROJECT:-$$(gcloud config get-value project 2>/dev/null)}"; \
	./scripts/deploy.sh "$$proj" "$(GOOGLE_CLOUD_LOCATION)" "$(SERVICE_NAME)"

smoke-test:
	./scripts/smoke_test.sh

clean:
	rm -rf bin/ coverage.out coverage.html
