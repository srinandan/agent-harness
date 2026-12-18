// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package config

import (
	"log/slog"
	"strings"
	"testing"
	"time"
)

type loadEnvCase struct {
	name    string
	env     map[string]string
	wantErr string
	check   func(t *testing.T, cfg Config)
}

func runLoadFromEnvCases(t *testing.T, tests []loadEnvCase) {
	t.Helper()
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := LoadFromEnv(func(k string) string { return tc.env[k] })
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("err = %v, want substring %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if tc.check != nil {
				tc.check(t, cfg)
			}
		})
	}
}

func TestLoadFromEnvDefaultsAndCore(t *testing.T) {
	runLoadFromEnvCases(t, []loadEnvCase{
		{
			name: "defaults",
			env:  map[string]string{},
			check: func(t *testing.T, cfg Config) {
				if cfg.Port != 8080 {
					t.Fatalf("Port = %d, want 8080", cfg.Port)
				}
				if cfg.LogLevel != slog.LevelInfo {
					t.Fatalf("LogLevel = %v, want info", cfg.LogLevel)
				}
				if cfg.HandsMode != "local" || cfg.StateStoreMode != "memory" {
					t.Fatalf("unexpected modes: hands=%q state=%q", cfg.HandsMode, cfg.StateStoreMode)
				}
				if cfg.HarnessBin != "agy" || len(cfg.HarnessArgs) != 3 || cfg.HarnessArgs[0] != "acp" {
					t.Fatalf("unexpected harness config: bin=%q args=%v", cfg.HarnessBin, cfg.HarnessArgs)
				}
				if cfg.HarnessAuthMethod != "" {
					t.Fatalf("HarnessAuthMethod = %q, want empty", cfg.HarnessAuthMethod)
				}
				if cfg.ModelArmorEnabled || !cfg.ModelArmorFailClosed || !cfg.ModelArmorScreenToolOutput || cfg.ModelArmorTemplate != "" {
					t.Fatalf("unexpected model armor defaults: enabled=%v failClosed=%v screenTool=%v tmpl=%q", cfg.ModelArmorEnabled, cfg.ModelArmorFailClosed, cfg.ModelArmorScreenToolOutput, cfg.ModelArmorTemplate)
				}
				if cfg.HarnessMaxActiveSessions != 2 {
					t.Fatalf("HarnessMaxActiveSessions = %d, want 2", cfg.HarnessMaxActiveSessions)
				}
				if cfg.TurnTimeout != 240*time.Second || cfg.MaxToolCallsPerTurn != 25 || cfg.MaxTokensPerTurn != 0 {
					t.Fatalf("unexpected budget defaults: timeout=%s maxTools=%d maxTokens=%d", cfg.TurnTimeout, cfg.MaxToolCallsPerTurn, cfg.MaxTokensPerTurn)
				}
				if cfg.SessionTTL != 1440*time.Hour || cfg.MemoryBankTTL != 1440*time.Hour || cfg.GEAPSyncMemoryBankTTL {
					t.Fatalf("unexpected TTL defaults: session=%s memory=%s sync=%v", cfg.SessionTTL, cfg.MemoryBankTTL, cfg.GEAPSyncMemoryBankTTL)
				}
				if !cfg.WorkspacePersistenceEnabled || cfg.WorkspacePersistenceActive() {
					t.Fatalf("unexpected workspace persistence defaults: enabled=%v active=%v", cfg.WorkspacePersistenceEnabled, cfg.WorkspacePersistenceActive())
				}
				if cfg.WorkspaceFirestoreDatabase != "(default)" || cfg.WorkspaceFirestoreCollection != "workspaces" || cfg.WorkspaceFirestoreTTL != 1440*time.Hour || cfg.WorkspacePersistMaxFileBytes != 262144 || cfg.WorkspacePersistMaxFiles != 50 {
					t.Fatalf("unexpected workspace persistence settings: %+v", cfg)
				}
				if cfg.OBOUserAssertionMode != "oidc" {
					t.Fatalf("OBOUserAssertionMode = %q, want oidc", cfg.OBOUserAssertionMode)
				}
			},
		},
		{
			name: "agent-platform auth auto-detected",
			env: map[string]string{
				"AGY_ADC_AUTH":          "true",
				"GOOGLE_CLOUD_PROJECT":  "demo-proj",
				"GOOGLE_CLOUD_LOCATION": "us-central1",
			},
			check: func(t *testing.T, cfg Config) {
				if cfg.HarnessAuthMethod != "agent-platform" {
					t.Fatalf("HarnessAuthMethod = %q, want agent-platform", cfg.HarnessAuthMethod)
				}
			},
		},
		{
			name: "gemini api key auth auto-detected",
			env:  map[string]string{"GEMINI_API_KEY": "test-key"},
			check: func(t *testing.T, cfg Config) {
				if cfg.HarnessAuthMethod != "gemini-api-key" {
					t.Fatalf("HarnessAuthMethod = %q, want gemini-api-key", cfg.HarnessAuthMethod)
				}
			},
		},
		{
			name: "custom cloudrun settings",
			env: map[string]string{
				"PORT":                   "9090",
				"LOG_LEVEL":              "debug",
				"HANDS_MODE":             "cloudrun",
				"SANDBOX_TEMPLATE":       "hands-custom",
				"SANDBOX_BIN":            "/bin/sandbox",
				"SANDBOX_WORKSPACE_ROOT": "/workspaces",
				"STATE_STORE_MODE":       "geap",
				"GOOGLE_CLOUD_PROJECT":   "demo-proj",
				"GEAP_AGENT_ENGINE_ID":   "123456",
				"HARNESS_BIN":            "pi-acp",
				"HARNESS_ARGS":           "--stdio --sandbox",
			},
			check: func(t *testing.T, cfg Config) {
				if cfg.Port != 9090 || cfg.LogLevel != slog.LevelDebug {
					t.Fatalf("unexpected port/level: %d / %v", cfg.Port, cfg.LogLevel)
				}
				if cfg.HandsMode != "cloudrun" || cfg.SandboxTemplate != "hands-custom" {
					t.Fatalf("unexpected hands config: %+v", cfg)
				}
				if cfg.StateStoreMode != "geap" || len(cfg.HarnessArgs) != 2 {
					t.Fatalf("unexpected state/harness config: %+v", cfg)
				}
			},
		},
		{
			name:    "invalid port",
			env:     map[string]string{"PORT": "not-a-number"},
			wantErr: "invalid PORT",
		},
		{
			name:    "port out of range",
			env:     map[string]string{"PORT": "70000"},
			wantErr: "invalid PORT",
		},
		{
			name:    "invalid log level",
			env:     map[string]string{"LOG_LEVEL": "verbose"},
			wantErr: "invalid LOG_LEVEL",
		},
		{
			name:    "invalid turn timeout",
			env:     map[string]string{"TURN_TIMEOUT": "0s"},
			wantErr: "invalid TURN_TIMEOUT",
		},
		{
			name:    "invalid max tool calls",
			env:     map[string]string{"MAX_TOOL_CALLS_PER_TURN": "-1"},
			wantErr: "invalid MAX_TOOL_CALLS_PER_TURN",
		},
		{
			name:    "invalid max tokens",
			env:     map[string]string{"MAX_TOKENS_PER_TURN": "-10"},
			wantErr: "invalid MAX_TOKENS_PER_TURN",
		},
		{
			name: "custom turn budgets",
			env: map[string]string{
				"TURN_TIMEOUT":            "90s",
				"MAX_TOOL_CALLS_PER_TURN": "10",
				"MAX_TOKENS_PER_TURN":     "50000",
			},
			check: func(t *testing.T, cfg Config) {
				if cfg.TurnTimeout != 90*time.Second || cfg.MaxToolCallsPerTurn != 10 || cfg.MaxTokensPerTurn != 50000 {
					t.Fatalf("unexpected custom budgets: %s %d %d", cfg.TurnTimeout, cfg.MaxToolCallsPerTurn, cfg.MaxTokensPerTurn)
				}
			},
		},
		{
			name:    "invalid hands mode",
			env:     map[string]string{"HANDS_MODE": "docker"},
			wantErr: "invalid HANDS_MODE",
		},
		{
			name:    "geap state store requires project and engine id",
			env:     map[string]string{"STATE_STORE_MODE": "geap"},
			wantErr: "GEAP_AGENT_ENGINE_ID",
		},
		{
			name:    "agent registry requires project",
			env:     map[string]string{"AGENT_REGISTRY_ENABLED": "true"},
			wantErr: "GOOGLE_CLOUD_PROJECT is required",
		},
		{
			name:    "invalid state store mode",
			env:     map[string]string{"STATE_STORE_MODE": "sqlite"},
			wantErr: "invalid STATE_STORE_MODE",
		},
		{
			name: "warn log level",
			env:  map[string]string{"LOG_LEVEL": "warn"},
			check: func(t *testing.T, cfg Config) {
				if cfg.LogLevel != slog.LevelWarn {
					t.Fatalf("LogLevel = %v, want warn", cfg.LogLevel)
				}
			},
		},
		{
			name: "error log level",
			env:  map[string]string{"LOG_LEVEL": "error"},
			check: func(t *testing.T, cfg Config) {
				if cfg.LogLevel != slog.LevelError {
					t.Fatalf("LogLevel = %v, want error", cfg.LogLevel)
				}
			},
		},
	})
}

func TestLoadFromEnvModelArmorAndHarness(t *testing.T) {
	runLoadFromEnvCases(t, []loadEnvCase{
		{
			name: "model armor template synthesized from project and regional location",
			env: map[string]string{
				"GOOGLE_CLOUD_PROJECT":    "demo-proj",
				"GOOGLE_CLOUD_LOCATION":   "global",
				"GEAP_LOCATION":           "europe-west4",
				"MODEL_ARMOR_TEMPLATE_ID": "agent-harness",
			},
			check: func(t *testing.T, cfg Config) {
				want := "projects/demo-proj/locations/europe-west4/templates/agent-harness"
				if cfg.ModelArmorTemplate != want {
					t.Fatalf("got tmpl=%q, want %q", cfg.ModelArmorTemplate, want)
				}
			},
		},
		{
			name: "model armor explicit template, fail open, and disabled toggle",
			env: map[string]string{
				"MODEL_ARMOR_ENABLED":           "false",
				"MODEL_ARMOR_FAIL_CLOSED":       "false",
				"MODEL_ARMOR_TEMPLATE":          "projects/p/locations/us-central1/templates/t1",
				"MODEL_ARMOR_RESPONSE_TEMPLATE": "projects/p/locations/us-central1/templates/t2",
			},
			check: func(t *testing.T, cfg Config) {
				if cfg.ModelArmorEnabled || cfg.ModelArmorFailClosed {
					t.Fatalf("expected disabled and fail-open, got enabled=%v failClosed=%v", cfg.ModelArmorEnabled, cfg.ModelArmorFailClosed)
				}
				if cfg.ModelArmorTemplate != "projects/p/locations/us-central1/templates/t1" || cfg.ModelArmorResponseTemplate != "projects/p/locations/us-central1/templates/t2" {
					t.Fatalf("unexpected templates: %q / %q", cfg.ModelArmorTemplate, cfg.ModelArmorResponseTemplate)
				}
			},
		},
		{
			name:    "model armor explicit enabled without template fails closed",
			env:     map[string]string{"MODEL_ARMOR_ENABLED": "true"},
			wantErr: "MODEL_ARMOR_TEMPLATE or MODEL_ARMOR_TEMPLATE_ID is required",
		},
		{
			name:    "model armor template id requires project when enabled",
			env:     map[string]string{"MODEL_ARMOR_TEMPLATE_ID": "agent-harness"},
			wantErr: "GOOGLE_CLOUD_PROJECT is required when MODEL_ARMOR_TEMPLATE_ID is set",
		},
		{
			name:    "invalid model armor enabled bool",
			env:     map[string]string{"MODEL_ARMOR_ENABLED": "maybe"},
			wantErr: "invalid MODEL_ARMOR_ENABLED",
		},
		{
			name:    "invalid model armor fail closed bool",
			env:     map[string]string{"MODEL_ARMOR_FAIL_CLOSED": "nope"},
			wantErr: "invalid MODEL_ARMOR_FAIL_CLOSED",
		},
		{
			name: "agent file explicit and max active sessions",
			env: map[string]string{
				"HARNESS_AGENT_FILE":          "/app/agents/custom.md",
				"HARNESS_MAX_ACTIVE_SESSIONS": "4",
			},
			check: func(t *testing.T, cfg Config) {
				if cfg.HarnessAgentFile != "/app/agents/custom.md" || cfg.HarnessMaxActiveSessions != 4 {
					t.Fatalf("got file=%q max=%d", cfg.HarnessAgentFile, cfg.HarnessMaxActiveSessions)
				}
			},
		},
		{
			name: "agent file none disables profile",
			env:  map[string]string{"HARNESS_AGENT_FILE": "none"},
			check: func(t *testing.T, cfg Config) {
				if cfg.HarnessAgentFile != "" {
					t.Fatalf("HarnessAgentFile = %q, want empty", cfg.HarnessAgentFile)
				}
			},
		},
		{
			name:    "invalid max active sessions",
			env:     map[string]string{"HARNESS_MAX_ACTIVE_SESSIONS": "0"},
			wantErr: "invalid HARNESS_MAX_ACTIVE_SESSIONS",
		},
		{
			name: "session max age custom",
			env: map[string]string{
				"HARNESS_SESSION_MAX_AGE": "30m",
			},
			check: func(t *testing.T, cfg Config) {
				if cfg.HarnessSessionMaxAge != 30*time.Minute {
					t.Fatalf("HarnessSessionMaxAge = %v, want 30m", cfg.HarnessSessionMaxAge)
				}
			},
		},
		{
			name: "session max age zero disables refresh",
			env: map[string]string{
				"HARNESS_SESSION_MAX_AGE": "0",
			},
			check: func(t *testing.T, cfg Config) {
				if cfg.HarnessSessionMaxAge >= 0 {
					t.Fatalf("HarnessSessionMaxAge = %v, want negative (disabled)", cfg.HarnessSessionMaxAge)
				}
			},
		},
		{
			name:    "invalid session max age",
			env:     map[string]string{"HARNESS_SESSION_MAX_AGE": "-5m"},
			wantErr: "invalid HARNESS_SESSION_MAX_AGE",
		},
	})
}

func TestLoadFromEnvAuthAndOBO(t *testing.T) {
	runLoadFromEnvCases(t, []loadEnvCase{
		{
			name: "a2a jwt audience and custom jwks url",
			env: map[string]string{
				"A2A_VERIFY_JWT_AUDIENCE": "https://agent-harness.run.app",
				"A2A_JWKS_URL":            "https://jwks.example/certs",
			},
			check: func(t *testing.T, cfg Config) {
				if cfg.CallerVerifyJWTAudience != "https://agent-harness.run.app" || cfg.A2AJWKSURL != "https://jwks.example/certs" {
					t.Fatalf("got callerAud=%q jwks=%q", cfg.CallerVerifyJWTAudience, cfg.A2AJWKSURL)
				}
			},
		},
		{
			name: "obo auth_manager and caller jwt audience",
			env: map[string]string{
				"GOOGLE_CLOUD_PROJECT":              "demo-project",
				"CALLER_VERIFY_JWT_AUDIENCE":        "https://caller.run.app",
				"OBO_PROVIDER":                      "auth_manager",
				"OBO_AUTH_MANAGER_LOCATION":         "us-central1",
				"OBO_AUTH_MANAGER_DEFAULT_PROVIDER": "bq-oauth",
				"OBO_AUTH_MANAGER_CONTINUE_URI":     "https://app.example/callback",
				"OBO_USER_ASSERTION_HEADER":         "X-Delegated-JWT",
			},
			check: func(t *testing.T, cfg Config) {
				if cfg.CallerVerifyJWTAudience != "https://caller.run.app" ||
					cfg.OBOProvider != "auth_manager" ||
					cfg.OBOAuthManagerLocation != "us-central1" ||
					cfg.OBOAuthManagerDefaultProvider != "bq-oauth" ||
					cfg.OBOAuthManagerContinueURI != "https://app.example/callback" ||
					cfg.OBOUserAssertionHeader != "X-Delegated-JWT" {
					t.Fatalf("unexpected OBO config: %+v", cfg)
				}
			},
		},
		{
			name: "obo sts valid with verified caller audience",
			env: map[string]string{
				"CALLER_VERIFY_JWT_AUDIENCE":      "https://caller.run.app",
				"OBO_PROVIDER":                    "sts",
				"OBO_STS_TOKEN_ENDPOINT":          "https://sts.googleapis.com/v1/token",
				"OBO_STS_AUDIENCE":                "https://mcp.example.com",
				"MCP_API_KEY_HEADERS_CONFIG":      "/app/deploy/mcp-api-key-headers.json",
				"OBO_TRUSTED_ASSERTION_SUBJECTS":  "bff@demo.iam.gserviceaccount.com, sub-gw",
				"OBO_USER_ASSERTION_JWT_AUDIENCE": "https://bff.example.com",
			},
			check: func(t *testing.T, cfg Config) {
				if cfg.OBOProvider != "sts" || cfg.OBOSTSTokenEndpoint != "https://sts.googleapis.com/v1/token" || cfg.MCPAPIKeyHeadersConfig != "/app/deploy/mcp-api-key-headers.json" {
					t.Fatalf("unexpected STS config: %+v", cfg)
				}
				if len(cfg.OBOTrustedAssertionSubjects) != 2 || cfg.OBOTrustedAssertionSubjects[0] != "bff@demo.iam.gserviceaccount.com" || cfg.OBOTrustedAssertionSubjects[1] != "sub-gw" {
					t.Fatalf("OBOTrustedAssertionSubjects = %v", cfg.OBOTrustedAssertionSubjects)
				}
			},
		},
		{
			name: "obo auth_manager defaults location to regional GEAP_LOCATION instead of global",
			env: map[string]string{
				"GOOGLE_CLOUD_PROJECT":        "demo-project",
				"OBO_PROVIDER":                "auth_manager",
				"OBO_ALLOW_UNVERIFIED_CALLER": "true",
				"GOOGLE_CLOUD_LOCATION":       "global",
				"GEAP_LOCATION":               "europe-west4",
			},
			check: func(t *testing.T, cfg Config) {
				if cfg.OBOAuthManagerLocation != "europe-west4" || !cfg.OBOAllowUnverifiedCaller {
					t.Fatalf("got location=%q allowUnverified=%v", cfg.OBOAuthManagerLocation, cfg.OBOAllowUnverifiedCaller)
				}
			},
		},
		{
			name: "obo auth_manager valid with IAP_VERIFY_JWT_AUDIENCE",
			env: map[string]string{
				"GOOGLE_CLOUD_PROJECT":    "demo-project",
				"OBO_PROVIDER":            "auth_manager",
				"IAP_VERIFY_JWT_AUDIENCE": "/projects/123456789012/locations/us-central1/services/agent-harness",
				"IAP_JWKS_URL":            "https://iap-jwks.example/keys",
			},
			check: func(t *testing.T, cfg Config) {
				if cfg.IAPVerifyJWTAudience != "/projects/123456789012/locations/us-central1/services/agent-harness" ||
					cfg.IAPJWKSURL != "https://iap-jwks.example/keys" {
					t.Fatalf("unexpected IAP config: %+v", cfg)
				}
			},
		},
		{
			name:    "obo auth_manager requires GOOGLE_CLOUD_PROJECT",
			env:     map[string]string{"OBO_PROVIDER": "auth_manager", "CALLER_VERIFY_JWT_AUDIENCE": "https://caller.run.app"},
			wantErr: "GOOGLE_CLOUD_PROJECT is required when OBO_PROVIDER=auth_manager",
		},
		{
			name: "obo requires caller jwt audience unless dev override set",
			env: map[string]string{
				"GOOGLE_CLOUD_PROJECT": "demo-project",
				"OBO_PROVIDER":         "auth_manager",
			},
			wantErr: "CALLER_VERIFY_JWT_AUDIENCE or IAP_VERIFY_JWT_AUDIENCE is required",
		},
		{
			name: "obo allow unverified caller rejected on Cloud Run",
			env: map[string]string{
				"K_SERVICE":                   "agent-harness",
				"HANDS_MODE":                  "cloudrun",
				"SANDBOX_TEMPLATE":            "hands-python",
				"OBO_ALLOW_UNVERIFIED_CALLER": "true",
			},
			wantErr: "OBO_ALLOW_UNVERIFIED_CALLER=true is disallowed",
		},
		{
			name: "obo allow unverified caller rejected on Cloud Run even with loopback LISTEN_ADDR",
			env: map[string]string{
				"K_SERVICE":                   "agent-harness",
				"HANDS_MODE":                  "cloudrun",
				"SANDBOX_TEMPLATE":            "hands-python",
				"LISTEN_ADDR":                 "127.0.0.1",
				"OBO_ALLOW_UNVERIFIED_CALLER": "true",
			},
			wantErr: "OBO_ALLOW_UNVERIFIED_CALLER=true is disallowed",
		},
		{
			name: "obo allow unverified caller rejected on non-loopback LISTEN_ADDR",
			env: map[string]string{
				"LISTEN_ADDR":                 "0.0.0.0",
				"OBO_ALLOW_UNVERIFIED_CALLER": "true",
			},
			wantErr: "OBO_ALLOW_UNVERIFIED_CALLER=true is disallowed",
		},
		{
			name: "obo allow unverified caller rejected on IPv6 wildcard LISTEN_ADDR",
			env: map[string]string{
				"LISTEN_ADDR":                 "::",
				"OBO_ALLOW_UNVERIFIED_CALLER": "true",
			},
			wantErr: "OBO_ALLOW_UNVERIFIED_CALLER=true is disallowed",
		},
		{
			name: "obo allow unverified caller allowed on local IPv6 loopback",
			env: map[string]string{
				"LISTEN_ADDR":                 "::1",
				"OBO_ALLOW_UNVERIFIED_CALLER": "true",
			},
			check: func(t *testing.T, cfg Config) {
				if !cfg.OBOAllowUnverifiedCaller || cfg.ListenAddr != "::1" {
					t.Fatalf("unexpected config: allow=%v listen=%q", cfg.OBOAllowUnverifiedCaller, cfg.ListenAddr)
				}
			},
		},
		{
			name: "obo allow unverified caller allowed on localhost",
			env: map[string]string{
				"LISTEN_ADDR":                 "localhost",
				"OBO_ALLOW_UNVERIFIED_CALLER": "true",
			},
			check: func(t *testing.T, cfg Config) {
				if !cfg.OBOAllowUnverifiedCaller {
					t.Fatalf("expected OBOAllowUnverifiedCaller=true")
				}
			},
		},
		{
			name:    "agy rejects --no-sandbox without explicit opt-out",
			env:     map[string]string{"HARNESS_ARGS": "acp --no-sandbox"},
			wantErr: "HARNESS_ALLOW_UNSANDBOXED=true",
		},
		{
			name:    "agy rejects --sandbox=false without explicit opt-out",
			env:     map[string]string{"HARNESS_ARGS": "acp --sandbox=false"},
			wantErr: "HARNESS_ALLOW_UNSANDBOXED=true",
		},
		{
			name: "agy allows --no-sandbox with HARNESS_ALLOW_UNSANDBOXED=true",
			env: map[string]string{
				"HARNESS_ARGS":              "acp --no-sandbox",
				"HARNESS_ALLOW_UNSANDBOXED": "true",
			},
			check: func(t *testing.T, cfg Config) {
				if !cfg.HarnessAllowUnsandboxed {
					t.Fatal("expected HarnessAllowUnsandboxed=true")
				}
			},
		},
		{
			name: "non-agy binary ignores --no-sandbox check",
			env: map[string]string{
				"HARNESS_BIN":  "pi-acp",
				"HARNESS_ARGS": "--no-sandbox",
			},
			check: func(t *testing.T, cfg Config) {
				if cfg.HarnessBin != "pi-acp" {
					t.Fatalf("HarnessBin = %q", cfg.HarnessBin)
				}
			},
		},
		{
			name:    "obo sts missing endpoint",
			env:     map[string]string{"OBO_PROVIDER": "sts"},
			wantErr: "OBO_STS_TOKEN_ENDPOINT is required",
		},
		{
			name:    "invalid obo provider",
			env:     map[string]string{"OBO_PROVIDER": "bogus"},
			wantErr: "invalid OBO_PROVIDER",
		},
	})
}

func TestLoadFromEnvEvalAndOutputSchema(t *testing.T) {
	runLoadFromEnvCases(t, []loadEnvCase{
		{
			name: "online evaluation config valid with default gemini-4-hydrogen low thinking",
			env: map[string]string{
				"GOOGLE_CLOUD_PROJECT":   "demo-proj",
				"GEAP_LOCATION":          "us-central1",
				"EVAL_ENABLED":           "true",
				"EVAL_SAMPLE_RATE":       "0.1",
				"EVAL_SAMPLE_ON_ANOMALY": "false",
			},
			check: func(t *testing.T, cfg Config) {
				if !cfg.EvalEnabled || cfg.EvalSampleRate != 0.1 || cfg.EvalSampleOnAnomaly || cfg.EvalJudgeModel != "gemini-4-hydrogen" || cfg.EvalJudgeLocation != "global" || cfg.EvalJudgeThinkingLevel != "LOW" {
					t.Fatalf("unexpected eval config: %+v", cfg)
				}
			},
		},
		{
			name:    "invalid eval thinking level",
			env:     map[string]string{"EVAL_JUDGE_THINKING_LEVEL": "EXTREME"},
			wantErr: "invalid EVAL_JUDGE_THINKING_LEVEL",
		},
		{
			name:    "invalid eval sample rate out of range",
			env:     map[string]string{"EVAL_SAMPLE_RATE": "1.5"},
			wantErr: "invalid EVAL_SAMPLE_RATE",
		},
		{
			name: "sampled eval requires project when no base url override",
			env: map[string]string{
				"EVAL_ENABLED":     "true",
				"EVAL_SAMPLE_RATE": "0.1",
			},
			wantErr: "GOOGLE_CLOUD_PROJECT is required when EVAL_ENABLED=true and EVAL_SAMPLE_RATE > 0",
		},
		{
			name: "agent card template files parsed and trimmed",
			env: map[string]string{
				"HARNESS_AGENT_CARD_FILE":          " /app/agents/agent-card.json ",
				"HARNESS_EXTENDED_AGENT_CARD_FILE": " /app/agents/extended-agent-card.json ",
			},
			check: func(t *testing.T, cfg Config) {
				if cfg.HarnessAgentCardFile != "/app/agents/agent-card.json" ||
					cfg.HarnessExtendedAgentCardFile != "/app/agents/extended-agent-card.json" {
					t.Fatalf("unexpected agent card config: %q %q", cfg.HarnessAgentCardFile, cfg.HarnessExtendedAgentCardFile)
				}
			},
		},
		{
			name: "output schema optional default when file set",
			env: map[string]string{
				"HARNESS_OUTPUT_SCHEMA_FILE":   "/app/schemas/proposal.schema.json",
				"HARNESS_OUTPUT_ARTIFACT_NAME": "hitl_proposal",
			},
			check: func(t *testing.T, cfg Config) {
				if cfg.HarnessOutputSchemaFile != "/app/schemas/proposal.schema.json" ||
					cfg.HarnessOutputSchemaMode != "optional" ||
					cfg.HarnessOutputArtifactName != "hitl_proposal" ||
					cfg.HarnessOutputToolName != "emit_structured_output" ||
					cfg.HarnessOutputMaxRetries != 1 ||
					cfg.HarnessOutputMaxBytes != 32768 {
					t.Fatalf("unexpected output schema config: %+v", cfg)
				}
			},
		},
		{
			name: "output schema required with overrides",
			env: map[string]string{
				"HARNESS_OUTPUT_SCHEMA_FILE":   "/app/schemas/verdict.schema.json",
				"HARNESS_OUTPUT_SCHEMA_MODE":   "required",
				"HARNESS_OUTPUT_ARTIFACT_NAME": "reviewer_verdict",
				"HARNESS_OUTPUT_TOOL_NAME":     "emit_verdict",
				"HARNESS_OUTPUT_MAX_RETRIES":   "2",
				"HARNESS_OUTPUT_MAX_BYTES":     "16384",
			},
			check: func(t *testing.T, cfg Config) {
				if cfg.HarnessOutputSchemaMode != "required" ||
					cfg.HarnessOutputArtifactName != "reviewer_verdict" ||
					cfg.HarnessOutputToolName != "emit_verdict" ||
					cfg.HarnessOutputMaxRetries != 2 ||
					cfg.HarnessOutputMaxBytes != 16384 {
					t.Fatalf("unexpected output schema overrides: %+v", cfg)
				}
			},
		},
		{
			name:    "output schema mode without file rejected",
			env:     map[string]string{"HARNESS_OUTPUT_SCHEMA_MODE": "required"},
			wantErr: "HARNESS_OUTPUT_SCHEMA_FILE is required",
		},
		{
			name: "invalid output schema mode",
			env: map[string]string{
				"HARNESS_OUTPUT_SCHEMA_FILE": "/app/schemas/verdict.schema.json",
				"HARNESS_OUTPUT_SCHEMA_MODE": "strict",
			},
			wantErr: "invalid HARNESS_OUTPUT_SCHEMA_MODE",
		},
		{
			name: "reserved output tool name rejected",
			env: map[string]string{
				"HARNESS_OUTPUT_SCHEMA_FILE": "/app/schemas/verdict.schema.json",
				"HARNESS_OUTPUT_TOOL_NAME":   "sandbox_exec",
			},
			wantErr: "invalid HARNESS_OUTPUT_TOOL_NAME",
		},
		{
			name: "invalid output artifact name rejected",
			env: map[string]string{
				"HARNESS_OUTPUT_SCHEMA_FILE":   "/app/schemas/verdict.schema.json",
				"HARNESS_OUTPUT_ARTIFACT_NAME": "Bad Name",
			},
			wantErr: "invalid HARNESS_OUTPUT_ARTIFACT_NAME",
		},
		{
			name: "output max retries out of range",
			env: map[string]string{
				"HARNESS_OUTPUT_SCHEMA_FILE": "/app/schemas/verdict.schema.json",
				"HARNESS_OUTPUT_MAX_RETRIES": "3",
			},
			wantErr: "invalid HARNESS_OUTPUT_MAX_RETRIES",
		},
		{
			name: "output max bytes out of range",
			env: map[string]string{
				"HARNESS_OUTPUT_SCHEMA_FILE": "/app/schemas/verdict.schema.json",
				"HARNESS_OUTPUT_MAX_BYTES":   "65536",
			},
			wantErr: "invalid HARNESS_OUTPUT_MAX_BYTES",
		},
	})
}

func TestLoadFromEnvTTLsAndWorkspacePersistence(t *testing.T) {
	runLoadFromEnvCases(t, []loadEnvCase{
		{
			name: "custom session and memory bank TTLs",
			env: map[string]string{
				"SESSION_TTL":               "720h",
				"MEMORY_BANK_TTL":           "360h",
				"GEAP_SYNC_MEMORY_BANK_TTL": "true",
			},
			check: func(t *testing.T, cfg Config) {
				if cfg.SessionTTL != 720*time.Hour || cfg.MemoryBankTTL != 360*time.Hour || !cfg.GEAPSyncMemoryBankTTL {
					t.Fatalf("unexpected custom TTLs: session=%s memory=%s sync=%v", cfg.SessionTTL, cfg.MemoryBankTTL, cfg.GEAPSyncMemoryBankTTL)
				}
			},
		},
		{
			name: "zero session and memory bank TTLs disable expiration",
			env: map[string]string{
				"SESSION_TTL":     "0",
				"MEMORY_BANK_TTL": "0s",
			},
			check: func(t *testing.T, cfg Config) {
				if cfg.SessionTTL != 0 || cfg.MemoryBankTTL != 0 {
					t.Fatalf("expected disabled TTLs (0), got session=%s memory=%s", cfg.SessionTTL, cfg.MemoryBankTTL)
				}
			},
		},
		{
			name:    "session TTL below 24h minimum rejected",
			env:     map[string]string{"SESSION_TTL": "12h"},
			wantErr: "invalid SESSION_TTL",
		},
		{
			name:    "negative session TTL rejected",
			env:     map[string]string{"SESSION_TTL": "-24h"},
			wantErr: "invalid SESSION_TTL",
		},
		{
			name:    "malformed session TTL rejected",
			env:     map[string]string{"SESSION_TTL": "2months"},
			wantErr: "invalid SESSION_TTL",
		},
		{
			name:    "negative memory bank TTL rejected",
			env:     map[string]string{"MEMORY_BANK_TTL": "-1h"},
			wantErr: "invalid MEMORY_BANK_TTL",
		},
		{
			name:    "malformed memory bank TTL rejected",
			env:     map[string]string{"MEMORY_BANK_TTL": "forever"},
			wantErr: "invalid MEMORY_BANK_TTL",
		},
		{
			name:    "invalid geap sync memory bank ttl bool",
			env:     map[string]string{"GEAP_SYNC_MEMORY_BANK_TTL": "maybe"},
			wantErr: "invalid GEAP_SYNC_MEMORY_BANK_TTL",
		},
		{
			name: "workspace persistence active in geap mode with project",
			env: map[string]string{
				"STATE_STORE_MODE":                 "geap",
				"GOOGLE_CLOUD_PROJECT":             "demo-proj",
				"GEAP_AGENT_ENGINE_ID":             "123456",
				"WORKSPACE_FIRESTORE_DATABASE":     "agent-ws",
				"WORKSPACE_FIRESTORE_COLLECTION":   "session_workspaces",
				"WORKSPACE_FIRESTORE_BASE_URL":     "https://firestore.example/v1",
				"WORKSPACE_FIRESTORE_TTL":          "720h",
				"WORKSPACE_PERSIST_MAX_FILE_BYTES": "131072",
				"WORKSPACE_PERSIST_MAX_FILES":      "25",
			},
			check: func(t *testing.T, cfg Config) {
				if !cfg.WorkspacePersistenceEnabled || !cfg.WorkspacePersistenceActive() {
					t.Fatalf("expected workspace persistence active, got enabled=%v active=%v", cfg.WorkspacePersistenceEnabled, cfg.WorkspacePersistenceActive())
				}
				if cfg.WorkspaceFirestoreDatabase != "agent-ws" ||
					cfg.WorkspaceFirestoreCollection != "session_workspaces" ||
					cfg.WorkspaceFirestoreBaseURL != "https://firestore.example/v1" ||
					cfg.WorkspaceFirestoreTTL != 720*time.Hour ||
					cfg.WorkspacePersistMaxFileBytes != 131072 ||
					cfg.WorkspacePersistMaxFiles != 25 {
					t.Fatalf("unexpected workspace persistence config: %+v", cfg)
				}
			},
		},
		{
			name: "workspace persistence falls back to noop in memory mode even with project",
			env: map[string]string{
				"STATE_STORE_MODE":              "memory",
				"GOOGLE_CLOUD_PROJECT":          "demo-proj",
				"WORKSPACE_PERSISTENCE_ENABLED": "true",
			},
			check: func(t *testing.T, cfg Config) {
				if !cfg.WorkspacePersistenceEnabled || cfg.WorkspacePersistenceActive() {
					t.Fatalf("expected enabled=true active=false in memory mode, got enabled=%v active=%v", cfg.WorkspacePersistenceEnabled, cfg.WorkspacePersistenceActive())
				}
			},
		},
		{
			name: "workspace persistence explicitly disabled in geap mode",
			env: map[string]string{
				"STATE_STORE_MODE":              "geap",
				"GOOGLE_CLOUD_PROJECT":          "demo-proj",
				"GEAP_AGENT_ENGINE_ID":          "123456",
				"WORKSPACE_PERSISTENCE_ENABLED": "false",
			},
			check: func(t *testing.T, cfg Config) {
				if cfg.WorkspacePersistenceEnabled || cfg.WorkspacePersistenceActive() {
					t.Fatalf("expected disabled workspace persistence, got enabled=%v active=%v", cfg.WorkspacePersistenceEnabled, cfg.WorkspacePersistenceActive())
				}
			},
		},
		{
			name: "workspace persistence ttl zero disables expireAt",
			env: map[string]string{
				"WORKSPACE_FIRESTORE_TTL": "0",
			},
			check: func(t *testing.T, cfg Config) {
				if cfg.WorkspaceFirestoreTTL != 0 {
					t.Fatalf("WorkspaceFirestoreTTL = %v, want 0", cfg.WorkspaceFirestoreTTL)
				}
			},
		},
		{
			name:    "invalid workspace persistence enabled bool",
			env:     map[string]string{"WORKSPACE_PERSISTENCE_ENABLED": "maybe"},
			wantErr: "invalid WORKSPACE_PERSISTENCE_ENABLED",
		},
		{
			name:    "invalid workspace firestore database with slash",
			env:     map[string]string{"WORKSPACE_FIRESTORE_DATABASE": "bad/db"},
			wantErr: "invalid WORKSPACE_FIRESTORE_DATABASE",
		},
		{
			name:    "invalid workspace firestore collection with traversal",
			env:     map[string]string{"WORKSPACE_FIRESTORE_COLLECTION": ".."},
			wantErr: "invalid WORKSPACE_FIRESTORE_COLLECTION",
		},
		{
			name:    "negative workspace firestore ttl rejected",
			env:     map[string]string{"WORKSPACE_FIRESTORE_TTL": "-1h"},
			wantErr: "invalid WORKSPACE_FIRESTORE_TTL",
		},
		{
			name:    "workspace persist max file bytes exceeds 512 KiB ceiling",
			env:     map[string]string{"WORKSPACE_PERSIST_MAX_FILE_BYTES": "1048576"},
			wantErr: "invalid WORKSPACE_PERSIST_MAX_FILE_BYTES",
		},
		{
			name:    "workspace persist max file bytes zero rejected",
			env:     map[string]string{"WORKSPACE_PERSIST_MAX_FILE_BYTES": "0"},
			wantErr: "invalid WORKSPACE_PERSIST_MAX_FILE_BYTES",
		},
		{
			name:    "workspace persist max files out of range",
			env:     map[string]string{"WORKSPACE_PERSIST_MAX_FILES": "501"},
			wantErr: "invalid WORKSPACE_PERSIST_MAX_FILES",
		},
		{
			name:    "workspace persist max files zero rejected",
			env:     map[string]string{"WORKSPACE_PERSIST_MAX_FILES": "0"},
			wantErr: "invalid WORKSPACE_PERSIST_MAX_FILES",
		},
	})
}

func TestLoadFromEnvRegistrySchemaAndUserAssertion(t *testing.T) {
	runLoadFromEnvCases(t, []loadEnvCase{
		{
			name: "registry schema enforcement custom settings",
			env: map[string]string{
				"AGENT_REGISTRY_FETCH_SERVICE_SPECS": "false",
				"MCP_SCHEMA_EMPTY_SPEC_POLICY":       "deny",
				"MCP_SCHEMA_AUDIT_DRIFT":             "true",
				"MCP_EAGER_SERVERS":                  "google_maps, portfolio-copilot-mcp, PORTFOLIO_COPILOT_MCP, ",
			},
			check: func(t *testing.T, cfg Config) {
				if cfg.AgentRegistryFetchServiceSpecs {
					t.Fatal("expected AgentRegistryFetchServiceSpecs=false")
				}
				if cfg.MCPSchemaEmptySpecPolicy != "deny" {
					t.Fatalf("MCPSchemaEmptySpecPolicy = %q, want deny", cfg.MCPSchemaEmptySpecPolicy)
				}
				if !cfg.MCPSchemaAuditDrift {
					t.Fatal("expected MCPSchemaAuditDrift=true")
				}
				if len(cfg.MCPEagerServers) != 2 || cfg.MCPEagerServers[0] != "google_maps" || cfg.MCPEagerServers[1] != "portfolio-copilot-mcp" {
					t.Fatalf("MCPEagerServers = %#v, want [google_maps portfolio-copilot-mcp]", cfg.MCPEagerServers)
				}
			},
		},
		{
			name:    "invalid mcp schema empty spec policy rejected",
			env:     map[string]string{"MCP_SCHEMA_EMPTY_SPEC_POLICY": "allow_all"},
			wantErr: "invalid MCP_SCHEMA_EMPTY_SPEC_POLICY",
		},
		{
			name:    "invalid agent registry fetch service specs bool",
			env:     map[string]string{"AGENT_REGISTRY_FETCH_SERVICE_SPECS": "nope"},
			wantErr: "invalid AGENT_REGISTRY_FETCH_SERVICE_SPECS",
		},
		{
			name:    "invalid mcp schema audit drift bool",
			env:     map[string]string{"MCP_SCHEMA_AUDIT_DRIFT": "nope"},
			wantErr: "invalid MCP_SCHEMA_AUDIT_DRIFT",
		},
		{
			name: "google cloud project number trimmed when numeric",
			env: map[string]string{
				"GOOGLE_CLOUD_PROJECT_NUMBER": "  123456789012  ",
			},
			check: func(t *testing.T, cfg Config) {
				if cfg.GoogleCloudProjectNumber != "123456789012" {
					t.Fatalf("GoogleCloudProjectNumber = %q, want 123456789012", cfg.GoogleCloudProjectNumber)
				}
			},
		},
		{
			name:    "invalid non-numeric google cloud project number rejected",
			env:     map[string]string{"GOOGLE_CLOUD_PROJECT_NUMBER": "my-project"},
			wantErr: "invalid GOOGLE_CLOUD_PROJECT_NUMBER",
		},
		{
			name: "obo user assertion mode explicit iap normalized",
			env: map[string]string{
				"OBO_USER_ASSERTION_MODE": "  IAP  ",
			},
			check: func(t *testing.T, cfg Config) {
				if cfg.OBOUserAssertionMode != "iap" {
					t.Fatalf("OBOUserAssertionMode = %q, want iap", cfg.OBOUserAssertionMode)
				}
			},
		},
		{
			name: "obo user assertion mode explicit iap with audience",
			env: map[string]string{
				"CALLER_VERIFY_JWT_AUDIENCE":      "https://harness.example.com",
				"OBO_TRUSTED_ASSERTION_SUBJECTS":  "bff@example.com",
				"OBO_USER_ASSERTION_JWT_AUDIENCE": "/projects/000000000001/locations/us-central1/services/demo-bff",
				"OBO_USER_ASSERTION_MODE":         "iap",
			},
			check: func(t *testing.T, cfg Config) {
				if cfg.OBOUserAssertionMode != "iap" {
					t.Fatalf("OBOUserAssertionMode = %q, want iap", cfg.OBOUserAssertionMode)
				}
			},
		},
		{
			name: "obo user assertion mode explicit oidc with audience",
			env: map[string]string{
				"CALLER_VERIFY_JWT_AUDIENCE":      "https://harness.example.com",
				"OBO_TRUSTED_ASSERTION_SUBJECTS":  "bff@example.com",
				"OBO_USER_ASSERTION_JWT_AUDIENCE": "https://bff.example.com",
				"OBO_USER_ASSERTION_MODE":         "oidc",
			},
			check: func(t *testing.T, cfg Config) {
				if cfg.OBOUserAssertionMode != "oidc" {
					t.Fatalf("OBOUserAssertionMode = %q, want oidc", cfg.OBOUserAssertionMode)
				}
			},
		},
		{
			name:    "invalid obo user assertion mode rejected when audience empty",
			env:     map[string]string{"OBO_USER_ASSERTION_MODE": "saml"},
			wantErr: "invalid OBO_USER_ASSERTION_MODE",
		},
		{
			name: "invalid obo user assertion mode rejected when audience set",
			env: map[string]string{
				"CALLER_VERIFY_JWT_AUDIENCE":      "https://harness.example.com",
				"OBO_TRUSTED_ASSERTION_SUBJECTS":  "bff@example.com",
				"OBO_USER_ASSERTION_JWT_AUDIENCE": "https://bff.example.com",
				"OBO_USER_ASSERTION_MODE":         "jwt",
			},
			wantErr: "invalid OBO_USER_ASSERTION_MODE",
		},
	})
}

func TestListenAddrAndCloudRunLocalHandsGuard(t *testing.T) {
	// Off Cloud Run (K_SERVICE unset), LISTEN_ADDR defaults to 127.0.0.1.
	localCfg, err := LoadFromEnv(func(k string) string { return "" })
	if err != nil {
		t.Fatalf("local LoadFromEnv failed: %v", err)
	}
	if localCfg.ListenAddr != "127.0.0.1" {
		t.Fatalf("local ListenAddr = %q, want 127.0.0.1", localCfg.ListenAddr)
	}

	// On Cloud Run (K_SERVICE set), HANDS_MODE=local is rejected.
	_, err = LoadFromEnv(func(k string) string {
		if k == "K_SERVICE" {
			return "agent-harness"
		}
		if k == "HANDS_MODE" {
			return "local"
		}
		return ""
	})
	if err == nil || !strings.Contains(err.Error(), "HANDS_MODE=local is disallowed on Cloud Run") {
		t.Fatalf("expected Cloud Run local hands rejection, got %v", err)
	}

	// On Cloud Run with HANDS_MODE=cloudrun, LISTEN_ADDR defaults to "" (all interfaces)
	// and paired BFF assertion settings + ALLOWED_ORIGINS are parsed.
	cloudCfg, err := LoadFromEnv(func(k string) string {
		switch k {
		case "K_SERVICE":
			return "agent-harness"
		case "HANDS_MODE":
			return "cloudrun"
		case "IAP_VERIFY_JWT_AUDIENCE":
			return "/projects/123/locations/us-central1/services/agent-harness"
		case "OBO_TRUSTED_ASSERTION_SUBJECTS":
			return "bff@demo.iam.gserviceaccount.com"
		case "OBO_USER_ASSERTION_JWT_AUDIENCE":
			return "https://bff.example"
		case "ALLOWED_ORIGINS":
			return "https://ui.example/, https://admin.example"
		default:
			return ""
		}
	})
	if err != nil {
		t.Fatalf("cloudrun LoadFromEnv failed: %v", err)
	}
	if cloudCfg.ListenAddr != "" {
		t.Fatalf("cloudrun ListenAddr = %q, want empty", cloudCfg.ListenAddr)
	}
	if cloudCfg.OBOUserAssertionJWTAudience != "https://bff.example" {
		t.Fatalf("OBOUserAssertionJWTAudience = %q, want https://bff.example", cloudCfg.OBOUserAssertionJWTAudience)
	}
	if len(cloudCfg.AllowedOrigins) != 2 || cloudCfg.AllowedOrigins[0] != "https://ui.example" || cloudCfg.AllowedOrigins[1] != "https://admin.example" {
		t.Fatalf("AllowedOrigins = %v", cloudCfg.AllowedOrigins)
	}

	// BFF allowlist and audience must either both be set or both be empty.
	runLoadFromEnvCases(t, []loadEnvCase{
		{
			name: "allowlist without audience rejected",
			env: map[string]string{
				"IAP_VERIFY_JWT_AUDIENCE":        "/projects/123/locations/us-central1/services/agent-harness",
				"OBO_TRUSTED_ASSERTION_SUBJECTS": "bff@demo.iam.gserviceaccount.com",
			},
			wantErr: "both be set or both be empty",
		},
		{
			name: "audience without allowlist rejected",
			env: map[string]string{
				"IAP_VERIFY_JWT_AUDIENCE":         "/projects/123/locations/us-central1/services/agent-harness",
				"OBO_USER_ASSERTION_JWT_AUDIENCE": "https://bff.example",
			},
			wantErr: "both be set or both be empty",
		},
		{
			name: "both set without primary caller verifier rejected",
			env: map[string]string{
				"OBO_TRUSTED_ASSERTION_SUBJECTS":  "bff@demo.iam.gserviceaccount.com",
				"OBO_USER_ASSERTION_JWT_AUDIENCE": "https://bff.example",
			},
			wantErr: "CALLER_VERIFY_JWT_AUDIENCE or IAP_VERIFY_JWT_AUDIENCE is required",
		},
		{
			name: "invalid ALLOWED_ORIGINS rejected",
			env: map[string]string{
				"ALLOWED_ORIGINS": "https://ui.example/with-path",
			},
			wantErr: "invalid ALLOWED_ORIGINS",
		},
	})
}

func TestEndpointURLSchemeValidation(t *testing.T) {
	endpointKeys := []string{
		"GEAP_BASE_URL",
		"AGENT_REGISTRY_BASE_URL",
		"AGENT_REGISTRY_BINDINGS_BASE_URL",
		"AGENT_REGISTRY_MCP_URL",
		"MODEL_ARMOR_BASE_URL",
		"EVAL_JUDGE_BASE_URL",
		"A2A_JWKS_URL",
		"IAP_JWKS_URL",
		"OBO_AUTH_MANAGER_BASE_URL",
		"OBO_STS_TOKEN_ENDPOINT",
		"OBO_USER_ASSERTION_JWKS_URL",
		"WORKSPACE_FIRESTORE_BASE_URL",
	}
	// The full URL-scheme edge-case matrix lives in internal/gcpauth/auth_test.go;
	// check one valid and one invalid URL per config key here.
	for _, key := range endpointKeys {
		t.Run(key+"_reject_http", func(t *testing.T) {
			_, err := LoadFromEnv(func(k string) string {
				if k == key {
					return "http://example.com"
				}
				return ""
			})
			if err == nil || !strings.Contains(err.Error(), key) {
				t.Fatalf("LoadFromEnv(%s=http://example.com) err = %v, want error mentioning %s", key, err, key)
			}
		})
		t.Run(key+"_accept_https", func(t *testing.T) {
			if _, err := LoadFromEnv(func(k string) string {
				if k == key {
					return "https://example.com/v1"
				}
				return ""
			}); err != nil {
				t.Fatalf("LoadFromEnv(%s=https://example.com/v1) unexpected err: %v", key, err)
			}
		})
	}

	// OTEL_EXPORTER_OTLP_ENDPOINT leaves bare host:port (no scheme) untouched
	// and allows https:// and loopback http://, while rejecting non-loopback http://.
	for _, val := range []string{
		"https://example.com/v1",
		"http://localhost:8080",
		"http://LOCALHOST:8080/v1",
		"http://127.0.0.1:8080",
		"http://[::1]:8080/v1",
		"collector.internal:4318",
		"localhost:4318",
		"[::1]:4318",
	} {
		t.Run("otel_accept_"+val, func(t *testing.T) {
			cfg, err := LoadFromEnv(func(k string) string {
				if k == "OTEL_EXPORTER_OTLP_ENDPOINT" {
					return val
				}
				return ""
			})
			if err != nil {
				t.Fatalf("LoadFromEnv(OTEL_EXPORTER_OTLP_ENDPOINT=%q) unexpected err: %v", val, err)
			}
			if cfg.OTelEndpoint != val {
				t.Fatalf("OTelEndpoint = %q, want %q", cfg.OTelEndpoint, val)
			}
		})
	}
	for _, val := range []string{
		"http://telemetry.googleapis.com",
		"http://collector.internal:4318",
		"HTTP://collector.internal:4318",
		"http://127.0.0.1@evil.example:4318",
		"http:///nohost",
		"ftp://collector.internal:4318",
	} {
		t.Run("otel_reject_"+val, func(t *testing.T) {
			_, err := LoadFromEnv(func(k string) string {
				if k == "OTEL_EXPORTER_OTLP_ENDPOINT" {
					return val
				}
				return ""
			})
			if err == nil || !strings.Contains(err.Error(), "OTEL_EXPORTER_OTLP_ENDPOINT") {
				t.Fatalf("LoadFromEnv(OTEL_EXPORTER_OTLP_ENDPOINT=%q) err = %v, want rejection", val, err)
			}
		})
	}
}

func TestTrustedAssertionCallersAndCallbackOnlyConfig(t *testing.T) {
	const iapAud = "/projects/123/locations/us-central1/services/brain"

	// Valid multi-caller JSON configuration (IAP BFF + sa_jwt gchat-adapter + OIDC gateway).
	validJSON := `[
		{"subject":"bff-sa@demo.iam.gserviceaccount.com","mode":"iap","audience":"/projects/123/locations/us-central1/services/bff"},
		{"subject":"gchat-sa@demo.iam.gserviceaccount.com","mode":"sa_jwt","audience":"https://brain.example","max_ttl":"3m","jwks_url":"https://jwks.example/gchat"},
		{"subject":"998877","mode":"oidc","audience":"https://gw.example"}
	]`
	runLoadFromEnvCases(t, []loadEnvCase{
		{
			name: "valid multi-caller json",
			env: map[string]string{
				"IAP_VERIFY_JWT_AUDIENCE":         iapAud,
				"OBO_TRUSTED_ASSERTION_CALLERS":   validJSON,
				"OBO_DIRECT_CALLER_CALLBACK_ONLY": "true",
			},
			check: func(t *testing.T, cfg Config) {
				if len(cfg.OBOTrustedAssertionCallers) != 3 {
					t.Fatalf("len(OBOTrustedAssertionCallers) = %d, want 3", len(cfg.OBOTrustedAssertionCallers))
				}
				if cfg.OBOTrustedAssertionCallers[1].MaxTTL != 3*time.Minute || cfg.OBOTrustedAssertionCallers[1].Mode != "sa_jwt" {
					t.Fatalf("unexpected sa_jwt entry: %+v", cfg.OBOTrustedAssertionCallers[1])
				}
				if !cfg.OBODirectCallerCallbackOnly {
					t.Fatal("expected OBODirectCallerCallbackOnly=true")
				}
			},
		},
		{
			name: "legacy env vars synthesize trusted callers",
			env: map[string]string{
				"IAP_VERIFY_JWT_AUDIENCE":         iapAud,
				"OBO_TRUSTED_ASSERTION_SUBJECTS":  "bff@demo.iam.gserviceaccount.com, 12345",
				"OBO_USER_ASSERTION_MODE":         "iap",
				"OBO_USER_ASSERTION_JWT_AUDIENCE": "/projects/123/locations/us-central1/services/bff",
				"OBO_USER_ASSERTION_JWKS_URL":     "https://jwks.example/iap",
				"OBO_DIRECT_CALLER_CALLBACK_ONLY": "true",
			},
			check: func(t *testing.T, legacyCfg Config) {
				if len(legacyCfg.OBOTrustedAssertionCallers) != 2 {
					t.Fatalf("synthesized len = %d, want 2", len(legacyCfg.OBOTrustedAssertionCallers))
				}
				if legacyCfg.OBOTrustedAssertionCallers[0].Mode != "iap" || legacyCfg.OBOTrustedAssertionCallers[0].JWKSURL != "https://jwks.example/iap" {
					t.Fatalf("unexpected synthesized entry: %+v", legacyCfg.OBOTrustedAssertionCallers[0])
				}
			},
		},
		{
			name: "both callers json and legacy subjects rejected",
			env: map[string]string{
				"IAP_VERIFY_JWT_AUDIENCE":         iapAud,
				"OBO_TRUSTED_ASSERTION_CALLERS":   validJSON,
				"OBO_TRUSTED_ASSERTION_SUBJECTS":  "bff@demo.iam.gserviceaccount.com",
				"OBO_USER_ASSERTION_JWT_AUDIENCE": "https://bff.example",
			},
			wantErr: "cannot both be set",
		},
		{
			name: "non-array json rejected",
			env: map[string]string{
				"IAP_VERIFY_JWT_AUDIENCE":       iapAud,
				"OBO_TRUSTED_ASSERTION_CALLERS": `{"subject":"a"}`,
			},
			wantErr: "must be a JSON array",
		},
		{
			name: "unknown json field rejected",
			env: map[string]string{
				"IAP_VERIFY_JWT_AUDIENCE":       iapAud,
				"OBO_TRUSTED_ASSERTION_CALLERS": `[{"subject":"gchat@demo.iam.gserviceaccount.com","mode":"sa_jwt","audience":"https://b.example","extra":"x"}]`,
			},
			wantErr: "unknown field",
		},
		{
			name: "duplicate email subject case-insensitive rejected",
			env: map[string]string{
				"IAP_VERIFY_JWT_AUDIENCE":       iapAud,
				"OBO_TRUSTED_ASSERTION_CALLERS": `[{"subject":"bff@demo.iam.gserviceaccount.com","mode":"iap","audience":"a"},{"subject":"BFF@DEMO.IAM.GSERVICEACCOUNT.COM","mode":"oidc","audience":"b"}]`,
			},
			wantErr: "duplicate subject",
		},
		{
			name: "duplicate canonical google subject rejected",
			env: map[string]string{
				"IAP_VERIFY_JWT_AUDIENCE":       iapAud,
				"OBO_TRUSTED_ASSERTION_CALLERS": `[{"subject":"12345","mode":"oidc","audience":"a"},{"subject":"accounts.google.com:12345","mode":"oidc","audience":"b"}]`,
			},
			wantErr: "duplicate subject",
		},
		{
			name: "sa_jwt requires valid service account email",
			env: map[string]string{
				"IAP_VERIFY_JWT_AUDIENCE":       iapAud,
				"OBO_TRUSTED_ASSERTION_CALLERS": `[{"subject":"alice@example.com","mode":"sa_jwt","audience":"https://b.example"}]`,
			},
			wantErr: "valid service account email",
		},
		{
			name: "empty audience rejected",
			env: map[string]string{
				"IAP_VERIFY_JWT_AUDIENCE":       iapAud,
				"OBO_TRUSTED_ASSERTION_CALLERS": `[{"subject":"bff@demo.iam.gserviceaccount.com","mode":"iap","audience":""}]`,
			},
			wantErr: "audience is required",
		},
		{
			name: "invalid mode rejected",
			env: map[string]string{
				"IAP_VERIFY_JWT_AUDIENCE":       iapAud,
				"OBO_TRUSTED_ASSERTION_CALLERS": `[{"subject":"bff@demo.iam.gserviceaccount.com","mode":"bogus","audience":"a"}]`,
			},
			wantErr: "must be \"iap\", \"oidc\", or \"sa_jwt\"",
		},
		{
			name: "invalid jwks_url rejected",
			env: map[string]string{
				"IAP_VERIFY_JWT_AUDIENCE":       iapAud,
				"OBO_TRUSTED_ASSERTION_CALLERS": `[{"subject":"bff@demo.iam.gserviceaccount.com","mode":"iap","audience":"a","jwks_url":"http://evil.example/jwks"}]`,
			},
			wantErr: "jwks_url",
		},
		{
			name: "max_ttl rejected for non-sa_jwt mode",
			env: map[string]string{
				"IAP_VERIFY_JWT_AUDIENCE":       iapAud,
				"OBO_TRUSTED_ASSERTION_CALLERS": `[{"subject":"bff@demo.iam.gserviceaccount.com","mode":"iap","audience":"a","max_ttl":"2m"}]`,
			},
			wantErr: "only supported for mode \"sa_jwt\"",
		},
		{
			name: "non-positive max_ttl rejected",
			env: map[string]string{
				"IAP_VERIFY_JWT_AUDIENCE":       iapAud,
				"OBO_TRUSTED_ASSERTION_CALLERS": `[{"subject":"gchat@demo.iam.gserviceaccount.com","mode":"sa_jwt","audience":"a","max_ttl":"0s"}]`,
			},
			wantErr: "positive duration",
		},
		{
			name: "missing primary caller verifier rejected",
			env: map[string]string{
				"OBO_TRUSTED_ASSERTION_CALLERS": validJSON,
			},
			wantErr: "CALLER_VERIFY_JWT_AUDIENCE or IAP_VERIFY_JWT_AUDIENCE is required",
		},
		{
			name: "direct caller callback only without trusted callers rejected",
			env: map[string]string{
				"IAP_VERIFY_JWT_AUDIENCE":         iapAud,
				"OBO_DIRECT_CALLER_CALLBACK_ONLY": "true",
			},
			wantErr: "requires at least one trusted assertion caller",
		},
		{
			name: "allowed continue URIs valid and deduplicated",
			env: map[string]string{
				"OBO_ALLOWED_CONTINUE_URIS": "https://brain.example/v1/auth/callback, https://web.example/cb, https://brain.example/v1/auth/callback, http://127.0.0.1:8080/v1/auth/callback",
			},
			check: func(t *testing.T, cfg Config) {
				if len(cfg.OBOAllowedContinueURIs) != 3 {
					t.Fatalf("len(OBOAllowedContinueURIs) = %d, want 3 (%v)", len(cfg.OBOAllowedContinueURIs), cfg.OBOAllowedContinueURIs)
				}
			},
		},
		{
			name:    "continue URI wildcard rejected",
			env:     map[string]string{"OBO_ALLOWED_CONTINUE_URIS": "https://*.example/cb"},
			wantErr: "OBO_ALLOWED_CONTINUE_URIS",
		},
		{
			name:    "continue URI query rejected",
			env:     map[string]string{"OBO_ALLOWED_CONTINUE_URIS": "https://brain.example/cb?next=1"},
			wantErr: "OBO_ALLOWED_CONTINUE_URIS",
		},
		{
			name:    "continue URI fragment rejected",
			env:     map[string]string{"OBO_ALLOWED_CONTINUE_URIS": "https://brain.example/cb#frag"},
			wantErr: "OBO_ALLOWED_CONTINUE_URIS",
		},
		{
			name:    "continue URI userinfo rejected",
			env:     map[string]string{"OBO_ALLOWED_CONTINUE_URIS": "https://user:pass@brain.example/cb"},
			wantErr: "OBO_ALLOWED_CONTINUE_URIS",
		},
		{
			name:    "continue URI non-loopback http rejected",
			env:     map[string]string{"OBO_ALLOWED_CONTINUE_URIS": "http://brain.example/cb"},
			wantErr: "OBO_ALLOWED_CONTINUE_URIS",
		},
		{
			name:    "continue URI backslash rejected",
			env:     map[string]string{"OBO_ALLOWED_CONTINUE_URIS": `https://brain.example/cb\x`},
			wantErr: "OBO_ALLOWED_CONTINUE_URIS",
		},
		{
			name:    "continue URI dot-dot segment rejected",
			env:     map[string]string{"OBO_ALLOWED_CONTINUE_URIS": "https://brain.example/v1/../cb"},
			wantErr: "OBO_ALLOWED_CONTINUE_URIS",
		},
		{
			name: "continue URI loopback http rejected on Cloud Run",
			env: map[string]string{
				"K_SERVICE":                 "agent-harness",
				"HANDS_MODE":                "cloudrun",
				"HANDS_URL":                 "https://hands.example",
				"OBO_ALLOWED_CONTINUE_URIS": "http://127.0.0.1:8080/v1/auth/callback",
			},
			wantErr: "http:// is disallowed on Cloud Run",
		},
		{
			name: "sa_jwt max_ttl above cap rejected",
			env: map[string]string{
				"IAP_VERIFY_JWT_AUDIENCE":       iapAud,
				"OBO_TRUSTED_ASSERTION_CALLERS": `[{"subject":"gchat@demo.iam.gserviceaccount.com","mode":"sa_jwt","audience":"https://b.example","max_ttl":"2h"}]`,
			},
			wantErr: "must not exceed",
		},
		{
			name: "sa_jwt rejected with sts obo provider",
			env: map[string]string{
				"IAP_VERIFY_JWT_AUDIENCE":       iapAud,
				"OBO_PROVIDER":                  "sts",
				"OBO_STS_TOKEN_ENDPOINT":        "https://sts.example/v1/token",
				"OBO_TRUSTED_ASSERTION_CALLERS": `[{"subject":"gchat@demo.iam.gserviceaccount.com","mode":"sa_jwt","audience":"https://b.example"}]`,
			},
			wantErr: `mode "sa_jwt" is not supported when OBO_PROVIDER=sts`,
		},
	})
}
