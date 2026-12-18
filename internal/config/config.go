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
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/srinandan/agent-harness/internal/auth"
	"github.com/srinandan/agent-harness/internal/gcpauth"
	"github.com/srinandan/agent-harness/internal/hands"
	"github.com/srinandan/agent-harness/internal/outputschema"
	"github.com/srinandan/agent-harness/internal/state"
)

// TrustedAssertionCaller configures per-caller verification rules for delegated
// X-User-Assertion headers (OBO_TRUSTED_ASSERTION_CALLERS).
type TrustedAssertionCaller struct {
	Subject  string
	Mode     string // "iap", "oidc", or "sa_jwt"
	Audience string
	JWKSURL  string
	MaxTTL   time.Duration
}

// Config holds validated runtime settings for the control plane.
type Config struct {
	ListenAddr                     string
	Port                           int
	LogLevel                       slog.Level
	HarnessBin                     string
	HarnessArgs                    []string
	HarnessAllowUnsandboxed        bool
	HarnessAuthMethod              string
	HarnessModel                   string
	HarnessAgentFile               string
	HarnessAgentCardFile           string
	HarnessExtendedAgentCardFile   string
	HarnessOutputSchemaFile        string
	HarnessOutputSchemaMode        string
	HarnessOutputArtifactName      string
	HarnessOutputToolName          string
	HarnessOutputMaxRetries        int
	HarnessOutputMaxBytes          int
	HarnessMaxActiveSessions       int
	HarnessSessionMaxAge           time.Duration
	HandsMode                      string
	SandboxBin                     string
	SandboxTemplate                string
	SandboxAllowEgress             bool
	WorkspaceRoot                  string
	StateStoreMode                 string
	GEAPAgentEngineID              string
	GEAPLocation                   string
	GEAPBaseURL                    string
	SessionTTL                     time.Duration
	MemoryBankTTL                  time.Duration
	GEAPSyncMemoryBankTTL          bool
	StaticSkillsDir                string
	StaticSkillsDirExplicit        bool
	StaticMCPConfig                string
	AgentRegistryEnabled           bool
	AgentRegistryFetchServiceSpecs bool
	AgentRegistryBaseURL           string
	AgentRegistryBindingsBaseURL   string
	AgentRegistryBindingsLocation  string
	AgentRegistrySourceAgentURN    string
	AgentRegistryMCPURL            string
	AgentRegistryLocation          string
	MCPSchemaEmptySpecPolicy       string
	MCPSchemaAuditDrift            bool
	MCPEagerServers                []string
	GoogleCloudProject             string
	GoogleCloudProjectNumber       string
	OTelMode                       string
	OTelEndpoint                   string
	OTelServiceName                string
	OTelCaptureContent             bool
	ModelArmorEnabled              bool
	ModelArmorTemplate             string
	ModelArmorResponseTemplate     string
	ModelArmorToolTemplate         string
	ModelArmorScreenToolOutput     bool
	ModelArmorBaseURL              string
	ModelArmorFailClosed           bool
	AsyncMemoryGeneration          bool
	EvalEnabled                    bool
	EvalSampleRate                 float64
	EvalSampleOnAnomaly            bool
	EvalJudgeModel                 string
	EvalJudgeLocation              string
	EvalJudgeThinkingLevel         string
	EvalJudgeBaseURL               string
	PublicBaseURL                  string
	AllowedOrigins                 []string
	CallerVerifyJWTAudience        string
	A2AJWKSURL                     string
	IAPVerifyJWTAudience           string
	IAPJWKSURL                     string
	OBOProvider                    string
	OBOAllowUnverifiedCaller       bool
	OBOAuthManagerBaseURL          string
	OBOAuthManagerLocation         string
	OBOAuthManagerDefaultProvider  string
	OBOAuthManagerContinueURI      string
	MCPAPIKeyHeadersConfig         string
	OBOSTSTokenEndpoint            string
	OBOSTSAudience                 string
	OBOSTSClientID                 string
	OBOSTSClientSecret             string
	OBOSTSSubjectTokenType         string
	OBOUserAssertionHeader         string
	OBOUserAssertionMode           string
	OBOUserAssertionJWTAudience    string
	OBOUserAssertionJWKSURL        string
	OBOTrustedAssertionSubjects    []string
	OBOTrustedAssertionCallers     []TrustedAssertionCaller
	OBOAllowedContinueURIs         []string
	OBODirectCallerCallbackOnly    bool
	TurnTimeout                    time.Duration
	MaxToolCallsPerTurn            int
	MaxTokensPerTurn               int
	MaxWorkspaceBytesPerSession    int64
	MaxSessionsPerOwner            int
	WorkspacePersistenceEnabled    bool
	WorkspaceFirestoreDatabase     string
	WorkspaceFirestoreCollection   string
	WorkspaceFirestoreBaseURL      string
	WorkspaceFirestoreTTL          time.Duration
	WorkspacePersistMaxFileBytes   int64
	WorkspacePersistMaxFiles       int
}

// WorkspacePersistenceActive reports whether Firestore-backed workspace
// persistence should be enabled for this runtime configuration. It is active
// only when WORKSPACE_PERSISTENCE_ENABLED=true, STATE_STORE_MODE=geap, and
// GOOGLE_CLOUD_PROJECT is set, automatically falling back to an ephemeral
// no-op store in local memory mode or when explicitly disabled.
func (c Config) WorkspacePersistenceActive() bool {
	return c.WorkspacePersistenceEnabled &&
		c.StateStoreMode == "geap" &&
		strings.TrimSpace(c.GoogleCloudProject) != ""
}

// Load reads and validates configuration from process environment variables.
func Load() (Config, error) {
	return LoadFromEnv(os.Getenv)
}

// LoadFromEnv reads and validates configuration using the supplied lookup func.
func LoadFromEnv(getenv func(string) string) (Config, error) {
	port, err := parsePort(envOrDefault(getenv, "PORT", "8080"))
	if err != nil {
		return Config{}, err
	}

	level, err := parseLogLevel(envOrDefault(getenv, "LOG_LEVEL", "info"))
	if err != nil {
		return Config{}, err
	}

	onCloudRun := strings.TrimSpace(getenv("K_SERVICE")) != ""
	listenAddr := strings.TrimSpace(getenv("LISTEN_ADDR"))
	if listenAddr == "" && !onCloudRun {
		listenAddr = "127.0.0.1"
	}

	handsMode := strings.ToLower(envOrDefault(getenv, "HANDS_MODE", "local"))
	if handsMode != "local" && handsMode != "cloudrun" {
		return Config{}, fmt.Errorf("invalid HANDS_MODE %q: must be \"local\" or \"cloudrun\"", handsMode)
	}
	if onCloudRun && handsMode == "local" {
		return Config{}, fmt.Errorf("HANDS_MODE=local is disallowed on Cloud Run (K_SERVICE is set); set HANDS_MODE=cloudrun")
	}

	stateMode := strings.ToLower(envOrDefault(getenv, "STATE_STORE_MODE", "memory"))
	if stateMode != "memory" && stateMode != "geap" {
		return Config{}, fmt.Errorf("invalid STATE_STORE_MODE %q: must be \"memory\" or \"geap\"", stateMode)
	}

	workspaceRoot := envOrDefault(getenv, "SANDBOX_WORKSPACE_ROOT", "/tmp/agent-harness-workspaces")
	if strings.TrimSpace(workspaceRoot) == "" {
		return Config{}, fmt.Errorf("SANDBOX_WORKSPACE_ROOT must not be empty")
	}

	sandboxTemplate := envOrDefault(getenv, "SANDBOX_TEMPLATE", "hands-python")
	if handsMode == "cloudrun" && strings.TrimSpace(sandboxTemplate) == "" {
		return Config{}, fmt.Errorf("SANDBOX_TEMPLATE is required when HANDS_MODE=cloudrun")
	}

	arEnabled := strings.EqualFold(strings.TrimSpace(getenv("AGENT_REGISTRY_ENABLED")), "true")
	arFetchServiceSpecs, err := parseBoolEnv(getenv, "AGENT_REGISTRY_FETCH_SERVICE_SPECS", true)
	if err != nil {
		return Config{}, err
	}
	mcpSchemaEmptySpecPolicy := strings.ToLower(envOrDefault(getenv, "MCP_SCHEMA_EMPTY_SPEC_POLICY", "fallback_screened"))
	if mcpSchemaEmptySpecPolicy != "fallback_screened" && mcpSchemaEmptySpecPolicy != "deny" {
		return Config{}, fmt.Errorf("invalid MCP_SCHEMA_EMPTY_SPEC_POLICY %q: must be \"fallback_screened\" or \"deny\"", mcpSchemaEmptySpecPolicy)
	}
	mcpSchemaAuditDrift, err := parseBoolEnv(getenv, "MCP_SCHEMA_AUDIT_DRIFT", false)
	if err != nil {
		return Config{}, err
	}
	mcpEagerServers := parseUniqueCSVEnv(getenv("MCP_EAGER_SERVERS"))
	gcpProject := strings.TrimSpace(getenv("GOOGLE_CLOUD_PROJECT"))
	gcpProjectNumber := strings.TrimSpace(getenv("GOOGLE_CLOUD_PROJECT_NUMBER"))
	if gcpProjectNumber != "" && !gcpauth.IsProjectNumber(gcpProjectNumber) {
		return Config{}, fmt.Errorf("invalid GOOGLE_CLOUD_PROJECT_NUMBER %q: must be numeric", gcpProjectNumber)
	}
	geapEngineID := strings.TrimSpace(getenv("GEAP_AGENT_ENGINE_ID"))
	if arEnabled && gcpProject == "" {
		return Config{}, fmt.Errorf("GOOGLE_CLOUD_PROJECT is required when AGENT_REGISTRY_ENABLED=true")
	}
	if stateMode == "geap" && (gcpProject == "" || geapEngineID == "") {
		return Config{}, fmt.Errorf("GOOGLE_CLOUD_PROJECT and GEAP_AGENT_ENGINE_ID are required when STATE_STORE_MODE=geap")
	}

	sessionTTL, err := parseSessionTTL(envOrDefault(getenv, "SESSION_TTL", state.DefaultSessionTTL.String()))
	if err != nil {
		return Config{}, err
	}
	memoryBankTTL, err := parseMemoryBankTTL(envOrDefault(getenv, "MEMORY_BANK_TTL", state.DefaultMemoryBankTTL.String()))
	if err != nil {
		return Config{}, err
	}
	geapSyncMemoryBankTTL, err := parseBoolEnv(getenv, "GEAP_SYNC_MEMORY_BANK_TTL", false)
	if err != nil {
		return Config{}, err
	}

	otelMode := strings.ToLower(envOrDefault(getenv, "OTEL_MODE", "noop"))
	if otelMode != "noop" && otelMode != "stdout" && otelMode != "otlp" {
		return Config{}, fmt.Errorf("invalid OTEL_MODE %q: must be \"noop\", \"stdout\", or \"otlp\"", otelMode)
	}

	serviceName := envOrDefault(getenv, "OTEL_SERVICE_NAME", envOrDefault(getenv, "K_SERVICE", "agent-harness"))

	maLocation := resolveRegionalLocation(getenv, "MODEL_ARMOR_LOCATION")
	maTemplate := strings.TrimSpace(getenv("MODEL_ARMOR_TEMPLATE"))
	maTemplateID := strings.TrimSpace(getenv("MODEL_ARMOR_TEMPLATE_ID"))
	rawMAEnabled := strings.TrimSpace(getenv("MODEL_ARMOR_ENABLED"))
	maEnabledDefault := maTemplate != "" || maTemplateID != ""
	maEnabled, err := parseBoolEnv(getenv, "MODEL_ARMOR_ENABLED", maEnabledDefault)
	if err != nil {
		return Config{}, err
	}
	if maTemplate == "" && maTemplateID != "" {
		if maEnabled && gcpProject == "" {
			return Config{}, fmt.Errorf("GOOGLE_CLOUD_PROJECT is required when MODEL_ARMOR_TEMPLATE_ID is set")
		}
		if gcpProject != "" {
			maTemplate = fmt.Sprintf("projects/%s/locations/%s/templates/%s", gcpProject, maLocation, maTemplateID)
		}
	}
	if rawMAEnabled != "" && maEnabled && maTemplate == "" {
		return Config{}, fmt.Errorf("MODEL_ARMOR_TEMPLATE or MODEL_ARMOR_TEMPLATE_ID is required when MODEL_ARMOR_ENABLED=true")
	}
	maFailClosed, err := parseBoolEnv(getenv, "MODEL_ARMOR_FAIL_CLOSED", true)
	if err != nil {
		return Config{}, err
	}
	maScreenToolOutput, err := parseBoolEnv(getenv, "MODEL_ARMOR_SCREEN_TOOL_OUTPUT", true)
	if err != nil {
		return Config{}, err
	}
	asyncMemory, err := parseBoolEnv(getenv, "ASYNC_MEMORY_GENERATION", true)
	if err != nil {
		return Config{}, err
	}
	evalEnabled, err := parseBoolEnv(getenv, "EVAL_ENABLED", false)
	if err != nil {
		return Config{}, err
	}
	evalSampleRate, err := parseSampleRate(envOrDefault(getenv, "EVAL_SAMPLE_RATE", "0"))
	if err != nil {
		return Config{}, err
	}
	evalSampleOnAnomaly, err := parseBoolEnv(getenv, "EVAL_SAMPLE_ON_ANOMALY", true)
	if err != nil {
		return Config{}, err
	}
	evalJudgeThinkingLevel, err := parseThinkingLevel(envOrDefault(getenv, "EVAL_JUDGE_THINKING_LEVEL", "LOW"))
	if err != nil {
		return Config{}, err
	}
	evalJudgeBaseURL := strings.TrimSpace(getenv("EVAL_JUDGE_BASE_URL"))
	if evalEnabled && evalSampleRate > 0 && gcpProject == "" && evalJudgeBaseURL == "" {
		return Config{}, fmt.Errorf("GOOGLE_CLOUD_PROJECT is required when EVAL_ENABLED=true and EVAL_SAMPLE_RATE > 0")
	}
	maxActiveSessions, err := parsePositiveInt(envOrDefault(getenv, "HARNESS_MAX_ACTIVE_SESSIONS", "2"), "HARNESS_MAX_ACTIVE_SESSIONS")
	if err != nil {
		return Config{}, err
	}
	sessionMaxAge, err := parseSessionMaxAge(envOrDefault(getenv, "HARNESS_SESSION_MAX_AGE", "45m"))
	if err != nil {
		return Config{}, err
	}
	agentFile := resolveAgentFile(getenv)
	agentCardFile := strings.TrimSpace(getenv("HARNESS_AGENT_CARD_FILE"))
	extendedAgentCardFile := strings.TrimSpace(getenv("HARNESS_EXTENDED_AGENT_CARD_FILE"))

	outputSchemaFile := strings.TrimSpace(getenv("HARNESS_OUTPUT_SCHEMA_FILE"))
	rawOutputSchemaMode := strings.ToLower(strings.TrimSpace(getenv("HARNESS_OUTPUT_SCHEMA_MODE")))
	if rawOutputSchemaMode != "" && outputSchemaFile == "" {
		return Config{}, fmt.Errorf("HARNESS_OUTPUT_SCHEMA_FILE is required when HARNESS_OUTPUT_SCHEMA_MODE is set")
	}
	outputSchemaMode := rawOutputSchemaMode
	if outputSchemaFile != "" && outputSchemaMode == "" {
		outputSchemaMode = string(outputschema.ModeOptional)
	}
	if outputSchemaMode != "" && outputSchemaMode != string(outputschema.ModeOptional) && outputSchemaMode != string(outputschema.ModeRequired) {
		return Config{}, fmt.Errorf("invalid HARNESS_OUTPUT_SCHEMA_MODE %q: must be %q or %q", outputSchemaMode, outputschema.ModeOptional, outputschema.ModeRequired)
	}
	outputArtifactName := envOrDefault(getenv, "HARNESS_OUTPUT_ARTIFACT_NAME", outputschema.DefaultArtifactName)
	if err := outputschema.ValidateArtifactName(outputArtifactName); err != nil {
		return Config{}, fmt.Errorf("invalid HARNESS_OUTPUT_ARTIFACT_NAME: %w", err)
	}
	outputToolName := envOrDefault(getenv, "HARNESS_OUTPUT_TOOL_NAME", outputschema.DefaultToolName)
	if err := outputschema.ValidateToolName(outputToolName); err != nil {
		return Config{}, fmt.Errorf("invalid HARNESS_OUTPUT_TOOL_NAME: %w", err)
	}
	outputMaxRetries, err := parseNonNegativeInt(envOrDefault(getenv, "HARNESS_OUTPUT_MAX_RETRIES", strconv.Itoa(outputschema.DefaultMaxRetries)), "HARNESS_OUTPUT_MAX_RETRIES")
	if err != nil {
		return Config{}, err
	}
	if outputMaxRetries > outputschema.MaxAllowedRetries {
		return Config{}, fmt.Errorf("invalid HARNESS_OUTPUT_MAX_RETRIES %d: must be between 0 and %d", outputMaxRetries, outputschema.MaxAllowedRetries)
	}
	outputMaxBytes, err := parsePositiveInt(envOrDefault(getenv, "HARNESS_OUTPUT_MAX_BYTES", strconv.Itoa(outputschema.DefaultMaxBytes)), "HARNESS_OUTPUT_MAX_BYTES")
	if err != nil {
		return Config{}, err
	}
	if outputMaxBytes < outputschema.MinMaxBytes || outputMaxBytes > outputschema.MaxAllowedBytes {
		return Config{}, fmt.Errorf("invalid HARNESS_OUTPUT_MAX_BYTES %d: must be between %d and %d", outputMaxBytes, outputschema.MinMaxBytes, outputschema.MaxAllowedBytes)
	}

	oboProvider := strings.ToLower(envOrDefault(getenv, "OBO_PROVIDER", "none"))
	if oboProvider != "none" && oboProvider != "auth_manager" && oboProvider != "sts" {
		return Config{}, fmt.Errorf("invalid OBO_PROVIDER %q: must be \"none\", \"auth_manager\", or \"sts\"", oboProvider)
	}
	oboAllowUnverified, err := parseBoolEnv(getenv, "OBO_ALLOW_UNVERIFIED_CALLER", false)
	if err != nil {
		return Config{}, err
	}
	if oboAllowUnverified && (onCloudRun || !isLoopbackListenAddr(listenAddr)) {
		return Config{}, fmt.Errorf("OBO_ALLOW_UNVERIFIED_CALLER=true is disallowed on Cloud Run or non-loopback LISTEN_ADDR %q (local loopback dev only)", listenAddr)
	}
	if oboProvider == "auth_manager" && gcpProject == "" {
		return Config{}, fmt.Errorf("GOOGLE_CLOUD_PROJECT is required when OBO_PROVIDER=auth_manager")
	}
	oboSTSTokenEndpoint := strings.TrimSpace(getenv("OBO_STS_TOKEN_ENDPOINT"))
	if oboProvider == "sts" && oboSTSTokenEndpoint == "" {
		return Config{}, fmt.Errorf("OBO_STS_TOKEN_ENDPOINT is required when OBO_PROVIDER=sts")
	}
	a2aAud := strings.TrimSpace(getenv("A2A_VERIFY_JWT_AUDIENCE"))
	callerAud := strings.TrimSpace(getenv("CALLER_VERIFY_JWT_AUDIENCE"))
	if callerAud == "" {
		callerAud = a2aAud
	}
	iapAud := strings.TrimSpace(getenv("IAP_VERIFY_JWT_AUDIENCE"))
	if oboProvider != "none" && callerAud == "" && iapAud == "" && !oboAllowUnverified {
		return Config{}, fmt.Errorf("CALLER_VERIFY_JWT_AUDIENCE or IAP_VERIFY_JWT_AUDIENCE is required when OBO_PROVIDER=%s (set OBO_ALLOW_UNVERIFIED_CALLER=true for local dev only)", oboProvider)
	}

	userAssertionMode := strings.ToLower(envOrDefault(getenv, "OBO_USER_ASSERTION_MODE", "oidc"))
	if userAssertionMode != "oidc" && userAssertionMode != "iap" {
		return Config{}, fmt.Errorf("invalid OBO_USER_ASSERTION_MODE %q: must be \"oidc\" or \"iap\"", userAssertionMode)
	}
	userAssertionAud := strings.TrimSpace(getenv("OBO_USER_ASSERTION_JWT_AUDIENCE"))
	rawTrustedSubjects := strings.TrimSpace(getenv("OBO_TRUSTED_ASSERTION_SUBJECTS"))
	trustedAssertionSubjects := parseCSVEnv(rawTrustedSubjects)
	rawTrustedCallers := strings.TrimSpace(getenv("OBO_TRUSTED_ASSERTION_CALLERS"))
	if rawTrustedCallers != "" && rawTrustedSubjects != "" {
		return Config{}, fmt.Errorf("OBO_TRUSTED_ASSERTION_CALLERS and OBO_TRUSTED_ASSERTION_SUBJECTS cannot both be set")
	}
	if (len(trustedAssertionSubjects) > 0) != (userAssertionAud != "") {
		return Config{}, fmt.Errorf("OBO_TRUSTED_ASSERTION_SUBJECTS and OBO_USER_ASSERTION_JWT_AUDIENCE must either both be set or both be empty")
	}
	if len(trustedAssertionSubjects) > 0 && callerAud == "" && iapAud == "" {
		return Config{}, fmt.Errorf("CALLER_VERIFY_JWT_AUDIENCE or IAP_VERIFY_JWT_AUDIENCE is required when OBO_TRUSTED_ASSERTION_SUBJECTS and OBO_USER_ASSERTION_JWT_AUDIENCE are set")
	}
	oboUserAssertionJWKSURL := strings.TrimSpace(getenv("OBO_USER_ASSERTION_JWKS_URL"))
	trustedAssertionCallers, err := parseTrustedAssertionCallers(rawTrustedCallers)
	if err != nil {
		return Config{}, err
	}
	if len(trustedAssertionCallers) > 0 && callerAud == "" && iapAud == "" {
		return Config{}, fmt.Errorf("CALLER_VERIFY_JWT_AUDIENCE or IAP_VERIFY_JWT_AUDIENCE is required when OBO_TRUSTED_ASSERTION_CALLERS is set")
	}
	if oboProvider == "sts" {
		for i, entry := range trustedAssertionCallers {
			if entry.Mode == "sa_jwt" {
				return Config{}, fmt.Errorf("invalid OBO_TRUSTED_ASSERTION_CALLERS[%d]: mode \"sa_jwt\" is not supported when OBO_PROVIDER=sts", i)
			}
		}
	}
	if rawTrustedCallers == "" && len(trustedAssertionSubjects) > 0 {
		trustedAssertionCallers = make([]TrustedAssertionCaller, 0, len(trustedAssertionSubjects))
		for _, subj := range trustedAssertionSubjects {
			trustedAssertionCallers = append(trustedAssertionCallers, TrustedAssertionCaller{
				Subject:  subj,
				Mode:     userAssertionMode,
				Audience: userAssertionAud,
				JWKSURL:  oboUserAssertionJWKSURL,
			})
		}
	}
	oboAllowedContinueURIs, err := parseAllowedContinueURIs(getenv("OBO_ALLOWED_CONTINUE_URIS"), onCloudRun)
	if err != nil {
		return Config{}, err
	}
	oboDirectCallerCallbackOnly, err := parseBoolEnv(getenv, "OBO_DIRECT_CALLER_CALLBACK_ONLY", false)
	if err != nil {
		return Config{}, err
	}
	if oboDirectCallerCallbackOnly && len(trustedAssertionCallers) == 0 {
		return Config{}, fmt.Errorf("OBO_DIRECT_CALLER_CALLBACK_ONLY=true requires at least one trusted assertion caller (OBO_TRUSTED_ASSERTION_CALLERS or OBO_TRUSTED_ASSERTION_SUBJECTS)")
	}

	allowedOrigins, err := parseAllowedOrigins(getenv("ALLOWED_ORIGINS"))
	if err != nil {
		return Config{}, err
	}

	turnTimeout, err := parsePositiveDuration(envOrDefault(getenv, "TURN_TIMEOUT", "240s"), "TURN_TIMEOUT")
	if err != nil {
		return Config{}, err
	}
	maxToolCallsPerTurn, err := parseNonNegativeInt(envOrDefault(getenv, "MAX_TOOL_CALLS_PER_TURN", "25"), "MAX_TOOL_CALLS_PER_TURN")
	if err != nil {
		return Config{}, err
	}
	maxTokensPerTurn, err := parseNonNegativeInt(envOrDefault(getenv, "MAX_TOKENS_PER_TURN", "0"), "MAX_TOKENS_PER_TURN")
	if err != nil {
		return Config{}, err
	}
	maxWorkspaceBytes, err := parseNonNegativeInt(envOrDefault(getenv, "MAX_WORKSPACE_BYTES_PER_SESSION", strconv.Itoa(50<<20)), "MAX_WORKSPACE_BYTES_PER_SESSION")
	if err != nil {
		return Config{}, err
	}
	maxSessionsPerOwner, err := parseNonNegativeInt(envOrDefault(getenv, "MAX_SESSIONS_PER_OWNER", "100"), "MAX_SESSIONS_PER_OWNER")
	if err != nil {
		return Config{}, err
	}

	wsPersistEnabled, err := parseBoolEnv(getenv, "WORKSPACE_PERSISTENCE_ENABLED", true)
	if err != nil {
		return Config{}, err
	}
	wsFirestoreDB, err := parseFirestoreSegment(envOrDefault(getenv, "WORKSPACE_FIRESTORE_DATABASE", "(default)"), "WORKSPACE_FIRESTORE_DATABASE")
	if err != nil {
		return Config{}, err
	}
	wsFirestoreCollection, err := parseFirestoreSegment(envOrDefault(getenv, "WORKSPACE_FIRESTORE_COLLECTION", "workspaces"), "WORKSPACE_FIRESTORE_COLLECTION")
	if err != nil {
		return Config{}, err
	}
	wsFirestoreTTL, err := parseNonNegativeDuration(envOrDefault(getenv, "WORKSPACE_FIRESTORE_TTL", hands.DefaultWorkspaceFirestoreTTL.String()), "WORKSPACE_FIRESTORE_TTL")
	if err != nil {
		return Config{}, err
	}
	wsPersistMaxFileBytes, err := parseBoundedInt64(
		envOrDefault(getenv, "WORKSPACE_PERSIST_MAX_FILE_BYTES", strconv.FormatInt(hands.DefaultWorkspacePersistMaxFileBytes, 10)),
		"WORKSPACE_PERSIST_MAX_FILE_BYTES",
		1,
		hands.MaxAllowedWorkspacePersistFileBytes,
	)
	if err != nil {
		return Config{}, err
	}
	wsPersistMaxFiles, err := parseBoundedInt(
		envOrDefault(getenv, "WORKSPACE_PERSIST_MAX_FILES", strconv.Itoa(hands.DefaultWorkspacePersistMaxFiles)),
		"WORKSPACE_PERSIST_MAX_FILES",
		1,
		hands.MaxAllowedWorkspacePersistFiles,
	)
	if err != nil {
		return Config{}, err
	}
	rawStaticSkillsDir := strings.TrimSpace(getenv("STATIC_SKILLS_DIR"))
	harnessBin := envOrDefault(getenv, "HARNESS_BIN", "agy")
	harnessArgs := strings.Fields(envOrDefault(getenv, "HARNESS_ARGS", "acp --disable-telemetry --sandbox"))
	harnessAllowUnsandboxed, err := parseBoolEnv(getenv, "HARNESS_ALLOW_UNSANDBOXED", false)
	if err != nil {
		return Config{}, err
	}
	if filepath.Base(harnessBin) == "agy" && !harnessAllowUnsandboxed && hasSandboxDisableFlag(harnessArgs) {
		return Config{}, fmt.Errorf("HARNESS_ARGS disables --sandbox; set HARNESS_ALLOW_UNSANDBOXED=true to opt out explicitly")
	}

	geapBaseURL := strings.TrimSpace(getenv("GEAP_BASE_URL"))
	arBaseURL := strings.TrimSpace(getenv("AGENT_REGISTRY_BASE_URL"))
	arBindingsBaseURL := strings.TrimSpace(getenv("AGENT_REGISTRY_BINDINGS_BASE_URL"))
	arMCPURL := envOrDefault(getenv, "AGENT_REGISTRY_MCP_URL", "https://agentregistry.googleapis.com/mcp")
	otelEndpoint := envOrDefault(getenv, "OTEL_EXPORTER_OTLP_ENDPOINT", "https://telemetry.googleapis.com")
	maBaseURL := strings.TrimSpace(getenv("MODEL_ARMOR_BASE_URL"))
	a2aJWKSURL := strings.TrimSpace(getenv("A2A_JWKS_URL"))
	iapJWKSURL := strings.TrimSpace(getenv("IAP_JWKS_URL"))
	oboAuthManagerBaseURL := strings.TrimSpace(getenv("OBO_AUTH_MANAGER_BASE_URL"))
	wsFirestoreBaseURL := strings.TrimSpace(getenv("WORKSPACE_FIRESTORE_BASE_URL"))

	for _, ep := range []struct {
		key string
		val string
	}{
		{"GEAP_BASE_URL", geapBaseURL},
		{"AGENT_REGISTRY_BASE_URL", arBaseURL},
		{"AGENT_REGISTRY_BINDINGS_BASE_URL", arBindingsBaseURL},
		{"AGENT_REGISTRY_MCP_URL", arMCPURL},
		{"MODEL_ARMOR_BASE_URL", maBaseURL},
		{"EVAL_JUDGE_BASE_URL", evalJudgeBaseURL},
		{"A2A_JWKS_URL", a2aJWKSURL},
		{"IAP_JWKS_URL", iapJWKSURL},
		{"OBO_AUTH_MANAGER_BASE_URL", oboAuthManagerBaseURL},
		{"OBO_STS_TOKEN_ENDPOINT", oboSTSTokenEndpoint},
		{"OBO_USER_ASSERTION_JWKS_URL", oboUserAssertionJWKSURL},
		{"WORKSPACE_FIRESTORE_BASE_URL", wsFirestoreBaseURL},
	} {
		if err := validateEndpointURL(ep.val, ep.key); err != nil {
			return Config{}, err
		}
	}
	if strings.Contains(otelEndpoint, "://") {
		if err := validateEndpointURL(otelEndpoint, "OTEL_EXPORTER_OTLP_ENDPOINT"); err != nil {
			return Config{}, err
		}
	}

	return Config{
		ListenAddr:                     listenAddr,
		Port:                           port,
		LogLevel:                       level,
		HarnessBin:                     harnessBin,
		HarnessArgs:                    harnessArgs,
		HarnessAllowUnsandboxed:        harnessAllowUnsandboxed,
		HarnessAuthMethod:              detectAuthMethod(getenv),
		HarnessModel:                   envOrDefault(getenv, "HARNESS_MODEL", "auto"),
		HarnessAgentFile:               agentFile,
		HarnessAgentCardFile:           agentCardFile,
		HarnessExtendedAgentCardFile:   extendedAgentCardFile,
		HarnessOutputSchemaFile:        outputSchemaFile,
		HarnessOutputSchemaMode:        outputSchemaMode,
		HarnessOutputArtifactName:      outputArtifactName,
		HarnessOutputToolName:          outputToolName,
		HarnessOutputMaxRetries:        outputMaxRetries,
		HarnessOutputMaxBytes:          outputMaxBytes,
		HarnessMaxActiveSessions:       maxActiveSessions,
		HarnessSessionMaxAge:           sessionMaxAge,
		HandsMode:                      handsMode,
		SandboxBin:                     envOrDefault(getenv, "SANDBOX_BIN", "/usr/local/gcp/bin/sandbox"),
		SandboxTemplate:                sandboxTemplate,
		SandboxAllowEgress:             strings.EqualFold(strings.TrimSpace(getenv("SANDBOX_ALLOW_EGRESS")), "true"),
		WorkspaceRoot:                  workspaceRoot,
		StateStoreMode:                 stateMode,
		GEAPAgentEngineID:              geapEngineID,
		GEAPLocation:                   envOrDefault(getenv, "GEAP_LOCATION", envOrDefault(getenv, "GOOGLE_CLOUD_LOCATION", "us-central1")),
		GEAPBaseURL:                    geapBaseURL,
		SessionTTL:                     sessionTTL,
		MemoryBankTTL:                  memoryBankTTL,
		GEAPSyncMemoryBankTTL:          geapSyncMemoryBankTTL,
		StaticSkillsDir:                envOrDefault(getenv, "STATIC_SKILLS_DIR", "./skills"),
		StaticSkillsDirExplicit:        rawStaticSkillsDir != "",
		StaticMCPConfig:                strings.TrimSpace(getenv("STATIC_MCP_CONFIG")),
		AgentRegistryEnabled:           arEnabled,
		AgentRegistryFetchServiceSpecs: arFetchServiceSpecs,
		AgentRegistryBaseURL:           arBaseURL,
		AgentRegistryBindingsBaseURL:   arBindingsBaseURL,
		AgentRegistryBindingsLocation:  envOrDefault(getenv, "AGENT_REGISTRY_BINDINGS_LOCATION", envOrDefault(getenv, "GEAP_LOCATION", "us-central1")),
		AgentRegistrySourceAgentURN:    strings.TrimSpace(getenv("AGENT_REGISTRY_SOURCE_AGENT_URN")),
		AgentRegistryMCPURL:            arMCPURL,
		AgentRegistryLocation:          envOrDefault(getenv, "AGENT_REGISTRY_LOCATION", "global"),
		MCPSchemaEmptySpecPolicy:       mcpSchemaEmptySpecPolicy,
		MCPSchemaAuditDrift:            mcpSchemaAuditDrift,
		MCPEagerServers:                mcpEagerServers,
		GoogleCloudProject:             gcpProject,
		GoogleCloudProjectNumber:       gcpProjectNumber,
		OTelMode:                       otelMode,
		OTelEndpoint:                   otelEndpoint,
		OTelServiceName:                serviceName,
		OTelCaptureContent:             strings.EqualFold(strings.TrimSpace(getenv("OTEL_GENAI_CAPTURE_CONTENT")), "true"),
		ModelArmorEnabled:              maEnabled,
		ModelArmorTemplate:             maTemplate,
		ModelArmorResponseTemplate:     strings.TrimSpace(getenv("MODEL_ARMOR_RESPONSE_TEMPLATE")),
		ModelArmorToolTemplate:         strings.TrimSpace(getenv("MODEL_ARMOR_TOOL_TEMPLATE")),
		ModelArmorScreenToolOutput:     maScreenToolOutput,
		ModelArmorBaseURL:              maBaseURL,
		ModelArmorFailClosed:           maFailClosed,
		AsyncMemoryGeneration:          asyncMemory,
		EvalEnabled:                    evalEnabled,
		EvalSampleRate:                 evalSampleRate,
		EvalSampleOnAnomaly:            evalSampleOnAnomaly,
		EvalJudgeModel:                 envOrDefault(getenv, "EVAL_JUDGE_MODEL", "gemini-4-hydrogen"),
		EvalJudgeLocation:              resolveEvalLocation(getenv),
		EvalJudgeThinkingLevel:         evalJudgeThinkingLevel,
		EvalJudgeBaseURL:               evalJudgeBaseURL,
		PublicBaseURL:                  strings.TrimRight(strings.TrimSpace(getenv("PUBLIC_BASE_URL")), "/"),
		AllowedOrigins:                 allowedOrigins,
		CallerVerifyJWTAudience:        callerAud,
		A2AJWKSURL:                     a2aJWKSURL,
		IAPVerifyJWTAudience:           iapAud,
		IAPJWKSURL:                     iapJWKSURL,
		OBOProvider:                    oboProvider,
		OBOAllowUnverifiedCaller:       oboAllowUnverified,
		OBOAuthManagerBaseURL:          oboAuthManagerBaseURL,
		OBOAuthManagerLocation:         resolveRegionalLocation(getenv, "OBO_AUTH_MANAGER_LOCATION"),
		OBOAuthManagerDefaultProvider:  strings.TrimSpace(getenv("OBO_AUTH_MANAGER_DEFAULT_PROVIDER")),
		OBOAuthManagerContinueURI:      strings.TrimSpace(getenv("OBO_AUTH_MANAGER_CONTINUE_URI")),
		MCPAPIKeyHeadersConfig:         strings.TrimSpace(getenv("MCP_API_KEY_HEADERS_CONFIG")),
		OBOSTSTokenEndpoint:            oboSTSTokenEndpoint,
		OBOSTSAudience:                 strings.TrimSpace(getenv("OBO_STS_AUDIENCE")),
		OBOSTSClientID:                 strings.TrimSpace(getenv("OBO_STS_CLIENT_ID")),
		OBOSTSClientSecret:             getenv("OBO_STS_CLIENT_SECRET"),
		OBOSTSSubjectTokenType:         strings.TrimSpace(getenv("OBO_STS_SUBJECT_TOKEN_TYPE")),
		OBOUserAssertionHeader:         envOrDefault(getenv, "OBO_USER_ASSERTION_HEADER", "X-User-Assertion"),
		OBOUserAssertionMode:           userAssertionMode,
		OBOUserAssertionJWTAudience:    userAssertionAud,
		OBOUserAssertionJWKSURL:        oboUserAssertionJWKSURL,
		OBOTrustedAssertionSubjects:    trustedAssertionSubjects,
		OBOTrustedAssertionCallers:     trustedAssertionCallers,
		OBOAllowedContinueURIs:         oboAllowedContinueURIs,
		OBODirectCallerCallbackOnly:    oboDirectCallerCallbackOnly,
		TurnTimeout:                    turnTimeout,
		MaxToolCallsPerTurn:            maxToolCallsPerTurn,
		MaxTokensPerTurn:               maxTokensPerTurn,
		MaxWorkspaceBytesPerSession:    int64(maxWorkspaceBytes),
		MaxSessionsPerOwner:            maxSessionsPerOwner,
		WorkspacePersistenceEnabled:    wsPersistEnabled,
		WorkspaceFirestoreDatabase:     wsFirestoreDB,
		WorkspaceFirestoreCollection:   wsFirestoreCollection,
		WorkspaceFirestoreBaseURL:      wsFirestoreBaseURL,
		WorkspaceFirestoreTTL:          wsFirestoreTTL,
		WorkspacePersistMaxFileBytes:   wsPersistMaxFileBytes,
		WorkspacePersistMaxFiles:       wsPersistMaxFiles,
	}, nil
}

func detectAuthMethod(getenv func(string) string) string {
	if explicit := strings.TrimSpace(getenv("HARNESS_AUTH_METHOD")); explicit != "" {
		return explicit
	}
	if strings.EqualFold(strings.TrimSpace(getenv("AGY_ADC_AUTH")), "true") &&
		strings.TrimSpace(getenv("GOOGLE_CLOUD_PROJECT")) != "" &&
		strings.TrimSpace(getenv("GOOGLE_CLOUD_LOCATION")) != "" {
		return "agent-platform"
	}
	if strings.TrimSpace(getenv("GEMINI_API_KEY")) != "" {
		return "gemini-api-key"
	}
	return ""
}

func envOrDefault(getenv func(string) string, key, fallback string) string {
	if val := strings.TrimSpace(getenv(key)); val != "" {
		return val
	}
	return fallback
}

func parseBoolEnv(getenv func(string) string, key string, fallback bool) (bool, error) {
	raw := strings.TrimSpace(getenv(key))
	if raw == "" {
		return fallback, nil
	}
	val, err := strconv.ParseBool(strings.ToLower(raw))
	if err != nil {
		return false, fmt.Errorf("invalid %s %q: must be true or false", key, raw)
	}
	return val, nil
}

func resolveRegionalLocation(getenv func(string) string, primaryKey string) string {
	if loc := strings.TrimSpace(getenv(primaryKey)); loc != "" {
		return loc
	}
	if loc := strings.TrimSpace(getenv("GEAP_LOCATION")); loc != "" {
		return loc
	}
	if loc := strings.TrimSpace(getenv("GOOGLE_CLOUD_LOCATION")); loc != "" && !strings.EqualFold(loc, "global") {
		return loc
	}
	return "us-central1"
}

type rawTrustedAssertionCaller struct {
	Subject  string `json:"subject"`
	Mode     string `json:"mode"`
	Audience string `json:"audience"`
	JWKSURL  string `json:"jwks_url"`
	MaxTTL   string `json:"max_ttl"`
}

func parseTrustedAssertionCallers(raw string) ([]TrustedAssertionCaller, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, nil
	}
	if !strings.HasPrefix(trimmed, "[") {
		return nil, fmt.Errorf("invalid OBO_TRUSTED_ASSERTION_CALLERS: must be a JSON array")
	}
	dec := json.NewDecoder(bytes.NewBufferString(trimmed))
	dec.DisallowUnknownFields()
	var entries []rawTrustedAssertionCaller
	if err := dec.Decode(&entries); err != nil {
		return nil, fmt.Errorf("invalid OBO_TRUSTED_ASSERTION_CALLERS: %w", err)
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return nil, fmt.Errorf("invalid OBO_TRUSTED_ASSERTION_CALLERS: unexpected trailing data")
	}
	if len(entries) == 0 {
		return nil, nil
	}
	seen := make(map[string]struct{}, len(entries))
	out := make([]TrustedAssertionCaller, 0, len(entries))
	for i, entry := range entries {
		subject := strings.TrimSpace(entry.Subject)
		if subject == "" {
			return nil, fmt.Errorf("invalid OBO_TRUSTED_ASSERTION_CALLERS[%d]: subject is required", i)
		}
		dedupKey := trustedCallerDedupKey(subject)
		if _, dup := seen[dedupKey]; dup {
			return nil, fmt.Errorf("invalid OBO_TRUSTED_ASSERTION_CALLERS[%d]: duplicate subject %q", i, subject)
		}
		seen[dedupKey] = struct{}{}

		mode := strings.ToLower(strings.TrimSpace(entry.Mode))
		if mode != "iap" && mode != "oidc" && mode != "sa_jwt" {
			return nil, fmt.Errorf("invalid OBO_TRUSTED_ASSERTION_CALLERS[%d]: mode %q must be \"iap\", \"oidc\", or \"sa_jwt\"", i, entry.Mode)
		}
		if mode == "sa_jwt" && !gcpauth.IsServiceAccountEmail(subject) {
			return nil, fmt.Errorf("invalid OBO_TRUSTED_ASSERTION_CALLERS[%d]: sa_jwt mode requires a valid service account email subject", i)
		}
		audience := strings.TrimSpace(entry.Audience)
		if audience == "" {
			return nil, fmt.Errorf("invalid OBO_TRUSTED_ASSERTION_CALLERS[%d]: audience is required", i)
		}
		jwksURL := strings.TrimSpace(entry.JWKSURL)
		if jwksURL != "" {
			if err := validateEndpointURL(jwksURL, fmt.Sprintf("OBO_TRUSTED_ASSERTION_CALLERS[%d].jwks_url", i)); err != nil {
				return nil, err
			}
		}
		var maxTTL time.Duration
		if rawTTL := strings.TrimSpace(entry.MaxTTL); rawTTL != "" {
			if mode != "sa_jwt" {
				return nil, fmt.Errorf("invalid OBO_TRUSTED_ASSERTION_CALLERS[%d]: max_ttl is only supported for mode \"sa_jwt\"", i)
			}
			d, err := parsePositiveDuration(rawTTL, fmt.Sprintf("OBO_TRUSTED_ASSERTION_CALLERS[%d].max_ttl", i))
			if err != nil {
				return nil, err
			}
			if d > gcpauth.MaxAllowedServiceAccountJWTMaxTTL {
				return nil, fmt.Errorf("invalid OBO_TRUSTED_ASSERTION_CALLERS[%d].max_ttl %s: must not exceed %s", i, d, gcpauth.MaxAllowedServiceAccountJWTMaxTTL)
			}
			maxTTL = d
		}
		out = append(out, TrustedAssertionCaller{
			Subject:  subject,
			Mode:     mode,
			Audience: audience,
			JWKSURL:  jwksURL,
			MaxTTL:   maxTTL,
		})
	}
	return out, nil
}

func trustedCallerDedupKey(subject string) string {
	if strings.Contains(subject, "@") {
		return "email:" + strings.ToLower(subject)
	}
	return "sub:" + auth.CanonicalGoogleSubject(subject)
}

func parseAllowedContinueURIs(raw string, onCloudRun bool) ([]string, error) {
	items := parseCSVEnv(raw)
	if len(items) == 0 {
		return nil, nil
	}
	seen := make(map[string]struct{}, len(items))
	out := make([]string, 0, len(items))
	for _, item := range items {
		if err := gcpauth.ValidateContinueURI(item); err != nil {
			return nil, fmt.Errorf("invalid OBO_ALLOWED_CONTINUE_URIS entry %q: %w", item, err)
		}
		if onCloudRun && strings.HasPrefix(strings.ToLower(item), "http://") {
			return nil, fmt.Errorf("invalid OBO_ALLOWED_CONTINUE_URIS entry %q: http:// is disallowed on Cloud Run (must use https://)", item)
		}
		if _, dup := seen[item]; dup {
			continue
		}
		seen[item] = struct{}{}
		out = append(out, item)
	}
	return out, nil
}

func parseCSVEnv(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	var out []string
	for _, part := range strings.Split(raw, ",") {
		if s := strings.TrimSpace(part); s != "" {
			out = append(out, s)
		}
	}
	return out
}

func parseUniqueCSVEnv(raw string) []string {
	parts := parseCSVEnv(raw)
	if len(parts) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(parts))
	out := make([]string, 0, len(parts))
	for _, s := range parts {
		key := strings.ReplaceAll(strings.ToLower(s), "-", "_")
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, s)
	}
	return out
}

func parseAllowedOrigins(raw string) ([]string, error) {
	items := parseCSVEnv(raw)
	if len(items) == 0 {
		return nil, nil
	}
	out := make([]string, 0, len(items))
	for _, item := range items {
		trimmed := strings.TrimRight(item, "/")
		u, err := url.Parse(trimmed)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
			return nil, fmt.Errorf("invalid ALLOWED_ORIGINS entry %q: must be scheme://host", item)
		}
		out = append(out, strings.ToLower(u.Scheme)+"://"+strings.ToLower(u.Host))
	}
	return out, nil
}

func resolveEvalLocation(getenv func(string) string) string {
	if loc := strings.TrimSpace(getenv("EVAL_JUDGE_LOCATION")); loc != "" {
		return loc
	}
	return "global"
}

func parseThinkingLevel(raw string) (string, error) {
	lvl := strings.ToUpper(strings.TrimSpace(raw))
	switch lvl {
	case "MINIMAL", "LOW", "MEDIUM", "HIGH", "NONE":
		return lvl, nil
	default:
		return "", fmt.Errorf("invalid EVAL_JUDGE_THINKING_LEVEL %q: must be MINIMAL, LOW, MEDIUM, HIGH, or NONE", raw)
	}
}

func parseSampleRate(raw string) (float64, error) {
	v, err := strconv.ParseFloat(strings.TrimSpace(raw), 64)
	if err != nil || v < 0 || v > 1 {
		return 0, fmt.Errorf("invalid EVAL_SAMPLE_RATE %q: must be a float between 0.0 and 1.0", raw)
	}
	return v, nil
}

func parsePort(raw string) (int, error) {
	port, err := strconv.Atoi(raw)
	if err != nil || port < 1 || port > 65535 {
		return 0, fmt.Errorf("invalid PORT %q: must be an integer between 1 and 65535", raw)
	}
	return port, nil
}

func parsePositiveInt(raw, key string) (int, error) {
	n, err := strconv.Atoi(raw)
	if err != nil || n < 1 {
		return 0, fmt.Errorf("invalid %s %q: must be a positive integer", key, raw)
	}
	return n, nil
}

func parseNonNegativeInt(raw, key string) (int, error) {
	n, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || n < 0 {
		return 0, fmt.Errorf("invalid %s %q: must be a non-negative integer", key, raw)
	}
	return n, nil
}

func parsePositiveDuration(raw, key string) (time.Duration, error) {
	d, err := time.ParseDuration(strings.TrimSpace(raw))
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("invalid %s %q: must be a positive duration (e.g. 240s)", key, raw)
	}
	return d, nil
}

func parseSessionTTL(raw string) (time.Duration, error) {
	d, err := time.ParseDuration(strings.TrimSpace(raw))
	if err != nil {
		return 0, fmt.Errorf("invalid SESSION_TTL %q: must be a Go duration (e.g. 1440h, 24h, or 0 to disable)", raw)
	}
	if err := state.ValidateSessionTTL(d); err != nil {
		return 0, fmt.Errorf("invalid SESSION_TTL %q: %w", raw, err)
	}
	return d, nil
}

func parseMemoryBankTTL(raw string) (time.Duration, error) {
	d, err := time.ParseDuration(strings.TrimSpace(raw))
	if err != nil {
		return 0, fmt.Errorf("invalid MEMORY_BANK_TTL %q: must be a Go duration (e.g. 1440h, 720h, or 0 to disable)", raw)
	}
	if err := state.ValidateMemoryBankTTL(d); err != nil {
		return 0, fmt.Errorf("invalid MEMORY_BANK_TTL %q: %w", raw, err)
	}
	return d, nil
}

func parseNonNegativeDuration(raw, key string) (time.Duration, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "0" {
		return 0, nil
	}
	d, err := time.ParseDuration(trimmed)
	if err != nil || d < 0 {
		return 0, fmt.Errorf("invalid %s %q: must be a non-negative duration (e.g. 1440h, 0)", key, raw)
	}
	return d, nil
}

func parseBoundedInt(raw, key string, minVal, maxVal int) (int, error) {
	n, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil || n < minVal || n > maxVal {
		return 0, fmt.Errorf("invalid %s %q: must be an integer between %d and %d", key, raw, minVal, maxVal)
	}
	return n, nil
}

func parseBoundedInt64(raw, key string, minVal, maxVal int64) (int64, error) {
	n, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
	if err != nil || n < minVal || n > maxVal {
		return 0, fmt.Errorf("invalid %s %q: must be an integer between %d and %d", key, raw, minVal, maxVal)
	}
	return n, nil
}

func parseFirestoreSegment(raw, key string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" || s == "." || s == ".." || strings.ContainsAny(s, "/\\?# \t\r\n") {
		return "", fmt.Errorf("invalid %s %q: must be a single Firestore path segment", key, raw)
	}
	return s, nil
}
func parseSessionMaxAge(raw string) (time.Duration, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "0" || trimmed == "0s" {
		return -1, nil // explicitly disable TTL refresh
	}
	d, err := time.ParseDuration(trimmed)
	if err != nil || d < 0 {
		return 0, fmt.Errorf("invalid HARNESS_SESSION_MAX_AGE %q: must be a non-negative duration (e.g. 45m, 0)", raw)
	}
	return d, nil
}

func resolveAgentFile(getenv func(string) string) string {
	raw := strings.TrimSpace(getenv("HARNESS_AGENT_FILE"))
	if strings.EqualFold(raw, "none") {
		return ""
	}
	if raw != "" {
		return raw
	}
	if _, err := os.Stat("./agents/default.md"); err == nil {
		return "./agents/default.md"
	}
	return ""
}

func parseLogLevel(raw string) (slog.Level, error) {
	switch strings.ToLower(raw) {
	case "debug":
		return slog.LevelDebug, nil
	case "info":
		return slog.LevelInfo, nil
	case "warn", "warning":
		return slog.LevelWarn, nil
	case "error":
		return slog.LevelError, nil
	default:
		return slog.LevelInfo, fmt.Errorf("invalid LOG_LEVEL %q: must be debug, info, warn, or error", raw)
	}
}

func validateEndpointURL(raw, key string) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}
	u, err := url.Parse(trimmed)
	if err != nil || strings.TrimSpace(u.Hostname()) == "" {
		return fmt.Errorf("invalid %s %q: must be a valid https:// URL", key, raw)
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return nil
	case "http":
		if isLoopbackListenAddr(u.Hostname()) {
			return nil
		}
		return fmt.Errorf("invalid %s %q: http:// is only allowed for loopback hosts (localhost, 127.0.0.1, ::1)", key, raw)
	default:
		return fmt.Errorf("invalid %s %q: unsupported scheme %q (must use https://)", key, raw, u.Scheme)
	}
}

func isLoopbackListenAddr(addr string) bool {
	host := strings.TrimSpace(addr)
	if host == "" {
		return false
	}
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	} else {
		host = strings.TrimPrefix(strings.TrimSuffix(host, "]"), "[")
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func hasSandboxDisableFlag(args []string) bool {
	for _, a := range args {
		if a == "--no-sandbox" {
			return true
		}
		if val, ok := strings.CutPrefix(a, "--sandbox="); ok {
			switch strings.ToLower(strings.TrimSpace(val)) {
			case "false", "0", "no", "off":
				return true
			}
		}
	}
	return false
}
