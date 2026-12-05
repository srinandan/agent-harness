package config

import (
	"fmt"
	"log/slog"
	"os"
	"strconv"
	"strings"
)

// Config holds validated runtime settings for the control plane.
type Config struct {
	Port                  int
	LogLevel              slog.Level
	HarnessBin            string
	HarnessArgs           []string
	HarnessAuthMethod     string
	HandsMode             string
	SandboxBin            string
	SandboxTemplate       string
	SandboxAllowEgress    bool
	WorkspaceRoot         string
	StateStoreMode        string
	GEAPAgentEngineID     string
	GEAPLocation          string
	GEAPBaseURL           string
	StaticSkillsDir       string
	StaticMCPConfig       string
	AgentRegistryEnabled  bool
	AgentRegistryBaseURL  string
	AgentRegistryMCPURL   string
	AgentRegistryLocation string
	GoogleCloudProject    string
	GoogleCloudLocation   string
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

	handsMode := strings.ToLower(envOrDefault(getenv, "HANDS_MODE", "local"))
	if handsMode != "local" && handsMode != "cloudrun" {
		return Config{}, fmt.Errorf("invalid HANDS_MODE %q: must be \"local\" or \"cloudrun\"", handsMode)
	}

	stateMode := strings.ToLower(envOrDefault(getenv, "STATE_STORE_MODE", "memory"))
	if stateMode != "memory" && stateMode != "geap" {
		return Config{}, fmt.Errorf("invalid STATE_STORE_MODE %q: must be \"memory\" or \"geap\"", stateMode)
	}

	workspaceRoot := envOrDefault(getenv, "SANDBOX_WORKSPACE_ROOT", "/tmp/antigravity-workspaces")
	if strings.TrimSpace(workspaceRoot) == "" {
		return Config{}, fmt.Errorf("SANDBOX_WORKSPACE_ROOT must not be empty")
	}

	sandboxTemplate := envOrDefault(getenv, "SANDBOX_TEMPLATE", "hands-python")
	if handsMode == "cloudrun" && strings.TrimSpace(sandboxTemplate) == "" {
		return Config{}, fmt.Errorf("SANDBOX_TEMPLATE is required when HANDS_MODE=cloudrun")
	}

	arEnabled := strings.EqualFold(strings.TrimSpace(getenv("AGENT_REGISTRY_ENABLED")), "true")
	gcpProject := strings.TrimSpace(getenv("GOOGLE_CLOUD_PROJECT"))
	geapEngineID := strings.TrimSpace(getenv("GEAP_AGENT_ENGINE_ID"))
	if arEnabled && gcpProject == "" {
		return Config{}, fmt.Errorf("GOOGLE_CLOUD_PROJECT is required when AGENT_REGISTRY_ENABLED=true")
	}
	if stateMode == "geap" && (gcpProject == "" || geapEngineID == "") {
		return Config{}, fmt.Errorf("GOOGLE_CLOUD_PROJECT and GEAP_AGENT_ENGINE_ID are required when STATE_STORE_MODE=geap")
	}

	return Config{
		Port:                  port,
		LogLevel:              level,
		HarnessBin:            envOrDefault(getenv, "HARNESS_BIN", "agy"),
		HarnessArgs:           strings.Fields(envOrDefault(getenv, "HARNESS_ARGS", "acp --disable-telemetry --sandbox")),
		HarnessAuthMethod:     detectAuthMethod(getenv),
		HandsMode:             handsMode,
		SandboxBin:            envOrDefault(getenv, "SANDBOX_BIN", "/usr/local/gcp/bin/sandbox"),
		SandboxTemplate:       sandboxTemplate,
		SandboxAllowEgress:    strings.EqualFold(strings.TrimSpace(getenv("SANDBOX_ALLOW_EGRESS")), "true"),
		WorkspaceRoot:         workspaceRoot,
		StateStoreMode:        stateMode,
		GEAPAgentEngineID:     geapEngineID,
		GEAPLocation:          envOrDefault(getenv, "GEAP_LOCATION", envOrDefault(getenv, "GOOGLE_CLOUD_LOCATION", "us-central1")),
		GEAPBaseURL:           strings.TrimSpace(getenv("GEAP_BASE_URL")),
		StaticSkillsDir:       envOrDefault(getenv, "STATIC_SKILLS_DIR", "./skills"),
		StaticMCPConfig:       strings.TrimSpace(getenv("STATIC_MCP_CONFIG")),
		AgentRegistryEnabled:  arEnabled,
		AgentRegistryBaseURL:  strings.TrimSpace(getenv("AGENT_REGISTRY_BASE_URL")),
		AgentRegistryMCPURL:   envOrDefault(getenv, "AGENT_REGISTRY_MCP_URL", "https://agentregistry.googleapis.com/mcp"),
		AgentRegistryLocation: envOrDefault(getenv, "AGENT_REGISTRY_LOCATION", "global"),
		GoogleCloudProject:    gcpProject,
		GoogleCloudLocation:   envOrDefault(getenv, "GOOGLE_CLOUD_LOCATION", "us-central1"),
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

func parsePort(raw string) (int, error) {
	port, err := strconv.Atoi(raw)
	if err != nil || port < 1 || port > 65535 {
		return 0, fmt.Errorf("invalid PORT %q: must be an integer between 1 and 65535", raw)
	}
	return port, nil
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
