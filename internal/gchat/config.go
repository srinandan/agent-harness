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

package gchat

import (
	"fmt"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/srinandan/agent-harness/internal/auth"
	"github.com/srinandan/agent-harness/internal/gcpauth"
)

const (
	OIDCVerifyStrict = "strict_oidc"
	// OIDCVerifyCloudRunIAM relies on Cloud Run IAM (roles/run.invoker) as the
	// trust boundary and accepts GFE-stripped SIGNATURE_REMOVED_BY_GOOGLE tokens.
	// GCHAT_ALLOWED_CALLER_EMAILS does not defend against another run.routes.invoke
	// holder sending X-Serverless-Authorization plus a forged
	// Authorization: Bearer ...SIGNATURE_REMOVED_BY_GOOGLE token; use strict_oidc
	// behind invoker-iam-disabled when sharing a project with untrusted
	// run.routes.invoke principals.
	OIDCVerifyCloudRunIAM = "cloud_run_iam"
	OIDCVerifyNone        = "none"

	AsyncModeCardRefresh = "card_refresh"
	AsyncModeChatAPI     = "chat_api"

	UserAssertionModeSAJWT   = "sa_jwt"
	UserAssertionModeIDToken = "user_id_token"

	DefaultUserAssertionHeader = "X-User-Assertion"
	DefaultUserAssertionTTL    = gcpauth.DefaultSignJWTTTL
	MinUserAssertionTTL        = gcpauth.MinSignJWTTTL
	MaxUserAssertionTTL        = gcpauth.MaxSignJWTTTL

	DefaultChatAPIBaseURL  = "https://chat.googleapis.com/v1"
	DefaultOTLPEndpoint    = "https://telemetry.googleapis.com"
	DefaultOTelServiceName = "agent-harness-gchat"
	DefaultSyncBudget      = 15 * time.Second
	MaxSyncBudget          = 25 * time.Second
	DefaultRequestTimeout  = 240 * time.Second
	DefaultTaskTTL         = 30 * time.Minute
	DefaultMaxInflight     = 64
	DefaultMaxBodyBytes    = int64(1 << 20) // 1 MiB
	DefaultAgentCardMaxAge = 5 * time.Minute
)

// Config holds validated runtime configuration for cmd/gchat-adapter.
type Config struct {
	Port     string
	LogLevel string

	// Brain A2A v1.0 target configuration.
	A2ATargetURL      string
	A2AIAPAudience    string
	A2AUseCloudRunIAM bool
	A2ARequestTimeout time.Duration

	// Inbound Google Workspace Add-on request verification.
	OIDCVerifyMode      string
	HTTPEndpoint        string
	AllowedCallerEmails []string
	OIDCJWKSURL         string

	// Delegated per-user assertion settings for multi-user 3LO OBO.
	UserAssertionMode         string
	UserAssertionHeader       string
	UserAssertionAudience     string
	UserAssertionTTL          time.Duration
	UserAssertionSAEmail      string
	AuthContinueURI           string
	AllowSAJWTWithCloudRunIAM bool

	// Delivery mode and Google Chat REST API settings.
	AsyncMode        string
	SyncBudget       time.Duration
	ChatAPIBaseURL   string
	MultiuserSpaces  bool
	AllowSharedSA3LO bool
	WelcomeMessage   string
	CardTitle        string
	MaxInflightTasks int
	TaskTTL          time.Duration
	MaxBodyBytes     int64

	// OpenTelemetry export settings (shared with internal/telemetry).
	OTelMode            string
	OTelEndpoint        string
	OTelServiceName     string
	GoogleCloudProject  string
	GoogleCloudLocation string
}

// LoadConfig reads and validates adapter configuration from environment variables.
func LoadConfig() (Config, error) {
	targetURL := strings.TrimRight(envString("A2A_TARGET_URL", ""), "/")
	cfg := Config{
		Port:                      envString("PORT", "8080"),
		LogLevel:                  strings.ToLower(envString("LOG_LEVEL", "info")),
		A2ATargetURL:              targetURL,
		A2AIAPAudience:            envString("A2A_IAP_AUDIENCE", ""),
		A2AUseCloudRunIAM:         envBool("A2A_USE_CLOUD_RUN_IAM", false),
		OIDCVerifyMode:            strings.ToLower(envString("GCHAT_OIDC_VERIFY", OIDCVerifyStrict)),
		HTTPEndpoint:              strings.TrimSpace(os.Getenv("GCHAT_HTTP_ENDPOINT")),
		AllowedCallerEmails:       parseCSV(os.Getenv("GCHAT_ALLOWED_CALLER_EMAILS")),
		OIDCJWKSURL:               strings.TrimSpace(os.Getenv("GCHAT_OIDC_JWKS_URL")),
		UserAssertionMode:         strings.ToLower(strings.TrimSpace(os.Getenv("GCHAT_USER_ASSERTION_MODE"))),
		UserAssertionHeader:       envString("GCHAT_USER_ASSERTION_HEADER", DefaultUserAssertionHeader),
		UserAssertionAudience:     envString("GCHAT_USER_ASSERTION_AUDIENCE", targetURL),
		UserAssertionSAEmail:      strings.TrimSpace(os.Getenv("GCHAT_USER_ASSERTION_SA_EMAIL")),
		AuthContinueURI:           strings.TrimSpace(os.Getenv("GCHAT_AUTH_CONTINUE_URI")),
		AllowSAJWTWithCloudRunIAM: envBool("GCHAT_ALLOW_SA_JWT_WITH_CLOUD_RUN_IAM", false),
		AsyncMode:                 strings.ToLower(envString("GCHAT_ASYNC_MODE", AsyncModeCardRefresh)),
		ChatAPIBaseURL:            strings.TrimRight(envString("GCHAT_API_BASE_URL", DefaultChatAPIBaseURL), "/"),
		MultiuserSpaces:           envBool("GCHAT_MULTIUSER_SPACES", false),
		AllowSharedSA3LO:          envBool("GCHAT_ALLOW_SHARED_SA_3LO", false),
		WelcomeMessage:            strings.TrimSpace(os.Getenv("GCHAT_WELCOME_MESSAGE")),
		CardTitle:                 strings.TrimSpace(os.Getenv("GCHAT_CARD_TITLE")),
		MaxInflightTasks:          envInt("GCHAT_MAX_INFLIGHT_TASKS", DefaultMaxInflight),
		MaxBodyBytes:              int64(envInt("GCHAT_MAX_BODY_BYTES", int(DefaultMaxBodyBytes))),
		OTelMode:                  strings.ToLower(envString("OTEL_MODE", "noop")),
		OTelEndpoint:              envString("OTEL_EXPORTER_OTLP_ENDPOINT", DefaultOTLPEndpoint),
		OTelServiceName:           envString("OTEL_SERVICE_NAME", envString("K_SERVICE", DefaultOTelServiceName)),
		GoogleCloudProject:        strings.TrimSpace(os.Getenv("GOOGLE_CLOUD_PROJECT")),
		GoogleCloudLocation:       strings.TrimSpace(os.Getenv("GOOGLE_CLOUD_LOCATION")),
	}

	var err error
	cfg.A2ARequestTimeout, err = envDuration("A2A_REQUEST_TIMEOUT", DefaultRequestTimeout)
	if err != nil {
		return Config{}, fmt.Errorf("A2A_REQUEST_TIMEOUT: %w", err)
	}
	cfg.SyncBudget, err = envDuration("GCHAT_SYNC_BUDGET", DefaultSyncBudget)
	if err != nil {
		return Config{}, fmt.Errorf("GCHAT_SYNC_BUDGET: %w", err)
	}
	cfg.TaskTTL, err = envDuration("GCHAT_TASK_TTL", DefaultTaskTTL)
	if err != nil {
		return Config{}, fmt.Errorf("GCHAT_TASK_TTL: %w", err)
	}
	rawAssertionTTL, err := envDuration("GCHAT_USER_ASSERTION_TTL", DefaultUserAssertionTTL)
	if err != nil {
		return Config{}, fmt.Errorf("GCHAT_USER_ASSERTION_TTL: %w", err)
	}
	cfg.UserAssertionTTL = gcpauth.ClampSignJWTTTL(rawAssertionTTL)

	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// Validate enforces configuration invariants at startup.
func (c Config) Validate() error {
	if c.A2ATargetURL == "" {
		return fmt.Errorf("A2A_TARGET_URL is required")
	}
	if err := validateTargetURL(c.A2ATargetURL); err != nil {
		return fmt.Errorf("A2A_TARGET_URL: %w", err)
	}
	if c.A2ARequestTimeout < 5*time.Second || c.A2ARequestTimeout > 300*time.Second {
		return fmt.Errorf("A2A_REQUEST_TIMEOUT must be between 5s and 300s")
	}

	switch c.OIDCVerifyMode {
	case OIDCVerifyStrict, OIDCVerifyCloudRunIAM:
		if err := ValidateHTTPSURL(c.HTTPEndpoint); err != nil {
			return fmt.Errorf("GCHAT_HTTP_ENDPOINT must be a valid https:// URL when GCHAT_OIDC_VERIFY=%s: %w", c.OIDCVerifyMode, err)
		}
		if len(c.AllowedCallerEmails) == 0 {
			return fmt.Errorf("GCHAT_ALLOWED_CALLER_EMAILS is required when GCHAT_OIDC_VERIFY=%s", c.OIDCVerifyMode)
		}
	case OIDCVerifyNone:
		if c.HTTPEndpoint != "" {
			if err := validateTargetURL(c.HTTPEndpoint); err != nil {
				return fmt.Errorf("GCHAT_HTTP_ENDPOINT: %w", err)
			}
		}
	default:
		return fmt.Errorf("GCHAT_OIDC_VERIFY must be %q, %q, or %q", OIDCVerifyStrict, OIDCVerifyCloudRunIAM, OIDCVerifyNone)
	}

	switch c.AsyncMode {
	case AsyncModeCardRefresh, AsyncModeChatAPI:
	default:
		return fmt.Errorf("GCHAT_ASYNC_MODE must be %q or %q", AsyncModeCardRefresh, AsyncModeChatAPI)
	}

	if c.SyncBudget <= 0 || c.SyncBudget > MaxSyncBudget {
		return fmt.Errorf("GCHAT_SYNC_BUDGET must be > 0 and <= %s", MaxSyncBudget)
	}
	if err := validateTargetURL(c.ChatAPIBaseURL); err != nil {
		return fmt.Errorf("GCHAT_API_BASE_URL: %w", err)
	}
	if c.OIDCJWKSURL != "" {
		if err := validateTargetURL(c.OIDCJWKSURL); err != nil {
			return fmt.Errorf("GCHAT_OIDC_JWKS_URL: %w", err)
		}
	}
	if c.MaxInflightTasks <= 0 || c.MaxInflightTasks > 1000 {
		return fmt.Errorf("GCHAT_MAX_INFLIGHT_TASKS must be between 1 and 1000")
	}
	if c.TaskTTL <= 0 {
		return fmt.Errorf("GCHAT_TASK_TTL must be positive")
	}
	if c.MaxBodyBytes <= 0 || c.MaxBodyBytes > 10<<20 {
		return fmt.Errorf("GCHAT_MAX_BODY_BYTES must be between 1 and %d", 10<<20)
	}
	if err := c.validateUserAssertion(); err != nil {
		return err
	}
	otelMode := strings.ToLower(strings.TrimSpace(c.OTelMode))
	switch otelMode {
	case "", "noop", "stdout", "otlp":
	default:
		return fmt.Errorf("invalid OTEL_MODE %q: must be \"noop\", \"stdout\", or \"otlp\"", c.OTelMode)
	}
	if otelMode == "otlp" && strings.TrimSpace(c.OTelEndpoint) != "" {
		if err := gcpauth.ValidateEndpointURL(c.OTelEndpoint); err != nil {
			return fmt.Errorf("OTEL_EXPORTER_OTLP_ENDPOINT: %w", err)
		}
	}
	return nil
}

func (c Config) validateUserAssertion() error {
	switch c.UserAssertionMode {
	case "", UserAssertionModeSAJWT, UserAssertionModeIDToken:
	default:
		return fmt.Errorf("GCHAT_USER_ASSERTION_MODE must be empty, %q, or %q", UserAssertionModeSAJWT, UserAssertionModeIDToken)
	}
	if c.UserAssertionMode != "" && c.OIDCVerifyMode == OIDCVerifyNone {
		return fmt.Errorf("GCHAT_USER_ASSERTION_MODE=%s cannot be enabled when GCHAT_OIDC_VERIFY=none", c.UserAssertionMode)
	}
	if c.UserAssertionMode == UserAssertionModeSAJWT && c.OIDCVerifyMode == OIDCVerifyCloudRunIAM && !c.AllowSAJWTWithCloudRunIAM {
		return fmt.Errorf("GCHAT_USER_ASSERTION_MODE=sa_jwt with GCHAT_OIDC_VERIFY=cloud_run_iam requires GCHAT_ALLOW_SA_JWT_WITH_CLOUD_RUN_IAM=true (or use GCHAT_OIDC_VERIFY=strict_oidc)")
	}
	if hdr := strings.TrimSpace(c.UserAssertionHeader); hdr != "" && !strings.EqualFold(hdr, DefaultUserAssertionHeader) {
		if _, err := auth.ValidateForwardHeader(hdr); err != nil {
			return fmt.Errorf("GCHAT_USER_ASSERTION_HEADER: %w", err)
		}
	}
	if c.UserAssertionTTL != 0 && (c.UserAssertionTTL < MinUserAssertionTTL || c.UserAssertionTTL > MaxUserAssertionTTL) {
		return fmt.Errorf("GCHAT_USER_ASSERTION_TTL must be between %s and %s", MinUserAssertionTTL, MaxUserAssertionTTL)
	}
	if c.UserAssertionSAEmail != "" && !gcpauth.IsServiceAccountEmail(c.UserAssertionSAEmail) {
		return fmt.Errorf("GCHAT_USER_ASSERTION_SA_EMAIL must be a valid service account email")
	}
	if strings.TrimSpace(c.AuthContinueURI) != "" {
		if err := gcpauth.ValidateContinueURI(c.AuthContinueURI); err != nil {
			return fmt.Errorf("GCHAT_AUTH_CONTINUE_URI: %w", err)
		}
	}
	return nil
}

// ActionEndpoint returns the URL placed in Card v2 onClick.action.function.
func (c Config) ActionEndpoint() string {
	return c.HTTPEndpoint
}

// ValidateHTTPSURL requires an https:// URL with a non-empty hostname.
func ValidateHTTPSURL(raw string) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return fmt.Errorf("url is empty")
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return fmt.Errorf("invalid url: %w", err)
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return fmt.Errorf("scheme must be https")
	}
	if strings.TrimSpace(u.Hostname()) == "" {
		return fmt.Errorf("hostname is required")
	}
	return nil
}

// validateTargetURL allows https:// URLs or http:// loopback URLs for local dev/tests.
func validateTargetURL(raw string) error {
	trimmed := strings.TrimSpace(raw)
	u, err := url.Parse(trimmed)
	if err != nil {
		return fmt.Errorf("invalid url: %w", err)
	}
	host := strings.TrimSpace(u.Hostname())
	if host == "" {
		return fmt.Errorf("hostname is required")
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return nil
	case "http":
		if host == "localhost" {
			return nil
		}
		if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
			return nil
		}
		return fmt.Errorf("http scheme is only allowed for loopback addresses")
	default:
		return fmt.Errorf("unsupported scheme %q", u.Scheme)
	}
}

func envString(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func envBool(key string, fallback bool) bool {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	b, err := strconv.ParseBool(strings.ToLower(v))
	if err != nil {
		return fallback
	}
	return b
}

func envInt(key string, fallback int) int {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return fallback
	}
	return n
}

func envDuration(key string, fallback time.Duration) (time.Duration, error) {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback, nil
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		return 0, fmt.Errorf("invalid duration %q: %w", v, err)
	}
	return d, nil
}

func parseCSV(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		trimmed := strings.ToLower(strings.TrimSpace(p))
		if trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}
