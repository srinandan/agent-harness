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

package auth

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// AuthMode values controlling how the loopback MCP Auth Proxy authenticates
// outbound requests to an upstream MCP server.
const (
	ModeNone          = "none"
	ModePlatformADC   = "platform_adc"
	ModeGoogleIDToken = "google_id_token"
	ModeAuthManager   = "auth_manager"
	ModeOBO           = "obo"
)

// Sentinel errors returned by OBOTokenProvider implementations.
var (
	ErrConsentRequired  = errors.New("user consent required")
	ErrConsentRejected  = errors.New("user consent rejected")
	ErrUnauthenticated  = errors.New("verified caller identity required for OBO token resolution")
	ErrProviderDisabled = errors.New("OBO token provider is not configured")
	ErrInvalidRequest   = errors.New("invalid auth request")
)

// CallerIdentity identifies the verified end user or calling application for
// the current request/turn.
type CallerIdentity struct {
	Subject       string
	Email         string
	EmailVerified bool
	Assertion     string
}

const googleSubjectPrefix = "accounts.google.com:"

// CanonicalGoogleSubject normalizes a bare Google OIDC subject ID to match
// Google Cloud IAP's "accounts.google.com:<sub>" format so direct IAP and
// BFF Google OIDC callers share one session and consent namespace.
func CanonicalGoogleSubject(sub string) string {
	s := strings.TrimSpace(sub)
	if s == "" || strings.Contains(s, ":") {
		return s
	}
	return googleSubjectPrefix + s
}

// SubjectHash returns a truncated, non-reversible SHA-256 hex fingerprint of
// subject suitable for OpenTelemetry spans and structured logs without
// recording raw PII.
func SubjectHash(subject string) string {
	s := strings.TrimSpace(subject)
	if s == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:8])
}

// NormalizeMode validates and canonicalizes an MCP server auth_mode value.
func NormalizeMode(raw string) (string, error) {
	mode := strings.ToLower(strings.TrimSpace(raw))
	switch mode {
	case "", ModeNone:
		return ModeNone, nil
	case ModePlatformADC:
		return ModePlatformADC, nil
	case ModeGoogleIDToken:
		return ModeGoogleIDToken, nil
	case ModeAuthManager:
		return ModeAuthManager, nil
	case ModeOBO:
		return ModeOBO, nil
	default:
		return "", fmt.Errorf("invalid mcp auth_mode %q: must be %q, %q, %q, %q, or %q", raw, ModeNone, ModePlatformADC, ModeGoogleIDToken, ModeAuthManager, ModeOBO)
	}
}

// OBOContext carries the non-secret per-request parameters needed to broker an
// On-Behalf-Of or vaulted Auth Manager credential for a target MCP server.
type OBOContext struct {
	Caller                 CallerIdentity
	SessionID              string
	ServerName             string
	TargetURL              string
	AuthProviderID         string
	HeaderName             string // optional fallback header (e.g., "X-Goog-Api-Key") when provider omits header
	Audience               string
	Scopes                 []string
	ContinueURI            string
	ForceRefreshToken      string
	AllowAgentUserFallback bool // true only for agent-scoped auth_manager mode (API key / 2LO)
}

// TokenResult holds a resolved short-lived credential ready to be injected into
// an outbound HTTP request by the loopback MCP Auth Proxy.
type TokenResult struct {
	AccessToken  string
	TokenType    string // defaults to "Bearer" when HeaderName is Authorization
	HeaderName   string // defaults to "Authorization"
	ExpiresAt    time.Time
	ExtraHeaders map[string]string
}

// Apply writes the credential and any extra headers onto req without leaking
// existing inbound Authorization headers.
func (r TokenResult) Apply(req *http.Request) {
	if req == nil {
		return
	}
	for k, v := range r.ExtraHeaders {
		if strings.TrimSpace(k) != "" && v != "" {
			req.Header.Set(k, v)
		}
	}
	tok := strings.TrimSpace(r.AccessToken)
	if tok == "" {
		return
	}
	header := strings.TrimSpace(r.HeaderName)
	typ := strings.TrimSpace(r.TokenType)
	if before, after, ok := strings.Cut(header, ":"); ok {
		header = strings.TrimSpace(before)
		if typ == "" {
			typ = strings.TrimSpace(after)
		}
	}
	if header == "" {
		header = "Authorization"
	}
	if strings.EqualFold(header, "Authorization") && !hasAuthSchemePrefix(tok) {
		if typ == "" {
			typ = "Bearer"
		}
		req.Header.Set(header, typ+" "+tok)
		return
	}
	req.Header.Set(header, tok)
}

func hasAuthSchemePrefix(val string) bool {
	scheme, rest, ok := strings.Cut(val, " ")
	if !ok || strings.TrimSpace(rest) == "" {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(scheme)) {
	case "bearer", "basic", "token", "apikey", "dpop":
		return true
	default:
		return false
	}
}

// ConsentRequiredError signals that an OBO data-plane MCP call requires
// interactive 3-legged OAuth user consent before credentials can be issued.
type ConsentRequiredError struct {
	ServerName     string
	AuthProviderID string
	ConsentURL     string
	ConsentNonce   string
	UID            string
	Message        string
}

// Error formats a non-secret human-readable consent requirement message.
func (e *ConsentRequiredError) Error() string {
	if strings.TrimSpace(e.Message) != "" {
		return e.Message
	}
	if strings.TrimSpace(e.ServerName) != "" {
		return fmt.Sprintf("user authorization required for MCP server %q", e.ServerName)
	}
	return ErrConsentRequired.Error()
}

// Unwrap allows errors.Is(err, ErrConsentRequired) matching.
func (e *ConsentRequiredError) Unwrap() error {
	return ErrConsentRequired
}

// FinalizeConsentRequest carries the verified caller identity and redirect
// parameters required to complete an interactive 3-legged OAuth handshake.
type FinalizeConsentRequest struct {
	Caller                CallerIdentity
	AuthProviderID        string
	UserIDValidationState string
	ConsentNonce          string
}

// ConsentFinalizer is an optional interface implemented by OBOTokenProvider
// backends (such as AuthManagerProvider) that require a post-redirect
// finalize call after interactive 3LO user consent.
type ConsentFinalizer interface {
	Finalize(ctx context.Context, req FinalizeConsentRequest) error
}

// OBOTokenProvider resolves per-turn On-Behalf-Of credentials for data-plane
// MCP servers behind a swappable Go seam (ADR-0014).
type OBOTokenProvider interface {
	Name() string
	Resolve(ctx context.Context, req OBOContext) (TokenResult, error)
}

// DisabledProvider is returned when OBO brokering is not configured; any OBO
// server request fails closed with ErrProviderDisabled.
type DisabledProvider struct{}

// Name returns "none".
func (DisabledProvider) Name() string { return ModeNone }

// Resolve fails closed with ErrProviderDisabled.
func (DisabledProvider) Resolve(_ context.Context, req OBOContext) (TokenResult, error) {
	return TokenResult{}, fmt.Errorf("resolve OBO token for %q: %w", req.ServerName, ErrProviderDisabled)
}
