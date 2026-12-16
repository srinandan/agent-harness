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
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/srinandan/agent-harness/internal/gcpauth"
)

const (
	// DefaultAuthManagerBaseURL is the Google Cloud Agent Identity Credentials
	// API endpoint for RetrieveCredentials.
	DefaultAuthManagerBaseURL = "https://agentidentitycredentials.googleapis.com"
	maxAuthResponseBytes      = 1 << 20 // 1 MiB
)

var (
	authProviderShortIDPattern  = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$`)
	authProviderResourcePattern = regexp.MustCompile(`^projects/([a-z0-9][a-z0-9-]{0,62})/locations/([a-z0-9-]{1,63})/authProviders/([a-zA-Z0-9][a-zA-Z0-9._-]{0,127})$`)
	defaultPendingBackoffs      = []time.Duration{
		500 * time.Millisecond,
		1 * time.Second,
		2 * time.Second,
		4 * time.Second,
	}
)

// AuthManagerConfig configures AuthManagerProvider.
type AuthManagerConfig struct {
	ProjectID             string
	Location              string
	BaseURL               string
	DefaultAuthProviderID string
	ContinueURI           string
	HTTPClient            *http.Client
	Tokens                gcpauth.TokenProvider
	PendingBackoffs       []time.Duration
	APIKeyHeaders         APIKeyHeaderMap
}

// AuthManagerProvider calls Google Cloud Agent Identity Auth Manager
// (agentidentitycredentials.googleapis.com/v1/.../credentials:retrieve) using
// the Brain's Agent Identity (ADC) and the verified caller's userId.
type AuthManagerProvider struct {
	projectID             string
	location              string
	baseURL               string
	defaultAuthProviderID string
	continueURI           string
	httpClient            *http.Client
	tokens                gcpauth.TokenProvider
	pendingBackoffs       []time.Duration
	apiKeyHeaders         APIKeyHeaderMap
}

// NewAuthManagerProvider constructs a validated Agent Identity Auth Manager
// OBOTokenProvider.
func NewAuthManagerProvider(cfg AuthManagerConfig) (*AuthManagerProvider, error) {
	baseURL := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	if baseURL == "" {
		baseURL = DefaultAuthManagerBaseURL
	}
	if err := gcpauth.ValidateEndpointURL(baseURL); err != nil {
		return nil, fmt.Errorf("auth manager provider: invalid base_url %q: %w", baseURL, err)
	}
	projectID := strings.TrimSpace(cfg.ProjectID)
	location := strings.TrimSpace(cfg.Location)
	if location == "" {
		location = "global"
	}
	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 20 * time.Second}
	}
	tokens := cfg.Tokens
	if tokens == nil {
		tokens = gcpauth.NewADCTokenProvider()
	}
	backoffs := cfg.PendingBackoffs
	if len(backoffs) == 0 {
		backoffs = defaultPendingBackoffs
	}
	normalizedHeaders, err := normalizeAPIKeyHeaderMap(cfg.APIKeyHeaders)
	if err != nil {
		return nil, err
	}
	return &AuthManagerProvider{
		projectID:             projectID,
		location:              location,
		baseURL:               baseURL,
		defaultAuthProviderID: strings.TrimSpace(cfg.DefaultAuthProviderID),
		continueURI:           strings.TrimSpace(cfg.ContinueURI),
		httpClient:            client,
		tokens:                tokens,
		pendingBackoffs:       backoffs,
		apiKeyHeaders:         normalizedHeaders,
	}, nil
}

// Name returns "auth_manager".
func (p *AuthManagerProvider) Name() string { return "auth_manager" }

type finalizeCredentialsRequest struct {
	UserID                string `json:"userId"`
	UserIDValidationState string `json:"userIdValidationState"`
	ConsentNonce          string `json:"consentNonce"`
}

type retrieveCredentialsRequest struct {
	UserID            string   `json:"userId"`
	Scopes            []string `json:"scopes,omitempty"`
	ContinueURI       string   `json:"continueUri,omitempty"`
	ForceRefreshToken string   `json:"forceRefreshToken,omitempty"`
}

type retrieveCredentialsResponse struct {
	Success            *authManagerSuccess `json:"success,omitempty"`
	Pending            *struct{}           `json:"pending,omitempty"`
	URIConsentRequired *authManagerConsent `json:"uriConsentRequired,omitempty"`
	ConsentRejected    *struct{}           `json:"consentRejected,omitempty"`
}

type authManagerSuccess struct {
	Token      string   `json:"token"`
	Header     string   `json:"header"`
	ExpireTime string   `json:"expireTime"`
	Scopes     []string `json:"scopes"`
}

type authManagerConsent struct {
	AuthorizationURI string `json:"authorizationUri"`
	ConsentNonce     string `json:"consentNonce"`
	UID              string `json:"uid"`
}

// Resolve retrieves a user-delegated (3LO), 2LO, or vaulted API key credential
// from Agent Identity Auth Manager, retrying bounded exponential backoff when
// the service returns a `pending` state.
func (p *AuthManagerProvider) Resolve(ctx context.Context, req OBOContext) (TokenResult, error) {
	userID := strings.TrimSpace(req.Caller.Subject)
	if userID == "" {
		if !req.AllowAgentUserFallback {
			return TokenResult{}, fmt.Errorf("auth manager retrieve for %q: %w", req.ServerName, ErrUnauthenticated)
		}
		// Auth Manager requires a non-empty userId even for agent-scoped API
		// key and 2LO AuthProviders.
		userID = "agent"
	}
	authProvider, err := p.resolveAuthProviderResource(req.AuthProviderID)
	if err != nil {
		return TokenResult{}, fmt.Errorf("auth manager retrieve for %q: %w", req.ServerName, err)
	}

	continueURI := strings.TrimSpace(req.ContinueURI)
	if continueURI == "" {
		continueURI = p.continueURI
	}
	payload := retrieveCredentialsRequest{
		UserID:            userID,
		Scopes:            req.Scopes,
		ContinueURI:       continueURI,
		ForceRefreshToken: req.ForceRefreshToken,
	}
	endpoint := fmt.Sprintf("%s/v1/%s/credentials:retrieve", p.baseURL, strings.TrimLeft(authProvider, "/"))

	maxAttempts := len(p.pendingBackoffs) + 1
	for attempt := range maxAttempts {
		resp, err := p.retrieveOnce(ctx, endpoint, payload)
		if err != nil {
			return TokenResult{}, fmt.Errorf("auth manager retrieve for %q: %w", req.ServerName, err)
		}
		switch {
		case resp.Success != nil:
			if strings.TrimSpace(resp.Success.Token) == "" {
				return TokenResult{}, fmt.Errorf("auth manager retrieve for %q: empty credential token", req.ServerName)
			}
			var expiresAt time.Time
			if ts := strings.TrimSpace(resp.Success.ExpireTime); ts != "" {
				if parsed, parseErr := time.Parse(time.RFC3339Nano, ts); parseErr == nil {
					expiresAt = parsed
				}
			}
			header, tokenType, hdrErr := p.resolveCredentialHeader(req.HeaderName, resp.Success.Header, req.ServerName, req.TargetURL)
			if hdrErr != nil {
				return TokenResult{}, fmt.Errorf("auth manager retrieve for %q: %w", req.ServerName, hdrErr)
			}
			return TokenResult{
				AccessToken: resp.Success.Token,
				TokenType:   tokenType,
				HeaderName:  header,
				ExpiresAt:   expiresAt,
			}, nil

		case resp.URIConsentRequired != nil:
			if strings.TrimSpace(req.Caller.Subject) == "" {
				// Never issue a 3LO consent challenge under the shared "agent"
				// fallback userId; per-user OAuth requires a verified caller.
				return TokenResult{}, fmt.Errorf("auth manager retrieve for %q: 3LO consent requires verified caller identity: %w", req.ServerName, ErrUnauthenticated)
			}
			consentURL := strings.TrimSpace(resp.URIConsentRequired.AuthorizationURI)
			if consentURL == "" {
				return TokenResult{}, fmt.Errorf("auth manager retrieve for %q: uriConsentRequired missing authorizationUri", req.ServerName)
			}
			return TokenResult{}, &ConsentRequiredError{
				ServerName:     req.ServerName,
				AuthProviderID: authProvider,
				ConsentURL:     consentURL,
				ConsentNonce:   strings.TrimSpace(resp.URIConsentRequired.ConsentNonce),
				UID:            strings.TrimSpace(resp.URIConsentRequired.UID),
				Message:        fmt.Sprintf("Authorization required to access %s. Open the consent URL and retry your request.", req.ServerName),
			}

		case resp.ConsentRejected != nil:
			return TokenResult{}, fmt.Errorf("auth manager retrieve for %q: %w", req.ServerName, ErrConsentRejected)

		case resp.Pending != nil:
			if attempt >= len(p.pendingBackoffs) {
				return TokenResult{}, fmt.Errorf("auth manager retrieve for %q: credential retrieval remained pending after retries", req.ServerName)
			}
			select {
			case <-ctx.Done():
				return TokenResult{}, ctx.Err()
			case <-time.After(p.pendingBackoffs[attempt]):
			}
		default:
			return TokenResult{}, fmt.Errorf("auth manager retrieve for %q: empty response oneof", req.ServerName)
		}
	}
	return TokenResult{}, fmt.Errorf("auth manager retrieve for %q: exhausted retries", req.ServerName)
}

// Finalize completes a 3-legged OAuth consent handshake by calling Agent
// Identity Auth Manager's credentials:finalize endpoint with the verified end
// user ID, encrypted validation state from the redirect, and original nonce.
func (p *AuthManagerProvider) Finalize(ctx context.Context, req FinalizeConsentRequest) error {
	userID := strings.TrimSpace(req.Caller.Subject)
	if userID == "" {
		return fmt.Errorf("auth manager finalize: %w", ErrUnauthenticated)
	}
	authProvider, err := p.resolveAuthProviderResource(req.AuthProviderID)
	if err != nil {
		return fmt.Errorf("auth manager finalize: %w", err)
	}
	validationState := strings.TrimSpace(req.UserIDValidationState)
	if validationState == "" {
		return fmt.Errorf("auth manager finalize: %w: user_id_validation_state is required", ErrInvalidRequest)
	}
	consentNonce := strings.TrimSpace(req.ConsentNonce)
	if consentNonce == "" {
		return fmt.Errorf("auth manager finalize: %w: consent_nonce is required", ErrInvalidRequest)
	}

	payload := finalizeCredentialsRequest{
		UserID:                userID,
		UserIDValidationState: validationState,
		ConsentNonce:          consentNonce,
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("auth manager finalize: marshal request: %w", err)
	}
	endpoint := fmt.Sprintf("%s/v1/%s/credentials:finalize", p.baseURL, strings.TrimLeft(authProvider, "/"))
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("auth manager finalize: build request: %w", err)
	}
	httpReq.Header.Set("Content-Type", "application/json")

	adcTok, err := p.tokens.AccessToken(ctx)
	if err != nil {
		return fmt.Errorf("auth manager finalize: agent identity token: %w", err)
	}
	gcpauth.ApplyAuthHeaders(httpReq, adcTok, p.projectID)

	resp, err := p.httpClient.Do(httpReq)
	if err != nil {
		return fmt.Errorf("auth manager finalize: http request failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxAuthResponseBytes))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("auth manager finalize: HTTP %d from auth manager", resp.StatusCode)
	}
	return nil
}

func (p *AuthManagerProvider) resolveAuthProviderResource(requested string) (string, error) {
	id := strings.TrimSpace(requested)
	if id == "" {
		id = p.defaultAuthProviderID
	}
	if id == "" {
		return "", fmt.Errorf("%w: auth_provider_id is required", ErrInvalidRequest)
	}
	if strings.Contains(id, "..") || strings.ContainsAny(id, "?#% \t\r\n\\") {
		return "", fmt.Errorf("%w: invalid auth_provider_id %q", ErrInvalidRequest, id)
	}
	if strings.HasPrefix(id, "projects/") {
		matches := authProviderResourcePattern.FindStringSubmatch(id)
		if matches == nil {
			return "", fmt.Errorf("%w: invalid auth_provider_id resource name %q", ErrInvalidRequest, id)
		}
		proj, loc := matches[1], matches[2]
		if p.projectID != "" && proj != p.projectID {
			return "", fmt.Errorf("%w: invalid auth_provider_id %q: project %q does not match configured project", ErrInvalidRequest, id, proj)
		}
		if p.location != "" && loc != p.location && loc != "global" {
			return "", fmt.Errorf("%w: invalid auth_provider_id %q: location %q is disallowed", ErrInvalidRequest, id, loc)
		}
		return id, nil
	}
	if !authProviderShortIDPattern.MatchString(id) {
		return "", fmt.Errorf("%w: invalid auth_provider_id %q", ErrInvalidRequest, id)
	}
	if p.projectID == "" {
		return "", fmt.Errorf("%w: project_id is required to expand short auth_provider_id %q", ErrInvalidRequest, id)
	}
	return fmt.Sprintf("projects/%s/locations/%s/authProviders/%s", p.projectID, p.location, id), nil
}

func (p *AuthManagerProvider) retrieveOnce(ctx context.Context, endpoint string, payload retrieveCredentialsRequest) (retrieveCredentialsResponse, error) {
	body, err := json.Marshal(payload)
	if err != nil {
		return retrieveCredentialsResponse{}, fmt.Errorf("marshal request: %w", err)
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return retrieveCredentialsResponse{}, fmt.Errorf("build request: %w", err)
	}
	httpReq.Header.Set("Content-Type", "application/json")

	adcTok, err := p.tokens.AccessToken(ctx)
	if err != nil {
		return retrieveCredentialsResponse{}, fmt.Errorf("agent identity token: %w", err)
	}
	gcpauth.ApplyAuthHeaders(httpReq, adcTok, p.projectID)

	resp, err := p.httpClient.Do(httpReq)
	if err != nil {
		return retrieveCredentialsResponse{}, fmt.Errorf("http request failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxAuthResponseBytes))
	if err != nil {
		return retrieveCredentialsResponse{}, fmt.Errorf("read response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return retrieveCredentialsResponse{}, fmt.Errorf("HTTP %d from auth manager", resp.StatusCode)
	}

	var out retrieveCredentialsResponse
	if err := json.Unmarshal(raw, &out); err != nil {
		return retrieveCredentialsResponse{}, fmt.Errorf("decode response: %w", err)
	}
	return out, nil
}

func (p *AuthManagerProvider) resolveCredentialHeader(explicitHeader, providerHeader, serverName, targetURL string) (string, string, error) {
	var h, scheme string
	if raw := strings.TrimSpace(explicitHeader); raw != "" {
		h, scheme = ParseCredentialHeader(raw)
	} else {
		h, scheme = ParseCredentialHeader(providerHeader)
		// OAuth (2LO/3LO) credentials always use the Authorization header returned
		// by Auth Manager (which emits "<HeaderName>: <Scheme>", e.g.
		// "Authorization: Bearer"). Only API-key credentials (which Auth Manager's
		// API-key connector emits as generic "X-API-Key") consult the declarative
		// APIKeyHeaders mapping.
		if strings.EqualFold(h, "X-API-Key") {
			if mapped := p.apiKeyHeaders.Resolve(serverName, targetURL); mapped != "" {
				h = mapped
			}
		}
	}
	if h == "" {
		h = "Authorization"
	}
	if err := ValidateCredentialHeaderName(h); err != nil {
		return "", "", err
	}
	if scheme != "" && !IsValidHTTPToken(scheme) {
		return "", "", fmt.Errorf("invalid auth scheme %q", scheme)
	}
	if strings.EqualFold(h, "Authorization") && scheme == "" {
		scheme = "Bearer"
	}
	return h, scheme, nil
}
