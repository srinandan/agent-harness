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
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/srinandan/agent-harness/internal/gcpauth"
)

const (
	rfc8693GrantType      = "urn:ietf:params:oauth:grant-type:token-exchange"
	defaultSubjectTokType = "urn:ietf:params:oauth:token-type:jwt"
	defaultReqTokType     = "urn:ietf:params:oauth:token-type:access_token"
)

// STSConfig configures the generic RFC 8693 OAuth 2.0 Token Exchange provider.
type STSConfig struct {
	TokenEndpoint      string
	Audience           string
	ClientID           string
	ClientSecret       string
	SubjectTokenType   string
	RequestedTokenType string
	DefaultScopes      []string
	HTTPClient         *http.Client
	Now                func() time.Time
}

// STSProvider exchanges a verified caller assertion for an audience-scoped
// downstream access token via an RFC 8693 Token Exchange endpoint (such as
// sts.googleapis.com or an enterprise IdP).
type STSProvider struct {
	tokenEndpoint      string
	defaultAudience    string
	clientID           string
	clientSecret       string
	subjectTokenType   string
	requestedTokenType string
	defaultScopes      []string
	httpClient         *http.Client
	nowFn              func() time.Time
}

// NewSTSProvider constructs a validated RFC 8693 OBOTokenProvider.
func NewSTSProvider(cfg STSConfig) (*STSProvider, error) {
	endpoint := strings.TrimSpace(cfg.TokenEndpoint)
	if endpoint == "" {
		return nil, errors.New("sts provider: token_endpoint is required")
	}
	if err := gcpauth.ValidateEndpointURL(endpoint); err != nil {
		return nil, fmt.Errorf("sts provider: invalid token_endpoint %q: %w", endpoint, err)
	}
	subjType := strings.TrimSpace(cfg.SubjectTokenType)
	if subjType == "" {
		subjType = defaultSubjectTokType
	}
	reqType := strings.TrimSpace(cfg.RequestedTokenType)
	if reqType == "" {
		reqType = defaultReqTokType
	}
	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	return &STSProvider{
		tokenEndpoint:      endpoint,
		defaultAudience:    strings.TrimSpace(cfg.Audience),
		clientID:           strings.TrimSpace(cfg.ClientID),
		clientSecret:       cfg.ClientSecret,
		subjectTokenType:   subjType,
		requestedTokenType: reqType,
		defaultScopes:      append([]string(nil), cfg.DefaultScopes...),
		httpClient:         client,
		nowFn:              nowFn,
	}, nil
}

// Name returns "sts".
func (p *STSProvider) Name() string { return "sts" }

type stsTokenResponse struct {
	AccessToken string `json:"access_token"`
	TokenType   string `json:"token_type"`
	ExpiresIn   int64  `json:"expires_in"`
	// Only the machine-readable OAuth error code is decoded; error_description
	// is intentionally ignored because upstream STS servers may echo raw caller
	// subject_token assertions.
	Error string `json:"error"`
}

// Resolve exchanges req.Caller.Assertion for a downstream audience-scoped token.
func (p *STSProvider) Resolve(ctx context.Context, req OBOContext) (TokenResult, error) {
	assertion := strings.TrimSpace(req.Caller.Assertion)
	if assertion == "" {
		return TokenResult{}, fmt.Errorf("sts token exchange for %q: %w", req.ServerName, ErrUnauthenticated)
	}

	audience := strings.TrimSpace(req.Audience)
	if audience == "" {
		audience = strings.TrimSpace(req.TargetURL)
	}
	if audience == "" {
		audience = p.defaultAudience
	}

	scopes := req.Scopes
	if len(scopes) == 0 {
		scopes = p.defaultScopes
	}

	form := url.Values{}
	form.Set("grant_type", rfc8693GrantType)
	form.Set("subject_token", assertion)
	form.Set("subject_token_type", p.subjectTokenType)
	form.Set("requested_token_type", p.requestedTokenType)
	if audience != "" {
		form.Set("audience", audience)
	}
	if len(scopes) > 0 {
		form.Set("scope", strings.Join(scopes, " "))
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, p.tokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return TokenResult{}, fmt.Errorf("sts build request for %q: %w", req.ServerName, err)
	}
	httpReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	httpReq.Header.Set("Accept", "application/json")
	if p.clientID != "" {
		httpReq.SetBasicAuth(p.clientID, p.clientSecret)
	}

	resp, err := p.httpClient.Do(httpReq)
	if err != nil {
		return TokenResult{}, fmt.Errorf("sts exchange for %q: %w", req.ServerName, err)
	}
	defer func() { _ = resp.Body.Close() }()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxAuthResponseBytes))
	if err != nil {
		return TokenResult{}, fmt.Errorf("sts read response for %q: %w", req.ServerName, err)
	}

	var parsed stsTokenResponse
	_ = json.Unmarshal(raw, &parsed)

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		if parsed.Error != "" {
			return TokenResult{}, fmt.Errorf("sts exchange for %q failed with HTTP %d (%s)", req.ServerName, resp.StatusCode, parsed.Error)
		}
		return TokenResult{}, fmt.Errorf("sts exchange for %q failed with HTTP %d", req.ServerName, resp.StatusCode)
	}
	if strings.TrimSpace(parsed.AccessToken) == "" {
		return TokenResult{}, fmt.Errorf("sts exchange for %q returned empty access_token", req.ServerName)
	}

	tokType := strings.TrimSpace(parsed.TokenType)
	if tokType == "" {
		tokType = "Bearer"
	}
	var expiresAt time.Time
	if parsed.ExpiresIn > 0 {
		expiresAt = p.nowFn().Add(time.Duration(parsed.ExpiresIn) * time.Second)
	}
	return TokenResult{
		AccessToken: parsed.AccessToken,
		TokenType:   tokType,
		HeaderName:  "Authorization",
		ExpiresAt:   expiresAt,
	}, nil
}
