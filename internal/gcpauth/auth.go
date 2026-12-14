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

package gcpauth

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"sync"

	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"
)

const cloudPlatformScope = "https://www.googleapis.com/auth/cloud-platform"

// TokenProvider supplies OAuth2 bearer tokens for GCP REST APIs.
type TokenProvider interface {
	AccessToken(ctx context.Context) (string, error)
}

// ADCTokenProvider resolves tokens via Application Default Credentials
// (Cloud Run metadata server / Agent Identity, GOOGLE_APPLICATION_CREDENTIALS,
// or local gcloud ADC).
type ADCTokenProvider struct {
	scopes          []string
	tokenSourceFunc func(context.Context, ...string) (oauth2.TokenSource, error)

	mu  sync.Mutex
	src oauth2.TokenSource
}

// NewADCTokenProvider creates a lazily initialized ADC token provider.
// When no scopes are provided, it defaults to cloud-platform scope.
func NewADCTokenProvider(scopes ...string) *ADCTokenProvider {
	cleaned := make([]string, 0, len(scopes))
	for _, s := range scopes {
		if trimmed := strings.TrimSpace(s); trimmed != "" {
			cleaned = append(cleaned, trimmed)
		}
	}
	if len(cleaned) == 0 {
		cleaned = []string{cloudPlatformScope}
	}
	return &ADCTokenProvider{
		scopes:          cleaned,
		tokenSourceFunc: google.DefaultTokenSource,
	}
}

// AccessToken returns a valid OAuth2 bearer token using ADC.
func (p *ADCTokenProvider) AccessToken(ctx context.Context) (string, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return "", fmt.Errorf("resolve google ADC token source: %w", err)
		}
	}
	p.mu.Lock()
	src := p.src
	if src == nil {
		fn := p.tokenSourceFunc
		if fn == nil {
			fn = google.DefaultTokenSource
		}
		scopes := p.scopes
		if len(scopes) == 0 {
			scopes = []string{cloudPlatformScope}
		}
		var err error
		// Always bind the long-lived cached oauth2.TokenSource to
		// context.Background() rather than the first caller's short-lived
		// request context so subsequent token refreshes after ~1h do not
		// fail permanently with context.Canceled.
		src, err = fn(context.Background(), scopes...)
		if err != nil {
			p.mu.Unlock()
			return "", fmt.Errorf("resolve google ADC token source: %w", err)
		}
		p.src = src
	}
	p.mu.Unlock()

	tok, err := src.Token()
	if err != nil {
		return "", fmt.Errorf("fetch google ADC access token: %w", err)
	}
	return tok.AccessToken, nil
}

// StaticTokenProvider returns a fixed token (useful in tests and fakes).
type StaticTokenProvider string

// AccessToken returns the static bearer token string.
func (t StaticTokenProvider) AccessToken(_ context.Context) (string, error) {
	return string(t), nil
}

// ApplyAuthHeaders sets Authorization and optional x-goog-user-project headers.
func ApplyAuthHeaders(req *http.Request, token, quotaProject string) {
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if quotaProject != "" {
		req.Header.Set("x-goog-user-project", quotaProject)
	}
}
