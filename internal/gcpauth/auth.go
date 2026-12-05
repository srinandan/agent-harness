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
	mu  sync.Mutex
	src oauth2.TokenSource
}

// NewADCTokenProvider creates a lazily initialized ADC token provider.
func NewADCTokenProvider() *ADCTokenProvider {
	return &ADCTokenProvider{}
}

// AccessToken returns a valid OAuth2 bearer token using ADC.
func (p *ADCTokenProvider) AccessToken(ctx context.Context) (string, error) {
	p.mu.Lock()
	src := p.src
	if src == nil {
		var err error
		src, err = google.DefaultTokenSource(ctx, cloudPlatformScope)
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
