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
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	defaultMetadataIdentityURL = "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/identity"
	maxMetadataIDTokenBytes    = 64 << 10 // 64 KiB cap
	defaultIDTokenFallbackTTL  = 55 * time.Minute
)

// IDTokenProvider mints Google OIDC ID tokens scoped to a target audience
// (for example, a Cloud Run service origin for X-Serverless-Authorization
// Cloud Run IAM, or an IAP OAuth client ID for Authorization).
type IDTokenProvider interface {
	IDToken(ctx context.Context, audience string) (token string, expiresAt time.Time, err error)
}

// MetadataIDTokenProvider fetches Google OIDC ID tokens from the GCE/Cloud Run
// metadata server with zero external client dependencies.
type MetadataIDTokenProvider struct {
	endpoint   string
	httpClient *http.Client
	nowFn      func() time.Time
}

// NewMetadataIDTokenProvider creates a metadata-server OIDC ID token provider.
func NewMetadataIDTokenProvider() *MetadataIDTokenProvider {
	return &MetadataIDTokenProvider{
		endpoint:   defaultMetadataIdentityURL,
		httpClient: &http.Client{Timeout: 5 * time.Second},
		nowFn:      time.Now,
	}
}

// IDToken requests a signed Google OIDC ID token for audience from the GCE
// metadata server and parses its JWT exp claim for caller-side caching.
func (p *MetadataIDTokenProvider) IDToken(ctx context.Context, audience string) (string, time.Time, error) {
	aud := strings.TrimSpace(audience)
	if aud == "" {
		return "", time.Time{}, fmt.Errorf("gcpauth id token: audience is required")
	}
	endpoint := p.endpoint
	if endpoint == "" {
		endpoint = defaultMetadataIdentityURL
	}
	client := p.httpClient
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Second}
	}
	nowFn := p.nowFn
	if nowFn == nil {
		nowFn = time.Now
	}

	reqURL := endpoint + "?audience=" + url.QueryEscape(aud) + "&format=full"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("gcpauth id token: build request: %w", err)
	}
	req.Header.Set("Metadata-Flavor", "Google")

	resp, err := client.Do(req)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("gcpauth id token: metadata request failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxMetadataIDTokenBytes+1))
	if err != nil {
		return "", time.Time{}, fmt.Errorf("gcpauth id token: read metadata response: %w", err)
	}
	if len(body) > maxMetadataIDTokenBytes {
		return "", time.Time{}, fmt.Errorf("gcpauth id token: metadata response exceeds %d bytes", maxMetadataIDTokenBytes)
	}
	if resp.StatusCode != http.StatusOK {
		return "", time.Time{}, fmt.Errorf("gcpauth id token: metadata server returned HTTP %d", resp.StatusCode)
	}

	tok := strings.TrimSpace(string(body))
	if tok == "" {
		return "", time.Time{}, fmt.Errorf("gcpauth id token: metadata server returned empty token")
	}
	exp := parseJWTExpiry(tok)
	if exp.IsZero() {
		exp = nowFn().Add(defaultIDTokenFallbackTTL)
	}
	return tok, exp, nil
}

func parseJWTExpiry(tok string) time.Time {
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return time.Time{}
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return time.Time{}
	}
	var claims struct {
		Exp int64 `json:"exp"`
	}
	if err := json.Unmarshal(payload, &claims); err != nil || claims.Exp <= 0 {
		return time.Time{}
	}
	return time.Unix(claims.Exp, 0).UTC()
}
