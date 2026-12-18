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
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
	"unicode"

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

// IsLoopbackHost reports whether host is localhost or a loopback IP address.
func IsLoopbackHost(host string) bool {
	h := strings.TrimPrefix(strings.TrimSuffix(strings.TrimSpace(host), "]"), "[")
	if strings.EqualFold(h, "localhost") {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// ValidateEndpointURL requires an https:// URL or an http:// loopback URL.
func ValidateEndpointURL(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || strings.TrimSpace(u.Hostname()) == "" {
		return fmt.Errorf("must be a valid https:// URL")
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return nil
	case "http":
		if IsLoopbackHost(u.Hostname()) {
			return nil
		}
		return fmt.Errorf("http:// is only allowed for loopback hosts (localhost, 127.0.0.1, ::1)")
	default:
		return fmt.Errorf("unsupported scheme %q (must use https://)", u.Scheme)
	}
}

// NoRedirectClient returns an *http.Client that never follows HTTP 3xx
// redirects, preventing bearer tokens or custom headers (such as
// X-User-Assertion or Metadata-Flavor) from leaking across redirects. When
// base is nil, a new client with defaultTimeout is returned; when base is
// non-nil with a nil CheckRedirect, a shallow copy is returned so the caller's
// client is not mutated.
func NoRedirectClient(base *http.Client, defaultTimeout time.Duration) *http.Client {
	if base == nil {
		return &http.Client{
			Timeout:       defaultTimeout,
			CheckRedirect: rejectRedirects,
		}
	}
	if base.CheckRedirect != nil {
		return base
	}
	cp := *base
	cp.CheckRedirect = rejectRedirects
	return &cp
}

func rejectRedirects(*http.Request, []*http.Request) error {
	return http.ErrUseLastResponse
}

// ValidateContinueURI requires an exact https:// (or http:// loopback off Cloud
// Run) URL with no wildcards, backslashes, userinfo, dot-dot path segments,
// query string, fragment, or whitespace/control/format characters.
func ValidateContinueURI(raw string) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return fmt.Errorf("must be a valid https:// URL")
	}
	for _, r := range trimmed {
		if r == '*' || r == '\\' || unicode.IsSpace(r) || unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return fmt.Errorf("must not contain wildcards, backslashes, whitespace, or control/format characters")
		}
	}
	if strings.ContainsAny(trimmed, "?#") {
		return fmt.Errorf("must not contain a query string or fragment")
	}
	if err := ValidateEndpointURL(trimmed); err != nil {
		return err
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return fmt.Errorf("must be a valid https:// URL")
	}
	if strings.EqualFold(u.Scheme, "http") && strings.TrimSpace(os.Getenv("K_SERVICE")) != "" {
		return fmt.Errorf("http:// is disallowed on Cloud Run (must use https://)")
	}
	if u.User != nil {
		return fmt.Errorf("must not contain userinfo")
	}
	for _, seg := range strings.Split(u.Path, "/") {
		if seg == ".." {
			return fmt.Errorf("must not contain '..' path segments")
		}
	}
	return nil
}
