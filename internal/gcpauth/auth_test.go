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
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"golang.org/x/oauth2"
)

func TestStaticTokenProviderAndHeaders(t *testing.T) {
	tp := StaticTokenProvider("test-token-123")
	tok, err := tp.AccessToken(context.Background())
	if err != nil || tok != "test-token-123" {
		t.Fatalf("AccessToken = (%q, %v), want test-token-123", tok, err)
	}

	req := httptest.NewRequest(http.MethodGet, "https://example.com", nil)
	ApplyAuthHeaders(req, tok, "my-project")
	if got := req.Header.Get("Authorization"); got != "Bearer test-token-123" {
		t.Fatalf("Authorization = %q", got)
	}
	if got := req.Header.Get("x-goog-user-project"); got != "my-project" {
		t.Fatalf("x-goog-user-project = %q", got)
	}
}

func TestADCTokenProvider_UsesBackgroundContextAndScopes(t *testing.T) {
	t.Run("default scope and detached background context", func(t *testing.T) {
		p := NewADCTokenProvider()
		var capturedCtx context.Context
		var capturedScopes []string
		calls := 0
		p.tokenSourceFunc = func(ctx context.Context, scopes ...string) (oauth2.TokenSource, error) {
			calls++
			capturedCtx = ctx
			capturedScopes = append([]string(nil), scopes...)
			return oauth2.TokenSource(oauth2.StaticTokenSource(&oauth2.Token{AccessToken: "adc-tok"})), nil
		}

		reqCtx, cancel := context.WithCancel(context.Background())
		tok, err := p.AccessToken(reqCtx)
		if err != nil || tok != "adc-tok" {
			t.Fatalf("AccessToken = (%q, %v), want adc-tok", tok, err)
		}
		cancel()

		if capturedCtx == nil || capturedCtx.Err() != nil {
			t.Fatalf("token source captured canceled request ctx: %v", capturedCtx.Err())
		}
		if !slices.Equal(capturedScopes, []string{cloudPlatformScope}) {
			t.Fatalf("scopes = %v, want [%s]", capturedScopes, cloudPlatformScope)
		}

		// Subsequent call with a fresh context reuses cached source.
		tok2, err := p.AccessToken(context.Background())
		if err != nil || tok2 != "adc-tok" {
			t.Fatalf("second AccessToken = (%q, %v), want adc-tok", tok2, err)
		}
		if calls != 1 {
			t.Fatalf("tokenSourceFunc called %d times, want 1", calls)
		}

		// Canceled caller context fails fast.
		if _, err := p.AccessToken(reqCtx); err == nil {
			t.Fatalf("expected error on canceled caller context")
		}
	})

	t.Run("custom scopes", func(t *testing.T) {
		customScope := "https://www.googleapis.com/auth/chat.bot"
		p := NewADCTokenProvider(" ", customScope, "")
		var capturedScopes []string
		p.tokenSourceFunc = func(_ context.Context, scopes ...string) (oauth2.TokenSource, error) {
			capturedScopes = append([]string(nil), scopes...)
			return oauth2.StaticTokenSource(&oauth2.Token{AccessToken: "chat-tok"}), nil
		}

		tok, err := p.AccessToken(context.Background())
		if err != nil || tok != "chat-tok" {
			t.Fatalf("AccessToken = (%q, %v), want chat-tok", tok, err)
		}
		if !slices.Equal(capturedScopes, []string{customScope}) {
			t.Fatalf("scopes = %v, want [%s]", capturedScopes, customScope)
		}
	})
}
