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
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestSTSProvider(t *testing.T) {
	ctx := context.Background()
	fixedNow := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)

	if _, err := NewSTSProvider(STSConfig{}); err == nil {
		t.Fatal("expected error when token_endpoint is empty")
	}
	if _, err := NewSTSProvider(STSConfig{TokenEndpoint: "ftp://bad"}); err == nil {
		t.Fatal("expected error for invalid scheme")
	}
	for _, bad := range []string{
		"http://sts.example/token",
		"HTTP://sts.example/token",
		"http://127.0.0.1@evil.example/token",
		"http://169.254.169.254/token",
	} {
		if _, err := NewSTSProvider(STSConfig{TokenEndpoint: bad}); err == nil {
			t.Fatalf("expected error for non-loopback STS token_endpoint %q", bad)
		}
	}
	for _, good := range []string{
		"https://sts.example/token",
		"http://localhost:8080/token",
		"http://[::1]:8080/token",
	} {
		if _, err := NewSTSProvider(STSConfig{TokenEndpoint: good}); err != nil {
			t.Fatalf("expected valid STS token_endpoint %q, got %v", good, err)
		}
	}

	var gotGrant, gotSubjectTok, gotAudience, gotScope, gotBasicUser, gotBasicPass string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotBasicUser, gotBasicPass, _ = r.BasicAuth()
		_ = r.ParseForm()
		gotGrant = r.FormValue("grant_type")
		gotSubjectTok = r.FormValue("subject_token")
		gotAudience = r.FormValue("audience")
		gotScope = r.FormValue("scope")

		if gotSubjectTok == "bad-assertion" {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"invalid_grant","error_description":"assertion bad-assertion rejected"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"exchanged-obo-tok","token_type":"Bearer","expires_in":1800}`))
	}))
	defer srv.Close()

	p, err := NewSTSProvider(STSConfig{
		TokenEndpoint: srv.URL,
		ClientID:      "harness-client",
		ClientSecret:  "client-secret",
		HTTPClient:    srv.Client(),
		Now:           func() time.Time { return fixedNow },
	})
	if err != nil {
		t.Fatal(err)
	}
	if p.Name() != "sts" {
		t.Fatalf("Name() = %q, want sts", p.Name())
	}

	res, err := p.Resolve(ctx, OBOContext{
		Caller:     CallerIdentity{Subject: "u1", Assertion: "user-oidc-jwt"},
		ServerName: "github-mcp",
		TargetURL:  "https://github-mcp.example/mcp",
		Audience:   "https://github-mcp.example",
		Scopes:     []string{"repo:read", "user:email"},
	})
	if err != nil {
		t.Fatalf("STS Resolve failed: %v", err)
	}
	if gotGrant != rfc8693GrantType || gotSubjectTok != "user-oidc-jwt" || gotAudience != "https://github-mcp.example" || gotScope != "repo:read user:email" {
		t.Fatalf("unexpected STS form: grant=%q tok=%q aud=%q scope=%q", gotGrant, gotSubjectTok, gotAudience, gotScope)
	}
	if gotBasicUser != "harness-client" || gotBasicPass != "client-secret" {
		t.Fatalf("unexpected Basic auth: user=%q", gotBasicUser)
	}
	if res.AccessToken != "exchanged-obo-tok" || res.TokenType != "Bearer" || !res.ExpiresAt.Equal(fixedNow.Add(30*time.Minute)) {
		t.Fatalf("unexpected STS TokenResult: %+v", res)
	}

	// Missing assertion fails closed with ErrUnauthenticated.
	if _, err := p.Resolve(ctx, OBOContext{Caller: CallerIdentity{Subject: "u1"}, ServerName: "github-mcp"}); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("missing assertion = %v, want ErrUnauthenticated", err)
	}

	// Error response does not leak assertion string.
	_, err = p.Resolve(ctx, OBOContext{Caller: CallerIdentity{Subject: "u1", Assertion: "bad-assertion"}, ServerName: "github-mcp"})
	if err == nil || !strings.Contains(err.Error(), "invalid_grant") || strings.Contains(err.Error(), "bad-assertion") {
		t.Fatalf("expected sanitized STS error, got %v", err)
	}
}
