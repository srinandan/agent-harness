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
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/srinandan/agent-harness/internal/gcpauth"
)

func TestHelpersAndTokenResultApply(t *testing.T) {
	if h := SubjectHash(""); h != "" {
		t.Fatalf("SubjectHash(empty) = %q, want empty", h)
	}
	h1 := SubjectHash("user-alice")
	h2 := SubjectHash("user-bob")
	if len(h1) != 16 || h1 == h2 || strings.Contains(h1, "alice") {
		t.Fatalf("unexpected SubjectHash values: h1=%q h2=%q", h1, h2)
	}

	modeTests := []struct {
		raw     string
		want    string
		wantErr bool
	}{
		{"", ModeNone, false},
		{"none", ModeNone, false},
		{"PLATFORM_ADC", ModePlatformADC, false},
		{"obo", ModeOBO, false},
		{"bogus", "", true},
	}
	for _, tc := range modeTests {
		got, err := NormalizeMode(tc.raw)
		if tc.wantErr {
			if err == nil {
				t.Fatalf("NormalizeMode(%q) succeeded, want error", tc.raw)
			}
			continue
		}
		if err != nil || got != tc.want {
			t.Fatalf("NormalizeMode(%q) = (%q, %v), want (%q, nil)", tc.raw, got, err, tc.want)
		}
	}

	t.Run("default bearer authorization header", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "https://mcp.example/mcp", nil)
		TokenResult{
			AccessToken:  "obo-secret-1",
			ExtraHeaders: map[string]string{"x-goog-user-project": "proj-1"},
		}.Apply(req)
		if got := req.Header.Get("Authorization"); got != "Bearer obo-secret-1" {
			t.Fatalf("Authorization = %q, want Bearer obo-secret-1", got)
		}
		if got := req.Header.Get("x-goog-user-project"); got != "proj-1" {
			t.Fatalf("x-goog-user-project = %q, want proj-1", got)
		}
	})

	t.Run("preserves existing scheme and supports custom API key header", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "https://mcp.example/mcp", nil)
		TokenResult{AccessToken: "Bearer already-prefixed", HeaderName: "Authorization"}.Apply(req)
		if got := req.Header.Get("Authorization"); got != "Bearer already-prefixed" {
			t.Fatalf("Authorization = %q, want Bearer already-prefixed", got)
		}

		req2 := httptest.NewRequest(http.MethodPost, "https://mcp.example/mcp", nil)
		TokenResult{AccessToken: "api-key-val", HeaderName: "X-Goog-Api-Key"}.Apply(req2)
		if got := req2.Header.Get("X-Goog-Api-Key"); got != "api-key-val" {
			t.Fatalf("X-Goog-Api-Key = %q, want api-key-val", got)
		}
		if got := req2.Header.Get("Authorization"); got != "" {
			t.Fatalf("expected empty Authorization when using custom header, got %q", got)
		}
	})

	t.Run("consent error unwrap and disabled provider", func(t *testing.T) {
		err := &ConsentRequiredError{ServerName: "drive", ConsentURL: "https://consent.example/auth"}
		if !errors.Is(err, ErrConsentRequired) {
			t.Fatal("expected errors.Is(err, ErrConsentRequired) == true")
		}
		if !strings.Contains(err.Error(), "drive") {
			t.Fatalf("unexpected ConsentRequiredError.Error(): %q", err.Error())
		}

		dp := DisabledProvider{}
		if dp.Name() != ModeNone {
			t.Fatalf("DisabledProvider.Name() = %q, want none", dp.Name())
		}
		if _, err := dp.Resolve(context.Background(), OBOContext{ServerName: "bq"}); !errors.Is(err, ErrProviderDisabled) {
			t.Fatalf("DisabledProvider.Resolve = %v, want ErrProviderDisabled", err)
		}
	})
}

func TestAuthManagerProvider(t *testing.T) {
	ctx := context.Background()

	t.Run("success with short provider expansion and pending retry", func(t *testing.T) {
		var calls atomic.Int32
		var gotAuth, gotQuota, gotPath string
		var gotBody retrieveCredentialsRequest

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			n := calls.Add(1)
			gotAuth = r.Header.Get("Authorization")
			gotQuota = r.Header.Get("x-goog-user-project")
			gotPath = r.URL.Path
			_ = json.NewDecoder(r.Body).Decode(&gotBody)

			w.Header().Set("Content-Type", "application/json")
			if n == 1 {
				_, _ = w.Write([]byte(`{"pending":{}}`))
				return
			}
			_, _ = w.Write([]byte(`{"success":{"token":"user-bq-tok","header":"Authorization","expireTime":"2026-12-06T20:00:00Z","scopes":["https://www.googleapis.com/auth/bigquery.readonly"]}}`))
		}))
		defer srv.Close()

		p, err := NewAuthManagerProvider(AuthManagerConfig{
			ProjectID:       "demo-proj",
			Location:        "us-central1",
			BaseURL:         srv.URL,
			ContinueURI:     "https://app.example/done",
			HTTPClient:      srv.Client(),
			Tokens:          gcpauth.StaticTokenProvider("agent-adc-secret"),
			PendingBackoffs: []time.Duration{time.Millisecond, time.Millisecond},
		})
		if err != nil {
			t.Fatal(err)
		}
		if p.Name() != "auth_manager" {
			t.Fatalf("Name() = %q, want auth_manager", p.Name())
		}

		res, err := p.Resolve(ctx, OBOContext{
			Caller:            CallerIdentity{Subject: "user-alice"},
			ServerName:        "bigquery",
			AuthProviderID:    "bq-provider",
			Scopes:            []string{"https://www.googleapis.com/auth/bigquery.readonly"},
			ForceRefreshToken: "old-expired-tok",
		})
		if err != nil {
			t.Fatalf("Resolve failed: %v", err)
		}
		if calls.Load() != 2 {
			t.Fatalf("expected 2 calls (pending -> success), got %d", calls.Load())
		}
		if gotPath != "/v1/projects/demo-proj/locations/us-central1/authProviders/bq-provider/credentials:retrieve" {
			t.Fatalf("unexpected path: %q", gotPath)
		}
		if gotAuth != "Bearer agent-adc-secret" || gotQuota != "demo-proj" {
			t.Fatalf("unexpected ADC headers: auth=%q quota=%q", gotAuth, gotQuota)
		}
		if gotBody.UserID != "user-alice" || gotBody.ContinueURI != "https://app.example/done" || gotBody.ForceRefreshToken != "old-expired-tok" {
			t.Fatalf("unexpected request payload: %+v", gotBody)
		}
		if res.AccessToken != "user-bq-tok" || res.HeaderName != "Authorization" || res.ExpiresAt.IsZero() {
			t.Fatalf("unexpected TokenResult: %+v", res)
		}
	})

	t.Run("uriConsentRequired returns ConsentRequiredError", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"uriConsentRequired":{"authorizationUri":"https://accounts.google.com/o/oauth2/auth?state=xyz","consentNonce":"nonce-1","uid":"uid-1"}}`))
		}))
		defer srv.Close()

		p, _ := NewAuthManagerProvider(AuthManagerConfig{
			BaseURL:    srv.URL,
			HTTPClient: srv.Client(),
			Tokens:     gcpauth.StaticTokenProvider("adc-tok"),
		})
		_, err := p.Resolve(ctx, OBOContext{
			Caller:         CallerIdentity{Subject: "user-alice"},
			ServerName:     "drive-mcp",
			AuthProviderID: "projects/p/locations/global/authProviders/drive",
		})
		var consentErr *ConsentRequiredError
		if !errors.As(err, &consentErr) || !errors.Is(err, ErrConsentRequired) {
			t.Fatalf("expected ConsentRequiredError, got %v", err)
		}
		if consentErr.ConsentURL != "https://accounts.google.com/o/oauth2/auth?state=xyz" ||
			consentErr.ConsentNonce != "nonce-1" ||
			consentErr.UID != "uid-1" ||
			consentErr.AuthProviderID != "projects/p/locations/global/authProviders/drive" {
			t.Fatalf("unexpected ConsentRequiredError fields: %+v", consentErr)
		}
	})

	t.Run("Finalize posts credentials:finalize with verified userId and redacts errors", func(t *testing.T) {
		var (
			gotPath  string
			gotAuth  string
			gotQuota string
			gotBody  finalizeCredentialsRequest
			failNext bool
		)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotPath = r.URL.Path
			gotAuth = r.Header.Get("Authorization")
			gotQuota = r.Header.Get("x-goog-user-project")
			_ = json.NewDecoder(r.Body).Decode(&gotBody)
			if failNext {
				http.Error(w, "invalid state SUPER_SECRET_STATE", http.StatusBadRequest)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{}`))
		}))
		defer srv.Close()

		p, err := NewAuthManagerProvider(AuthManagerConfig{
			ProjectID:  "demo-proj",
			Location:   "us-central1",
			BaseURL:    srv.URL,
			HTTPClient: srv.Client(),
			Tokens:     gcpauth.StaticTokenProvider("adc-secret"),
		})
		if err != nil {
			t.Fatal(err)
		}

		if err := p.Finalize(ctx, FinalizeConsentRequest{
			Caller:                CallerIdentity{Subject: "sub-alice"},
			AuthProviderID:        "bigquery-mcp-3lo",
			UserIDValidationState: "b64-state-xyz",
			ConsentNonce:          "nonce-abc",
		}); err != nil {
			t.Fatalf("Finalize failed: %v", err)
		}
		if gotPath != "/v1/projects/demo-proj/locations/us-central1/authProviders/bigquery-mcp-3lo/credentials:finalize" {
			t.Fatalf("unexpected finalize path: %q", gotPath)
		}
		if gotAuth != "Bearer adc-secret" || gotQuota != "demo-proj" {
			t.Fatalf("unexpected headers: auth=%q quota=%q", gotAuth, gotQuota)
		}
		if gotBody.UserID != "sub-alice" || gotBody.UserIDValidationState != "b64-state-xyz" || gotBody.ConsentNonce != "nonce-abc" {
			t.Fatalf("unexpected finalize body: %+v", gotBody)
		}

		// Validation checks.
		if err := p.Finalize(ctx, FinalizeConsentRequest{AuthProviderID: "bigquery-mcp-3lo", UserIDValidationState: "s", ConsentNonce: "n"}); !errors.Is(err, ErrUnauthenticated) {
			t.Fatalf("missing subject = %v, want ErrUnauthenticated", err)
		}
		if err := p.Finalize(ctx, FinalizeConsentRequest{Caller: CallerIdentity{Subject: "u"}, AuthProviderID: "bigquery-mcp-3lo", ConsentNonce: "n"}); err == nil {
			t.Fatal("expected error for missing user_id_validation_state")
		}
		if err := p.Finalize(ctx, FinalizeConsentRequest{Caller: CallerIdentity{Subject: "u"}, AuthProviderID: "bigquery-mcp-3lo", UserIDValidationState: "s"}); err == nil {
			t.Fatal("expected error for missing consent_nonce")
		}

		// Upstream error must not leak secrets or raw validation state.
		failNext = true
		err = p.Finalize(ctx, FinalizeConsentRequest{
			Caller:                CallerIdentity{Subject: "sub-alice"},
			AuthProviderID:        "bigquery-mcp-3lo",
			UserIDValidationState: "SUPER_SECRET_STATE",
			ConsentNonce:          "nonce-abc",
		})
		if err == nil || strings.Contains(err.Error(), "SUPER_SECRET_STATE") || strings.Contains(err.Error(), "adc-secret") {
			t.Fatalf("Finalize error leaked secrets or missed failure: %v", err)
		}
	})

	t.Run("consentRejected, unauthenticated, and http error without token leak", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.Contains(r.URL.Path, "reject") {
				_, _ = w.Write([]byte(`{"consentRejected":{}}`))
				return
			}
			http.Error(w, "denied with Bearer SECRET_SHOULD_NOT_LEAK", http.StatusForbidden)
		}))
		defer srv.Close()

		p, _ := NewAuthManagerProvider(AuthManagerConfig{
			ProjectID:       "p",
			BaseURL:         srv.URL,
			HTTPClient:      srv.Client(),
			Tokens:          gcpauth.StaticTokenProvider("adc-secret-value"),
			PendingBackoffs: []time.Duration{time.Millisecond},
		})

		if _, err := p.Resolve(ctx, OBOContext{ServerName: "bq", AuthProviderID: "ap"}); !errors.Is(err, ErrUnauthenticated) {
			t.Fatalf("missing subject = %v, want ErrUnauthenticated", err)
		}
		if _, err := p.Resolve(ctx, OBOContext{Caller: CallerIdentity{Subject: "u1"}, ServerName: "bq", AuthProviderID: "reject"}); !errors.Is(err, ErrConsentRejected) {
			t.Fatalf("consentRejected = %v, want ErrConsentRejected", err)
		}
		_, err := p.Resolve(ctx, OBOContext{Caller: CallerIdentity{Subject: "u1"}, ServerName: "bq", AuthProviderID: "err-ap"})
		if err == nil || strings.Contains(err.Error(), "adc-secret-value") || strings.Contains(err.Error(), "SECRET_SHOULD_NOT_LEAK") {
			t.Fatalf("error should fail cleanly without leaking secrets, got: %v", err)
		}
	})

	t.Run("agent-scoped auth_manager API key provider uses declarative header config and leaves OAuth Authorization untouched", func(t *testing.T) {
		shippedHeaders, err := LoadAPIKeyHeaderMap("../../deploy/mcp-api-key-headers.json")
		if err != nil {
			t.Fatalf("LoadAPIKeyHeaderMap(deploy/mcp-api-key-headers.json): %v", err)
		}
		// Add extra rules to verify precedence: explicit > server > exact host > longest wildcard.
		shippedHeaders.Hosts["special.googleapis.com"] = "X-Special-Key"
		shippedHeaders.Hosts["*.maps.example.com"] = "X-Maps-Example-Key"
		shippedHeaders.Hosts["*.example.com"] = "X-Example-Key"
		shippedHeaders.Servers["datadog"] = "DD-API-KEY"

		var gotReq retrieveCredentialsRequest
		var respHeader string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_ = json.NewDecoder(r.Body).Decode(&gotReq)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": map[string]any{
					"token":  "cred-secret-val",
					"header": respHeader,
				},
			})
		}))
		defer srv.Close()

		p, err := NewAuthManagerProvider(AuthManagerConfig{
			ProjectID:     "demo-proj",
			Location:      "us-central1",
			BaseURL:       srv.URL,
			HTTPClient:    srv.Client(),
			Tokens:        gcpauth.StaticTokenProvider("adc-tok"),
			APIKeyHeaders: shippedHeaders,
		})
		if err != nil {
			t.Fatalf("NewAuthManagerProvider: %v", err)
		}

		cases := []struct {
			name           string
			serverName     string
			targetURL      string
			headerName     string
			providerHeader string
			wantHeader     string
		}{
			{
				name:           "explicit header_name beats everything",
				serverName:     "datadog",
				targetURL:      "https://mapstools.googleapis.com/mcp",
				headerName:     "X-Explicit-Key",
				providerHeader: "X-API-Key",
				wantHeader:     "X-Explicit-Key",
			},
			{
				name:           "server override beats host rule",
				serverName:     "datadog",
				targetURL:      "https://api.example.com/mcp",
				providerHeader: "X-API-Key",
				wantHeader:     "DD-API-KEY",
			},
			{
				name:           "shipped googleapis wildcard maps X-API-Key to X-Goog-Api-Key",
				serverName:     "google_maps",
				targetURL:      "https://mapstools.googleapis.com/mcp",
				providerHeader: "X-API-Key",
				wantHeader:     "X-Goog-Api-Key",
			},
			{
				name:           "exact host beats wildcard",
				serverName:     "special_svc",
				targetURL:      "https://special.googleapis.com/mcp",
				providerHeader: "X-API-Key",
				wantHeader:     "X-Special-Key",
			},
			{
				name:           "longest wildcard suffix wins",
				serverName:     "sub_svc",
				targetURL:      "https://v1.maps.example.com/mcp",
				providerHeader: "X-API-Key",
				wantHeader:     "X-Maps-Example-Key",
			},
			{
				name:           "unmatched host preserves Auth Manager X-API-Key",
				serverName:     "vendor_mcp",
				targetURL:      "https://api.othervendor.io/mcp",
				providerHeader: "X-API-Key",
				wantHeader:     "X-API-Key",
			},
			{
				name:           "lookalike host does not match wildcard",
				serverName:     "spoof",
				targetURL:      "https://evilgoogleapis.com/mcp",
				providerHeader: "X-API-Key",
				wantHeader:     "X-API-Key",
			},
			{
				name:           "OAuth Authorization header on googleapis is NEVER rewritten",
				serverName:     "bigquery",
				targetURL:      "https://bigquery.googleapis.com/mcp",
				providerHeader: "Authorization",
				wantHeader:     "Authorization",
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				respHeader = tc.providerHeader
				res, err := p.Resolve(ctx, OBOContext{
					ServerName:             tc.serverName,
					TargetURL:              tc.targetURL,
					AuthProviderID:         "provider-1",
					HeaderName:             tc.headerName,
					AllowAgentUserFallback: true,
				})
				if err != nil {
					t.Fatalf("Resolve failed: %v", err)
				}
				if gotReq.UserID != "agent" {
					t.Fatalf("expected fallback userId=\"agent\", got %q", gotReq.UserID)
				}
				if res.AccessToken != "cred-secret-val" || res.HeaderName != tc.wantHeader {
					t.Fatalf("TokenResult = %+v, want header %q", res, tc.wantHeader)
				}
			})
		}

		if _, err := LoadAPIKeyHeaderMap("/nonexistent/headers.json"); err == nil {
			t.Fatal("expected error loading missing api-key header config")
		}
		if _, err := normalizeAPIKeyHeaderMap(APIKeyHeaderMap{Hosts: map[string]string{"*.example.com": ""}}); err == nil {
			t.Fatal("expected error for empty header value")
		}
	})
}

func TestGoogleOIDCCallerVerifierNilError(t *testing.T) {
	v := NewGoogleOIDCCallerVerifier(nil)
	if _, err := v.Verify(context.Background(), "tok"); err == nil {
		t.Fatal("expected error for nil underlying OIDC verifier")
	}
	iapV := NewIAPCallerVerifier(nil)
	if _, err := iapV.Verify(context.Background(), "tok"); err == nil {
		t.Fatal("expected error for nil underlying IAP verifier")
	}
}

type stubClaimsVerifier struct {
	claims gcpauth.VerifiedClaims
}

func (s stubClaimsVerifier) VerifyClaims(_ context.Context, _ string) (gcpauth.VerifiedClaims, error) {
	return s.claims, nil
}

func TestGoogleSubjectCanonicalizationAndEmailVerified(t *testing.T) {
	// I-8: Google OIDC bare subjects are canonicalized to match IAP's accounts.google.com:<sub>.
	oidcV := &GoogleOIDCCallerVerifier{
		verifier: stubClaimsVerifier{claims: gcpauth.VerifiedClaims{
			Subject:       "1122334455",
			Email:         "alice@example.com",
			EmailVerified: true,
		}},
		canonicalizeGoogleSub: true,
	}
	iapV := &GoogleOIDCCallerVerifier{
		verifier: stubClaimsVerifier{claims: gcpauth.VerifiedClaims{
			Subject:       "accounts.google.com:1122334455",
			Email:         "alice@example.com",
			EmailVerified: true,
		}},
	}
	cOIDC, err := oidcV.Verify(context.Background(), "tok")
	if err != nil {
		t.Fatalf("oidc Verify: %v", err)
	}
	cIAP, err := iapV.Verify(context.Background(), "tok")
	if err != nil {
		t.Fatalf("iap Verify: %v", err)
	}
	if cOIDC.Subject != "accounts.google.com:1122334455" || cOIDC.Subject != cIAP.Subject || !cOIDC.EmailVerified {
		t.Fatalf("subject mismatch: oidc=%+v iap=%+v", cOIDC, cIAP)
	}
	if got := CanonicalGoogleSubject("accounts.google.com:99"); got != "accounts.google.com:99" {
		t.Fatalf("CanonicalGoogleSubject already prefixed = %q", got)
	}
	if got := CanonicalGoogleSubject(""); got != "" {
		t.Fatalf("CanonicalGoogleSubject empty = %q", got)
	}
}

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
		if _, err := NewAuthManagerProvider(AuthManagerConfig{ProjectID: "p", BaseURL: bad}); err == nil {
			t.Fatalf("expected error for non-loopback AuthManager base_url %q", bad)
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
		if _, err := NewAuthManagerProvider(AuthManagerConfig{ProjectID: "p", BaseURL: good}); err != nil {
			t.Fatalf("expected valid AuthManager base_url %q, got %v", good, err)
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

func TestStaticFakeProvider(t *testing.T) {
	ctx := context.Background()
	fake := NewStaticFakeProvider()
	if fake.Name() != "fake" {
		t.Fatalf("Name() = %q, want fake", fake.Name())
	}
	fake.SetToken("alice", "bq", TokenResult{AccessToken: "alice-bq-tok"})
	fake.SetToken("", "bq", TokenResult{AccessToken: "fallback-bq-tok"})
	fake.SetError("bob", "bq", &ConsentRequiredError{ServerName: "bq", ConsentURL: "https://consent/bob"})

	r1, err := fake.Resolve(ctx, OBOContext{Caller: CallerIdentity{Subject: "alice"}, ServerName: "bq"})
	if err != nil || r1.AccessToken != "alice-bq-tok" {
		t.Fatalf("alice resolve = (%+v, %v)", r1, err)
	}
	r2, err := fake.Resolve(ctx, OBOContext{Caller: CallerIdentity{Subject: "charlie"}, ServerName: "bq"})
	if err != nil || r2.AccessToken != "fallback-bq-tok" {
		t.Fatalf("charlie fallback resolve = (%+v, %v)", r2, err)
	}
	_, err = fake.Resolve(ctx, OBOContext{Caller: CallerIdentity{Subject: "bob"}, ServerName: "bq"})
	if !errors.Is(err, ErrConsentRequired) {
		t.Fatalf("bob resolve = %v, want ErrConsentRequired", err)
	}
	if _, err := fake.Resolve(ctx, OBOContext{Caller: CallerIdentity{Subject: "alice"}, ServerName: "unknown"}); err == nil {
		t.Fatal("expected error for unconfigured server")
	}
}
