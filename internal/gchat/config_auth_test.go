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

package gchat

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func TestLoadConfigAndValidate(t *testing.T) {
	t.Run("valid cloud_run_iam config", func(t *testing.T) {
		t.Setenv("A2A_TARGET_URL", "https://brain.example.com/")
		t.Setenv("GCHAT_OIDC_VERIFY", "cloud_run_iam")
		t.Setenv("GCHAT_HTTP_ENDPOINT", "https://adapter.example.com")
		t.Setenv("GCHAT_ALLOWED_CALLER_EMAILS", "service-123@gcp-sa-gsuiteaddons.iam.gserviceaccount.com, tester@example.com")
		t.Setenv("GCHAT_ASYNC_MODE", "card_refresh")
		t.Setenv("GCHAT_SYNC_BUDGET", "18s")
		t.Setenv("GCHAT_MULTIUSER_SPACES", "true")

		cfg, err := LoadConfig()
		if err != nil {
			t.Fatalf("LoadConfig failed: %v", err)
		}
		if cfg.A2ATargetURL != "https://brain.example.com" {
			t.Fatalf("unexpected A2ATargetURL: %q", cfg.A2ATargetURL)
		}
		if len(cfg.AllowedCallerEmails) != 2 {
			t.Fatalf("expected 2 allowed emails, got %v", cfg.AllowedCallerEmails)
		}
		if !cfg.MultiuserSpaces || cfg.SyncBudget != 18*time.Second || cfg.AllowSharedSA3LO {
			t.Fatalf("unexpected parsed flags: %+v", cfg)
		}
	})

	t.Run("GCHAT_ALLOW_SHARED_SA_3LO parsing", func(t *testing.T) {
		cases := []struct {
			name string
			set  bool
			val  string
			want bool
		}{
			{name: "unset defaults false", set: false, want: false},
			{name: "empty defaults false", set: true, val: "", want: false},
			{name: "false", set: true, val: "false", want: false},
			{name: "FALSE", set: true, val: "FALSE", want: false},
			{name: "true", set: true, val: "true", want: true},
			{name: "True", set: true, val: "True", want: true},
			{name: "TRUE", set: true, val: "TRUE", want: true},
			{name: "mixed case TrUe", set: true, val: "TrUe", want: true},
			{name: "invalid fails closed", set: true, val: "yes-please", want: false},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Setenv("A2A_TARGET_URL", "https://brain.example.com")
				t.Setenv("GCHAT_OIDC_VERIFY", OIDCVerifyNone)
				if tc.set {
					t.Setenv("GCHAT_ALLOW_SHARED_SA_3LO", tc.val)
				} else {
					t.Setenv("GCHAT_ALLOW_SHARED_SA_3LO", "")
					if err := os.Unsetenv("GCHAT_ALLOW_SHARED_SA_3LO"); err != nil {
						t.Fatalf("unsetenv: %v", err)
					}
				}
				cfg, err := LoadConfig()
				if err != nil {
					t.Fatalf("LoadConfig failed: %v", err)
				}
				if cfg.AllowSharedSA3LO != tc.want {
					t.Fatalf("AllowSharedSA3LO = %v, want %v (set=%v val=%q)", cfg.AllowSharedSA3LO, tc.want, tc.set, tc.val)
				}
			})
		}
	})

	cases := []struct {
		name    string
		mutate  func(*Config)
		wantErr string
	}{
		{
			name:    "missing target URL",
			mutate:  func(c *Config) { c.A2ATargetURL = "" },
			wantErr: "A2A_TARGET_URL is required",
		},
		{
			name:    "non-loopback http target URL rejected",
			mutate:  func(c *Config) { c.A2ATargetURL = "http://brain.example.com" },
			wantErr: "loopback",
		},
		{
			name:    "missing http endpoint in strict mode",
			mutate:  func(c *Config) { c.HTTPEndpoint = "" },
			wantErr: "GCHAT_HTTP_ENDPOINT",
		},
		{
			name:    "non-https endpoint in strict mode",
			mutate:  func(c *Config) { c.HTTPEndpoint = "http://localhost:8080" },
			wantErr: "https",
		},
		{
			name:    "missing allowed emails",
			mutate:  func(c *Config) { c.AllowedCallerEmails = nil },
			wantErr: "GCHAT_ALLOWED_CALLER_EMAILS",
		},
		{
			name:    "invalid oidc mode",
			mutate:  func(c *Config) { c.OIDCVerifyMode = "bogus" },
			wantErr: "GCHAT_OIDC_VERIFY",
		},
		{
			name:    "invalid async mode",
			mutate:  func(c *Config) { c.AsyncMode = "pubsub" },
			wantErr: "GCHAT_ASYNC_MODE",
		},
		{
			name:    "sync budget over 25s rejected",
			mutate:  func(c *Config) { c.SyncBudget = 28 * time.Second },
			wantErr: "GCHAT_SYNC_BUDGET",
		},
		{
			name:    "request timeout too low",
			mutate:  func(c *Config) { c.A2ARequestTimeout = 1 * time.Second },
			wantErr: "A2A_REQUEST_TIMEOUT",
		},
		{
			name:    "invalid max inflight tasks",
			mutate:  func(c *Config) { c.MaxInflightTasks = 0 },
			wantErr: "GCHAT_MAX_INFLIGHT_TASKS",
		},
		{
			name:    "non-loopback http jwks URL rejected",
			mutate:  func(c *Config) { c.OIDCJWKSURL = "http://jwks.example.com/certs" },
			wantErr: "GCHAT_OIDC_JWKS_URL",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := validTestConfig()
			tc.mutate(&cfg)
			err := cfg.Validate()
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("expected error containing %q, got %v", tc.wantErr, err)
			}
		})
	}

	for _, okJWKS := range []string{"https://jwks.example.com/certs", "http://127.0.0.1:8080/certs", "http://[::1]:8080/certs"} {
		cfg := validTestConfig()
		cfg.OIDCJWKSURL = okJWKS
		if err := cfg.Validate(); err != nil {
			t.Fatalf("expected valid OIDCJWKSURL %q, got %v", okJWKS, err)
		}
	}

	t.Run("user assertion config defaults, TTL clamping, and validation", func(t *testing.T) {
		t.Setenv("A2A_TARGET_URL", "https://brain.example.com/")
		t.Setenv("GCHAT_OIDC_VERIFY", OIDCVerifyStrict)
		t.Setenv("GCHAT_HTTP_ENDPOINT", "https://adapter.example.com")
		t.Setenv("GCHAT_ALLOWED_CALLER_EMAILS", "service-123@gcp-sa-gsuiteaddons.iam.gserviceaccount.com")
		t.Setenv("GCHAT_USER_ASSERTION_MODE", "sa_jwt")
		t.Setenv("GCHAT_USER_ASSERTION_TTL", "5s")
		t.Setenv("GCHAT_AUTH_CONTINUE_URI", "https://brain.example.com/v1/auth/callback")
		cfgLow, err := LoadConfig()
		if err != nil {
			t.Fatalf("LoadConfig sa_jwt low ttl: %v", err)
		}
		if cfgLow.UserAssertionTTL != MinUserAssertionTTL {
			t.Fatalf("TTL = %s, want clamped %s", cfgLow.UserAssertionTTL, MinUserAssertionTTL)
		}
		if cfgLow.UserAssertionAudience != "https://brain.example.com" || cfgLow.UserAssertionHeader != DefaultUserAssertionHeader {
			t.Fatalf("unexpected defaults: aud=%q hdr=%q", cfgLow.UserAssertionAudience, cfgLow.UserAssertionHeader)
		}

		t.Setenv("GCHAT_USER_ASSERTION_TTL", "20m")
		cfgHigh, err := LoadConfig()
		if err != nil {
			t.Fatalf("LoadConfig sa_jwt high ttl: %v", err)
		}
		if cfgHigh.UserAssertionTTL != MaxUserAssertionTTL {
			t.Fatalf("TTL = %s, want clamped %s", cfgHigh.UserAssertionTTL, MaxUserAssertionTTL)
		}

		t.Setenv("GCHAT_OIDC_VERIFY", OIDCVerifyCloudRunIAM)
		if _, err := LoadConfig(); err == nil || !strings.Contains(err.Error(), "GCHAT_ALLOW_SA_JWT_WITH_CLOUD_RUN_IAM") {
			t.Fatalf("expected sa_jwt + cloud_run_iam rejected without opt-in, got %v", err)
		}
		t.Setenv("GCHAT_ALLOW_SA_JWT_WITH_CLOUD_RUN_IAM", "true")
		if _, err := LoadConfig(); err != nil {
			t.Fatalf("expected sa_jwt + cloud_run_iam accepted with opt-in, got %v", err)
		}
		t.Setenv("GCHAT_ALLOW_SA_JWT_WITH_CLOUD_RUN_IAM", "false")
		t.Setenv("GCHAT_USER_ASSERTION_MODE", UserAssertionModeIDToken)
		if _, err := LoadConfig(); err != nil {
			t.Fatalf("expected user_id_token + cloud_run_iam accepted without opt-in, got %v", err)
		}

		t.Setenv("GCHAT_OIDC_VERIFY", OIDCVerifyNone)
		if _, err := LoadConfig(); err == nil || !strings.Contains(err.Error(), "GCHAT_OIDC_VERIFY=none") {
			t.Fatalf("expected failure with GCHAT_OIDC_VERIFY=none, got %v", err)
		}
	})

	for _, tc := range []struct {
		name    string
		mutate  func(*Config)
		wantErr string
	}{
		{name: "invalid assertion mode", mutate: func(c *Config) { c.UserAssertionMode = "bogus" }, wantErr: "GCHAT_USER_ASSERTION_MODE"},
		{name: "oidc none with user_id_token", mutate: func(c *Config) { c.OIDCVerifyMode = OIDCVerifyNone; c.UserAssertionMode = UserAssertionModeIDToken }, wantErr: "GCHAT_OIDC_VERIFY=none"},
		{name: "forbidden Authorization assertion header", mutate: func(c *Config) { c.UserAssertionHeader = "Authorization" }, wantErr: "GCHAT_USER_ASSERTION_HEADER"},
		{name: "forbidden IAP assertion header", mutate: func(c *Config) { c.UserAssertionHeader = "X-Goog-IAP-JWT-Assertion" }, wantErr: "GCHAT_USER_ASSERTION_HEADER"},
		{name: "forbidden continue URI assertion header", mutate: func(c *Config) { c.UserAssertionHeader = "X-Auth-Continue-URI" }, wantErr: "GCHAT_USER_ASSERTION_HEADER"},
		{name: "invalid SA email", mutate: func(c *Config) {
			c.UserAssertionMode = UserAssertionModeSAJWT
			c.UserAssertionSAEmail = "alice@example.com"
		}, wantErr: "GCHAT_USER_ASSERTION_SA_EMAIL"},
		{name: "invalid continue URI wildcard", mutate: func(c *Config) { c.AuthContinueURI = "https://*.example.com/cb" }, wantErr: "GCHAT_AUTH_CONTINUE_URI"},
		{name: "invalid continue URI query", mutate: func(c *Config) { c.AuthContinueURI = "https://brain.example.com/cb?a=1" }, wantErr: "GCHAT_AUTH_CONTINUE_URI"},
		{name: "invalid continue URI non-loopback http", mutate: func(c *Config) { c.AuthContinueURI = "http://brain.example.com/cb" }, wantErr: "GCHAT_AUTH_CONTINUE_URI"},
		{name: "invalid otel mode", mutate: func(c *Config) { c.OTelMode = "jaeger" }, wantErr: "OTEL_MODE"},
		{name: "invalid otel endpoint non-loopback http", mutate: func(c *Config) {
			c.OTelMode = "otlp"
			c.OTelEndpoint = "http://collector.example.com:4318"
		}, wantErr: "OTEL_EXPORTER_OTLP_ENDPOINT"},
	} {
		t.Run("assertion_"+tc.name, func(t *testing.T) {
			cfg := validTestConfig()
			tc.mutate(&cfg)
			if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("Validate err = %v, want containing %q", err, tc.wantErr)
			}
		})
	}

	t.Run("otel_defaults_and_overrides", func(t *testing.T) {
		t.Setenv("A2A_TARGET_URL", "https://brain.example.com")
		t.Setenv("GCHAT_OIDC_VERIFY", OIDCVerifyNone)
		t.Setenv("OTEL_MODE", "")
		t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "")
		t.Setenv("OTEL_SERVICE_NAME", "")
		t.Setenv("K_SERVICE", "custom-gchat-svc")
		t.Setenv("GOOGLE_CLOUD_PROJECT", "demo-project")
		t.Setenv("GOOGLE_CLOUD_LOCATION", "us-central1")
		cfg, err := LoadConfig()
		if err != nil {
			t.Fatalf("LoadConfig default otel: %v", err)
		}
		if cfg.OTelMode != "noop" || cfg.OTelEndpoint != DefaultOTLPEndpoint || cfg.OTelServiceName != "custom-gchat-svc" || cfg.GoogleCloudProject != "demo-project" || cfg.GoogleCloudLocation != "us-central1" {
			t.Fatalf("unexpected otel defaults: %+v", cfg)
		}

		t.Setenv("OTEL_MODE", "otlp")
		t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "http://127.0.0.1:4318")
		t.Setenv("OTEL_SERVICE_NAME", "explicit-svc")
		cfgOTLP, err := LoadConfig()
		if err != nil {
			t.Fatalf("LoadConfig loopback otlp: %v", err)
		}
		if cfgOTLP.OTelMode != "otlp" || cfgOTLP.OTelServiceName != "explicit-svc" {
			t.Fatalf("unexpected otel overrides: %+v", cfgOTLP)
		}
	})
}

func TestValidateHTTPSURL(t *testing.T) {
	valid := []string{"https://example.com", "https://accounts.google.com/o/oauth2/auth?foo=bar"}
	for _, u := range valid {
		if err := ValidateHTTPSURL(u); err != nil {
			t.Errorf("expected %q to be valid, got %v", u, err)
		}
	}
	invalid := []string{"", "http://example.com", "javascript:alert(1)", "data:text/html,hi", "/relative/path", "https:///nohost"}
	for _, u := range invalid {
		if err := ValidateHTTPSURL(u); err == nil {
			t.Errorf("expected %q to be rejected", u)
		}
	}
}

func TestVerifierStrictAndCloudRunIAM(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa key: %v", err)
	}
	jwksSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := base64.RawURLEncoding.EncodeToString(priv.N.Bytes())
		e := base64.RawURLEncoding.EncodeToString(big.NewInt(int64(priv.E)).Bytes())
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]any{
				{"kty": "RSA", "alg": "RS256", "use": "sig", "kid": "k1", "n": n, "e": e},
			},
		})
	}))
	defer jwksSrv.Close()

	now := time.Date(2026, 12, 13, 19, 0, 0, 0, time.UTC)
	allowedSA := "service-123@gcp-sa-gsuiteaddons.iam.gserviceaccount.com"
	aud := "https://adapter.example.com"

	makeSignedToken := func(claims map[string]any) string {
		hdr, _ := json.Marshal(map[string]any{"alg": "RS256", "kid": "k1", "typ": "JWT"})
		pl, _ := json.Marshal(claims)
		signingInput := base64.RawURLEncoding.EncodeToString(hdr) + "." + base64.RawURLEncoding.EncodeToString(pl)
		sum := sha256.Sum256([]byte(signingInput))
		sig, err := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, sum[:])
		if err != nil {
			t.Fatalf("sign jwt: %v", err)
		}
		return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
	}

	makeStrippedTokenWithHeader := func(header, claims map[string]any) string {
		hdr, _ := json.Marshal(header)
		pl, _ := json.Marshal(claims)
		return base64.RawURLEncoding.EncodeToString(hdr) + "." + base64.RawURLEncoding.EncodeToString(pl) + "." + gfeStrippedSignature
	}
	makeStrippedToken := func(claims map[string]any) string {
		return makeStrippedTokenWithHeader(map[string]any{"alg": "RS256", "kid": "k1", "typ": "JWT"}, claims)
	}

	validClaims := func() map[string]any {
		return map[string]any{
			"iss":            "https://accounts.google.com",
			"aud":            aud,
			"sub":            "100001",
			"email":          allowedSA,
			"email_verified": true,
			"exp":            now.Add(10 * time.Minute).Unix(),
		}
	}

	strictVerifier, err := NewVerifier(VerifierConfig{
		Mode:          OIDCVerifyStrict,
		Audience:      aud,
		AllowedEmails: []string{allowedSA},
		JWKSURL:       jwksSrv.URL,
		Now:           func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewVerifier strict: %v", err)
	}

	// cloud_run_iam must fail construction when K_SERVICE is unset (not on Cloud Run).
	t.Setenv("K_SERVICE", "")
	if _, err := NewVerifier(VerifierConfig{
		Mode:          OIDCVerifyCloudRunIAM,
		Audience:      aud,
		AllowedEmails: []string{allowedSA},
		JWKSURL:       jwksSrv.URL,
		Now:           func() time.Time { return now },
	}); err == nil || !strings.Contains(err.Error(), "K_SERVICE") {
		t.Fatalf("expected cloud_run_iam without K_SERVICE to fail, got %v", err)
	}

	t.Setenv("K_SERVICE", "gchat-adapter")
	iamVerifier, err := NewVerifier(VerifierConfig{
		Mode:          OIDCVerifyCloudRunIAM,
		Audience:      aud,
		AllowedEmails: []string{allowedSA},
		JWKSURL:       jwksSrv.URL,
		Now:           func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewVerifier cloud_run_iam: %v", err)
	}

	// 1. Strict accepts valid RS256 token and rejects GFE-stripped token.
	req := httptest.NewRequest(http.MethodPost, "/", nil)
	req.Header.Set("Authorization", "Bearer "+makeSignedToken(validClaims()))
	if claims, err := strictVerifier.VerifyRequest(context.Background(), req); err != nil {
		t.Fatalf("strict verify valid token failed: %v", err)
	} else if claims.Email != allowedSA {
		t.Fatalf("unexpected email %q", claims.Email)
	}

	reqStripped := httptest.NewRequest(http.MethodPost, "/", nil)
	reqStripped.Header.Set("Authorization", "Bearer "+makeStrippedToken(validClaims()))
	if _, err := strictVerifier.VerifyRequest(context.Background(), reqStripped); err == nil {
		t.Fatalf("strict mode must reject SIGNATURE_REMOVED_BY_GOOGLE token")
	}

	// 2. cloud_run_iam accepts GFE-stripped token and valid RS256 token,
	//    but rejects unstripped forged signature, wrong email, email_verified=false, wrong aud, expired.
	if claims, err := iamVerifier.VerifyRequest(context.Background(), reqStripped); err != nil {
		t.Fatalf("cloud_run_iam verify stripped token failed: %v", err)
	} else if claims.Email != allowedSA {
		t.Fatalf("unexpected email %q", claims.Email)
	}

	if _, err := iamVerifier.VerifyRequest(context.Background(), req); err != nil {
		t.Fatalf("cloud_run_iam should also accept full RS256 token: %v", err)
	}

	negCases := []struct {
		name   string
		header string
	}{
		{"missing header", ""},
		{"wrong scheme", "Basic abc"},
		{"forged unstripped sig", "Bearer " + strings.Replace(makeStrippedToken(validClaims()), gfeStrippedSignature, "ZmFrZXNpZw", 1)},
		{"unverified email", "Bearer " + makeStrippedToken(map[string]any{
			"iss": "https://accounts.google.com", "aud": aud, "sub": "1",
			"email": allowedSA, "email_verified": false, "exp": now.Add(5 * time.Minute).Unix(),
		})},
		{"disallowed email", "Bearer " + makeStrippedToken(map[string]any{
			"iss": "https://accounts.google.com", "aud": aud, "sub": "1",
			"email": "attacker@example.com", "email_verified": true, "exp": now.Add(5 * time.Minute).Unix(),
		})},
		{"wrong audience", "Bearer " + makeStrippedToken(map[string]any{
			"iss": "https://accounts.google.com", "aud": "https://other.example.com", "sub": "1",
			"email": allowedSA, "email_verified": true, "exp": now.Add(5 * time.Minute).Unix(),
		})},
		{"expired token", "Bearer " + makeStrippedToken(map[string]any{
			"iss": "https://accounts.google.com", "aud": aud, "sub": "1",
			"email": allowedSA, "email_verified": true, "exp": now.Add(-5 * time.Minute).Unix(),
		})},
		{"alg none stripped token", "Bearer " + makeStrippedTokenWithHeader(
			map[string]any{"alg": "none", "kid": "k1", "typ": "JWT"},
			validClaims(),
		)},
		{"alg HS256 stripped token", "Bearer " + makeStrippedTokenWithHeader(
			map[string]any{"alg": "HS256", "kid": "k1", "typ": "JWT"},
			validClaims(),
		)},
		{"missing kid stripped token", "Bearer " + makeStrippedTokenWithHeader(
			map[string]any{"alg": "RS256", "typ": "JWT"},
			validClaims(),
		)},
		{"malformed header stripped token", "Bearer !!!." + base64.RawURLEncoding.EncodeToString([]byte(`{}`)) + "." + gfeStrippedSignature},
		{"alg none full token", "Bearer " + base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","kid":"k1"}`)) + "." + base64.RawURLEncoding.EncodeToString([]byte(`{"iss":"https://accounts.google.com"}`)) + ".c2ln"},
	}

	for _, tc := range negCases {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPost, "/", nil)
			if tc.header != "" {
				r.Header.Set("Authorization", tc.header)
			}
			_, err := iamVerifier.VerifyRequest(context.Background(), r)
			if err == nil {
				t.Fatalf("expected verification failure for %s", tc.name)
			}
			// Ensure raw tokens are never leaked in error strings.
			if strings.Contains(err.Error(), "Bearer") || strings.Contains(err.Error(), gfeStrippedSignature) {
				t.Fatalf("error leaked token material: %q", err.Error())
			}
		})
	}

	// Cloud Run GFE strips X-Serverless-Authorization before forwarding while
	// leaving Authorization untouched, so rejecting it in-container is dead code.
	// cloud_run_iam relies on Cloud Run IAM (roles/run.invoker) as its trust
	// boundary; strict_oidc still rejects SIGNATURE_REMOVED_BY_GOOGLE tokens.
	t.Run("cloud_run_iam ignores X-Serverless-Authorization while strict_oidc rejects stripped token", func(t *testing.T) {
		r := httptest.NewRequest(http.MethodPost, "/", nil)
		r.Header.Set("Authorization", "Bearer "+makeStrippedToken(validClaims()))
		r.Header.Set("X-Serverless-Authorization", "Bearer caller-token")
		if _, err := iamVerifier.VerifyRequest(context.Background(), r); err != nil {
			t.Fatalf("expected cloud_run_iam to accept stripped token regardless of X-Serverless-Authorization, got %v", err)
		}
		if _, err := strictVerifier.VerifyRequest(context.Background(), r); err == nil {
			t.Fatalf("expected strict_oidc to reject SIGNATURE_REMOVED_BY_GOOGLE token")
		}
	})
}

func validTestConfig() Config {
	return Config{
		Port:                "8080",
		LogLevel:            "info",
		A2ATargetURL:        "https://brain.example.com",
		A2ARequestTimeout:   60 * time.Second,
		OIDCVerifyMode:      OIDCVerifyStrict,
		HTTPEndpoint:        "https://adapter.example.com",
		AllowedCallerEmails: []string{"service-123@gcp-sa-gsuiteaddons.iam.gserviceaccount.com"},
		AsyncMode:           AsyncModeCardRefresh,
		SyncBudget:          20 * time.Second,
		ChatAPIBaseURL:      DefaultChatAPIBaseURL,
		MaxInflightTasks:    32,
		TaskTTL:             30 * time.Minute,
		MaxBodyBytes:        DefaultMaxBodyBytes,
	}
}
