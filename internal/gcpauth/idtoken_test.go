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
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func makeTestJWT(t *testing.T, exp int64) string {
	t.Helper()
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`))
	payloadBytes, err := json.Marshal(map[string]any{"aud": "https://mcp.run.app", "exp": exp})
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	payload := base64.RawURLEncoding.EncodeToString(payloadBytes)
	return hdr + "." + payload + ".sig"
}

func TestMetadataIDTokenProviderSuccessAndExpiry(t *testing.T) {
	wantExp := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	wantTok := makeTestJWT(t, wantExp.Unix())

	var gotFlavor, gotAud, gotFormat string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotFlavor = r.Header.Get("Metadata-Flavor")
		gotAud = r.URL.Query().Get("audience")
		gotFormat = r.URL.Query().Get("format")
		_, _ = w.Write([]byte(wantTok + "\n"))
	}))
	defer srv.Close()

	p := &MetadataIDTokenProvider{
		endpoint:   srv.URL,
		httpClient: srv.Client(),
	}
	tok, exp, err := p.IDToken(context.Background(), "https://mcp-xyz-uc.a.run.app")
	if err != nil {
		t.Fatalf("IDToken: %v", err)
	}
	if gotFlavor != "Google" {
		t.Fatalf("Metadata-Flavor = %q, want Google", gotFlavor)
	}
	if gotAud != "https://mcp-xyz-uc.a.run.app" {
		t.Fatalf("audience = %q, want https://mcp-xyz-uc.a.run.app", gotAud)
	}
	if gotFormat != "full" {
		t.Fatalf("format = %q, want full", gotFormat)
	}
	if tok != wantTok {
		t.Fatalf("token = %q, want %q", tok, wantTok)
	}
	if !exp.Equal(wantExp) {
		t.Fatalf("expiresAt = %v, want %v", exp, wantExp)
	}
}

func TestMetadataIDTokenProviderFallbackTTLAndErrors(t *testing.T) {
	now := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	t.Run("empty audience", func(t *testing.T) {
		p := NewMetadataIDTokenProvider()
		if _, _, err := p.IDToken(context.Background(), "   "); err == nil {
			t.Fatal("expected error for empty audience")
		}
	})

	t.Run("opaque token falls back to default TTL", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte("opaque-token"))
		}))
		defer srv.Close()
		p := &MetadataIDTokenProvider{
			endpoint:   srv.URL,
			httpClient: srv.Client(),
			nowFn:      func() time.Time { return now },
		}
		tok, exp, err := p.IDToken(context.Background(), "https://mcp.run.app")
		if err != nil {
			t.Fatalf("IDToken: %v", err)
		}
		if tok != "opaque-token" {
			t.Fatalf("token = %q", tok)
		}
		if !exp.Equal(now.Add(defaultIDTokenFallbackTTL)) {
			t.Fatalf("exp = %v, want %v", exp, now.Add(defaultIDTokenFallbackTTL))
		}
	})

	t.Run("non-200 status", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "not found", http.StatusNotFound)
		}))
		defer srv.Close()
		p := &MetadataIDTokenProvider{endpoint: srv.URL, httpClient: srv.Client()}
		if _, _, err := p.IDToken(context.Background(), "https://mcp.run.app"); err == nil || !strings.Contains(err.Error(), "HTTP 404") {
			t.Fatalf("expected HTTP 404 error, got %v", err)
		}
	})

	t.Run("empty body", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()
		p := &MetadataIDTokenProvider{endpoint: srv.URL, httpClient: srv.Client()}
		if _, _, err := p.IDToken(context.Background(), "https://mcp.run.app"); err == nil {
			t.Fatal("expected empty token error")
		}
	})

	t.Run("oversized body rejected", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(strings.Repeat("a", maxMetadataIDTokenBytes+16)))
		}))
		defer srv.Close()
		p := &MetadataIDTokenProvider{endpoint: srv.URL, httpClient: srv.Client()}
		if _, _, err := p.IDToken(context.Background(), "https://mcp.run.app"); err == nil || !strings.Contains(err.Error(), "exceeds") {
			t.Fatalf("expected oversized error, got %v", err)
		}
	})

	t.Run("malformed JWT payload falls back to default TTL", func(t *testing.T) {
		now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
		for _, tok := range []string{
			"hdr.!!!bad-base64!!!.sig",
			"hdr." + base64.RawURLEncoding.EncodeToString([]byte(`{not-json`)) + ".sig",
			"hdr." + base64.RawURLEncoding.EncodeToString([]byte(`{"exp":0}`)) + ".sig",
		} {
			if got := parseJWTExpiry(tok); !got.IsZero() {
				t.Fatalf("parseJWTExpiry(%q) = %v, want zero time", tok, got)
			}
		}
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte("hdr." + base64.RawURLEncoding.EncodeToString([]byte(`{"exp":-5}`)) + ".sig"))
		}))
		defer srv.Close()
		p := &MetadataIDTokenProvider{endpoint: srv.URL, httpClient: srv.Client(), nowFn: func() time.Time { return now }}
		_, exp, err := p.IDToken(context.Background(), "https://mcp.run.app")
		if err != nil || !exp.Equal(now.Add(defaultIDTokenFallbackTTL)) {
			t.Fatalf("IDToken fallback exp = (%v, %v), want %v", exp, err, now.Add(defaultIDTokenFallbackTTL))
		}
	})

	t.Run("canceled context returns error", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte("tok"))
		}))
		defer srv.Close()
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		p := &MetadataIDTokenProvider{endpoint: srv.URL, httpClient: srv.Client()}
		if _, _, err := p.IDToken(ctx, "https://mcp.run.app"); err == nil {
			t.Fatal("expected canceled context error")
		}
	})
}
