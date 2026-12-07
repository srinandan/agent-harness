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

package mcpproxy

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/srinandan/agent-harness/internal/auth"
)

type fakeFinalizingOBO struct {
	name        string
	finalizeErr error
	lastReq     auth.FinalizeConsentRequest
}

func (f *fakeFinalizingOBO) Name() string { return f.name }

func (f *fakeFinalizingOBO) Resolve(_ context.Context, _ auth.OBOContext) (auth.TokenResult, error) {
	return auth.TokenResult{AccessToken: "tok", TokenType: "Bearer"}, nil
}

func (f *fakeFinalizingOBO) Finalize(_ context.Context, req auth.FinalizeConsentRequest) error {
	f.lastReq = req
	return f.finalizeErr
}

func TestProxyFinalizeConsentAndSubjectTokenEviction(t *testing.T) {
	ctx := context.Background()

	// Nil proxy fails closed with ErrProviderDisabled and reports ModeNone.
	var nilProxy *Proxy
	if got := nilProxy.OBOProviderName(); got != auth.ModeNone {
		t.Fatalf("nilProxy.OBOProviderName() = %q, want %q", got, auth.ModeNone)
	}
	if err := nilProxy.FinalizeConsent(ctx, auth.FinalizeConsentRequest{}); !errors.Is(err, auth.ErrProviderDisabled) {
		t.Fatalf("nilProxy.FinalizeConsent err = %v, want ErrProviderDisabled", err)
	}

	// Non-finalizing OBO provider returns ErrProviderDisabled.
	disabledProxy, err := StartProxy(Options{OBOProvider: auth.DisabledProvider{}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = disabledProxy.Close(ctx) })
	if err := disabledProxy.FinalizeConsent(ctx, auth.FinalizeConsentRequest{}); !errors.Is(err, auth.ErrProviderDisabled) {
		t.Fatalf("disabledProxy.FinalizeConsent err = %v, want ErrProviderDisabled", err)
	}

	// Finalizing provider succeeds and evicts ONLY the matching subject's cached tokens.
	obo := &fakeFinalizingOBO{name: "auth_manager"}
	proxy, err := StartProxy(Options{OBOProvider: obo})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = proxy.Close(ctx) })

	aliceKey := tokenCacheKey{subject: "sub-alice", serverName: "jira"}
	bobKey := tokenCacheKey{subject: "sub-bob", serverName: "jira"}
	exp := time.Now().Add(time.Hour)
	proxy.putCachedToken(aliceKey, auth.TokenResult{AccessToken: "alice-old", ExpiresAt: exp})
	proxy.putCachedToken(bobKey, auth.TokenResult{AccessToken: "bob-keep", ExpiresAt: exp})

	req := auth.FinalizeConsentRequest{
		Caller:                auth.CallerIdentity{Subject: "sub-alice"},
		AuthProviderID:        "jira-oauth",
		UserIDValidationState: "state-1",
	}
	if err := proxy.FinalizeConsent(ctx, req); err != nil {
		t.Fatalf("FinalizeConsent failed: %v", err)
	}
	if obo.lastReq.AuthProviderID != "jira-oauth" {
		t.Fatalf("unexpected delegated Finalize request: %+v", obo.lastReq)
	}
	if _, ok := proxy.getCachedToken(aliceKey); ok {
		t.Fatal("expected alice cached token to be evicted after FinalizeConsent")
	}
	if tok, ok := proxy.getCachedToken(bobKey); !ok || tok.AccessToken != "bob-keep" {
		t.Fatalf("expected bob cached token to survive alice FinalizeConsent, got (%+v, %v)", tok, ok)
	}

	// Propagates underlying finalizer error without evicting.
	proxy.putCachedToken(aliceKey, auth.TokenResult{AccessToken: "alice-keep", ExpiresAt: exp})
	obo.finalizeErr = errors.New("upstream 500")
	if err := proxy.FinalizeConsent(ctx, req); err == nil {
		t.Fatal("expected error from underlying finalizer")
	}
	if _, ok := proxy.getCachedToken(aliceKey); !ok {
		t.Fatal("expected cached token to remain when Finalize fails")
	}
}
