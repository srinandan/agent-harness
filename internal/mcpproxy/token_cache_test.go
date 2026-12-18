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
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/srinandan/agent-harness/internal/auth"
)

func TestBFFAssertionCacheIsolationAndLRUPruning(t *testing.T) {
	var lastAuth string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		lastAuth = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"ok":true}}`))
	}))
	defer upstream.Close()

	now := time.Date(2026, 12, 6, 15, 0, 0, 0, time.UTC)
	var resolves atomic.Int32
	fakeOBO := auth.NewStaticFakeProvider()
	fakeOBO.SetResolveFunc(func(_ context.Context, req auth.OBOContext) (auth.TokenResult, error) {
		resolves.Add(1)
		return auth.TokenResult{
			AccessToken: "tok-for-" + req.Caller.Assertion,
			ExpiresAt:   now.Add(10 * time.Minute),
		}, nil
	})

	proxy, err := StartProxy(Options{
		OBOProvider: fakeOBO,
		Now:         func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = proxy.Close(context.Background()) })

	spec, err := proxy.EndpointForSession("sess_bff_cache1", UpstreamSpec{
		Name:     "crm",
		URL:      upstream.URL,
		AuthMode: auth.ModeOBO,
	})
	if err != nil {
		t.Fatal(err)
	}

	callWithAssertion := func(assertion string) string {
		unbind := proxy.BindSessionTurn("sess_bff_cache1", context.Background(), TurnBinding{
			Caller: auth.CallerIdentity{Subject: "bff-sa", Assertion: assertion},
		})
		defer unbind()
		postRawLoopback(t, spec.URL, spec.Headers[ProxyTokenHeader], nil, `{"jsonrpc":"2.0","id":1,"method":"tools/call"}`)
		return lastAuth
	}

	if got := callWithAssertion("user-a-assertion"); got != "Bearer tok-for-user-a-assertion" {
		t.Fatalf("user A auth = %q", got)
	}
	// Same BFF subject with a different delegated assertion must NOT receive User A's cached token.
	if got := callWithAssertion("user-b-assertion"); got != "Bearer tok-for-user-b-assertion" {
		t.Fatalf("user B auth = %q, want tok-for-user-b-assertion (no cross-user BFF cache leak)", got)
	}
	if resolves.Load() != 2 {
		t.Fatalf("resolves = %d, want 2", resolves.Load())
	}

	// Verify cacheOrder pruning on evictCachedToken leaves no duplicate entries.
	k1 := tokenCacheKey{subject: "s1", serverName: "srv"}
	proxy.putCachedToken(k1, auth.TokenResult{AccessToken: "t1", ExpiresAt: now.Add(5 * time.Minute)})
	proxy.evictCachedToken(k1)
	proxy.putCachedToken(k1, auth.TokenResult{AccessToken: "t2", ExpiresAt: now.Add(5 * time.Minute)})
	proxy.cacheMu.Lock()
	var count int
	for _, k := range proxy.cacheOrder {
		if k == k1 {
			count++
		}
	}
	proxy.cacheMu.Unlock()
	if count != 1 {
		t.Fatalf("cacheOrder occurrences for k1 = %d, want 1", count)
	}
}

func TestTokenCacheKeyIsolation(t *testing.T) {
	u1, _ := url.Parse("https://one.example/mcp")
	u2, _ := url.Parse("https://two.example/mcp")
	caller := auth.CallerIdentity{Subject: "alice"}

	base := upstreamTarget{
		Name:         "srv",
		TargetURL:    u1,
		AuthMode:     auth.ModeOBO,
		HeaderName:   "Authorization",
		QuotaProject: "proj-a",
		Scopes:       []string{"a b", "c"},
	}
	kBase, ok := buildTokenCacheKey(base, caller)
	if !ok {
		t.Fatal("expected cacheable key")
	}

	// Distinct TargetURL, HeaderName, QuotaProject, and scope boundary produce distinct keys.
	tURL := base
	tURL.TargetURL = u2
	kURL, _ := buildTokenCacheKey(tURL, caller)

	tHdr := base
	tHdr.HeaderName = "X-Api-Key"
	kHdr, _ := buildTokenCacheKey(tHdr, caller)

	tQP := base
	tQP.QuotaProject = "proj-b"
	kQP, _ := buildTokenCacheKey(tQP, caller)

	tScope := base
	tScope.Scopes = []string{"a", "b c"}
	kScope, _ := buildTokenCacheKey(tScope, caller)

	for name, other := range map[string]tokenCacheKey{
		"targetURL":    kURL,
		"headerName":   kHdr,
		"quotaProject": kQP,
		"scopes":       kScope,
	} {
		if other == kBase {
			t.Fatalf("expected distinct cache key when %s differs", name)
		}
	}

	// ContinueURI must NOT alter the token cache key so Web UI and Chat share cached tokens.
	tCont := base
	tCont.ContinueURI = "https://brain.example/v1/auth/callback"
	if kCont, _ := buildTokenCacheKey(tCont, caller); kCont != kBase {
		t.Fatalf("expected ContinueURI not to change cache key: got %+v, want %+v", kCont, kBase)
	}
}

func TestTurnBindingContinueURIOverrideAndCacheReuse(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"ok":true}}`))
	}))
	defer upstream.Close()

	var (
		mu            sync.Mutex
		seenContinues []string
		shouldCache   atomic.Bool
	)
	fakeOBO := auth.NewStaticFakeProvider()
	fakeOBO.SetResolveFunc(func(_ context.Context, req auth.OBOContext) (auth.TokenResult, error) {
		mu.Lock()
		seenContinues = append(seenContinues, req.ContinueURI)
		mu.Unlock()
		res := auth.TokenResult{AccessToken: "tok-1"}
		if shouldCache.Load() {
			res.ExpiresAt = time.Now().Add(10 * time.Minute)
		}
		return res, nil
	})

	proxy, err := StartProxy(Options{OBOProvider: fakeOBO})
	if err != nil {
		t.Fatalf("StartProxy: %v", err)
	}
	defer func() { _ = proxy.Close(context.Background()) }()

	ep, err := proxy.EndpointForSession("sess-cont", UpstreamSpec{
		Name:        "srv",
		URL:         upstream.URL + "/mcp",
		AuthMode:    auth.ModeOBO,
		ContinueURI: "https://web.example/callback",
	})
	if err != nil {
		t.Fatalf("EndpointForSession: %v", err)
	}

	call := func() {
		t.Helper()
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, ep.URL, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
		for k, v := range ep.Headers {
			req.Header.Set(k, v)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("proxy call: %v", err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("proxy status = %d, want 200", resp.StatusCode)
		}
	}

	caller := auth.CallerIdentity{Subject: "accounts.google.com:1001", Assertion: "same-assertion"}
	// Turn 1: override active.
	u1 := proxy.BindSessionTurn("sess-cont", context.Background(), TurnBinding{
		Caller:      caller,
		ContinueURI: "https://brain.example/v1/auth/callback",
	})
	call()
	u1()

	// Turn 2: no override -> falls back to target.ContinueURI (stored target not mutated), now cacheable.
	shouldCache.Store(true)
	u2 := proxy.BindSessionTurn("sess-cont", context.Background(), TurnBinding{Caller: caller})
	call()
	u2()

	// Turn 3: different override hits cache from Turn 2 (no new Resolve call).
	u3 := proxy.BindSessionTurn("sess-cont", context.Background(), TurnBinding{
		Caller:      caller,
		ContinueURI: "https://other.example/v1/auth/callback",
	})
	call()
	u3()

	mu.Lock()
	defer mu.Unlock()
	if len(seenContinues) != 2 || seenContinues[0] != "https://brain.example/v1/auth/callback" || seenContinues[1] != "https://web.example/callback" {
		t.Fatalf("seenContinues = %v, want [https://brain.example/v1/auth/callback https://web.example/callback]", seenContinues)
	}
}
