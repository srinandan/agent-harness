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

package coordinator

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/srinandan/agent-harness/internal/auth"
	"github.com/srinandan/agent-harness/internal/brain"
	"github.com/srinandan/agent-harness/internal/hands"
	"github.com/srinandan/agent-harness/internal/mcpproxy"
	"github.com/srinandan/agent-harness/internal/state"
)

func TestTrack3_M02_PendingConsentTTLUIDAndCompareAndClear(t *testing.T) {
	ctx := context.Background()
	store := state.NewInMemoryStore()
	exec := hands.NewLocalExecutor(t.TempDir())
	handsMCP, err := hands.StartMCPServer(exec)
	if err != nil {
		t.Fatalf("StartMCPServer: %v", err)
	}
	t.Cleanup(func() { _ = handsMCP.Close(ctx) })

	fakeOBO := auth.NewStaticFakeProvider()
	proxy, err := mcpproxy.StartProxy(mcpproxy.Options{OBOProvider: fakeOBO})
	if err != nil {
		t.Fatalf("StartProxy: %v", err)
	}
	t.Cleanup(func() { _ = proxy.Close(ctx) })

	coord := New(Dependencies{
		Sessions: store,
		Memories: store,
		Hands:    exec,
		HandsMCP: handsMCP,
		MCPProxy: proxy,
		Harness:  brain.StubHarness{},
	})
	alice := auth.CallerIdentity{Subject: "accounts.google.com:alice"}
	sess, err := coord.CreateSession(ctx, CreateSessionRequest{OwnerSubject: alice.Subject})
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}

	// savePendingConsent sets CreatedAt and a 15-minute ExpiresAt TTL.
	before := time.Now().UTC()
	coord.savePendingConsent(ctx, sess.SessionID, auth.ConsentRequiredError{
		ServerName:     "bq",
		AuthProviderID: "bq-auth",
		ConsentNonce:   "nonce-1",
		UID:            "uid-1",
	})
	after := time.Now().UTC()
	loaded, err := store.GetSession(ctx, sess.SessionID)
	if err != nil {
		t.Fatal(err)
	}
	pc, ok := PendingConsentFromSession(loaded)
	if !ok || pc.CreatedAt.Before(before) || pc.CreatedAt.After(after) {
		t.Fatalf("unexpected CreatedAt in %+v", pc)
	}
	if ttl := pc.ExpiresAt.Sub(pc.CreatedAt); ttl != 15*time.Minute {
		t.Fatalf("pending consent TTL = %v, want 15m", ttl)
	}

	// Mismatched UID when both session_id and uid are supplied is rejected.
	var ce *Error
	if _, err := coord.ResolvePendingConsent(ctx, FinalizeConsentInput{
		SessionID:             sess.SessionID,
		UID:                   "wrong-uid",
		UserIDValidationState: "st-1",
		ConsentNonce:          "nonce-1",
		Caller:                alice,
	}); !errors.As(err, &ce) || ce.Kind != KindInvalidRequest {
		t.Fatalf("mismatched uid err = %v, want KindInvalidRequest", err)
	}

	// Expired pending consent is rejected.
	if err := store.UpdateSessionState(ctx, sess.SessionID, map[string]any{
		stateKeyPendingConsent: PendingConsent{
			ServerName:     "bq",
			AuthProviderID: "bq-auth",
			ConsentNonce:   "nonce-old",
			UID:            "uid-old",
			CreatedAt:      time.Now().UTC().Add(-20 * time.Minute),
			ExpiresAt:      time.Now().UTC().Add(-5 * time.Minute),
		},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := coord.ResolvePendingConsent(ctx, FinalizeConsentInput{
		SessionID:             sess.SessionID,
		UserIDValidationState: "st-1",
		ConsentNonce:          "nonce-old",
		Caller:                alice,
	}); !errors.As(err, &ce) || ce.Code != "consent_expired" || ce.Kind != KindConflict {
		t.Fatalf("expired consent err = %v, want consent_expired KindConflict", err)
	}

	// Legacy pending consent with zero ExpiresAt remains accepted.
	if err := store.UpdateSessionState(ctx, sess.SessionID, map[string]any{
		stateKeyPendingConsent: PendingConsent{
			ServerName:     "bq",
			AuthProviderID: "bq-auth",
			ConsentNonce:   "nonce-legacy",
			UID:            "uid-legacy",
		},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := coord.ResolvePendingConsent(ctx, FinalizeConsentInput{
		SessionID:             sess.SessionID,
		UID:                   "uid-legacy",
		UserIDValidationState: "st-1",
		ConsentNonce:          "nonce-legacy",
		Caller:                alice,
	}); err != nil {
		t.Fatalf("legacy zero-ExpiresAt consent failed: %v", err)
	}

	// Compare-and-clear: a newer pending consent written during finalize must not be wiped.
	if err := store.UpdateSessionState(ctx, sess.SessionID, map[string]any{
		stateKeyPendingConsent: PendingConsent{
			ServerName:     "bq",
			AuthProviderID: "bq-auth",
			ConsentNonce:   "nonce-first",
			UID:            "uid-first",
			ExpiresAt:      time.Now().UTC().Add(15 * time.Minute),
		},
	}); err != nil {
		t.Fatal(err)
	}
	fakeOBO.SetFinalizeFunc(func(callCtx context.Context, _ auth.FinalizeConsentRequest) error {
		return store.UpdateSessionState(callCtx, sess.SessionID, map[string]any{
			stateKeyPendingConsent: PendingConsent{
				ServerName:     "drive",
				AuthProviderID: "drive-auth",
				ConsentNonce:   "nonce-newer",
				UID:            "uid-newer",
				ExpiresAt:      time.Now().UTC().Add(15 * time.Minute),
			},
		})
	})
	if _, err := coord.FinalizeConsent(ctx, FinalizeConsentInput{
		SessionID:             sess.SessionID,
		UserIDValidationState: "st-1",
		ConsentNonce:          "nonce-first",
		RequireConsentNonce:   true,
		RequirePendingConsent: true,
		Caller:                alice,
	}); err != nil {
		t.Fatalf("FinalizeConsent first failed: %v", err)
	}
	afterSess, err := store.GetSession(ctx, sess.SessionID)
	if err != nil {
		t.Fatal(err)
	}
	still, ok := PendingConsentFromSession(afterSess)
	if !ok || still.ConsentNonce != "nonce-newer" {
		t.Fatalf("newer pending consent was clobbered: (%+v, %v)", still, ok)
	}

	// Concurrent FinalizeConsent calls serialize on AcquireSessionTurn; only one succeeds.
	var calls atomic.Int32
	fakeOBO.SetFinalizeFunc(func(_ context.Context, _ auth.FinalizeConsentRequest) error {
		calls.Add(1)
		time.Sleep(25 * time.Millisecond)
		return nil
	})
	var wg sync.WaitGroup
	var okCount, conflictCount atomic.Int32
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, fErr := coord.FinalizeConsent(ctx, FinalizeConsentInput{
				SessionID:             sess.SessionID,
				UserIDValidationState: "st-2",
				ConsentNonce:          "nonce-newer",
				RequireConsentNonce:   true,
				RequirePendingConsent: true,
				Caller:                alice,
			})
			if fErr == nil {
				okCount.Add(1)
			} else if varErr := new(Error); errors.As(fErr, &varErr) && varErr.Code == "no_pending_consent" {
				conflictCount.Add(1)
			}
		}()
	}
	wg.Wait()
	if calls.Load() != 1 || okCount.Load() != 1 || conflictCount.Load() != 1 {
		t.Fatalf("concurrent finalize = (calls=%d ok=%d conflict=%d), want (1, 1, 1)", calls.Load(), okCount.Load(), conflictCount.Load())
	}
}

func TestTrack3_L02_ScopeValidationAndMemoryScopeCollision(t *testing.T) {
	ctx := context.Background()
	store := state.NewInMemoryStore()
	exec := hands.NewLocalExecutor(t.TempDir())
	handsMCP, err := hands.StartMCPServer(exec)
	if err != nil {
		t.Fatalf("StartMCPServer: %v", err)
	}
	t.Cleanup(func() { _ = handsMCP.Close(ctx) })

	coord := New(Dependencies{
		Sessions: store,
		Memories: store,
		Hands:    exec,
		HandsMCP: handsMCP,
		Harness:  brain.StubHarness{},
	})

	badScopes := []struct {
		name  string
		owner string
		scope string
	}{
		{name: "too long", owner: "sub-alice", scope: strings.Repeat("a", 129)},
		{name: "nul byte", owner: "sub-alice", scope: "foo\x00bar"},
		{name: "newline", owner: "sub-alice", scope: "foo\nbar"},
		{name: "del char", owner: "", scope: "foo\x7fbar"},
		{name: "unverified owner prefix", owner: "", scope: "owner:deadbeef:default"},
	}
	for _, tc := range badScopes {
		t.Run(tc.name, func(t *testing.T) {
			var ce *Error
			if _, err := coord.CreateSession(ctx, CreateSessionRequest{OwnerSubject: tc.owner, Scope: tc.scope}); !errors.As(err, &ce) || ce.Kind != KindInvalidRequest {
				t.Fatalf("CreateSession(%q, %q) err = %v, want KindInvalidRequest", tc.owner, tc.scope, err)
			}
		})
	}

	if _, err := coord.CreateSession(ctx, CreateSessionRequest{OwnerSubject: "", Scope: strings.Repeat("a", 128)}); err != nil {
		t.Fatalf("128-byte scope should be allowed: %v", err)
	}
	if _, err := coord.CreateSession(ctx, CreateSessionRequest{OwnerSubject: "sub-alice", Scope: "owner:literal"}); err != nil {
		t.Fatalf("verified caller scope starting with owner: should be allowed: %v", err)
	}

	if got := MemoryScopeForSession(state.Session{Scope: "analytics"}); got != "analytics" {
		t.Fatalf("unverified normal scope = %q, want analytics", got)
	}
	if got := MemoryScopeForSession(state.Session{Scope: "owner:deadbeef:default"}); got != "unverified:owner:deadbeef:default" {
		t.Fatalf("unverified owner-prefixed scope = %q, want unverified:owner:deadbeef:default", got)
	}
}
