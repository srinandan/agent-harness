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
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/srinandan/agent-harness/internal/auth"
	"github.com/srinandan/agent-harness/internal/brain"
	"github.com/srinandan/agent-harness/internal/mcpproxy"
	"github.com/srinandan/agent-harness/internal/providers"
)

func TestCoordinatorConsentCaptureAndFinalization(t *testing.T) {
	ctx := context.Background()
	alice := auth.CallerIdentity{Subject: "sub-alice"}
	bob := auth.CallerIdentity{Subject: "sub-bob"}

	proxyBridge := &fakeMCPProxyBridge{
		consentErr: &auth.ConsentRequiredError{
			ServerName:     "jira",
			AuthProviderID: "jira-oauth",
			ConsentURL:     "https://auth.example/consent?uid=u1",
			ConsentNonce:   "nonce-abc",
			UID:            "uid-123",
		},
	}
	coord, store, exec := newTestCoordinator(t, func(d *Dependencies) {
		d.MCPProxy = proxyBridge
		d.Harness = &funcHarness{
			runFn: func(_ context.Context, _ brain.TurnRequest, _ func(brain.Event)) (brain.TurnResult, error) {
				proxyBridge.emitConsent()
				return brain.TurnResult{FinalText: "ignored"}, nil
			},
		}
	})

	sess, outcome, err := coord.RunTurn(ctx, RunTurnRequest{
		SessionID:       "sess-consent-1",
		Message:         "list jira issues",
		CreateIfMissing: true,
		Options:         TurnOptions{Caller: alice},
	}, TurnCallbacks{})
	if err != nil {
		t.Fatalf("RunTurn failed: %v", err)
	}
	if outcome.AuthRequired == nil || outcome.AuthRequired.ConsentNonce != "nonce-abc" {
		t.Fatalf("expected AuthRequired outcome, got %+v", outcome)
	}

	reloaded, err := store.GetSession(ctx, sess.SessionID)
	if err != nil {
		t.Fatal(err)
	}
	pc, ok := PendingConsentFromSession(reloaded)
	if !ok || pc.UID != "uid-123" || pc.AuthProviderID != "jira-oauth" {
		t.Fatalf("PendingConsentFromSession = (%+v, %v)", pc, ok)
	}

	cases := []struct {
		name     string
		in       FinalizeConsentInput
		wantKind ErrorKind
	}{
		{
			name:     "missing validation state",
			in:       FinalizeConsentInput{SessionID: sess.SessionID, Caller: alice},
			wantKind: KindInvalidRequest,
		},
		{
			name:     "missing nonce when required",
			in:       FinalizeConsentInput{SessionID: sess.SessionID, UserIDValidationState: "st", RequireConsentNonce: true, Caller: alice},
			wantKind: KindInvalidRequest,
		},
		{
			name:     "wrong nonce rejected",
			in:       FinalizeConsentInput{SessionID: sess.SessionID, UserIDValidationState: "st", ConsentNonce: "wrong", RequireConsentNonce: true, Caller: alice},
			wantKind: KindInvalidRequest,
		},
		{
			name:     "wrong owner rejected",
			in:       FinalizeConsentInput{SessionID: sess.SessionID, UserIDValidationState: "st", ConsentNonce: "nonce-abc", RequireConsentNonce: true, Caller: bob},
			wantKind: KindForbidden,
		},
		{
			name:     "provider mismatch rejected",
			in:       FinalizeConsentInput{SessionID: sess.SessionID, UserIDValidationState: "st", ConsentNonce: "nonce-abc", AuthProviderID: "other-provider", RequireConsentNonce: true, Caller: alice},
			wantKind: KindInvalidRequest,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var ce *Error
			if _, err := coord.FinalizeConsent(ctx, tc.in); !errors.As(err, &ce) || ce.Kind != tc.wantKind {
				t.Fatalf("FinalizeConsent err = %v, want Kind=%v", err, tc.wantKind)
			}
		})
	}

	providerID, err := coord.FinalizeConsent(ctx, FinalizeConsentInput{
		UID:                   "uid-123",
		UserIDValidationState: "valid-state",
		Caller:                alice,
	})
	if err != nil || providerID != "jira-oauth" {
		t.Fatalf("FinalizeConsent by UID = (%q, %v), want (jira-oauth, nil)", providerID, err)
	}
	afterSess, err := store.GetSession(ctx, sess.SessionID)
	if err != nil {
		t.Fatal(err)
	}
	if _, stillPending := PendingConsentFromSession(afterSess); stillPending {
		t.Fatal("expected pending consent cleared after FinalizeConsent")
	}

	proxyBridge.finalizeErr = auth.ErrInvalidRequest
	var ce *Error
	if _, err := coord.FinalizeConsent(ctx, FinalizeConsentInput{
		AuthProviderID:        "jira-oauth",
		UserIDValidationState: "st",
		ConsentNonce:          "n1",
		Caller:                alice,
	}); !errors.As(err, &ce) || ce.Kind != KindInvalidRequest {
		t.Fatalf("ErrInvalidRequest err = %v, want KindInvalidRequest", err)
	}
	proxyBridge.finalizeErr = auth.ErrUnauthenticated
	if _, err := coord.FinalizeConsent(ctx, FinalizeConsentInput{
		AuthProviderID:        "jira-oauth",
		UserIDValidationState: "st",
		ConsentNonce:          "n1",
		Caller:                alice,
	}); !errors.As(err, &ce) || ce.Kind != KindUnauthorized {
		t.Fatalf("ErrUnauthenticated err = %v, want KindUnauthorized", err)
	}
	proxyBridge.finalizeErr = errors.New("upstream 502")
	if _, err := coord.FinalizeConsent(ctx, FinalizeConsentInput{
		AuthProviderID:        "jira-oauth",
		UserIDValidationState: "st",
		ConsentNonce:          "n1",
		Caller:                alice,
	}); !errors.As(err, &ce) || ce.Kind != KindBadGateway {
		t.Fatalf("upstream 502 err = %v, want KindBadGateway", err)
	}

	noProxyCoord := New(Dependencies{Sessions: store, Memories: store, Hands: exec, Harness: brain.StubHarness{}})
	if _, err := noProxyCoord.FinalizeConsent(ctx, FinalizeConsentInput{UserIDValidationState: "st"}); !errors.As(err, &ce) || ce.Kind != KindNotImplemented {
		t.Fatalf("no-proxy FinalizeConsent err = %v, want KindNotImplemented", err)
	}
}

func TestExecutePhaseConsentEndsTurnImmediately(t *testing.T) {
	proxy := &fakeMCPProxyBridge{
		consentErr: &auth.ConsentRequiredError{
			ServerName:     "bq",
			AuthProviderID: "bq-auth",
			ConsentURL:     "https://consent.example/bq",
			ConsentNonce:   "nonce-exec-1",
			UID:            "uid-1",
		},
	}
	var calls atomic.Int32
	coord, _, _ := newTestCoordinator(t, func(d *Dependencies) {
		d.HandsMCP = &fakeHandsBridge{}
		d.MCPProxy = proxy
		d.StaticTools = &fakeToolProvider{specs: []providers.MCPServerConfig{{
			Name: "bq", URL: "https://bq.example/mcp", AuthMode: auth.ModeOBO, AuthProviderID: "bq-auth",
		}}}
		d.Harness = &funcHarness{runFn: func(_ context.Context, _ brain.TurnRequest, _ func(brain.Event)) (brain.TurnResult, error) {
			if calls.Add(1) == 1 {
				return brain.TurnResult{FinalText: "1. Query BigQuery"}, nil
			}
			proxy.emitConsent()
			return brain.TurnResult{FinalText: "auth needed"}, nil
		}}
	})

	sess, err := coord.CreateSession(context.Background(), CreateSessionRequest{
		OwnerSubject:  "accounts.google.com:alice",
		ExecutionMode: ExecutionModePlanExecuteReview,
	})
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	_, out, err := coord.RunTurn(context.Background(), RunTurnRequest{
		SessionID: sess.SessionID,
		Message:   "run query",
		Options: TurnOptions{
			Caller:        auth.CallerIdentity{Subject: "accounts.google.com:alice"},
			ExecutionMode: ExecutionModePlanExecuteReview,
			MaxIterations: 3,
		},
	}, TurnCallbacks{})
	if err != nil {
		t.Fatalf("RunTurn: %v", err)
	}
	if out.AuthRequired == nil || out.AuthRequired.ConsentURL != "https://consent.example/bq" {
		t.Fatalf("expected execute-phase AuthRequired to end turn, got %+v", out)
	}
	if calls.Load() != 2 {
		t.Fatalf("expected exactly 2 harness calls (plan + execute), got %d", calls.Load())
	}
}

func TestFinalizeConsentBlocksWhileTurnLockHeld(t *testing.T) {
	coord, store, _ := newTestCoordinator(t, func(d *Dependencies) {
		d.HandsMCP = &fakeHandsBridge{}
		d.MCPProxy = &fakeMCPProxyBridge{}
		d.Harness = &funcHarness{}
	})
	caller := auth.CallerIdentity{Subject: "accounts.google.com:alice"}
	sess, err := coord.CreateSession(context.Background(), CreateSessionRequest{OwnerSubject: caller.Subject})
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	if err := store.UpdateSessionState(context.Background(), sess.SessionID, map[string]any{
		stateKeyPendingConsent: PendingConsent{
			ServerName:     "bq",
			AuthProviderID: "bq-auth",
			ConsentNonce:   "nonce-1",
			UID:            "uid-1",
		},
	}); err != nil {
		t.Fatalf("seed pending_consent: %v", err)
	}

	release, err := coord.AcquireSessionTurn(context.Background(), sess.SessionID)
	if err != nil {
		t.Fatalf("AcquireSessionTurn: %v", err)
	}
	finDone := make(chan error, 1)
	go func() {
		_, fErr := coord.FinalizeConsent(context.Background(), FinalizeConsentInput{
			Caller:                caller,
			SessionID:             sess.SessionID,
			AuthProviderID:        "bq-auth",
			UserIDValidationState: "val-state",
			ConsentNonce:          "nonce-1",
			UID:                   "uid-1",
			RequireConsentNonce:   true,
		})
		finDone <- fErr
	}()
	select {
	case err := <-finDone:
		t.Fatalf("FinalizeConsent completed while turn lock was held: err=%v", err)
	case <-time.After(60 * time.Millisecond):
	}
	release()
	if err := <-finDone; err != nil {
		t.Fatalf("FinalizeConsent after release: %v", err)
	}
}

func TestPendingConsentTTLUIDAndCompareAndClear(t *testing.T) {
	ctx := context.Background()
	fakeOBO := auth.NewStaticFakeProvider()
	proxy, err := mcpproxy.StartProxy(mcpproxy.Options{OBOProvider: fakeOBO})
	if err != nil {
		t.Fatalf("StartProxy: %v", err)
	}
	t.Cleanup(func() { _ = proxy.Close(ctx) })

	coord, store, _ := newTestCoordinator(t, func(d *Dependencies) {
		d.HandsMCP = startTestHandsMCP(t, d.Hands)
		d.MCPProxy = proxy
	})
	alice := auth.CallerIdentity{Subject: "accounts.google.com:alice"}
	sess, err := coord.CreateSession(ctx, CreateSessionRequest{OwnerSubject: alice.Subject})
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}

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
