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
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/srinandan/agent-harness/internal/auth"
	"github.com/srinandan/agent-harness/internal/brain"
	"github.com/srinandan/agent-harness/internal/hands"
	"github.com/srinandan/agent-harness/internal/providers"
	"github.com/srinandan/agent-harness/internal/state"
)

func TestCoordinatorTransportAgnosticLifecycleAndBindingsInvalidation(t *testing.T) {
	ctx := context.Background()
	boundTools := &fakeToolProvider{
		specs: []providers.MCPServerConfig{{Name: "maps", URL: "https://mapstools.googleapis.com/mcp"}},
	}
	coord, _, _ := newTestCoordinator(t, func(d *Dependencies) {
		d.HandsMCP = startTestHandsMCP(t, d.Hands)
		d.BoundTools = boundTools
		d.HandsMode = "local"
		d.StateMode = "memory"
		d.OTelMode = "noop"
	})

	h := coord.Health()
	if h.Status != "ok" || h.Harness != "stub" || h.HandsMode != "local" {
		t.Fatalf("unexpected health: %+v", h)
	}

	alice := auth.CallerIdentity{Subject: "sub-alice"}
	bob := auth.CallerIdentity{Subject: "sub-bob"}
	sess, err := coord.CreateSession(ctx, CreateSessionRequest{
		Scope:        "analytics",
		OwnerSubject: alice.Subject,
		UseRegistry:  true,
	})
	if err != nil {
		t.Fatalf("CreateSession failed: %v", err)
	}
	if sess.OwnerSubject != alice.Subject {
		t.Fatalf("OwnerSubject = %q, want %q", sess.OwnerSubject, alice.Subject)
	}
	if got := MemoryScopeForSession(sess); got != "owner:"+auth.SubjectHash(alice.Subject)+":analytics" {
		t.Fatalf("MemoryScopeForSession = %q", got)
	}

	var coordErr *Error
	if _, err := coord.GetSession(ctx, sess.SessionID, bob); !errors.As(err, &coordErr) || coordErr.Kind != KindForbidden {
		t.Fatalf("bob GetSession err = %v, want forbidden", err)
	}
	if err := coord.DeleteSession(ctx, sess.SessionID, bob); !errors.As(err, &coordErr) || coordErr.Kind != KindForbidden {
		t.Fatalf("bob DeleteSession err = %v, want forbidden", err)
	}

	_, outcome, err := coord.RunTurn(ctx, RunTurnRequest{
		SessionID: sess.SessionID,
		Message:   "hello",
		Options: TurnOptions{
			RefreshProviders: true,
			Caller:           alice,
		},
	}, TurnCallbacks{})
	if err != nil || outcome.Err != nil {
		t.Fatalf("RunTurn failed: err=%v outcome=%+v", err, outcome)
	}
	if boundTools.invalidations.Load() != 1 {
		t.Fatalf("expected RefreshProviders to invalidate bindings cache once, got %d", boundTools.invalidations.Load())
	}

	if err := coord.DeleteSession(ctx, sess.SessionID, alice); err != nil {
		t.Fatalf("alice DeleteSession failed: %v", err)
	}
	if got := coord.getSessionSkills(sess.SessionID); len(got) != 0 {
		t.Fatalf("expected sessionSkills cleared on delete, got %+v", got)
	}
}

func TestCoordinatorMaxSessionsPerOwnerAbove200(t *testing.T) {
	ctx := context.Background()
	coord, store, _ := newTestCoordinator(t, func(d *Dependencies) {
		d.MaxSessionsPerOwner = 250
	})

	owner := "accounts.google.com:alice"
	baseTime := time.Now().UTC().Add(-time.Hour)
	for i := range 250 {
		if err := store.CreateSession(ctx, state.Session{
			SessionID:    fmt.Sprintf("sess-%06d", i),
			Scope:        "default",
			OwnerSubject: owner,
			CreatedAt:    baseTime.Add(time.Duration(i) * time.Second),
		}); err != nil {
			t.Fatalf("seed session %d: %v", i, err)
		}
	}

	_, err := coord.CreateSession(ctx, CreateSessionRequest{
		Scope:        "default",
		OwnerSubject: owner,
	})
	var coordErr *Error
	if !errors.As(err, &coordErr) || coordErr.Kind != KindTooManyRequests || coordErr.Code != "session_quota_exceeded" {
		t.Fatalf("CreateSession at 250/250 err = %v, want KindTooManyRequests (session_quota_exceeded)", err)
	}
}

type eventsFailingStore struct {
	*state.InMemoryStore
}

func (eventsFailingStore) GetSession(context.Context, string) (state.Session, error) {
	return state.Session{}, errors.New("events endpoint 8 MiB overflow")
}

func TestCoordinatorForwardsCloudRunIAMAndDeletesViaMetadata(t *testing.T) {
	ctx := context.Background()
	proxyBridge := &fakeMCPProxyBridge{}
	boundTools := &fakeToolProvider{
		specs: []providers.MCPServerConfig{{
			Name:             "cr_mcp",
			URL:              "https://svc.run.app/mcp",
			AuthMode:         auth.ModeGoogleIDToken,
			Audience:         "iap-client",
			CloudRunIAM:      true,
			CloudRunAudience: "https://svc.run.app",
		}},
	}
	coord, _, _ := newTestCoordinator(t, func(d *Dependencies) {
		mem := d.Sessions.(*state.InMemoryStore)
		d.Sessions = eventsFailingStore{InMemoryStore: mem}
		d.MCPProxy = proxyBridge
		d.BoundTools = boundTools
	})

	alice := auth.CallerIdentity{Subject: "accounts.google.com:alice"}
	sess, err := coord.CreateSession(ctx, CreateSessionRequest{
		Scope:        "default",
		OwnerSubject: alice.Subject,
		UseRegistry:  true,
	})
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	if len(proxyBridge.specs) != 1 || !proxyBridge.specs[0].CloudRunIAM || proxyBridge.specs[0].CloudRunAudience != "https://svc.run.app" || proxyBridge.specs[0].AuthMode != auth.ModeGoogleIDToken {
		t.Fatalf("expected CloudRunIAM + CloudRunAudience + AuthMode forwarded, got %+v", proxyBridge.specs)
	}

	if err := coord.DeleteSession(ctx, sess.SessionID, alice); err != nil {
		t.Fatalf("DeleteSession should use GetSessionMetadata and succeed, got %v", err)
	}
}

func TestCoordinatorCreateSessionTTLValidationAndForwarding(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 14, 0, 0, 0, 0, time.UTC)
	store := state.NewInMemoryStoreWithOptions(state.InMemoryStoreOptions{
		SessionTTL: state.DefaultSessionTTL,
		Now:        func() time.Time { return now },
	})
	coord := New(Dependencies{
		Sessions: store,
		Memories: store,
		Hands:    hands.NewLocalExecutor(t.TempDir()),
		Harness:  brain.StubHarness{},
	})

	_, err := coord.CreateSession(ctx, CreateSessionRequest{Scope: "default", TTL: 12 * time.Hour})
	var coordErr *Error
	if !errors.As(err, &coordErr) || coordErr.Kind != KindInvalidRequest {
		t.Fatalf("CreateSession(12h) err = %v, want KindInvalidRequest", err)
	}

	sess, err := coord.CreateSession(ctx, CreateSessionRequest{Scope: "default", TTL: 48 * time.Hour})
	if err != nil {
		t.Fatalf("CreateSession(48h): %v", err)
	}
	loaded, err := store.GetSession(ctx, sess.SessionID)
	if err != nil {
		t.Fatalf("GetSession: %v", err)
	}
	if loaded.ExpiresAt.Sub(loaded.CreatedAt) != 48*time.Hour {
		t.Fatalf("session TTL = %s, want 48h", loaded.ExpiresAt.Sub(loaded.CreatedAt))
	}
}

type listFailingStore struct {
	*state.InMemoryStore
	listErr error
}

func (s listFailingStore) ListSessions(context.Context, state.ListSessionsOptions) (state.ListSessionsResult, error) {
	return state.ListSessionsResult{}, s.listErr
}

func TestCoordinatorMaxSessionsPerOwnerFailsClosedOnLookupError(t *testing.T) {
	ctx := context.Background()
	coord, mem, _ := newTestCoordinator(t, func(d *Dependencies) {
		d.Sessions = listFailingStore{InMemoryStore: d.Sessions.(*state.InMemoryStore), listErr: errors.New("state backend unavailable")}
		d.MaxSessionsPerOwner = 10
	})

	_, err := coord.CreateSession(ctx, CreateSessionRequest{
		SessionID:    "sess-quota-fail",
		Scope:        "default",
		OwnerSubject: "accounts.google.com:alice",
	})
	var coordErr *Error
	if !errors.As(err, &coordErr) || coordErr.Kind != KindBadGateway || coordErr.Code != "state_error" {
		t.Fatalf("CreateSession on quota lookup failure = %v, want KindBadGateway state_error", err)
	}
	if _, getErr := mem.GetSession(ctx, "sess-quota-fail"); !errors.Is(getErr, state.ErrNotFound) {
		t.Fatalf("expected session not created on quota lookup failure, got %v", getErr)
	}
}

func TestCoordinatorDeleteSessionLogsCloseSessionError(t *testing.T) {
	ctx := context.Background()
	var logBuf bytes.Buffer
	coord, _, _ := newTestCoordinator(t, func(d *Dependencies) {
		d.Logger = slog.New(slog.NewJSONHandler(&logBuf, nil))
		d.Harness = &funcHarness{closeErr: errors.New("close boom")}
	})

	alice := auth.CallerIdentity{Subject: "accounts.google.com:alice"}
	sess, err := coord.CreateSession(ctx, CreateSessionRequest{OwnerSubject: alice.Subject})
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	if err := coord.DeleteSession(ctx, sess.SessionID, alice); err != nil {
		t.Fatalf("DeleteSession: %v", err)
	}
	if !strings.Contains(logBuf.String(), "close harness session failed") || !strings.Contains(logBuf.String(), "close boom") {
		t.Fatalf("expected DeleteSession to log CloseSession error, got %q", logBuf.String())
	}
}

func TestCoordinatorNewFailsFastOnNilRequiredDeps(t *testing.T) {
	store := state.NewInMemoryStore()
	exec := hands.NewLocalExecutor(t.TempDir())
	harness := brain.StubHarness{}

	cases := []struct {
		name string
		deps Dependencies
	}{
		{"nil Sessions", Dependencies{Memories: store, Hands: exec, Harness: harness}},
		{"nil Memories", Dependencies{Sessions: store, Hands: exec, Harness: harness}},
		{"nil Hands", Dependencies{Sessions: store, Memories: store, Harness: harness}},
		{"nil Harness", Dependencies{Sessions: store, Memories: store, Hands: exec}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			defer func() {
				if r := recover(); r == nil {
					t.Fatalf("coordinator.New(%s) did not panic", tc.name)
				}
			}()
			_ = New(tc.deps)
		})
	}
}

func TestCoordinatorScopeValidationAndMemoryScopeCollision(t *testing.T) {
	ctx := context.Background()
	coord, _, _ := newTestCoordinator(t, func(d *Dependencies) {
		d.HandsMCP = startTestHandsMCP(t, d.Hands)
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

func TestCoordinatorModelValidation(t *testing.T) {
	coord, _, _ := newTestCoordinator(t, nil)
	for _, bad := range []string{"bad model", "bad\nmodel", "bad$model", strings.Repeat("a", 129)} {
		_, err := coord.CreateSession(context.Background(), CreateSessionRequest{Model: bad})
		var ce *Error
		if !errors.As(err, &ce) || ce.Kind != KindInvalidRequest {
			t.Fatalf("CreateSession(%q) = %v, want KindInvalidRequest", bad, err)
		}
		_, _, err = coord.RunTurn(context.Background(), RunTurnRequest{
			SessionID: "sess-bad-model",
			Message:   "hi",
			Options:   TurnOptions{OverrideModel: bad},
		}, TurnCallbacks{})
		if !errors.As(err, &ce) || ce.Kind != KindInvalidRequest {
			t.Fatalf("RunTurn OverrideModel(%q) = %v, want KindInvalidRequest", bad, err)
		}
	}
	for _, good := range []string{"", "gemini-4-hydrogen-medium", "publishers/google/models/gemini:1.0", strings.Repeat("a", 128)} {
		if _, err := coord.CreateSession(context.Background(), CreateSessionRequest{Model: good}); err != nil {
			t.Fatalf("CreateSession(%q) unexpected error: %v", good, err)
		}
	}
}
