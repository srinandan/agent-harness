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
	"sync/atomic"
	"testing"
	"time"

	"github.com/srinandan/agent-harness/internal/auth"
	"github.com/srinandan/agent-harness/internal/brain"
	"github.com/srinandan/agent-harness/internal/hands"
	"github.com/srinandan/agent-harness/internal/mcpproxy"
	"github.com/srinandan/agent-harness/internal/providers"
	"github.com/srinandan/agent-harness/internal/state"
)

type cacheableBoundToolProvider struct {
	specs         []providers.MCPServerConfig
	invalidations atomic.Int32
}

func (p *cacheableBoundToolProvider) ListMCPServers(_ context.Context) ([]providers.MCPServerConfig, error) {
	return p.specs, nil
}

func (p *cacheableBoundToolProvider) InvalidateBindingsCache() {
	p.invalidations.Add(1)
}

func TestCoordinatorTransportAgnosticLifecycleAndBindingsInvalidation(t *testing.T) {
	ctx := context.Background()
	store := state.NewInMemoryStore()
	exec := hands.NewLocalExecutor(t.TempDir())
	handsMCP, err := hands.StartMCPServer(exec)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = handsMCP.Close(ctx) })

	boundTools := &cacheableBoundToolProvider{
		specs: []providers.MCPServerConfig{{Name: "maps", URL: "https://mapstools.googleapis.com/mcp"}},
	}

	coord := New(Dependencies{
		Sessions:   store,
		Memories:   store,
		Hands:      exec,
		HandsMCP:   handsMCP,
		Harness:    brain.StubHarness{},
		BoundTools: boundTools,
		HandsMode:  "local",
		StateMode:  "memory",
		OTelMode:   "noop",
	})

	// Health reflects configured runtime without any HTTP server.
	h := coord.Health()
	if h.Status != "ok" || h.Harness != "stub" || h.HandsMode != "local" {
		t.Fatalf("unexpected health: %+v", h)
	}

	// Create owner-bound session.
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

	// Memory scope namespaces by owner subject hash.
	if got := MemoryScopeForSession(sess); got != "owner:"+auth.SubjectHash(alice.Subject)+":analytics" {
		t.Fatalf("MemoryScopeForSession = %q", got)
	}

	// Cross-owner GetSession and DeleteSession return forbidden coordinator.Error.
	var coordErr *Error
	if _, err := coord.GetSession(ctx, sess.SessionID, bob); !errors.As(err, &coordErr) || coordErr.Kind != KindForbidden {
		t.Fatalf("bob GetSession err = %v, want forbidden", err)
	}
	if err := coord.DeleteSession(ctx, sess.SessionID, bob); !errors.As(err, &coordErr) || coordErr.Kind != KindForbidden {
		t.Fatalf("bob DeleteSession err = %v, want forbidden", err)
	}

	// RunTurn with RefreshProviders=true invalidates bindings cache.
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

	// Owner DeleteSession cleans up session, skills, and workspace.
	if err := coord.DeleteSession(ctx, sess.SessionID, alice); err != nil {
		t.Fatalf("alice DeleteSession failed: %v", err)
	}
	if got := coord.getSessionSkills(sess.SessionID); len(got) != 0 {
		t.Fatalf("expected sessionSkills cleared on delete, got %+v", got)
	}
}

func TestCoordinatorMaxSessionsPerOwnerAbove200(t *testing.T) {
	ctx := context.Background()
	store := state.NewInMemoryStore()
	exec := hands.NewLocalExecutor(t.TempDir())
	coord := New(Dependencies{
		Sessions:            store,
		Memories:            store,
		Hands:               exec,
		Harness:             brain.StubHarness{},
		MaxSessionsPerOwner: 250,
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

type capturingMCPProxyBridge struct {
	specs []mcpproxy.UpstreamSpec
}

func (b *capturingMCPProxyBridge) OBOProviderName() string { return "none" }
func (b *capturingMCPProxyBridge) EndpointForSession(_ string, spec mcpproxy.UpstreamSpec) (brain.MCPServerSpec, error) {
	b.specs = append(b.specs, spec)
	return brain.MCPServerSpec{Name: spec.Name, URL: "http://127.0.0.1:9999/mcp"}, nil
}
func (b *capturingMCPProxyBridge) BindSessionTurn(string, context.Context, mcpproxy.TurnBinding) func() {
	return func() {}
}
func (b *capturingMCPProxyBridge) RemoveSession(string) {}
func (b *capturingMCPProxyBridge) FinalizeConsent(context.Context, auth.FinalizeConsentRequest) error {
	return nil
}

type eventsFailingStore struct {
	*state.InMemoryStore
}

func (s eventsFailingStore) GetSession(context.Context, string) (state.Session, error) {
	return state.Session{}, errors.New("events endpoint 8 MiB overflow")
}

func TestCoordinatorForwardsCloudRunIAMAndDeletesViaMetadata(t *testing.T) {
	ctx := context.Background()
	mem := state.NewInMemoryStore()
	store := eventsFailingStore{InMemoryStore: mem}
	exec := hands.NewLocalExecutor(t.TempDir())
	proxyBridge := &capturingMCPProxyBridge{}
	boundTools := &cacheableBoundToolProvider{
		specs: []providers.MCPServerConfig{{
			Name:             "cr_mcp",
			URL:              "https://svc.run.app/mcp",
			AuthMode:         auth.ModeGoogleIDToken,
			Audience:         "iap-client",
			CloudRunIAM:      true,
			CloudRunAudience: "https://svc.run.app",
		}},
	}

	coord := New(Dependencies{
		Sessions:   store,
		Memories:   mem,
		Hands:      exec,
		Harness:    brain.StubHarness{},
		MCPProxy:   proxyBridge,
		BoundTools: boundTools,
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

	// DeleteSession must succeed via GetSessionMetadata even when GetSession (/events) fails.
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

	// Non-zero TTL below 24h minimum fails with KindInvalidRequest.
	_, err := coord.CreateSession(ctx, CreateSessionRequest{Scope: "default", TTL: 12 * time.Hour})
	var coordErr *Error
	if !errors.As(err, &coordErr) || coordErr.Kind != KindInvalidRequest {
		t.Fatalf("CreateSession(12h) err = %v, want KindInvalidRequest", err)
	}

	// Valid per-session TTL override (48h) is forwarded to SessionStore.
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
	mem := state.NewInMemoryStore()
	coord := New(Dependencies{
		Sessions:            listFailingStore{InMemoryStore: mem, listErr: errors.New("state backend unavailable")},
		Memories:            mem,
		Hands:               hands.NewLocalExecutor(t.TempDir()),
		Harness:             brain.StubHarness{},
		MaxSessionsPerOwner: 10,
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

type failingCloserHarness struct {
	brain.StubHarness
	closeErr error
}

func (h failingCloserHarness) CloseSession(context.Context, string) error {
	return h.closeErr
}

func TestCoordinatorDeleteSessionLogsCloseSessionError(t *testing.T) {
	ctx := context.Background()
	mem := state.NewInMemoryStore()
	var logBuf bytes.Buffer
	coord := New(Dependencies{
		Logger:   slog.New(slog.NewJSONHandler(&logBuf, nil)),
		Sessions: mem,
		Memories: mem,
		Hands:    hands.NewLocalExecutor(t.TempDir()),
		Harness:  failingCloserHarness{closeErr: errors.New("close boom")},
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
