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
	"net/http"
	"sync/atomic"
	"testing"

	"github.com/srinandan/agent-harness/internal/auth"
	"github.com/srinandan/agent-harness/internal/brain"
	"github.com/srinandan/agent-harness/internal/hands"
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

	// Cross-owner GetSession and DeleteSession return 403 coordinator.Error.
	var coordErr *Error
	if _, err := coord.GetSession(ctx, sess.SessionID, bob); !errors.As(err, &coordErr) || coordErr.HTTPStatus != http.StatusForbidden {
		t.Fatalf("bob GetSession err = %v, want 403", err)
	}
	if err := coord.DeleteSession(ctx, sess.SessionID, bob); !errors.As(err, &coordErr) || coordErr.HTTPStatus != http.StatusForbidden {
		t.Fatalf("bob DeleteSession err = %v, want 403", err)
	}

	// ExecuteTurn with RefreshProviders=true invalidates bindings cache.
	workDir, memories, err := coord.PrepareTurn(ctx, sess, "hello")
	if err != nil {
		t.Fatalf("PrepareTurn failed: %v", err)
	}
	outcome := coord.ExecuteTurn(ctx, sess, workDir, "hello", TurnOptions{
		RefreshProviders: true,
		Caller:           alice,
	}, memories, TurnCallbacks{})
	if outcome.Err != nil {
		t.Fatalf("ExecuteTurn failed: %v", outcome.Err)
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
