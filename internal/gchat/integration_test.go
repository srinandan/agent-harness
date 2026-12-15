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

package gchat_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/srinandan/agent-harness/internal/api"
	"github.com/srinandan/agent-harness/internal/brain"
	"github.com/srinandan/agent-harness/internal/coordinator"
	"github.com/srinandan/agent-harness/internal/gchat"
	"github.com/srinandan/agent-harness/internal/hands"
	"github.com/srinandan/agent-harness/internal/state"
)

func TestGChatAdapterToRealBrainLoopback(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	store := state.NewInMemoryStore()
	exec := hands.NewLocalExecutor(t.TempDir())
	coord := coordinator.New(coordinator.Dependencies{
		Logger:       logger,
		Sessions:     store,
		Memories:     store,
		Hands:        exec,
		Harness:      brain.StubHarness{},
		AgentName:    "Loopback Weather Agent",
		DefaultModel: "stub",
		HandsMode:    "local",
		StateMode:    "memory",
		OTelMode:     "off",
	})
	brainSrv := httptest.NewServer(api.NewServer(api.Dependencies{
		Coordinator:      coord,
		Logger:           logger,
		AgentName:        "Loopback Weather Agent",
		AgentDescription: "Answers weather forecasts over A2A v1.0",
	}).Handler())
	defer brainSrv.Close()

	cfg := gchat.Config{
		Port:              "8080",
		LogLevel:          "info",
		A2ATargetURL:      brainSrv.URL,
		A2ARequestTimeout: 30 * time.Second,
		OIDCVerifyMode:    gchat.OIDCVerifyNone,
		AsyncMode:         gchat.AsyncModeCardRefresh,
		SyncBudget:        10 * time.Second,
		ChatAPIBaseURL:    gchat.DefaultChatAPIBaseURL,
		MaxInflightTasks:  16,
		TaskTTL:           10 * time.Minute,
		MaxBodyBytes:      gchat.DefaultMaxBodyBytes,
	}
	verifier, err := gchat.NewVerifier(gchat.VerifierConfig{Mode: gchat.OIDCVerifyNone})
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}
	a2aClient, err := gchat.NewHTTPA2AClient(gchat.A2AClientConfig{
		TargetURL:  brainSrv.URL,
		HTTPClient: brainSrv.Client(),
	})
	if err != nil {
		t.Fatalf("NewHTTPA2AClient: %v", err)
	}
	handler, err := gchat.NewHandler(gchat.HandlerDeps{
		Config:   cfg,
		Verifier: verifier,
		Agent:    a2aClient,
		Logger:   logger,
	})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	adapterSrv := httptest.NewServer(handler.Routes())
	defer adapterSrv.Close()

	post := func(ev gchat.Event) gchat.SyncResponse {
		t.Helper()
		raw, _ := json.Marshal(ev)
		resp, err := adapterSrv.Client().Post(adapterSrv.URL+"/", "application/json", bytes.NewReader(raw))
		if err != nil {
			t.Fatalf("POST /: %v", err)
		}
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("expected 200, got %d", resp.StatusCode)
		}
		var out gchat.SyncResponse
		if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
			t.Fatalf("decode response: %v", err)
		}
		return out
	}

	dm := &gchat.Space{Name: "spaces/LOOPBACK_DM", SingleUserBotDm: true}
	user := &gchat.User{Name: "users/42", DisplayName: "Tester", DomainID: "example.com"}

	// 1. /help auto-discovers real Brain Agent Card metadata.
	helpResp := post(gchat.Event{Chat: &gchat.ChatEvent{
		User: user,
		AppCommandPayload: &gchat.AppCommandPayload{
			Space:              dm,
			AppCommandMetadata: &gchat.AppCommandMetadata{AppCommandID: gchat.CommandIDHelp},
		},
	}})
	helpText := helpResp.HostAppDataAction.ChatDataAction.CreateMessageAction.Message.Text
	if !strings.Contains(helpText, "Loopback Weather Agent") || !strings.Contains(helpText, "Answers weather forecasts") {
		t.Fatalf("expected Agent Card metadata in /help, got %q", helpText)
	}

	// 2. Turn 1 creates a real session in Brain and returns stub response.
	turn1 := post(gchat.Event{Chat: &gchat.ChatEvent{
		User: user,
		MessagePayload: &gchat.MessagePayload{
			Space:   dm,
			Message: &gchat.IncomingMessage{Text: "Forecast for Seattle"},
		},
	}})
	reply1 := turn1.HostAppDataAction.ChatDataAction.CreateMessageAction.Message.Text
	if !strings.Contains(reply1, "Forecast for Seattle") {
		t.Fatalf("expected Brain stub echo, got %q", reply1)
	}

	// 3. /status shows a non-empty real Brain contextId.
	statusResp := post(gchat.Event{Chat: &gchat.ChatEvent{
		User: user,
		AppCommandPayload: &gchat.AppCommandPayload{
			Space:              dm,
			AppCommandMetadata: &gchat.AppCommandMetadata{AppCommandID: gchat.CommandIDStatus},
		},
	}})
	statusText := statusResp.HostAppDataAction.ChatDataAction.CreateMessageAction.Message.Text
	if strings.Contains(statusText, "none (new session") {
		t.Fatalf("expected active session id in /status, got %q", statusText)
	}

	// 4. /new resets the DM session so /status returns none.
	_ = post(gchat.Event{Chat: &gchat.ChatEvent{
		User: user,
		AppCommandPayload: &gchat.AppCommandPayload{
			Space:              dm,
			AppCommandMetadata: &gchat.AppCommandMetadata{AppCommandID: gchat.CommandIDNew},
		},
	}})
	statusAfter := post(gchat.Event{Chat: &gchat.ChatEvent{
		User: user,
		AppCommandPayload: &gchat.AppCommandPayload{
			Space:              dm,
			AppCommandMetadata: &gchat.AppCommandMetadata{AppCommandID: gchat.CommandIDStatus},
		},
	}})
	if !strings.Contains(statusAfter.HostAppDataAction.ChatDataAction.CreateMessageAction.Message.Text, "none (new session") {
		t.Fatalf("expected cleared session after /new, got %q", statusAfter.HostAppDataAction.ChatDataAction.CreateMessageAction.Message.Text)
	}
}

func TestGChatAdapterScopeIsolationEndToEnd(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	store := state.NewInMemoryStore()
	exec := hands.NewLocalExecutor(t.TempDir())
	coord := coordinator.New(coordinator.Dependencies{
		Logger:       logger,
		Sessions:     store,
		Memories:     store,
		Hands:        exec,
		Harness:      brain.StubHarness{},
		AgentName:    "Loopback Scoped Agent",
		DefaultModel: "stub",
		HandsMode:    "local",
		StateMode:    "memory",
		OTelMode:     "off",
	})
	brainSrv := httptest.NewServer(api.NewServer(api.Dependencies{
		Coordinator:      coord,
		Logger:           logger,
		AgentName:        "Loopback Scoped Agent",
		AgentDescription: "Verifies Chat A2A scope isolation",
	}).Handler())
	defer brainSrv.Close()

	cfg := gchat.Config{
		Port:              "8080",
		LogLevel:          "info",
		A2ATargetURL:      brainSrv.URL,
		A2ARequestTimeout: 30 * time.Second,
		OIDCVerifyMode:    gchat.OIDCVerifyNone,
		AsyncMode:         gchat.AsyncModeCardRefresh,
		SyncBudget:        10 * time.Second,
		ChatAPIBaseURL:    gchat.DefaultChatAPIBaseURL,
		MultiuserSpaces:   true,
		MaxInflightTasks:  16,
		TaskTTL:           10 * time.Minute,
		MaxBodyBytes:      gchat.DefaultMaxBodyBytes,
	}
	verifier, err := gchat.NewVerifier(gchat.VerifierConfig{Mode: gchat.OIDCVerifyNone})
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}
	a2aClient, err := gchat.NewHTTPA2AClient(gchat.A2AClientConfig{
		TargetURL:  brainSrv.URL,
		HTTPClient: brainSrv.Client(),
	})
	if err != nil {
		t.Fatalf("NewHTTPA2AClient: %v", err)
	}
	handler, err := gchat.NewHandler(gchat.HandlerDeps{
		Config:   cfg,
		Verifier: verifier,
		Agent:    a2aClient,
		Logger:   logger,
	})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	adapterSrv := httptest.NewServer(handler.Routes())
	defer adapterSrv.Close()

	post := func(ev gchat.Event) {
		t.Helper()
		raw, _ := json.Marshal(ev)
		resp, err := adapterSrv.Client().Post(adapterSrv.URL+"/", "application/json", bytes.NewReader(raw))
		if err != nil {
			t.Fatalf("POST /: %v", err)
		}
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("expected 200, got %d", resp.StatusCode)
		}
	}

	alice := &gchat.User{Name: "users/alice", DisplayName: "Alice"}
	bob := &gchat.User{Name: "users/bob", DisplayName: "Bob"}

	// 1. Alice sends two messages in DM thread A (same session) and starts a new
	// DM thread B (second distinct session, still scoped to gchat:users/alice);
	// Bob sends a 1:1 DM under his own per-user scope.
	aliceDM := &gchat.Space{Name: "spaces/dm_alice", SingleUserBotDm: true}
	aliceThreadA := &gchat.Thread{Name: "spaces/dm_alice/threads/t1"}
	aliceThreadB := &gchat.Thread{Name: "spaces/dm_alice/threads/t2"}
	post(gchat.Event{Chat: &gchat.ChatEvent{
		User: alice,
		MessagePayload: &gchat.MessagePayload{
			Space:   aliceDM,
			Message: &gchat.IncomingMessage{Text: "Remember I prefer concise bullet lists", Thread: aliceThreadA},
		},
	}})
	post(gchat.Event{Chat: &gchat.ChatEvent{
		User: alice,
		MessagePayload: &gchat.MessagePayload{
			Space:   aliceDM,
			Message: &gchat.IncomingMessage{Text: "Follow up in thread A", Thread: aliceThreadA},
		},
	}})
	post(gchat.Event{Chat: &gchat.ChatEvent{
		User: alice,
		MessagePayload: &gchat.MessagePayload{
			Space:   aliceDM,
			Message: &gchat.IncomingMessage{Text: "New topic in thread B", Thread: aliceThreadB},
		},
	}})
	post(gchat.Event{Chat: &gchat.ChatEvent{
		User: bob,
		MessagePayload: &gchat.MessagePayload{
			Space:   &gchat.Space{Name: "spaces/dm_bob", SingleUserBotDm: true},
			Message: &gchat.IncomingMessage{Text: "Hello from Bob"},
		},
	}})

	// 2. Alice starts a thread in a shared multi-user Space, Bob replies -> Space scope, NOT Alice's DM scope.
	teamSpace := &gchat.Space{Name: "spaces/TEAM_SPACE", Type: "ROOM", SingleUserBotDm: false}
	teamThread := &gchat.Thread{Name: "spaces/TEAM_SPACE/threads/t1"}
	post(gchat.Event{Chat: &gchat.ChatEvent{
		User: alice,
		MessagePayload: &gchat.MessagePayload{
			Space:   teamSpace,
			Message: &gchat.IncomingMessage{Text: "Team status check", Thread: teamThread},
		},
	}})
	post(gchat.Event{Chat: &gchat.ChatEvent{
		User: bob,
		MessagePayload: &gchat.MessagePayload{
			Space:   teamSpace,
			Message: &gchat.IncomingMessage{Text: "Follow up from Bob", Thread: teamThread},
		},
	}})

	// 3. Alice sends a HISTORY_OFF DM -> ephemeral scope (does not share gchat:users/alice).
	post(gchat.Event{Chat: &gchat.ChatEvent{
		User: alice,
		MessagePayload: &gchat.MessagePayload{
			Space:   &gchat.Space{Name: "spaces/dm_alice_off", SingleUserBotDm: true, SpaceHistoryState: gchat.HistoryStateOff},
			Message: &gchat.IncomingMessage{Text: "Off the record"},
		},
	}})

	listed, err := store.ListSessions(context.Background(), state.ListSessionsOptions{Limit: 20})
	if err != nil {
		t.Fatalf("ListSessions: %v", err)
	}
	if len(listed.Sessions) != 5 {
		t.Fatalf("expected 5 sessions (alice DM thread A, alice DM thread B, bob DM, team thread, history-off DM), got %d", len(listed.Sessions))
	}

	scopes := make(map[string]int, len(listed.Sessions))
	ephemeralCount := 0
	for _, sess := range listed.Sessions {
		if strings.HasPrefix(sess.Scope, "gchat:ephemeral:gt_") {
			ephemeralCount++
			continue
		}
		scopes[sess.Scope]++
	}
	if scopes["gchat:users/alice"] != 2 {
		t.Fatalf("expected 2 isolated DM thread sessions with scope gchat:users/alice, got %v", scopes)
	}
	if scopes["gchat:users/bob"] != 1 {
		t.Fatalf("expected 1 session with scope gchat:users/bob, got %v", scopes)
	}
	if scopes["gchat:spaces/TEAM_SPACE"] != 1 {
		t.Fatalf("expected 1 shared space session with scope gchat:spaces/TEAM_SPACE, got %v", scopes)
	}
	if ephemeralCount != 1 {
		t.Fatalf("expected 1 ephemeral HISTORY_OFF session, got %d (scopes=%v)", ephemeralCount, scopes)
	}
}
