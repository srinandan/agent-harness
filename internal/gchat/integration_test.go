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
