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

package acp

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/srinandan/agent-harness/internal/brain"
	"github.com/srinandan/agent-harness/internal/state"
)

func TestHelperACPAdapterProcess(t *testing.T) {
	if os.Getenv("GO_WANT_ACP_ADAPTER_HELPER") != "1" {
		return
	}
	scanner := bufio.NewScanner(os.Stdin)
	var (
		writeMu        sync.Mutex
		stateMu        sync.Mutex
		turn           int
		sessSeq        int
		closedSessions []string
		sessionAuth    = map[string]string{}
		activeSessions = map[string]bool{}
		currentModel   = "gemini-4-carbon-medium"
	)
	write := func(v any) {
		b, _ := json.Marshal(v)
		writeMu.Lock()
		_, _ = fmt.Fprintln(os.Stdout, string(b))
		writeMu.Unlock()
	}
	var wg sync.WaitGroup
	for scanner.Scan() {
		var msg RPCMessage
		if err := json.Unmarshal(scanner.Bytes(), &msg); err != nil {
			continue
		}
		switch msg.Method {
		case "initialize":
			write(map[string]any{
				"jsonrpc": "2.0", "id": msg.ID,
				"result": map[string]any{
					"protocolVersion": 1,
					"authMethods":     []map[string]any{{"id": "agent-platform", "name": "GEAP"}},
				},
			})
		case "authenticate":
			write(map[string]any{"jsonrpc": "2.0", "id": msg.ID, "result": map[string]any{}})
		case "session/new":
			var p SessionNewParams
			_ = json.Unmarshal(msg.Params, &p)
			stateMu.Lock()
			sessSeq++
			sid := fmt.Sprintf("acp_s%d", sessSeq)
			activeSessions[sid] = true
			for _, srv := range p.MCPServers {
				if srv.Name == "agentregistry" {
					for _, h := range srv.Headers {
						if strings.EqualFold(h.Name, "Authorization") {
							sessionAuth[sid] = h.Value
						}
					}
				}
			}
			model := currentModel
			stateMu.Unlock()
			write(map[string]any{
				"jsonrpc": "2.0", "id": msg.ID,
				"result": map[string]any{
					"sessionId": sid,
					"models":    map[string]any{"currentModelId": model},
				},
			})
		case "session/close":
			var p SessionCloseParams
			_ = json.Unmarshal(msg.Params, &p)
			stateMu.Lock()
			delete(activeSessions, p.SessionID)
			closedSessions = append(closedSessions, p.SessionID)
			stateMu.Unlock()
			write(map[string]any{"jsonrpc": "2.0", "id": msg.ID, "result": map[string]any{}})
		case "session/set_model":
			var p SetModelParams
			_ = json.Unmarshal(msg.Params, &p)
			stateMu.Lock()
			currentModel = p.ModelID
			stateMu.Unlock()
			write(map[string]any{"jsonrpc": "2.0", "id": msg.ID, "result": map[string]any{}})
		case "session/prompt":
			var p PromptParams
			_ = json.Unmarshal(msg.Params, &p)
			reqID := msg.ID
			wg.Add(1)
			go func() {
				defer wg.Done()
				if strings.Contains(p.Prompt[0].Text, "DELAY:") {
					time.Sleep(120 * time.Millisecond)
				}
				if strings.Contains(p.Prompt[0].Text, "PROMPT_ERROR") {
					write(map[string]any{
						"jsonrpc": "2.0", "id": reqID,
						"error": map[string]any{"code": -32000, "message": "synthetic prompt failure"},
					})
					return
				}
				stateMu.Lock()
				stillActive := activeSessions[p.SessionID]
				turn++
				tNum := turn
				model := currentModel
				closedCopy := strings.Join(closedSessions, ",")
				authTok := sessionAuth[p.SessionID]
				stateMu.Unlock()

				if !stillActive {
					write(map[string]any{
						"jsonrpc": "2.0", "id": reqID,
						"error": map[string]any{"code": -32000, "message": "session closed while prompt in flight: " + p.SessionID},
					})
					return
				}

				reply := fmt.Sprintf("turn-%d [%s] (sid=%s auth=%s closed=%s): %s", tNum, model, p.SessionID, authTok, closedCopy, p.Prompt[0].Text)
				write(map[string]any{
					"jsonrpc": "2.0", "method": "session/update",
					"params": map[string]any{
						"sessionId": p.SessionID,
						"update":    map[string]any{"sessionUpdate": "agent_message_chunk", "content": map[string]any{"type": "text", "text": reply}},
					},
				})
				write(map[string]any{
					"jsonrpc": "2.0", "method": "session/update",
					"params": map[string]any{
						"sessionId": p.SessionID,
						"update":    map[string]any{"sessionUpdate": "usage_update", "used": 400, "size": 100000},
					},
				})
				write(map[string]any{
					"jsonrpc": "2.0", "id": reqID,
					"result": map[string]any{
						"stopReason": "end_turn",
						"usage": map[string]any{
							"inputTokens":      120,
							"outputTokens":     45,
							"cachedReadTokens": 200,
							"thoughtTokens":    15,
							"totalTokens":      365,
						},
					},
				})
			}()
		}
	}
	wg.Wait()
	os.Exit(0)
}

func newTestACPAdapter(t *testing.T, mutate func(*AdapterOptions)) *Adapter {
	t.Helper()
	opts := AdapterOptions{
		Binary:     os.Args[0],
		Args:       []string{"-test.run=TestHelperACPAdapterProcess"},
		AuthMethod: "agent-platform",
		Env:        append(os.Environ(), "GO_WANT_ACP_ADAPTER_HELPER=1"),
	}
	if mutate != nil {
		mutate(&opts)
	}
	a := NewAdapter(opts)
	t.Cleanup(func() { _ = a.Close() })
	return a
}

func TestACPAdapterLifecycleWarmReuseAndPromptErrorEviction(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var beforeStartCalls atomic.Int32
	adapter := newTestACPAdapter(t, func(opts *AdapterOptions) {
		opts.SystemPrompt = "You are a concise assistant."
		opts.BeforeStart = func(context.Context) error {
			beforeStartCalls.Add(1)
			return nil
		}
	})

	if err := adapter.Start(ctx); err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	if beforeStartCalls.Load() != 1 || !adapter.ManagesSessionSlots() {
		t.Fatalf("beforeStartCalls=%d managesSlots=%v", beforeStartCalls.Load(), adapter.ManagesSessionSlots())
	}

	var acquired atomic.Bool
	var streamed []brain.Event
	req1 := brain.TurnRequest{
		SessionID:    "sess_adapter_01",
		WorkDir:      t.TempDir(),
		Message:      "10-day forecast for Tokyo",
		Skills:       []string{"weather-briefing"},
		ContextHints: []string{"workspace=/tmp"},
		Memories:     []state.Memory{{Fact: "Prefers Celsius"}},
		History:      []state.TurnEvent{{Role: "user", Text: "earlier question"}},
		MCPServers: []brain.MCPServerSpec{
			{Name: "hands", URL: "http://127.0.0.1:9/mcp/sess_adapter_01", Headers: map[string]string{"Authorization": "Bearer secret"}},
		},
		OnSessionAcquired: func() { acquired.Store(true) },
	}

	res1, err := adapter.RunTurn(ctx, req1, func(ev brain.Event) { streamed = append(streamed, ev) })
	if err != nil {
		t.Fatalf("first RunTurn failed: %v", err)
	}
	if !acquired.Load() {
		t.Fatal("expected OnSessionAcquired callback")
	}
	for _, want := range []string{"[System Instructions]", "You are a concise assistant.", "Prefers Celsius", "earlier question", "[Runtime Context]"} {
		if !strings.Contains(res1.FinalText, want) {
			t.Fatalf("expected hydrated cold-start marker %q in turn 1, got %q", want, res1.FinalText)
		}
	}
	if res1.Usage.InputTokens != 120 || res1.Usage.OutputTokens != 45 || res1.Usage.CachedReadTokens != 200 || res1.Usage.ContextUsed != 400 || res1.Usage.ContextSize != 100000 {
		t.Fatalf("unexpected TurnResult.Usage: %+v", res1.Usage)
	}
	if res1.Model != "gemini-4-carbon-medium" {
		t.Fatalf("auto default model = %q, want gemini-4-carbon-medium", res1.Model)
	}
	if len(streamed) != 1 || streamed[0].Type != brain.EventTextDelta {
		t.Fatalf("unexpected streamed events: %+v", streamed)
	}

	// Second turn on same logical session reuses warm ACP session and switches model via session/set_model.
	req2 := req1
	req2.Message = "what about rain?"
	req2.Model = "gemini-4-hydrogen-medium"
	res2, err := adapter.RunTurn(ctx, req2, nil)
	if err != nil {
		t.Fatalf("second RunTurn failed: %v", err)
	}
	if strings.Contains(res2.FinalText, "[Prior Conversation Context]") || strings.Contains(res2.FinalText, "[System Instructions]") {
		t.Fatalf("warm turn should not re-inject cold history/system prompt: %q", res2.FinalText)
	}
	if res2.Model != "gemini-4-hydrogen-medium" || !strings.Contains(res2.FinalText, "[gemini-4-hydrogen-medium]") {
		t.Fatalf("expected switched model gemini-4-hydrogen-medium, got model=%q text=%q", res2.Model, res2.FinalText)
	}

	// Prompt error must drop and close the warm ACP session so the next turn re-hydrates cleanly.
	reqErr := req1
	reqErr.Message = "PROMPT_ERROR"
	if _, err := adapter.RunTurn(ctx, reqErr, nil); err == nil {
		t.Fatal("expected error from PROMPT_ERROR")
	}
	resAfterErr, err := adapter.RunTurn(ctx, brain.TurnRequest{
		SessionID: "sess_adapter_01",
		WorkDir:   t.TempDir(),
		Message:   "fresh after error",
	}, nil)
	if err != nil {
		t.Fatalf("RunTurn after error failed: %v", err)
	}
	if !strings.Contains(resAfterErr.FinalText, "sid=acp_s2") || !strings.Contains(resAfterErr.FinalText, "closed=acp_s1") {
		t.Fatalf("expected fresh session acp_s2 after error eviction, got %q", resAfterErr.FinalText)
	}
}

func TestACPAdapterLRUEvictionRefreshAndCloseSession(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	adapter := newTestACPAdapter(t, func(opts *AdapterOptions) {
		opts.ProcessPerSession = true // defaults MaxActiveSessions to 2
	})
	if err := adapter.Start(ctx); err != nil {
		t.Fatalf("Start failed: %v", err)
	}

	if _, err := adapter.RunTurn(ctx, brain.TurnRequest{SessionID: "s1", WorkDir: t.TempDir(), Message: "m1"}, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := adapter.RunTurn(ctx, brain.TurnRequest{SessionID: "s2", WorkDir: t.TempDir(), Message: "m2"}, nil); err != nil {
		t.Fatal(err)
	}
	// Touch s1 so s2 becomes LRU.
	if _, err := adapter.RunTurn(ctx, brain.TurnRequest{SessionID: "s1", WorkDir: t.TempDir(), Message: "m1b"}, nil); err != nil {
		t.Fatal(err)
	}

	res3, err := adapter.RunTurn(ctx, brain.TurnRequest{SessionID: "s3", WorkDir: t.TempDir(), Message: "m3"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(res3.FinalText, "closed=acp_s2") {
		t.Fatalf("expected LRU eviction of acp_s2, got %q", res3.FinalText)
	}

	// Returning to s2 re-hydrates and evicts s1.
	res2Again, err := adapter.RunTurn(ctx, brain.TurnRequest{
		SessionID: "s2",
		WorkDir:   t.TempDir(),
		Message:   "m2-return",
		History:   []state.TurnEvent{{Role: "user", Text: "m2"}},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(res2Again.FinalText, "closed=acp_s2,acp_s1") || !strings.Contains(res2Again.FinalText, "[Prior Conversation Context]") {
		t.Fatalf("expected re-hydration of s2 and eviction of acp_s1, got %q", res2Again.FinalText)
	}

	// RefreshSession closes current session before opening a fresh one.
	resRefresh, err := adapter.RunTurn(ctx, brain.TurnRequest{
		SessionID:      "s2",
		WorkDir:        t.TempDir(),
		Message:        "m2-refresh",
		RefreshSession: true,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(resRefresh.FinalText, "closed=acp_s2,acp_s1,acp_s4") {
		t.Fatalf("expected RefreshSession to close acp_s4, got %q", resRefresh.FinalText)
	}

	// Explicit CloseSession releases active worker and is a no-op for unknown IDs.
	if err := adapter.CloseSession(ctx, "s2"); err != nil {
		t.Fatalf("CloseSession(s2) failed: %v", err)
	}
	if err := adapter.CloseSession(ctx, "never-opened"); err != nil {
		t.Fatalf("CloseSession(never-opened) failed: %v", err)
	}
}

func TestACPAdapterSessionTTLRefreshesMCPHeaders(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var clockMu sync.Mutex
	now := time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC)
	adapter := newTestACPAdapter(t, func(opts *AdapterOptions) {
		opts.SessionMaxAge = 45 * time.Minute
		opts.Now = func() time.Time {
			clockMu.Lock()
			defer clockMu.Unlock()
			return now
		}
	})
	if err := adapter.Start(ctx); err != nil {
		t.Fatalf("Start failed: %v", err)
	}

	workDir := t.TempDir()
	runWithTok := func(msg, tok string, history []state.TurnEvent) brain.TurnResult {
		t.Helper()
		res, err := adapter.RunTurn(ctx, brain.TurnRequest{
			SessionID: "sess-ttl-01",
			WorkDir:   workDir,
			Message:   msg,
			History:   history,
			MCPServers: []brain.MCPServerSpec{
				{Name: "agentregistry", URL: "http://127.0.0.1:41234/mcp/sess-ttl-01/agentregistry", Headers: map[string]string{"Authorization": "Bearer " + tok}},
			},
		}, nil)
		if err != nil {
			t.Fatalf("RunTurn(%q) failed: %v", msg, err)
		}
		return res
	}

	r1 := runWithTok("m1", "tok-1", nil)
	if !strings.Contains(r1.FinalText, "sid=acp_s1 auth=Bearer tok-1") {
		t.Fatalf("expected acp_s1 with tok-1, got %q", r1.FinalText)
	}

	clockMu.Lock()
	now = now.Add(30 * time.Minute)
	clockMu.Unlock()
	r2 := runWithTok("m2", "tok-2", []state.TurnEvent{{Role: "user", Text: "m1"}})
	if !strings.Contains(r2.FinalText, "sid=acp_s1") || strings.Contains(r2.FinalText, "[Prior Conversation Context]") {
		t.Fatalf("expected warm reuse of acp_s1 before TTL, got %q", r2.FinalText)
	}

	clockMu.Lock()
	now = now.Add(16 * time.Minute)
	clockMu.Unlock()
	r3 := runWithTok("m3", "tok-3", []state.TurnEvent{{Role: "user", Text: "m1"}, {Role: "user", Text: "m2"}})
	if !strings.Contains(r3.FinalText, "sid=acp_s2 auth=Bearer tok-3") || !strings.Contains(r3.FinalText, "closed=acp_s1") {
		t.Fatalf("expected TTL refresh to acp_s2 with tok-3 and closed acp_s1, got %q", r3.FinalText)
	}
}

func TestACPAdapterConcurrencyAndSlotBusyTimeout(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	adapter := newTestACPAdapter(t, func(opts *AdapterOptions) {
		opts.MaxActiveSessions = 1
		opts.SlotAcquireTimeout = 40 * time.Millisecond
		opts.SessionMaxAge = -1 // exercise disabled TTL path
	})
	if err := adapter.Start(ctx); err != nil {
		t.Fatalf("Start failed: %v", err)
	}

	// Start a slow turn occupying the single slot.
	doneFirst := make(chan error, 1)
	go func() {
		_, err := adapter.RunTurn(ctx, brain.TurnRequest{
			SessionID: "sess-busy-1",
			WorkDir:   t.TempDir(),
			Message:   "DELAY:occupy",
		}, nil)
		doneFirst <- err
	}()
	time.Sleep(25 * time.Millisecond)

	// A second session must time out with ErrHarnessBusy while slot 1 is occupied.
	_, busyErr := adapter.RunTurn(ctx, brain.TurnRequest{
		SessionID: "sess-busy-2",
		WorkDir:   t.TempDir(),
		Message:   "contender",
	}, nil)
	if !errors.Is(busyErr, brain.ErrHarnessBusy) {
		t.Fatalf("contender err = %v, want ErrHarnessBusy", busyErr)
	}
	if err := <-doneFirst; err != nil {
		t.Fatalf("first turn failed: %v", err)
	}
}

func TestConvertMCPServersStripsSensitiveHeadersOnRemoteURLs(t *testing.T) {
	specs := []brain.MCPServerSpec{
		{
			Name:    "hands",
			URL:     "http://127.0.0.1:41234/mcp/sess-1",
			Headers: map[string]string{"Authorization": "Bearer loopback-ephemeral"},
		},
		{
			Name: "bigquery",
			URL:  "https://bigquery-mcp.example/mcp",
			Headers: map[string]string{
				"Authorization":    "Bearer must-be-stripped",
				"X-User-Assertion": "raw-jwt-must-be-stripped",
				"X-Custom-Tag":     "safe-value",
			},
		},
	}

	got := ConvertMCPServers(specs)
	if len(got) != 2 {
		t.Fatalf("len(got) = %d, want 2", len(got))
	}
	if len(got[0].Headers) != 1 || got[0].Headers[0].Name != "Authorization" {
		t.Fatalf("loopback server should keep ephemeral auth header: %+v", got[0].Headers)
	}
	if len(got[1].Headers) != 1 || got[1].Headers[0].Name != "X-Custom-Tag" {
		t.Fatalf("remote server must strip sensitive headers, got: %+v", got[1].Headers)
	}
}
