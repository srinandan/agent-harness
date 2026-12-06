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

package agy

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/srinandan/agent-harness/internal/brain"
	"github.com/srinandan/agent-harness/internal/brain/acp"
	"github.com/srinandan/agent-harness/internal/state"
)

func TestHelperAgyAdapterProcess(t *testing.T) {
	if os.Getenv("GO_WANT_AGY_HELPER") != "1" {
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
		var msg acp.RPCMessage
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
			var p acp.SessionNewParams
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
			var p acp.SessionCloseParams
			_ = json.Unmarshal(msg.Params, &p)
			stateMu.Lock()
			delete(activeSessions, p.SessionID)
			closedSessions = append(closedSessions, p.SessionID)
			stateMu.Unlock()
			write(map[string]any{"jsonrpc": "2.0", "id": msg.ID, "result": map[string]any{}})
		case "session/set_model":
			var p acp.SetModelParams
			_ = json.Unmarshal(msg.Params, &p)
			stateMu.Lock()
			currentModel = p.ModelID
			stateMu.Unlock()
			write(map[string]any{"jsonrpc": "2.0", "id": msg.ID, "result": map[string]any{}})
		case "session/prompt":
			var p acp.PromptParams
			_ = json.Unmarshal(msg.Params, &p)
			reqID := msg.ID
			wg.Add(1)
			go func() {
				defer wg.Done()
				if strings.Contains(p.Prompt[0].Text, "DELAY:") {
					time.Sleep(80 * time.Millisecond)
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

func TestAdapterLifecycleAndWarmSessionReuse(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	adapter := NewAdapter(Options{
		Binary:     os.Args[0],
		Args:       []string{"-test.run=TestHelperAgyAdapterProcess"},
		AuthMethod: "agent-platform",
		Env:        append(os.Environ(), "GO_WANT_AGY_HELPER=1"),
	})
	defer func() { _ = adapter.Close() }()

	if err := adapter.Start(ctx); err != nil {
		t.Fatalf("Start failed: %v", err)
	}

	req1 := brain.TurnRequest{
		SessionID: "sess_adapter_01",
		WorkDir:   t.TempDir(),
		Message:   "10-day forecast for Tokyo",
		Skills:    []string{"weather-briefing"},
		Memories:  []state.Memory{{Fact: "Prefers Celsius"}},
		History:   []state.TurnEvent{{Role: "user", Text: "earlier question"}},
		MCPServers: []brain.MCPServerSpec{
			{Name: "hands", URL: "http://127.0.0.1:9/mcp/sess_adapter_01", Headers: map[string]string{"Authorization": "Bearer secret"}},
		},
	}

	var streamed []brain.Event
	res1, err := adapter.RunTurn(ctx, req1, func(ev brain.Event) { streamed = append(streamed, ev) })
	if err != nil {
		t.Fatalf("first RunTurn failed: %v", err)
	}
	if !strings.Contains(res1.FinalText, "Prefers Celsius") || !strings.Contains(res1.FinalText, "earlier question") {
		t.Fatalf("expected hydrated cold-start context in turn 1, got %q", res1.FinalText)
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
	if strings.Contains(res2.FinalText, "[Prior Conversation Context]") {
		t.Fatalf("warm turn should not re-inject cold history: %q", res2.FinalText)
	}
	if res2.Model != "gemini-4-hydrogen-medium" || !strings.Contains(res2.FinalText, "[gemini-4-hydrogen-medium]") {
		t.Fatalf("expected switched model gemini-4-hydrogen-medium, got model=%q text=%q", res2.Model, res2.FinalText)
	}
	if !strings.Contains(res2.FinalText, "turn-2 [") || !strings.Contains(res2.FinalText, "what about rain?") {
		t.Fatalf("unexpected warm turn response: %q", res2.FinalText)
	}
}

func TestNewAdapterDefaults(t *testing.T) {
	a := NewAdapter(Options{})
	if a.Name() != "agy" {
		t.Fatalf("Name() = %q, want agy", a.Name())
	}
	if len(a.opts.Args) < 2 || a.opts.Args[0] != "acp" {
		t.Fatalf("unexpected default agy args: %v", a.opts.Args)
	}

	profile := &brain.AgentProfile{Name: "weather-advisor", Raw: []byte("---\nname: weather-advisor\n---\n# Role\nHi\n")}
	withProfile := NewAdapter(Options{AgentProfile: profile})
	if !slices.Contains(withProfile.opts.Args, "--process-per-session") || !slices.Contains(withProfile.opts.Args, "--agent") || !slices.Contains(withProfile.opts.Args, "weather-advisor") {
		t.Fatalf("expected --process-per-session and --agent weather-advisor, got %v", withProfile.opts.Args)
	}
	if withProfile.effectiveMaxSessions() != defaultProcessPerSessionLimit {
		t.Fatalf("effectiveMaxSessions = %d, want %d", withProfile.effectiveMaxSessions(), defaultProcessPerSessionLimit)
	}

	// Explicit flags should not be duplicated.
	explicit := NewAdapter(Options{
		Args:         []string{"acp", "--process-per-session", "--agent=custom"},
		AgentProfile: profile,
	})
	if len(explicit.opts.Args) != 3 {
		t.Fatalf("expected no duplicate flags, got %v", explicit.opts.Args)
	}
}

func TestAdapterProfileStagingAndLRUEviction(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	fakeHome := t.TempDir()
	profile := &brain.AgentProfile{
		Name: "agent-harness-default",
		Raw:  []byte("---\nname: agent-harness-default\ntools: []\ninheritMcp: true\n---\n# Role\nHello.\n"),
	}

	adapter := NewAdapter(Options{
		Binary:            os.Args[0],
		Args:              []string{"-test.run=TestHelperAgyAdapterProcess"},
		AuthMethod:        "agent-platform",
		AgentProfile:      profile,
		AgentHomeDir:      fakeHome,
		MaxActiveSessions: 2,
		Env:               append(os.Environ(), "GO_WANT_AGY_HELPER=1"),
	})
	defer func() { _ = adapter.Close() }()

	if err := adapter.Start(ctx); err != nil {
		t.Fatalf("Start failed: %v", err)
	}

	stagedPath := filepath.Join(fakeHome, ".gemini", "config", "agents", "agent-harness-default.md")
	gotRaw, err := os.ReadFile(stagedPath)
	if err != nil || string(gotRaw) != string(profile.Raw) {
		t.Fatalf("staged profile = (%q, %v), want %q", string(gotRaw), err, string(profile.Raw))
	}

	// Open session 1 (acp_s1) and session 2 (acp_s2).
	if _, err := adapter.RunTurn(ctx, brain.TurnRequest{SessionID: "s1", WorkDir: t.TempDir(), Message: "m1"}, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := adapter.RunTurn(ctx, brain.TurnRequest{SessionID: "s2", WorkDir: t.TempDir(), Message: "m2"}, nil); err != nil {
		t.Fatal(err)
	}
	// Touch s1 so s2 becomes the least-recently-used session.
	if _, err := adapter.RunTurn(ctx, brain.TurnRequest{SessionID: "s1", WorkDir: t.TempDir(), Message: "m1b"}, nil); err != nil {
		t.Fatal(err)
	}

	// Opening s3 should evict s2 (acp_s2) via session/close.
	res3, err := adapter.RunTurn(ctx, brain.TurnRequest{SessionID: "s3", WorkDir: t.TempDir(), Message: "m3"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(res3.FinalText, "closed=acp_s2") {
		t.Fatalf("expected LRU eviction of acp_s2, got %q", res3.FinalText)
	}

	// Returning to s2 transparently re-hydrates (coldStart=true) and evicts s1 (acp_s1).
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

	// RefreshSession closes the current ACP session for s2 (acp_s4) before opening a fresh one.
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

	// Explicit CloseSession releases the active worker and is a no-op for unknown IDs.
	if err := adapter.CloseSession(ctx, "s2"); err != nil {
		t.Fatalf("CloseSession(s2) failed: %v", err)
	}
	if err := adapter.CloseSession(ctx, "never-opened"); err != nil {
		t.Fatalf("CloseSession(never-opened) failed: %v", err)
	}
	resAfterClose, err := adapter.RunTurn(ctx, brain.TurnRequest{SessionID: "s3", WorkDir: t.TempDir(), Message: "m3-check"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(resAfterClose.FinalText, "acp_s5") {
		t.Fatalf("expected closed list to include acp_s5 after CloseSession(s2), got %q", resAfterClose.FinalText)
	}
}

func TestAdapterSessionTTLRefreshesMCPHeaders(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var clockMu sync.Mutex
	now := time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC)
	adapter := NewAdapter(Options{
		Binary:        os.Args[0],
		Args:          []string{"-test.run=TestHelperAgyAdapterProcess"},
		AuthMethod:    "agent-platform",
		SessionMaxAge: 45 * time.Minute,
		Now: func() time.Time {
			clockMu.Lock()
			defer clockMu.Unlock()
			return now
		},
		Env: append(os.Environ(), "GO_WANT_AGY_HELPER=1"),
	})
	defer func() { _ = adapter.Close() }()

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
				{Name: "agentregistry", URL: "https://agentregistry.googleapis.com/mcp", Headers: map[string]string{"Authorization": "Bearer " + tok}},
			},
		}, nil)
		if err != nil {
			t.Fatalf("RunTurn(%q) failed: %v", msg, err)
		}
		return res
	}

	// Turn 1 at t=0: opens acp_s1 with tok-1.
	r1 := runWithTok("m1", "tok-1", nil)
	if !strings.Contains(r1.FinalText, "sid=acp_s1 auth=Bearer tok-1") {
		t.Fatalf("expected acp_s1 with tok-1, got %q", r1.FinalText)
	}

	// Turn 2 at t=30m (<45m): reuses warm acp_s1 without re-hydrating history.
	clockMu.Lock()
	now = now.Add(30 * time.Minute)
	clockMu.Unlock()
	r2 := runWithTok("m2", "tok-2", []state.TurnEvent{{Role: "user", Text: "m1"}})
	if !strings.Contains(r2.FinalText, "sid=acp_s1") || strings.Contains(r2.FinalText, "[Prior Conversation Context]") {
		t.Fatalf("expected warm reuse of acp_s1 before TTL, got %q", r2.FinalText)
	}

	// Turn 3 at t=46m (>=45m): closes expired acp_s1, opens acp_s2 with fresh tok-3, and re-hydrates history.
	clockMu.Lock()
	now = now.Add(16 * time.Minute)
	clockMu.Unlock()
	r3 := runWithTok("m3", "tok-3", []state.TurnEvent{{Role: "user", Text: "m1"}, {Role: "user", Text: "m2"}})
	if !strings.Contains(r3.FinalText, "sid=acp_s2 auth=Bearer tok-3") || !strings.Contains(r3.FinalText, "closed=acp_s1") {
		t.Fatalf("expected TTL refresh to acp_s2 with tok-3 and closed acp_s1, got %q", r3.FinalText)
	}
	if !strings.Contains(r3.FinalText, "[Prior Conversation Context]") {
		t.Fatalf("expected history re-hydration after TTL refresh, got %q", r3.FinalText)
	}
}

func TestConvertMCPServersStripsSensitiveHeadersOnRemoteAuthModes(t *testing.T) {
	specs := []brain.MCPServerSpec{
		{
			Name:     "hands",
			URL:      "http://127.0.0.1:41234/mcp/sess-1",
			AuthMode: "platform_adc",
			Headers:  map[string]string{"Authorization": "Bearer loopback-ephemeral"},
		},
		{
			Name:     "bigquery",
			URL:      "https://bigquery-mcp.example/mcp",
			AuthMode: "obo",
			Headers: map[string]string{
				"Authorization":    "Bearer must-be-stripped",
				"X-User-Assertion": "raw-jwt-must-be-stripped",
				"X-Custom-Tag":     "safe-value",
			},
		},
	}

	got := convertMCPServers(specs)
	if len(got) != 2 {
		t.Fatalf("len(got) = %d, want 2", len(got))
	}
	if len(got[0].Headers) != 1 || got[0].Headers[0].Name != "Authorization" {
		t.Fatalf("loopback server should keep ephemeral auth header: %+v", got[0].Headers)
	}
	if len(got[1].Headers) != 1 || got[1].Headers[0].Name != "X-Custom-Tag" {
		t.Fatalf("remote OBO server must strip sensitive headers, got: %+v", got[1].Headers)
	}
}

func TestAdapterConcurrentSameSessionAndInFlightLRUGuard(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	adapter := NewAdapter(Options{
		Binary:            os.Args[0],
		Args:              []string{"-test.run=TestHelperAgyAdapterProcess"},
		AuthMethod:        "agent-platform",
		MaxActiveSessions: 2,
		Env:               append(os.Environ(), "GO_WANT_AGY_HELPER=1"),
	})
	defer func() { _ = adapter.Close() }()

	if err := adapter.Start(ctx); err != nil {
		t.Fatalf("Start failed: %v", err)
	}

	// 1. Two concurrent turns on the SAME logical session serialize cleanly without racing updateSink.
	sameDir := t.TempDir()
	var sameWG sync.WaitGroup
	sameErrs := make([]error, 2)
	sameTexts := make([]string, 2)
	for i := range 2 {
		sameWG.Add(1)
		go func(idx int) {
			defer sameWG.Done()
			res, err := adapter.RunTurn(ctx, brain.TurnRequest{
				SessionID: "sess-same-01",
				WorkDir:   sameDir,
				Message:   fmt.Sprintf("DELAY:same-%d", idx),
			}, nil)
			sameErrs[idx] = err
			sameTexts[idx] = res.FinalText
		}(i)
	}
	sameWG.Wait()
	for i, err := range sameErrs {
		if err != nil {
			t.Fatalf("same-session turn %d failed: %v", i, err)
		}
		want := fmt.Sprintf("DELAY:same-%d", i)
		if !strings.Contains(sameTexts[i], want) {
			t.Fatalf("same-session turn %d received wrong reply (event cross-talk): %q", i, sameTexts[i])
		}
	}

	// 2. Three concurrent turns across 3 sessions with MaxActiveSessions=2 must never evict an in-flight session.
	var multiWG sync.WaitGroup
	multiErrs := make([]error, 3)
	for i := range 3 {
		multiWG.Add(1)
		go func(idx int) {
			defer multiWG.Done()
			_, err := adapter.RunTurn(ctx, brain.TurnRequest{
				SessionID: fmt.Sprintf("sess-multi-%02d", idx),
				WorkDir:   t.TempDir(),
				Message:   fmt.Sprintf("DELAY:multi-%d", idx),
			}, nil)
			multiErrs[idx] = err
		}(i)
	}
	multiWG.Wait()
	for i, err := range multiErrs {
		if err != nil {
			t.Fatalf("multi-session turn %d failed (likely evicted mid-flight): %v", i, err)
		}
	}
}
