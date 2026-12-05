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
	write := func(v any) {
		b, _ := json.Marshal(v)
		_, _ = fmt.Fprintln(os.Stdout, string(b))
	}
	turn := 0
	sessSeq := 0
	var closedSessions []string
	currentModel := "gemini-4-carbon-medium"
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
			sessSeq++
			write(map[string]any{
				"jsonrpc": "2.0", "id": msg.ID,
				"result": map[string]any{
					"sessionId": fmt.Sprintf("acp_s%d", sessSeq),
					"models":    map[string]any{"currentModelId": currentModel},
				},
			})
		case "session/close":
			var p acp.SessionCloseParams
			_ = json.Unmarshal(msg.Params, &p)
			closedSessions = append(closedSessions, p.SessionID)
			write(map[string]any{"jsonrpc": "2.0", "id": msg.ID, "result": map[string]any{}})
		case "session/set_model":
			var p acp.SetModelParams
			_ = json.Unmarshal(msg.Params, &p)
			currentModel = p.ModelID
			write(map[string]any{"jsonrpc": "2.0", "id": msg.ID, "result": map[string]any{}})
		case "session/prompt":
			turn++
			var p acp.PromptParams
			_ = json.Unmarshal(msg.Params, &p)
			reply := fmt.Sprintf("turn-%d [%s] (closed=%s): %s", turn, currentModel, strings.Join(closedSessions, ","), p.Prompt[0].Text)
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
				"jsonrpc": "2.0", "id": msg.ID,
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
		}
	}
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
