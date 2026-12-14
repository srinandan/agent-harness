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
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/srinandan/agent-harness/internal/brain"
)

// TestHelperACPProcess acts as a deterministic fake ACP stdio agent when
// spawned by unit tests with GO_WANT_ACP_HELPER=1.
func TestHelperACPProcess(t *testing.T) {
	if os.Getenv("GO_WANT_ACP_HELPER") != "1" {
		return
	}
	mode := os.Getenv("ACP_HELPER_MODE")
	scanner := bufio.NewScanner(os.Stdin)
	write := func(v any) {
		b, _ := json.Marshal(v)
		_, _ = fmt.Fprintln(os.Stdout, string(b))
	}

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
			write(map[string]any{"jsonrpc": "2.0", "id": msg.ID, "result": map[string]any{"sessionId": "acp_fake_1"}})
		case "session/close":
			write(map[string]any{"jsonrpc": "2.0", "id": msg.ID, "result": map[string]any{}})
		case "session/prompt":
			if mode == "crash" {
				os.Exit(2)
			}
			if mode == "block" {
				time.Sleep(5 * time.Second)
				continue
			}

			// 1. Emit thought + tool_call notifications.
			write(map[string]any{
				"jsonrpc": "2.0", "method": "session/update",
				"params": map[string]any{
					"sessionId": "acp_fake_1",
					"update":    map[string]any{"sessionUpdate": "agent_thought_chunk", "content": map[string]any{"type": "text", "text": "checking weather"}},
				},
			})
			write(map[string]any{
				"jsonrpc": "2.0", "method": "session/update",
				"params": map[string]any{
					"sessionId": "acp_fake_1",
					"update":    map[string]any{"sessionUpdate": "tool_call", "toolCallId": "tc1", "title": "mcp_hands_sandbox_exec", "rawInput": map[string]any{"command": []string{"python3", "fetch.py"}}},
				},
			})

			// 2. Ask client permission for host bash (must be DENIED) and hands MCP (must be ALLOWED).
			write(map[string]any{
				"jsonrpc": "2.0", "id": 9001, "method": "session/request_permission",
				"params": map[string]any{
					"sessionId": "acp_fake_1",
					"toolCall":  map[string]any{"toolCallId": "p_bash", "title": "bash", "kind": "execute"},
					"options": []map[string]any{
						{"optionId": "allow_opt", "kind": "allow_once"},
						{"optionId": "deny_opt", "kind": "reject_once"},
					},
				},
			})
			if !scanner.Scan() {
				os.Exit(1)
			}
			bashReply := scanner.Text()

			write(map[string]any{
				"jsonrpc": "2.0", "id": 9002, "method": "session/request_permission",
				"params": map[string]any{
					"sessionId": "acp_fake_1",
					"toolCall":  map[string]any{"toolCallId": "p_hands", "title": "mcp_hands_sandbox_exec", "kind": "other"},
					"options": []map[string]any{
						{"optionId": "allow_opt", "kind": "allow_once"},
						{"optionId": "deny_opt", "kind": "reject_once"},
					},
				},
			})
			if !scanner.Scan() {
				os.Exit(1)
			}
			handsReply := scanner.Text()

			// 3. Emit tool_call_update + agent_message_chunk reporting decisions.
			write(map[string]any{
				"jsonrpc": "2.0", "method": "session/update",
				"params": map[string]any{
					"sessionId": "acp_fake_1",
					"update":    map[string]any{"sessionUpdate": "tool_call_update", "toolCallId": "tc1", "title": "mcp_hands_sandbox_exec", "status": "completed", "rawOutput": map[string]any{"exit_code": 0}},
				},
			})
			summary := fmt.Sprintf("bash=%v hands=%v", strings.Contains(bashReply, "deny_opt"), strings.Contains(handsReply, "allow_opt"))
			write(map[string]any{
				"jsonrpc": "2.0", "method": "session/update",
				"params": map[string]any{
					"sessionId": "acp_fake_1",
					"update":    map[string]any{"sessionUpdate": "agent_message_chunk", "content": map[string]any{"type": "text", "text": summary}},
				},
			})
			write(map[string]any{
				"jsonrpc": "2.0", "method": "session/update",
				"params": map[string]any{
					"sessionId": "acp_fake_1",
					"update":    map[string]any{"sessionUpdate": "usage_update", "used": 2048, "size": 1000000},
				},
			})
			write(map[string]any{
				"jsonrpc": "2.0", "id": msg.ID,
				"result": map[string]any{
					"stopReason": "end_turn",
					"usage": map[string]any{
						"inputTokens":       512,
						"outputTokens":      128,
						"cachedReadTokens":  1024,
						"cachedWriteTokens": 64,
						"thoughtTokens":     48,
						"totalTokens":       1728,
					},
				},
			})
		}
	}
	os.Exit(0)
}

func helperClientConfig(mode string) ClientConfig {
	return ClientConfig{
		Binary: os.Args[0],
		Args:   []string{"-test.run=TestHelperACPProcess"},
		Env:    append(os.Environ(), "GO_WANT_ACP_HELPER=1", "ACP_HELPER_MODE="+mode),
	}
}

func TestClientEndToEndAndPermissionGate(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	client, err := Start(ctx, helperClientConfig("normal"))
	if err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	defer func() { _ = client.Close() }()

	initRes, err := client.Initialize(ctx)
	if err != nil || initRes.ProtocolVersion != 1 {
		t.Fatalf("Initialize = (%+v, %v)", initRes, err)
	}
	if err := client.Authenticate(ctx, "agent-platform"); err != nil {
		t.Fatalf("Authenticate failed: %v", err)
	}

	sessInfo, err := client.NewSessionWithInfo(ctx, t.TempDir(), []MCPServer{
		{Type: "http", Name: "hands", URL: "http://127.0.0.1:9999/mcp/sess_12345678"},
	})
	sessID := sessInfo.SessionID
	if err != nil || sessID != "acp_fake_1" {
		t.Fatalf("NewSessionWithInfo = (%+v, %v)", sessInfo, err)
	}

	var events []brain.Event
	res, err := client.PromptWithUsage(ctx, sessID, "tokyo 10-day weather", func(ev brain.Event) {
		events = append(events, ev)
	}, nil)
	if err != nil || res.StopReason != "end_turn" {
		t.Fatalf("Prompt = (%+v, %v)", res, err)
	}
	if res.Usage == nil || res.Usage.InputTokens != 512 || res.Usage.OutputTokens != 128 || res.Usage.CachedReadTokens != 1024 || res.Usage.ThoughtTokens != 48 || res.Usage.TotalTokens != 1728 {
		t.Fatalf("Prompt usage = %+v, want populated ACP usage", res.Usage)
	}
	if res.ContextUsed != 2048 || res.ContextSize != 1000000 {
		t.Fatalf("Context usage = (%d, %d), want (2048, 1000000)", res.ContextUsed, res.ContextSize)
	}

	var gotText string
	seenTypes := map[brain.EventType]bool{}
	for _, ev := range events {
		seenTypes[ev.Type] = true
		if ev.Type == brain.EventTextDelta {
			gotText += ev.Data["delta"].(string)
		}
	}
	for _, want := range []brain.EventType{brain.EventThought, brain.EventToolCall, brain.EventToolResult, brain.EventTextDelta} {
		if !seenTypes[want] {
			t.Fatalf("missing event type %q in %+v", want, events)
		}
	}
	if gotText != "bash=true hands=true" {
		t.Fatalf("permission verification text = %q, want %q", gotText, "bash=true hands=true")
	}

	if err := client.CloseSession(ctx, sessID); err != nil {
		t.Fatalf("CloseSession failed: %v", err)
	}
	client.turnMu.Lock()
	_, policyStillPresent := client.policies[sessID]
	client.turnMu.Unlock()
	if policyStillPresent {
		t.Fatal("expected CloseSession to remove session policy")
	}
}

func TestClientCrashAndCancellation(t *testing.T) {
	t.Run("subprocess crash unblocks pending prompt", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		client, err := Start(ctx, helperClientConfig("crash"))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = client.Close() }()

		if _, err := client.Initialize(ctx); err != nil {
			t.Fatal(err)
		}
		sessInfo, err := client.NewSessionWithInfo(ctx, t.TempDir(), nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := client.PromptWithUsage(ctx, sessInfo.SessionID, "trigger crash", nil, nil); err == nil {
			t.Fatal("expected error when subprocess exits mid-prompt")
		}
	})

	t.Run("context cancellation returns cleanly", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		client, err := Start(ctx, helperClientConfig("block"))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = client.Close() }()

		if _, err := client.Initialize(ctx); err != nil {
			t.Fatal(err)
		}
		sessInfo, err := client.NewSessionWithInfo(ctx, t.TempDir(), nil)
		if err != nil {
			t.Fatal(err)
		}
		promptCtx, promptCancel := context.WithTimeout(ctx, 100*time.Millisecond)
		defer promptCancel()
		if _, err := client.PromptWithUsage(promptCtx, sessInfo.SessionID, "hang", nil, nil); err == nil {
			t.Fatal("expected timeout error")
		}
	})
}

func TestMapUpdateEdgeCases(t *testing.T) {
	if _, ok := MapUpdate(SessionUpdateParams{Update: SessionUpdate{SessionUpdate: "agent_thought_chunk"}}); ok {
		t.Fatal("expected empty thought chunk ignored")
	}
	if _, ok := MapUpdate(SessionUpdateParams{Update: SessionUpdate{SessionUpdate: "tool_call_update", Status: "in_progress"}}); ok {
		t.Fatal("expected in_progress tool_call_update ignored")
	}
	if _, ok := MapUpdate(SessionUpdateParams{Update: SessionUpdate{SessionUpdate: "unknown_kind"}}); ok {
		t.Fatal("expected unknown update kind ignored")
	}
	ev, ok := MapUpdate(SessionUpdateParams{Update: SessionUpdate{
		SessionUpdate: "tool_call_update",
		ToolCallID:    "tc-arr",
		Title:         "Run mcp_hands_sandbox_exec",
		Status:        "completed",
		Content:       json.RawMessage(`[{"type":"content","content":{"type":"text","text":"{\"exit_code\":0}"}}]`),
	}})
	if !ok || ev.Type != brain.EventToolResult || ev.Data["output"] != `{"exit_code":0}` {
		t.Fatalf("unexpected array tool_call_update event: ok=%v ev=%+v", ok, ev)
	}

	// ACP plan updates map to brain.EventPlan (entries array, content fallback, and empty ignored).
	if _, ok := MapUpdate(SessionUpdateParams{Update: SessionUpdate{SessionUpdate: "plan"}}); ok {
		t.Fatal("expected empty plan update ignored")
	}
	planEv, ok := MapUpdate(SessionUpdateParams{Update: SessionUpdate{
		SessionUpdate: "plan",
		Entries:       json.RawMessage(`[{"content":"Fetch forecast","status":"in_progress"}]`),
	}})
	if !ok || planEv.Type != brain.EventPlan || planEv.Data["entries"] == nil {
		t.Fatalf("unexpected plan entries event: ok=%v ev=%+v", ok, planEv)
	}
	planTextEv, ok := MapUpdate(SessionUpdateParams{Update: SessionUpdate{
		SessionUpdate: "plan",
		Content:       json.RawMessage(`{"type":"text","text":"Step 1: gather data"}`),
	}})
	if !ok || planTextEv.Type != brain.EventPlan || planTextEv.Data["entries"] == nil {
		t.Fatalf("unexpected plan content fallback event: ok=%v ev=%+v", ok, planTextEv)
	}
}
