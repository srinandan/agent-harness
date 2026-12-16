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
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/srinandan/agent-harness/internal/brain"
)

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

func TestClientDrainsOversizedStderrWithoutDeadlock(t *testing.T) {
	// Emit a 128 KiB single line to stderr (exceeds bufio.Scanner's 64 KiB token
	// cap), then write a valid JSON-RPC initialize response on stdout and exit.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	client, err := Start(ctx, helperClientConfig("oversized_stderr"))
	if err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	defer func() { _ = client.Close() }()

	if _, err := client.Initialize(ctx); err != nil {
		t.Fatalf("Initialize failed after oversized stderr line: %v", err)
	}
}

func TestClientKillsSubprocessOnOversizedStdoutFrame(t *testing.T) {
	// Emit a >4 MiB single line to stdout and then sleep; readLoop must
	// kill the process group before cmd.Wait() instead of deadlocking.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	client, err := Start(ctx, helperClientConfig("oversized_stdout"))
	if err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	defer func() { _ = client.Close() }()

	select {
	case <-client.done:
	case <-time.After(4 * time.Second):
		t.Fatal("readLoop deadlocked on oversized stdout frame")
	}

	err = client.subprocessErr()
	if err == nil || !strings.Contains(err.Error(), "acp stdout read") {
		t.Fatalf("subprocessErr = %v, want acp stdout read error", err)
	}
}

func TestTurnSinkWaitsForInFlightAndDropsLateEvents(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	delivered := 0
	sink := newTurnSink(context.Background(), func(ev brain.Event) {
		if ev.Type == brain.EventToolCall {
			close(started)
			<-release
		}
		delivered++
	}, nil)

	go sink.emitEvent(brain.Event{Type: brain.EventToolCall})
	<-started

	closedCh := make(chan struct{})
	go func() {
		sink.close()
		close(closedCh)
	}()
	select {
	case <-closedCh:
		t.Fatal("sink.close() returned before in-flight emitEvent completed")
	case <-time.After(20 * time.Millisecond):
	}

	close(release)
	<-closedCh

	sink.emitEvent(brain.Event{Type: brain.EventTextDelta})
	if delivered != 1 {
		t.Fatalf("delivered = %d, want 1 (late event should be dropped)", delivered)
	}
}

func TestTurnSinkPreservesFinalTextAndCountsDroppedEventsWhenConsumerStalls(t *testing.T) {
	block := make(chan struct{})
	sink := newTurnSink(context.Background(), func(ev brain.Event) {
		<-block
	}, nil)
	for range turnSinkBufSize + 50 {
		sink.emitEvent(brain.Event{Type: brain.EventTextDelta, Data: map[string]any{"delta": "x"}})
	}
	sink.emitEvent(brain.Event{Type: brain.EventToolCall, Data: map[string]any{"name": "t1"}})
	close(block)
	sink.close()

	finalText, toolCalls, dropped := sink.snapshotStats()
	if len(finalText) != turnSinkBufSize+50 {
		t.Fatalf("FinalText len = %d, want %d (must not drop chunks under backpressure)", len(finalText), turnSinkBufSize+50)
	}
	if toolCalls != 1 {
		t.Fatalf("toolCalls = %d, want 1", toolCalls)
	}
	if dropped == 0 {
		t.Fatal("expected dropped > 0 when consumer is stalled beyond queue capacity")
	}
}

func TestPermissionDecisionLogGatesToolTitle(t *testing.T) {
	longTitle := "Run\nsecret-query-" + strings.Repeat("z", 200)
	params, err := json.Marshal(PermissionRequestParams{
		SessionID: "acp-sess-1",
		ToolCall:  PermissionToolCall{Title: longTitle, Kind: "execute"},
		Options:   []PermissionOption{{OptionID: "deny", Kind: "reject_once"}},
	})
	if err != nil {
		t.Fatal(err)
	}

	for _, capture := range []bool{false, true} {
		var logBuf bytes.Buffer
		c, _ := newInMemoryTestClient(slog.New(slog.NewJSONHandler(&logBuf, nil)), capture)
		c.handleAgentRequest(RPCMessage{JSONRPC: "2.0", ID: json.RawMessage(`1`), Method: "session/request_permission", Params: params})

		var entry map[string]any
		if err := json.Unmarshal(bytes.TrimSpace(logBuf.Bytes()), &entry); err != nil {
			t.Fatalf("capture=%v invalid log JSON %q: %v", capture, logBuf.String(), err)
		}
		toolVal, hasTool := entry["tool"].(string)
		if !capture && hasTool {
			t.Fatalf("capture=false leaked tool field in acp_permission_decision: %q", toolVal)
		}
		if capture {
			if !hasTool || !strings.HasPrefix(toolVal, "Runsecret-query-") || len(toolVal) > maxLoggedToolTitleBytes {
				t.Fatalf("capture=true unexpected tool field %q (len=%d)", toolVal, len(toolVal))
			}
		}
	}
}

func TestStartNilEnvDoesNotInheritParent(t *testing.T) {
	t.Setenv("TEST_SECRET_ENV", "must-not-leak")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Keep Env nil so Start exercises its empty-env isolation path without inheriting os.Environ().
	client, err := Start(ctx, ClientConfig{
		Binary: "sh",
		Args:   []string{"-c", `IFS= read -r _; printf '{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":1,"authMethods":[{"id":"%s"}]}}\n' "${TEST_SECRET_ENV:-EMPTY}"`},
	})
	if err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	defer func() { _ = client.Close() }()

	res, err := client.Initialize(ctx)
	if err != nil {
		t.Fatalf("Initialize failed: %v", err)
	}
	if len(res.AuthMethods) != 1 || res.AuthMethods[0].ID != "EMPTY" {
		t.Fatalf("expected empty TEST_SECRET_ENV, got %+v", res.AuthMethods)
	}
}

func TestClientDuplicateIDBufferCapsAndUnknownSession(t *testing.T) {
	c, buf := newInMemoryTestClient(nil, false)

	// Duplicate response ID must not deadlock.
	ch := make(chan RPCMessage, 1)
	c.pending["42"] = ch
	msg := RPCMessage{JSONRPC: "2.0", ID: json.RawMessage("42"), Result: json.RawMessage(`{}`)}
	done := make(chan struct{})
	go func() {
		c.handleIncoming(msg)
		c.handleIncoming(msg)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("handleIncoming deadlocked on duplicate response ID")
	}

	// lateHandlers cap.
	c.pendMu.Lock()
	for i := range maxLateHandlers + 100 {
		c.setLateHandlerLocked(fmt.Sprintf("%d", i), func(RPCMessage) {})
	}
	nLate := len(c.lateHandlers)
	c.pendMu.Unlock()
	if nLate != maxLateHandlers {
		t.Fatalf("len(lateHandlers) = %d, want %d", nLate, maxLateHandlers)
	}

	// turnSink.textBuf cap.
	sink := newTurnSink(context.Background(), nil, nil)
	chunk := strings.Repeat("a", 1<<20)
	for range 6 {
		sink.emitEvent(brain.Event{Type: brain.EventTextDelta, Data: map[string]any{"delta": chunk}})
	}
	text, _, _ := sink.snapshotStats()
	if len(text) != maxTurnSinkTextBytes {
		t.Fatalf("len(text) = %d, want %d", len(text), maxTurnSinkTextBytes)
	}

	// Unknown ACP session permission request is denied.
	params, _ := json.Marshal(PermissionRequestParams{
		SessionID: "unknown-sess",
		ToolCall:  PermissionToolCall{Title: "mcp_hands_sandbox_exec", Kind: "other"},
		Options:   []PermissionOption{{OptionID: "allow-1", Kind: "allow_once"}, {OptionID: "reject-1", Kind: "reject_once"}},
	})
	c.handleAgentRequest(RPCMessage{
		JSONRPC: "2.0",
		ID:      json.RawMessage("7"),
		Method:  "session/request_permission",
		Params:  params,
	})
	if !strings.Contains(buf.String(), "reject-1") {
		t.Fatalf("expected unknown ACP session denied with reject-1, got %s", buf.String())
	}
}
