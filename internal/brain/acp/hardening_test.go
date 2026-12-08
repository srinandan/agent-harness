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
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/srinandan/agent-harness/internal/brain"
)

func TestClientDrainsOversizedStderrWithoutDeadlock(t *testing.T) {
	// Emit a 128 KiB single line to stderr (exceeds bufio.Scanner's 64 KiB token
	// cap), then write a valid JSON-RPC initialize response on stdout and exit.
	script := `
python3 -c '
import json, sys
sys.stderr.write("E" * (128 * 1024) + "\n")
sys.stderr.flush()
line = sys.stdin.readline()
req = json.loads(line)
resp = {"jsonrpc": "2.0", "id": req["id"], "result": {"protocolVersion": 1, "authMethods": []}}
sys.stdout.write(json.dumps(resp) + "\n")
sys.stdout.flush()
'
`
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	client, err := Start(ctx, ClientConfig{
		Binary: "sh",
		Args:   []string{"-c", script},
	})
	if err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	defer func() { _ = client.Close() }()

	if _, err := client.Initialize(ctx); err != nil {
		t.Fatalf("Initialize failed after oversized stderr line: %v", err)
	}
}

func TestClientKillsSubprocessOnOversizedStdoutFrame(t *testing.T) {
	// Emit a >4 MiB single line to stdout and then sleep forever; readLoop must
	// kill the process group before cmd.Wait() instead of deadlocking.
	script := `
python3 -c '
import sys, time
sys.stdout.write("A" * (5 * 1024 * 1024) + "\n")
sys.stdout.flush()
time.sleep(60)
'
`
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	client, err := Start(ctx, ClientConfig{
		Binary: "sh",
		Args:   []string{"-c", script},
	})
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

func TestAdapterInvalidateClientSystemPromptAndPolicyConfig(t *testing.T) {
	a := NewAdapter(AdapterOptions{Binary: "pi-acp", SystemPrompt: "Always answer in haiku."})
	if a.Name() != "pi-acp" {
		t.Fatalf("Name() = %q, want pi-acp", a.Name())
	}

	stale := &Client{}
	fresh := &Client{}
	a.mu.Lock()
	a.client = fresh
	a.sessions["sess-1"] = &activeSession{acpID: "acp-1"}
	a.mu.Unlock()

	a.invalidateClient(stale)
	a.mu.Lock()
	if a.client != fresh || len(a.sessions) != 1 {
		a.mu.Unlock()
		t.Fatal("invalidateClient(stale) unexpectedly wiped fresh client")
	}
	a.mu.Unlock()

	a.invalidateClient(fresh)
	a.mu.Lock()
	if a.client != nil || len(a.sessions) != 0 {
		a.mu.Unlock()
		t.Fatal("invalidateClient(fresh) failed to clear client")
	}
	a.mu.Unlock()

	// Portable SystemPrompt is injected on cold start and omitted on warm turns.
	cold := BuildHydratedPrompt(brain.TurnRequest{Message: "hello"}, "Always answer in haiku.", true)
	if !strings.Contains(cold, "[System Instructions]\nAlways answer in haiku.") {
		t.Fatalf("cold hydrated prompt missing system instructions: %q", cold)
	}
	warm := BuildHydratedPrompt(brain.TurnRequest{Message: "hello"}, "Always answer in haiku.", false)
	if strings.Contains(warm, "[System Instructions]") {
		t.Fatalf("warm prompt should not re-inject system instructions: %q", warm)
	}

	// Parameterized PermissionPolicyConfig allows custom Hands server & read-only server rules.
	customPolicy := NewPermissionPolicyWithConfig([]string{"custom_hands", "catalog"}, PermissionPolicyConfig{
		HandsServerName:   "custom_hands",
		HandsAllowedTools: []string{"run_job"},
		ReadOnlyServers:   map[string][]string{"catalog": {"read_"}},
	})
	opts := []PermissionOption{{OptionID: "ok", Kind: "allow_once"}, {OptionID: "no", Kind: "reject_once"}}
	if dec := customPolicy.Evaluate(PermissionRequestParams{
		ToolCall: PermissionToolCall{Title: "mcp_custom_hands_run_job", Kind: "other"},
		Options:  opts,
	}); !dec.Allowed {
		t.Fatalf("expected custom_hands run_job allowed, got %+v", dec)
	}
	if dec := customPolicy.Evaluate(PermissionRequestParams{
		ToolCall: PermissionToolCall{Title: "mcp_catalog_read_items", Kind: "other"},
		Options:  opts,
	}); !dec.Allowed {
		t.Fatalf("expected catalog read_items allowed, got %+v", dec)
	}
	if dec := customPolicy.Evaluate(PermissionRequestParams{
		ToolCall: PermissionToolCall{Title: "mcp_catalog_delete_items", Kind: "other"},
		Options:  opts,
	}); dec.Allowed {
		t.Fatalf("expected catalog delete_items denied, got %+v", dec)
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

	// Start an in-flight callback.
	go sink.emitEvent(brain.Event{Type: brain.EventToolCall})
	<-started

	// close() must block until the in-flight callback returns.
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

	// Late events after close() must be dropped silently.
	sink.emitEvent(brain.Event{Type: brain.EventTextDelta})
	if delivered != 1 {
		t.Fatalf("delivered = %d, want 1 (late event should be dropped)", delivered)
	}
}

func TestAdapterPerSessionIsolatedReadOnlyCWD(t *testing.T) {
	a := NewAdapter(AdapterOptions{Binary: "fake-acp"})
	dir1, err := a.createIsolatedSessionCWD()
	if err != nil {
		t.Fatalf("createIsolatedSessionCWD 1: %v", err)
	}
	dir2, err := a.createIsolatedSessionCWD()
	if err != nil {
		removeIsolatedCWD(dir1)
		t.Fatalf("createIsolatedSessionCWD 2: %v", err)
	}
	if dir1 == dir2 {
		removeIsolatedCWD(dir1)
		t.Fatalf("expected distinct per-session isolated CWDs, both = %q", dir1)
	}
	info, err := os.Stat(dir1)
	if err != nil {
		t.Fatalf("stat %s: %v", dir1, err)
	}
	if info.Mode().Perm() != 0o500 {
		t.Fatalf("isolated CWD mode = %o, want 0500", info.Mode().Perm())
	}
	a.mu.Lock()
	a.sessions["s1"] = &activeSession{cwd: dir1}
	a.sessions["s2"] = &activeSession{cwd: dir2}
	a.mu.Unlock()
	if err := a.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	for _, d := range []string{dir1, dir2} {
		if _, err := os.Stat(d); !os.IsNotExist(err) {
			t.Fatalf("expected isolated CWD %q removed on Close, stat err=%v", d, err)
		}
	}
}

func TestTurnSinkPreservesFinalTextAndCountsDroppedEventsWhenConsumerStalls(t *testing.T) {
	block := make(chan struct{})
	sink := newTurnSink(context.Background(), func(ev brain.Event) {
		<-block
	}, nil)
	for i := 0; i < turnSinkBufSize+50; i++ {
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

func TestAdapterSessionSetupTimeoutBoundsHungInitialize(t *testing.T) {
	// Subprocess sleeps forever without answering initialize.
	a := NewAdapter(AdapterOptions{
		Binary:              "sh",
		Args:                []string{"-c", "sleep 30"},
		SessionSetupTimeout: 150 * time.Millisecond,
	})
	defer func() { _ = a.Close() }()

	start := time.Now()
	_, err := a.RunTurn(context.Background(), brain.TurnRequest{SessionID: "sess-b6", Message: "hi"}, nil)
	if err == nil {
		t.Fatal("expected SessionSetupTimeout error on hung initialize")
	}
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("hung initialize took %s, expected bounded SessionSetupTimeout", elapsed)
	}
}
