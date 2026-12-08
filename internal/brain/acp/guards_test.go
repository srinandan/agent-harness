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
	"path/filepath"
	"strings"
	"testing"

	"github.com/srinandan/agent-harness/internal/brain"
	"github.com/srinandan/agent-harness/internal/state"
)

func TestHelperACPCWDVerifier(t *testing.T) {
	if os.Getenv("GO_WANT_ACP_CWD_VERIFIER") != "1" {
		return
	}
	scanner := bufio.NewScanner(os.Stdin)
	write := func(v any) {
		b, _ := json.Marshal(v)
		_, _ = fmt.Fprintln(os.Stdout, string(b))
	}
	var seenCWD string
	for scanner.Scan() {
		var msg RPCMessage
		if err := json.Unmarshal(scanner.Bytes(), &msg); err != nil {
			continue
		}
		switch msg.Method {
		case "initialize":
			write(map[string]any{"jsonrpc": "2.0", "id": msg.ID, "result": map[string]any{"protocolVersion": 1}})
		case "session/new":
			var p SessionNewParams
			_ = json.Unmarshal(msg.Params, &p)
			seenCWD = p.CWD
			write(map[string]any{"jsonrpc": "2.0", "id": msg.ID, "result": map[string]any{"sessionId": "cwd-s1"}})
		case "session/prompt":
			info, err := os.Stat(seenCWD)
			modeStr := "stat-err"
			if err == nil {
				modeStr = fmt.Sprintf("%04o", info.Mode().Perm())
			}
			write(map[string]any{
				"jsonrpc": "2.0",
				"method":  "session/update",
				"params": map[string]any{
					"sessionId": "cwd-s1",
					"update": map[string]any{
						"sessionUpdate": "agent_message_chunk",
						"content":       map[string]any{"type": "text", "text": fmt.Sprintf("cwd=%s mode=%s", seenCWD, modeStr)},
					},
				},
			})
			write(map[string]any{"jsonrpc": "2.0", "id": msg.ID, "result": map[string]any{"stopReason": "end_turn"}})
		case "session/close":
			write(map[string]any{"jsonrpc": "2.0", "id": msg.ID, "result": map[string]any{}})
		}
	}
	os.Exit(0)
}

func TestSessionNewReceivesIsolatedReadOnlyCWDAndShippedProfileDisablesCustomizations(t *testing.T) {
	// H-2: session/new must receive an isolated 0500 directory, NEVER req.WorkspaceDir.
	workspaceDir := t.TempDir()
	adapter := NewAdapter(AdapterOptions{
		Binary: os.Args[0],
		Args:   []string{"-test.run=^TestHelperACPCWDVerifier$"},
		Env:    append(os.Environ(), "GO_WANT_ACP_CWD_VERIFIER=1"),
	})
	if err := adapter.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() { _ = adapter.Close() }()

	res, err := adapter.RunTurn(context.Background(), brain.TurnRequest{
		SessionID: "sess-cwd-check",
		WorkDir:   workspaceDir,
		Message:   "report cwd",
	}, nil)
	if err != nil {
		t.Fatalf("RunTurn: %v", err)
	}
	if strings.Contains(res.FinalText, workspaceDir) {
		t.Fatalf("session/new received workspace dir %q instead of isolated cwd: %s", workspaceDir, res.FinalText)
	}
	if !strings.Contains(res.FinalText, "mode=0500") {
		t.Fatalf("session/new cwd did not have 0500 read-only permissions (H-2): %s", res.FinalText)
	}

	// H-2: Shipped agents/default.md must declare inheritCustomizations: false.
	profilePath := filepath.Join("..", "..", "..", "agents", "default.md")
	raw, err := os.ReadFile(profilePath)
	if err != nil {
		t.Fatalf("read shipped profile %s: %v", profilePath, err)
	}
	if !strings.Contains(string(raw), "inheritCustomizations: false") {
		t.Fatalf("shipped agents/default.md missing inheritCustomizations: false (H-2)")
	}
}

func TestColdStartHistoryReplayIsBounded(t *testing.T) {
	// P-4: Cold-start history replay bounds both event count and total bytes.
	var many []state.TurnEvent
	for i := 0; i < 40; i++ {
		many = append(many, state.TurnEvent{
			Role: "user",
			Text: fmt.Sprintf("turn-%02d %s", i, strings.Repeat("x", 3000)),
		})
	}
	prompt := BuildHydratedPrompt(brain.TurnRequest{
		Message: "latest prompt",
		History: many,
	}, "", true)
	if !strings.Contains(prompt, "earlier conversation history truncated") {
		t.Fatalf("expected truncation marker for oversized history (P-4)")
	}
	if strings.Contains(prompt, "turn-00") {
		t.Fatalf("oldest event turn-00 should have been dropped by bounded history cap")
	}
	if !strings.Contains(prompt, "turn-39") {
		t.Fatalf("newest event turn-39 should be preserved in bounded history")
	}
	if len(prompt) > maxColdStartHistoryBytes+512 {
		t.Fatalf("cold-start prompt size = %d bytes, want <= %d (P-4)", len(prompt), maxColdStartHistoryBytes+512)
	}
}
