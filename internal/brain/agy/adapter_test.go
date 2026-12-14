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
)

func TestHelperAgyProcess(t *testing.T) {
	if os.Getenv("GO_WANT_AGY_HELPER") != "1" {
		return
	}
	scanner := bufio.NewScanner(os.Stdin)
	write := func(v any) {
		b, _ := json.Marshal(v)
		_, _ = fmt.Fprintln(os.Stdout, string(b))
	}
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
			write(map[string]any{
				"jsonrpc": "2.0", "id": msg.ID,
				"result": map[string]any{
					"sessionId": "agy_s1",
					"models":    map[string]any{"currentModelId": "gemini-4-carbon-medium"},
				},
			})
		case "session/prompt":
			var p acp.PromptParams
			_ = json.Unmarshal(msg.Params, &p)
			write(map[string]any{
				"jsonrpc": "2.0", "method": "session/update",
				"params": map[string]any{
					"sessionId": p.SessionID,
					"update":    map[string]any{"sessionUpdate": "agent_message_chunk", "content": map[string]any{"type": "text", "text": "agy-ok: " + p.Prompt[0].Text}},
				},
			})
			write(map[string]any{
				"jsonrpc": "2.0", "id": msg.ID,
				"result": map[string]any{"stopReason": "end_turn"},
			})
		}
	}
	os.Exit(0)
}

func TestNewAdapterDefaultsAndFlags(t *testing.T) {
	a := NewAdapter(Options{})
	if a.Name() != "agy" {
		t.Fatalf("Name() = %q, want agy", a.Name())
	}
	if len(a.opts.Args) < 2 || a.opts.Args[0] != "acp" || !slices.Contains(a.opts.Args, "--process-per-session") {
		t.Fatalf("expected --process-per-session even without agent profile, got %v", a.opts.Args)
	}

	profile := &brain.AgentProfile{Name: "weather-advisor", Raw: []byte("---\nname: weather-advisor\n---\n# Role\nHi\n")}
	withProfile := NewAdapter(Options{AgentProfile: profile})
	if !slices.Contains(withProfile.opts.Args, "--process-per-session") || !slices.Contains(withProfile.opts.Args, "--agent") || !slices.Contains(withProfile.opts.Args, "weather-advisor") {
		t.Fatalf("expected --process-per-session and --agent weather-advisor, got %v", withProfile.opts.Args)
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

func TestAdapterStagesProfileIntoHomeAndRunsFakeAgyBinary(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	fakeHome := t.TempDir()
	t.Setenv("HOME", fakeHome)

	// Create a fake `agy` executable wrapper that records its invoked flags
	// and execs the Go test helper subprocess.
	binDir := t.TempDir()
	argsFile := filepath.Join(binDir, "invoked_args.txt")
	fakeAgy := filepath.Join(binDir, "agy")
	script := fmt.Sprintf("#!/bin/sh\nprintf '%%s\\n' \"$@\" > %q\nexec %q -test.run=TestHelperAgyProcess\n", argsFile, os.Args[0])
	if err := os.WriteFile(fakeAgy, []byte(script), 0o755); err != nil {
		t.Fatalf("write fake agy script: %v", err)
	}

	profile := &brain.AgentProfile{
		Name: "agent-harness-default",
		Raw:  []byte("---\nname: agent-harness-default\ntools: []\ninheritMcp: true\n---\n# Role\nHello.\n"),
	}

	adapter := NewAdapter(Options{
		Binary:       fakeAgy,
		AuthMethod:   "agent-platform",
		AgentProfile: profile,
		Env:          append(os.Environ(), "GO_WANT_AGY_HELPER=1"),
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

	gotArgs, err := os.ReadFile(argsFile)
	if err != nil {
		t.Fatalf("read invoked args: %v", err)
	}
	for _, wantFlag := range []string{"acp", "--process-per-session", "--agent", "agent-harness-default"} {
		if !strings.Contains(string(gotArgs), wantFlag) {
			t.Fatalf("fake agy args missing %q:\n%s", wantFlag, string(gotArgs))
		}
	}

	res, err := adapter.RunTurn(ctx, brain.TurnRequest{
		SessionID: "sess_agy_01",
		WorkDir:   t.TempDir(),
		Message:   "hello agy",
	}, nil)
	if err != nil {
		t.Fatalf("RunTurn failed: %v", err)
	}
	if !strings.Contains(res.FinalText, "agy-ok: hello agy") {
		t.Fatalf("unexpected reply: %q", res.FinalText)
	}

	// Staging a profile with harness-only TTL keys strips them before writing to disk.
	parsed, err := brain.ParseAgentProfile([]byte("---\nname: ttl-staged\nsession_ttl: 720h\nmemory_bank_ttl: 360h\ntools: []\n---\n# Role\nHi.\n"), "ttl.md")
	if err != nil {
		t.Fatalf("ParseAgentProfile: %v", err)
	}
	ttlPath, err := stageAgentProfile(&parsed)
	if err != nil {
		t.Fatalf("stageAgentProfile: %v", err)
	}
	stagedBytes, err := os.ReadFile(ttlPath)
	if err != nil {
		t.Fatalf("read staged ttl profile: %v", err)
	}
	if strings.Contains(string(stagedBytes), "session_ttl") || strings.Contains(string(stagedBytes), "memory_bank_ttl") {
		t.Fatalf("staged agy profile leaked TTL frontmatter keys:\n%s", string(stagedBytes))
	}
}
