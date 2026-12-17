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
		case "session/close":
			write(map[string]any{"jsonrpc": "2.0", "id": msg.ID, "result": map[string]any{}})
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

	// Explicit flags should not be duplicated; --sandbox is still enforced unless opted out.
	explicit := NewAdapter(Options{
		Args:         []string{"acp", "--process-per-session", "--agent=custom"},
		AgentProfile: profile,
	})
	if len(explicit.opts.Args) != 4 || !slices.Contains(explicit.opts.Args, "--sandbox") {
		t.Fatalf("expected --sandbox enforced with no duplicate flags, got %v", explicit.opts.Args)
	}
	explicitWithSandbox := NewAdapter(Options{
		Args:         []string{"acp", "--sandbox", "--process-per-session", "--agent=custom"},
		AgentProfile: profile,
	})
	if len(explicitWithSandbox.opts.Args) != 4 {
		t.Fatalf("expected no duplicate --sandbox flag, got %v", explicitWithSandbox.opts.Args)
	}
	optedOut := NewAdapter(Options{
		Args:             []string{"acp", "--log-level", "debug"},
		AllowUnsandboxed: true,
	})
	if slices.Contains(optedOut.opts.Args, "--sandbox") {
		t.Fatalf("expected AllowUnsandboxed to skip forcing --sandbox, got %v", optedOut.opts.Args)
	}
	for _, bad := range [][]string{{"acp", "--no-sandbox"}, {"acp", "--sandbox=false"}} {
		badAdapter := NewAdapter(Options{Binary: "sh", Args: bad})
		if err := badAdapter.Start(context.Background()); err == nil || !strings.Contains(err.Error(), "HARNESS_ALLOW_UNSANDBOXED") {
			t.Fatalf("Start(%v) err = %v, want HARNESS_ALLOW_UNSANDBOXED error", bad, err)
		}
	}
}

func TestAdapterStagesProfileIntoHomeAndRunsFakeAgyBinary(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	fakeHome := t.TempDir()
	t.Setenv("HOME", fakeHome)
	t.Cleanup(func() { _ = os.Chmod(filepath.Join(fakeHome, ".gemini", "config", "agents"), 0o700) })

	// Create a fake `agy` executable wrapper that records its invoked flags
	// and HOME/TMPDIR on every spawn, and execs the Go test helper subprocess.
	binDir := t.TempDir()
	argsFile := filepath.Join(binDir, "invoked_args.txt")
	homesFile := filepath.Join(binDir, "invoked_homes.txt")
	fakeAgy := filepath.Join(binDir, "agy")
	script := fmt.Sprintf("#!/bin/sh\nprintf '%%s\\n' \"$@\" > %q\nprintf '%%s\\n' \"$HOME|$TMPDIR\" >> %q\nexec %q '-test.run=^TestHelperAgyProcess$'\n", argsFile, homesFile, os.Args[0])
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

	// Host HOME must not be written to when IsolateSessionHome is enabled.
	if _, err := os.Stat(filepath.Join(fakeHome, ".gemini", "config", "agents", "agent-harness-default.md")); !os.IsNotExist(err) {
		t.Fatalf("expected host HOME untouched, stat err = %v", err)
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

	gotArgs, err := os.ReadFile(argsFile)
	if err != nil {
		t.Fatalf("read invoked args: %v", err)
	}
	for _, wantFlag := range []string{"acp", "--sandbox", "--process-per-session", "--agent", "agent-harness-default"} {
		if !strings.Contains(string(gotArgs), wantFlag) {
			t.Fatalf("fake agy args missing %q:\n%s", wantFlag, string(gotArgs))
		}
	}

	// Second session gets a distinct private HOME/TMPDIR with a read-only staged profile.
	if _, err := adapter.RunTurn(ctx, brain.TurnRequest{
		SessionID: "sess_agy_02",
		WorkDir:   t.TempDir(),
		Message:   "second session",
	}, nil); err != nil {
		t.Fatalf("second RunTurn failed: %v", err)
	}
	homesRaw, err := os.ReadFile(homesFile)
	if err != nil {
		t.Fatalf("read invoked homes: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(homesRaw)), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 isolated agy spawns, got %v", lines)
	}
	home1, tmp1, _ := strings.Cut(lines[0], "|")
	home2, tmp2, _ := strings.Cut(lines[1], "|")
	if home1 == "" || home2 == "" || home1 == home2 || home1 == fakeHome || home2 == fakeHome || tmp1 == tmp2 {
		t.Fatalf("expected distinct isolated HOME/TMPDIR, got (%q,%q) vs (%q,%q) host=%q", home1, tmp1, home2, tmp2, fakeHome)
	}
	stagedPath := filepath.Join(home1, ".gemini", "config", "agents", "agent-harness-default.md")
	gotRaw, err := os.ReadFile(stagedPath)
	if err != nil || string(gotRaw) != string(profile.Raw) {
		t.Fatalf("staged profile = (%q, %v), want %q", string(gotRaw), err, string(profile.Raw))
	}
	if info, err := os.Stat(stagedPath); err != nil || info.Mode().Perm() != 0o400 {
		t.Fatalf("staged profile mode = %v (%v), want 0400", info, err)
	}
	if info, err := os.Stat(filepath.Dir(stagedPath)); err != nil || info.Mode().Perm() != 0o500 {
		t.Fatalf("staged agents dir mode = %v (%v), want 0500", info, err)
	}
	// Closing session 1 removes its isolated HOME directory cleanly.
	if err := adapter.CloseSession(ctx, "sess_agy_01"); err != nil {
		t.Fatalf("CloseSession failed: %v", err)
	}
	if _, err := os.Stat(home1); !os.IsNotExist(err) {
		t.Fatalf("expected closed session HOME removed, stat err = %v", err)
	}

	// Staging a profile with harness-only TTL keys strips them before writing to disk.
	parsed, err := brain.ParseAgentProfile([]byte("---\nname: ttl-staged\nsession_ttl: 720h\nmemory_bank_ttl: 360h\ntools: []\n---\n# Role\nHi.\n"), "ttl.md")
	if err != nil {
		t.Fatalf("ParseAgentProfile: %v", err)
	}
	ttlHome := t.TempDir()
	t.Cleanup(func() { _ = os.Chmod(filepath.Join(ttlHome, ".gemini", "config", "agents"), 0o700) })
	ttlPath, err := stageAgentProfileInHome(ttlHome, &parsed)
	if err != nil {
		t.Fatalf("stageAgentProfileInHome: %v", err)
	}
	stagedBytes, err := os.ReadFile(ttlPath)
	if err != nil {
		t.Fatalf("read staged ttl profile: %v", err)
	}
	if strings.Contains(string(stagedBytes), "session_ttl") || strings.Contains(string(stagedBytes), "memory_bank_ttl") {
		t.Fatalf("staged agy profile leaked TTL frontmatter keys:\n%s", string(stagedBytes))
	}
}

func TestStageAgentProfileValidationAndSymlinkRejection(t *testing.T) {
	home := t.TempDir()
	t.Cleanup(func() { _ = os.Chmod(filepath.Join(home, ".gemini", "config", "agents"), 0o700) })

	if _, err := stageAgentProfileInHome(home, nil); err == nil {
		t.Fatal("expected error for nil profile")
	}
	for _, bad := range []string{"", "../evil", "BAD", "a/b", "a\\b"} {
		if _, err := stageAgentProfileInHome(home, &brain.AgentProfile{Name: bad, Raw: []byte("x")}); err == nil {
			t.Fatalf("expected error for invalid profile name %q", bad)
		}
	}

	outside := filepath.Join(t.TempDir(), "victim.md")
	if err := os.WriteFile(outside, []byte("original"), 0o600); err != nil {
		t.Fatal(err)
	}
	agentsDir := filepath.Join(home, ".gemini", "config", "agents")
	if err := os.MkdirAll(agentsDir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(agentsDir, "demo.md")); err != nil {
		t.Fatal(err)
	}
	if _, err := stageAgentProfileInHome(home, &brain.AgentProfile{Name: "demo", Raw: []byte("overwritten")}); err == nil {
		t.Fatal("expected error when staging over symlink")
	}
	got, err := os.ReadFile(outside)
	if err != nil || string(got) != "original" {
		t.Fatalf("symlink target was modified: (%q, %v)", string(got), err)
	}

	dst, err := stageAgentProfileInHome(home, &brain.AgentProfile{Name: "valid-agent", Raw: []byte("---\nname: valid-agent\n---\nhi\n")})
	if err != nil {
		t.Fatalf("valid profile failed: %v", err)
	}
	if data, err := os.ReadFile(dst); err != nil || string(data) != "---\nname: valid-agent\n---\nhi\n" {
		t.Fatalf("unexpected staged profile: (%q, %v)", string(data), err)
	}
}

func TestSessionMetaBuilderMarksHandsAndConfiguredEagerServers(t *testing.T) {
	builder := newSessionMetaBuilder("", []string{"portfolio-copilot-mcp", "not_attached"})
	meta := builder([]acp.MCPServer{
		{Name: "hands"},
		{Name: "agentregistry"},
		{Name: "portfolio_copilot_mcp"},
		{Name: "google_maps"},
	})
	ag, ok := meta["antigravity"].(map[string]any)
	if !ok {
		t.Fatalf("expected antigravity meta object, got %#v", meta)
	}
	eager, ok := ag["eagerMcpServers"].([]string)
	if !ok || !slices.Equal(eager, []string{"hands", "portfolio_copilot_mcp"}) {
		t.Fatalf("eagerMcpServers = %#v, want [hands portfolio_copilot_mcp]", ag["eagerMcpServers"])
	}
	sp, ok := ag["systemPrompt"].(map[string]any)
	appendText, _ := sp["append"].(string)
	if !ok || !strings.Contains(appendText, "get_mcp_tool_schema") || !strings.Contains(appendText, "hands MCP server") {
		t.Fatalf("unexpected systemPrompt append: %#v", ag["systemPrompt"])
	}

	customBuilder := newSessionMetaBuilder("sandbox_hands", nil)
	customMeta := customBuilder([]acp.MCPServer{{Name: "sandbox_hands"}, {Name: "google_maps"}})
	customAg := customMeta["antigravity"].(map[string]any)
	if got := customAg["eagerMcpServers"].([]string); !slices.Equal(got, []string{"sandbox_hands"}) {
		t.Fatalf("custom eagerMcpServers = %#v, want [sandbox_hands]", got)
	}
	if appendStr := customAg["systemPrompt"].(map[string]any)["append"].(string); !strings.Contains(appendStr, "sandbox_hands MCP server") {
		t.Fatalf("expected custom hands server name in hint, got %q", appendStr)
	}
}
