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
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/srinandan/agent-harness/internal/brain"
)

type nopWriteCloser struct {
	bytes.Buffer
}

func (nopWriteCloser) Close() error { return nil }

func TestTrack2M06AndI02PermissionPolicy(t *testing.T) {
	opts := []PermissionOption{
		{OptionID: "allow-1", Kind: "allow_once"},
		{OptionID: "reject-1", Kind: "reject_once"},
	}

	// M-06: Multiple matching prefixes apply the most-restrictive outcome deterministically.
	policy := NewPermissionPolicyWithConfig(
		[]string{"foo", "foo_ro", "my-ro"},
		PermissionPolicyConfig{
			HandsServerName: "hands",
			ReadOnlyServers: map[string][]string{
				"foo_ro": {"list_"},
				"my-ro":  {"get_"},
			},
		},
	)
	for range 20 {
		if dec := policy.Evaluate(PermissionRequestParams{
			ToolCall: PermissionToolCall{Title: "mcp_foo_ro_delete", Kind: "other"},
			Options:  opts,
		}); dec.Allowed {
			t.Fatalf("expected mcp_foo_ro_delete denied by most-restrictive matching server, got %+v", dec)
		}
		if dec := policy.Evaluate(PermissionRequestParams{
			ToolCall: PermissionToolCall{Title: "mcp_my_ro_delete", Kind: "other"},
			Options:  opts,
		}); dec.Allowed {
			t.Fatalf("expected hyphen-normalized read-only server my-ro to deny delete, got %+v", dec)
		}
		if dec := policy.Evaluate(PermissionRequestParams{
			ToolCall: PermissionToolCall{Title: "mcp_my_ro_get_item", Kind: "other"},
			Options:  opts,
		}); !dec.Allowed {
			t.Fatalf("expected hyphen-normalized read-only server my-ro to allow get_item, got %+v", dec)
		}
	}

	// I-02: Allowlisted hands sandbox_write_file is permitted for kind other/empty,
	// while kind edit, non-allowlisted write tools, and other servers' write_file stay denied.
	defPolicy := NewPermissionPolicyWithConfig([]string{"hands", "other"}, DefaultPermissionPolicyConfig())
	for _, kind := range []string{"other", ""} {
		if dec := defPolicy.Evaluate(PermissionRequestParams{
			ToolCall: PermissionToolCall{Title: "mcp_hands_sandbox_write_file", Kind: kind},
			Options:  opts,
		}); !dec.Allowed {
			t.Fatalf("expected mcp_hands_sandbox_write_file (kind=%q) allowed, got %+v", kind, dec)
		}
	}
	for _, tc := range []PermissionToolCall{
		{Title: "mcp_hands_sandbox_write_file", Kind: "edit"},
		{Title: "mcp_hands_write_file", Kind: "other"},
		{Title: "mcp_other_write_file", Kind: "other"},
		{Title: "write_file", Kind: "other"},
	} {
		if dec := defPolicy.Evaluate(PermissionRequestParams{ToolCall: tc, Options: opts}); dec.Allowed {
			t.Fatalf("expected %+v denied, got %+v", tc, dec)
		}
	}
}

func TestTrack2M17StartNilEnvDoesNotInheritParent(t *testing.T) {
	t.Setenv("TRACK2_SECRET_ENV", "must-not-leak")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	client, err := Start(ctx, ClientConfig{
		Binary: "sh",
		Args:   []string{"-c", `IFS= read -r _; printf '{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":1,"authMethods":[{"id":"%s"}]}}\n' "${TRACK2_SECRET_ENV:-EMPTY}"`},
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
		t.Fatalf("expected empty TRACK2_SECRET_ENV, got %+v", res.AuthMethods)
	}
}

func TestTrack2M21DuplicateIDBufferCapsAndUnknownSession(t *testing.T) {
	var buf nopWriteCloser
	c := &Client{
		logger:       slog.New(slog.NewTextHandler(io.Discard, nil)),
		stdin:        &buf,
		pending:      make(map[string]chan RPCMessage),
		lateHandlers: make(map[string]func(RPCMessage)),
		turns:        make(map[string]*turnSink),
		policies:     make(map[string]*PermissionPolicy),
		done:         make(chan struct{}),
	}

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

	// L-08: Unknown ACP session permission request is denied.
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

	// M-21: closeSessionBestEffort applies a 2s bounded timeout even with context.Background().
	a := NewAdapter(AdapterOptions{Binary: "fake", Logger: slog.New(slog.NewTextHandler(io.Discard, nil))})
	start := time.Now()
	a.closeSessionBestEffort(context.Background(), c, "hung-acp-sess", "logical-sess")
	if elapsed := time.Since(start); elapsed < 1500*time.Millisecond || elapsed > 5*time.Second {
		t.Fatalf("closeSessionBestEffort elapsed = %s, want ~2s", elapsed)
	}
}

func TestTrack2L08ConvertMCPServersURLParsingAndHeaders(t *testing.T) {
	specs := []brain.MCPServerSpec{
		{
			Name: "spoofed",
			URL:  "http://127.0.0.1:80@evil.example/mcp",
			Headers: map[string]string{
				"Authorization":         "Bearer secret",
				"X-Api-Key":             "k1",
				"Api-Key":               "k2",
				"Cookie":                "sid=1",
				"X-Harness-Proxy-Token": "tok",
				"X-Safe":                "ok",
			},
		},
		{
			Name: "noport",
			URL:  "http://127.0.0.1/mcp",
			Headers: map[string]string{
				"X-Api-Key": "k1",
			},
		},
		{
			Name: "loopback",
			URL:  "http://127.0.0.1:41234/mcp/s1",
			Headers: map[string]string{
				"Authorization":         "Bearer ephemeral",
				"X-Harness-Proxy-Token": "ephemeral",
			},
		},
	}
	got := ConvertMCPServers(specs)
	if len(got[0].Headers) != 1 || got[0].Headers[0].Name != "X-Safe" {
		t.Fatalf("spoofed userinfo URL must strip sensitive headers: %+v", got[0].Headers)
	}
	if len(got[1].Headers) != 0 {
		t.Fatalf("loopback URL without port must strip sensitive headers: %+v", got[1].Headers)
	}
	if len(got[2].Headers) != 2 {
		t.Fatalf("valid loopback control-plane URL should keep headers: %+v", got[2].Headers)
	}
}
