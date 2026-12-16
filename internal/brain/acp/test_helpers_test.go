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
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

type nopWriteCloser struct {
	bytes.Buffer
}

func (nopWriteCloser) Close() error { return nil }

func newInMemoryTestClient(logger *slog.Logger, captureContent bool) (*Client, *nopWriteCloser) {
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	var buf nopWriteCloser
	c := &Client{
		cfg:          ClientConfig{CaptureContent: captureContent},
		logger:       logger,
		stdin:        &buf,
		pending:      make(map[string]chan RPCMessage),
		lateHandlers: make(map[string]func(RPCMessage)),
		turns:        make(map[string]*turnSink),
		policies:     make(map[string]*PermissionPolicy),
		done:         make(chan struct{}),
	}
	return c, &buf
}

func helperClientConfig(mode string) ClientConfig {
	return ClientConfig{
		Binary: os.Args[0],
		Args:   []string{"-test.run=^TestHelperACPProcess$"},
		Env:    append(os.Environ(), "GO_WANT_ACP_HELPER=1", "ACP_HELPER_MODE="+mode),
	}
}

func newTestACPAdapter(t *testing.T, mutate func(*AdapterOptions)) *Adapter {
	t.Helper()
	opts := AdapterOptions{
		Binary:     os.Args[0],
		Args:       []string{"-test.run=^TestHelperACPProcess$"},
		AuthMethod: "agent-platform",
		Env:        append(os.Environ(), "GO_WANT_ACP_HELPER=1", "ACP_HELPER_MODE=adapter"),
	}
	if mutate != nil {
		mutate(&opts)
	}
	a := NewAdapter(opts)
	t.Cleanup(func() { _ = a.Close() })
	return a
}

// TestHelperACPProcess acts as a deterministic fake ACP stdio agent when
// spawned by unit tests with GO_WANT_ACP_HELPER=1.
func TestHelperACPProcess(t *testing.T) {
	if os.Getenv("GO_WANT_ACP_HELPER") != "1" {
		return
	}
	mode := os.Getenv("ACP_HELPER_MODE")
	var writeMu sync.Mutex
	write := func(v any) {
		b, _ := json.Marshal(v)
		writeMu.Lock()
		_, _ = fmt.Fprintln(os.Stdout, string(b))
		writeMu.Unlock()
	}

	switch mode {
	case "oversized_stderr":
		_, _ = os.Stderr.WriteString(strings.Repeat("E", 128*1024) + "\n")
		scanner := bufio.NewScanner(os.Stdin)
		if scanner.Scan() {
			var req RPCMessage
			if json.Unmarshal(scanner.Bytes(), &req) == nil {
				write(map[string]any{
					"jsonrpc": "2.0", "id": req.ID,
					"result": map[string]any{"protocolVersion": 1, "authMethods": []any{}},
				})
			}
		}
		os.Exit(0)
	case "oversized_stdout":
		_, _ = os.Stdout.WriteString(strings.Repeat("A", 5*1024*1024) + "\n")
		time.Sleep(60 * time.Second)
		os.Exit(0)
	case "hang_init":
		time.Sleep(30 * time.Second)
		os.Exit(0)
	case "adapter":
		runHelperACPAdapter(write)
	default:
		runHelperACPClient(mode, write)
	}
	os.Exit(0)
}

func runHelperACPAdapter(write func(any)) {
	scanner := bufio.NewScanner(os.Stdin)
	var (
		stateMu        sync.Mutex
		turn           int
		sessSeq        int
		closedSessions []string
		sessionAuth    = map[string]string{}
		sessionCWD     = map[string]string{}
		activeSessions = map[string]bool{}
		currentModel   = "gemini-4-carbon-medium"
	)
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
			sessionCWD[sid] = p.CWD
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
				seenCWD := sessionCWD[p.SessionID]
				stateMu.Unlock()

				if !stillActive {
					write(map[string]any{
						"jsonrpc": "2.0", "id": reqID,
						"error": map[string]any{"code": -32000, "message": "session closed while prompt in flight: " + p.SessionID},
					})
					return
				}

				reply := fmt.Sprintf("turn-%d [%s] (sid=%s auth=%s closed=%s): %s", tNum, model, p.SessionID, authTok, closedCopy, p.Prompt[0].Text)
				if strings.Contains(p.Prompt[0].Text, "REPORT_CWD") {
					modeStr := "stat-err"
					if info, err := os.Stat(seenCWD); err == nil {
						modeStr = fmt.Sprintf("%04o", info.Mode().Perm())
					}
					reply = fmt.Sprintf("cwd=%s mode=%s", seenCWD, modeStr)
				}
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
}

func runHelperACPClient(mode string, write func(any)) {
	scanner := bufio.NewScanner(os.Stdin)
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

			// Emit thought + tool_call notifications.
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

			// Ask client permission for host bash (must be DENIED) and hands MCP (must be ALLOWED).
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

			// Emit tool_call_update + agent_message_chunk reporting decisions.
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
}
