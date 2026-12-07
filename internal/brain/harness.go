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

package brain

import (
	"context"
	"errors"
	"fmt"

	"github.com/srinandan/agent-harness/internal/state"
)

// ErrHarnessBusy indicates all ACP worker slots are occupied and no slot
// became available within the slot acquisition timeout.
var ErrHarnessBusy = errors.New("harness busy: no session slot available")

// EventType enumerates SSE-aligned progress events emitted during a turn.
type EventType string

const (
	EventThought    EventType = "thought"
	EventPlan       EventType = "plan"
	EventToolCall   EventType = "tool_call"
	EventToolResult EventType = "tool_result"
	EventReview     EventType = "review"
	EventTextDelta  EventType = "text_delta"
)

// Event carries one streaming turn update from the Brain harness.
type Event struct {
	Type EventType      `json:"type"`
	Data map[string]any `json:"data"`
}

// MCPServerSpec describes an HTTP MCP server attached to an ACP session.
// It carries only transport endpoint details (URL and loopback headers);
// upstream OBO/Auth Manager credentials are owned exclusively by internal/mcpproxy.
type MCPServerSpec struct {
	Name    string            `json:"name"`
	URL     string            `json:"url"`
	Headers map[string]string `json:"headers,omitempty"`
}

// TurnRequest holds all inputs needed by a Harness to execute one turn.
type TurnRequest struct {
	SessionID         string
	WorkDir           string
	Message           string
	Model             string
	SystemPrompt      string
	History           []state.TurnEvent
	Memories          []state.Memory
	Skills            []string
	ContextHints      []string
	MCPServers        []MCPServerSpec
	RefreshSession    bool
	OnSessionAcquired func()                 // optional hook invoked once a harness worker slot is acquired
	OnUsageUpdate     func(used, size int64) // optional hook invoked on mid-turn token usage updates
}

// TokenUsage captures per-turn token accounting and context window occupancy
// reported by an ACP harness.
type TokenUsage struct {
	InputTokens       int64 `json:"input_tokens,omitempty"`
	OutputTokens      int64 `json:"output_tokens,omitempty"`
	CachedReadTokens  int64 `json:"cached_read_tokens,omitempty"`
	CachedWriteTokens int64 `json:"cached_write_tokens,omitempty"`
	ThoughtTokens     int64 `json:"thought_tokens,omitempty"`
	TotalTokens       int64 `json:"total_tokens,omitempty"`
	ContextUsed       int64 `json:"context_used,omitempty"`
	ContextSize       int64 `json:"context_size,omitempty"`
}

// IsZero reports whether no token usage fields were populated.
func (u TokenUsage) IsZero() bool {
	return u.InputTokens == 0 &&
		u.OutputTokens == 0 &&
		u.CachedReadTokens == 0 &&
		u.CachedWriteTokens == 0 &&
		u.ThoughtTokens == 0 &&
		u.TotalTokens == 0 &&
		u.ContextUsed == 0 &&
		u.ContextSize == 0
}

// TurnResult captures the final assistant response of a completed turn.
type TurnResult struct {
	FinalText string
	Model     string
	Usage     TokenUsage
}

// Harness is the swappable Brain interface (agy acp default; Pi or other ACP
// harnesses can implement this interface later).
type Harness interface {
	Name() string
	Start(ctx context.Context) error
	RunTurn(ctx context.Context, req TurnRequest, emit func(Event)) (TurnResult, error)
	Close() error
}

// SessionCloser is optionally implemented by harnesses that maintain
// per-session worker state (such as `agy acp --process-per-session`) so
// deleting a session releases its worker immediately.
type SessionCloser interface {
	CloseSession(ctx context.Context, sessionID string) error
}

// SlotManagedHarness is optionally implemented by harnesses (like acp.Adapter)
// that queue for worker slots and invoke TurnRequest.OnSessionAcquired once a
// slot is acquired, so per-turn execution timeouts do not count queue wait time.
type SlotManagedHarness interface {
	ManagesSessionSlots() bool
}

// StubHarness is a minimal deterministic Harness used for offline scaffolding
// verification before the ACP subprocess adapter is enabled.
type StubHarness struct{}

// Name returns the identifier for the stub harness.
func (StubHarness) Name() string { return "stub" }

// Start is a no-op for StubHarness.
func (StubHarness) Start(_ context.Context) error { return nil }

// RunTurn echoes the received prompt and emits a single text_delta event.
func (StubHarness) RunTurn(_ context.Context, req TurnRequest, emit func(Event)) (TurnResult, error) {
	reply := fmt.Sprintf("[stub harness] received: %s", req.Message)
	if emit != nil {
		emit(Event{Type: EventTextDelta, Data: map[string]any{"delta": reply}})
	}
	model := req.Model
	if model == "" {
		model = "stub"
	}
	return TurnResult{FinalText: reply, Model: model}, nil
}

// Close is a no-op for StubHarness.
func (StubHarness) Close() error { return nil }
