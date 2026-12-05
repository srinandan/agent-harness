package brain

import (
	"context"
	"fmt"

	"github.com/srinandan/agent-harness/internal/state"
)

// EventType enumerates SSE-aligned progress events emitted during a turn.
type EventType string

const (
	EventThought     EventType = "thought"
	EventToolCall    EventType = "tool_call"
	EventSandboxExec EventType = "sandbox_exec"
	EventToolResult  EventType = "tool_result"
	EventTextDelta   EventType = "text_delta"
)

// Event carries one streaming turn update from the Brain harness.
type Event struct {
	Type EventType      `json:"type"`
	Data map[string]any `json:"data"`
}

// MCPServerSpec describes an MCP server attached to an ACP session.
type MCPServerSpec struct {
	Name    string            `json:"name"`
	URL     string            `json:"url"`
	Headers map[string]string `json:"headers,omitempty"`
}

// TurnRequest holds all inputs needed by a Harness to execute one turn.
type TurnRequest struct {
	SessionID      string
	WorkDir        string
	Message        string
	Model          string
	History        []state.TurnEvent
	Memories       []state.Memory
	Skills         []string
	ContextHints   []string
	MCPServers     []MCPServerSpec
	RefreshSession bool
}

// TurnResult captures the final assistant response of a completed turn.
type TurnResult struct {
	FinalText string
	Model     string
}

// Harness is the swappable Brain interface (agy acp default; Pi or other ACP
// harnesses can implement this interface later).
type Harness interface {
	Name() string
	Start(ctx context.Context) error
	RunTurn(ctx context.Context, req TurnRequest, emit func(Event)) (TurnResult, error)
	Close() error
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
