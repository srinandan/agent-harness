package state

import (
	"context"
	"errors"
	"time"
)

// ErrNotFound indicates the requested session does not exist.
var ErrNotFound = errors.New("session not found")

// Session represents a logical multi-turn conversation managed by the harness.
type Session struct {
	SessionID        string      `json:"session_id"`
	Scope            string      `json:"scope"`
	Model            string      `json:"model,omitempty"`
	LoadedSkills     []string    `json:"loaded_skills"`
	LoadedMCPServers []string    `json:"loaded_mcp_servers"`
	CreatedAt        time.Time   `json:"created_at"`
	Events           []TurnEvent `json:"events"`
}

// TurnEvent records a single chronological message in a session.
type TurnEvent struct {
	Role      string    `json:"role"`
	Text      string    `json:"text"`
	Timestamp time.Time `json:"timestamp"`
}

// Memory represents a distilled long-term fact scoped for semantic recall.
type Memory struct {
	ID        string    `json:"id"`
	Scope     string    `json:"scope"`
	Fact      string    `json:"fact"`
	CreatedAt time.Time `json:"created_at"`
}

// SessionStore persists short-term session metadata and chronological turn logs.
type SessionStore interface {
	CreateSession(ctx context.Context, session Session) error
	GetSession(ctx context.Context, sessionID string) (Session, error)
	AppendEvent(ctx context.Context, sessionID string, event TurnEvent) error
	DeleteSession(ctx context.Context, sessionID string) error
}

// MemoryStore retrieves and generates long-term cross-session memories.
type MemoryStore interface {
	RetrieveMemories(ctx context.Context, scope string, query string, limit int) ([]Memory, error)
	GenerateMemories(ctx context.Context, scope string, events []TurnEvent) error
}
