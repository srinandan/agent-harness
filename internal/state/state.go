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

package state

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
)

const (
	// DefaultSessionTTL is the default session retention window (2 months / 60 days).
	DefaultSessionTTL = 1440 * time.Hour
	// MinSessionTTL is the minimum non-zero session TTL enforced by GEAP Sessions.
	MinSessionTTL = 24 * time.Hour
	// DefaultMemoryBankTTL is the default Memory Bank retention window (2 months / 60 days).
	DefaultMemoryBankTTL = 1440 * time.Hour
)

// ValidateSessionTTL validates a session TTL duration. Zero disables session
// expiration; non-zero values must be at least MinSessionTTL (24h).
func ValidateSessionTTL(ttl time.Duration) error {
	if ttl < 0 {
		return fmt.Errorf("session TTL %s must be non-negative (0 disables expiration)", ttl)
	}
	if ttl > 0 && ttl < MinSessionTTL {
		return fmt.Errorf("session TTL %s must be at least %s (or 0 to disable expiration)", ttl, MinSessionTTL)
	}
	return nil
}

// ValidateMemoryBankTTL validates a Memory Bank TTL duration. Zero disables
// expiration; negative values are rejected.
func ValidateMemoryBankTTL(ttl time.Duration) error {
	if ttl < 0 {
		return fmt.Errorf("memory bank TTL %s must be non-negative (0 disables expiration)", ttl)
	}
	return nil
}

// ErrNotFound indicates the requested resource does not exist.
var ErrNotFound = errors.New("session not found")

// ErrReservedStateKey indicates a caller attempted to modify an immutable
// session metadata field (such as owner_subject or scope) through UpdateSessionState.
var ErrReservedStateKey = errors.New("reserved session state key")

// ErrInvalidPageToken indicates a malformed pagination cursor was passed to a list operation.
var ErrInvalidPageToken = errors.New("invalid page_token")

// ErrInvalidMemoryID indicates a memory ID failed allowlist validation.
var ErrInvalidMemoryID = errors.New("invalid memory id")

var memoryIDPattern = regexp.MustCompile(`^[a-zA-Z0-9._-]{1,256}$`)

// ValidateMemoryID ensures memoryID is a single safe URL path segment matching
// GEAP and in-memory identifier characters (1 to 256 ASCII alphanumerics, dots,
// underscores, or hyphens, with no ".." traversal sequences).
func ValidateMemoryID(memoryID string) error {
	if !memoryIDPattern.MatchString(memoryID) || memoryID == "." || strings.Contains(memoryID, "..") {
		return fmt.Errorf("%w: %q", ErrInvalidMemoryID, memoryID)
	}
	return nil
}

// IsReservedStateKey reports whether key is owned by the SessionStore metadata
// layer and must not be overwritten via UpdateSessionState.
func IsReservedStateKey(key string) bool {
	switch key {
	case "scope", "owner_subject", "model", "use_registry", "execution_mode", "require_plan_approval", "loaded_skills", "loaded_mcp_servers":
		return true
	default:
		return false
	}
}

// Session represents a logical multi-turn conversation managed by the harness.
type Session struct {
	SessionID           string         `json:"session_id"`
	Scope               string         `json:"scope"`
	OwnerSubject        string         `json:"owner_subject,omitempty"`
	Model               string         `json:"model,omitempty"`
	UseRegistry         bool           `json:"use_registry"`
	ExecutionMode       string         `json:"execution_mode,omitempty"`
	RequirePlanApproval bool           `json:"require_plan_approval,omitempty"`
	LoadedSkills        []string       `json:"loaded_skills"`
	LoadedMCPServers    []string       `json:"loaded_mcp_servers"`
	CreatedAt           time.Time      `json:"created_at"`
	ExpiresAt           time.Time      `json:"expires_at,omitzero"`
	TTL                 time.Duration  `json:"-"`
	Events              []TurnEvent    `json:"events"`
	State               map[string]any `json:"-"`
}

// ListSessionsOptions configures filtered, paginated session listing.
type ListSessionsOptions struct {
	OwnerSubject string
	Scope        string
	Limit        int
	PageToken    string
}

// ListSessionsResult holds one page of session summaries and an optional
// continuation token.
type ListSessionsResult struct {
	Sessions      []Session
	NextPageToken string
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
	ExpiresAt time.Time `json:"expires_at,omitzero"`
}

// ListMemoriesOptions configures scoped, paginated memory listing.
type ListMemoriesOptions struct {
	Scope     string
	Limit     int
	PageToken string
}

// ListMemoriesResult holds one page of memories and an optional continuation
// token.
type ListMemoriesResult struct {
	Memories      []Memory
	NextPageToken string
}

// SessionStore persists short-term session metadata and chronological turn logs.
type SessionStore interface {
	CreateSession(ctx context.Context, session Session) error
	GetSession(ctx context.Context, sessionID string) (Session, error)
	ListSessions(ctx context.Context, opts ListSessionsOptions) (ListSessionsResult, error)
	UpdateSessionState(ctx context.Context, sessionID string, patch map[string]any) error
	AppendEvent(ctx context.Context, sessionID string, event TurnEvent) error
	DeleteSession(ctx context.Context, sessionID string) error
}

// SessionMetadataStore is an optional SessionStore extension that loads session
// metadata and durable State without fetching chronological turn events.
type SessionMetadataStore interface {
	GetSessionMetadata(ctx context.Context, sessionID string) (Session, error)
}

// MemoryStore retrieves, lists, generates, and deletes long-term cross-session memories.
type MemoryStore interface {
	RetrieveMemories(ctx context.Context, scope string, query string, limit int) ([]Memory, error)
	ListMemories(ctx context.Context, opts ListMemoriesOptions) (ListMemoriesResult, error)
	GenerateMemories(ctx context.Context, scope string, events []TurnEvent) error
	DeleteMemory(ctx context.Context, scope string, memoryID string) error
	DeleteMemories(ctx context.Context, scope string) (int, error)
}
