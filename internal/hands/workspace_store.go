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

package hands

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	// DefaultWorkspacePersistMaxFileBytes is the default per-file cap for
	// text workspace persistence (256 KiB).
	DefaultWorkspacePersistMaxFileBytes int64 = 256 << 10
	// MaxAllowedWorkspacePersistFileBytes is the hard per-file ceiling strictly
	// below Firestore's 1 MiB document limit (512 KiB).
	MaxAllowedWorkspacePersistFileBytes int64 = 512 << 10
	// DefaultWorkspacePersistMaxFiles is the default per-session persisted file cap.
	DefaultWorkspacePersistMaxFiles = 50
	// MaxAllowedWorkspacePersistFiles is the upper bound for per-session file count.
	MaxAllowedWorkspacePersistFiles = 500
	// DefaultWorkspaceFirestoreTTL is the default Firestore document TTL (60 days).
	DefaultWorkspaceFirestoreTTL = 60 * 24 * time.Hour
)

var (
	// ErrWorkspaceTenantMismatch indicates a persisted workspace document
	// belongs to a different ownerSubject than the caller.
	ErrWorkspaceTenantMismatch = errors.New("workspace document owner does not match caller")
	// ErrWorkspaceFileTooLarge indicates a text workspace file exceeds the
	// configured persistence per-file size cap.
	ErrWorkspaceFileTooLarge = errors.New("workspace file exceeds persistence size cap")
	// ErrWorkspaceFileCountExceeded indicates the session workspace exceeds the
	// configured persisted file count cap.
	ErrWorkspaceFileCountExceeded = errors.New("workspace exceeds maximum persisted file count")
	// ErrWorkspaceContentBlocked indicates a content guardrail blocked
	// persisting a workspace file.
	ErrWorkspaceContentBlocked = errors.New("workspace file blocked by content guardrail")
	// ErrWorkspaceConflict indicates a concurrent writer modified the persisted
	// workspace between hydration and flush, or aborted the backing transaction.
	ErrWorkspaceConflict = errors.New("workspace was modified concurrently")
)

// ContentScreener screens UTF-8 workspace file content before durable persistence.
// Returning a non-nil error fails closed and prevents writing the file.
type ContentScreener interface {
	ScreenWorkspaceFile(ctx context.Context, relPath, content string) error
}

// ContentScreenerFunc adapts a function to ContentScreener.
type ContentScreenerFunc func(ctx context.Context, relPath, content string) error

// ScreenWorkspaceFile invokes f.
func (f ContentScreenerFunc) ScreenWorkspaceFile(ctx context.Context, relPath, content string) error {
	return f(ctx, relPath, content)
}

// WorkspaceSnapshot captures the canonical relative paths and SHA-256 hex
// digests of persisted workspace files at hydration or after a flush, allowing
// turn-end flushes to skip unchanged files and detect deletions.
type WorkspaceSnapshot struct {
	OwnerSubject string
	Hydrated     bool
	Files        map[string]string
	// Versions maps opaque backend document identifiers to their last observed
	// version tokens (such as Firestore updateTime) for optimistic concurrency
	// preconditions during Flush.
	Versions map[string]string
}

// FlushResult summarizes the outcome of flushing a local session workspace to
// durable storage.
type FlushResult struct {
	Snapshot         WorkspaceSnapshot
	Written          int
	Deleted          int
	Unchanged        int
	SkippedBinary    int
	SkippedSymlinks  int
	SkippedOversized int
}

// WorkspaceStore persists and hydrates per-session UTF-8 text workspace files
// across container restarts and replicas (ADR-0026).
type WorkspaceStore interface {
	Enabled() bool
	Hydrate(ctx context.Context, sessionID, ownerSubject, sessionDir string) (WorkspaceSnapshot, error)
	Flush(ctx context.Context, sessionID, ownerSubject, sessionDir string, baseline WorkspaceSnapshot, screener ContentScreener) (FlushResult, error)
	Delete(ctx context.Context, sessionID, ownerSubject string) error
}

// WorkspaceFileHydrator is an optional interface implemented by WorkspaceStore
// backends that can hydrate a single file directly by path on local cache miss
// without downloading the entire session workspace.
type WorkspaceFileHydrator interface {
	HydrateFile(ctx context.Context, sessionID, ownerSubject, sessionDir, relPath string) (bool, error)
}

// WorkspaceLeftoverCleaner is an optional interface implemented by WorkspaceStore
// backends to clean leftover remote documents when creating a fresh session:
// documents owned by ownerSubject or an empty owner ("") are deleted, while
// documents owned by any other non-empty owner return ErrWorkspaceTenantMismatch.
type WorkspaceLeftoverCleaner interface {
	CleanLeftover(ctx context.Context, sessionID, ownerSubject string) error
}

// NoopWorkspaceStore is the default ephemeral WorkspaceStore used in local
// memory mode or when WORKSPACE_PERSISTENCE_ENABLED=false.
type NoopWorkspaceStore struct{}

// Enabled reports false for the ephemeral no-op store.
func (NoopWorkspaceStore) Enabled() bool { return false }

// Hydrate is a no-op returning an empty snapshot.
func (NoopWorkspaceStore) Hydrate(_ context.Context, _, _, _ string) (WorkspaceSnapshot, error) {
	return WorkspaceSnapshot{}, nil
}

// Flush is a no-op returning the unchanged baseline snapshot.
func (NoopWorkspaceStore) Flush(_ context.Context, _, _, _ string, baseline WorkspaceSnapshot, _ ContentScreener) (FlushResult, error) {
	return FlushResult{Snapshot: baseline}, nil
}

// Delete is a no-op.
func (NoopWorkspaceStore) Delete(_ context.Context, _, _ string) error {
	return nil
}

func isValidUTF8Text(data []byte) bool {
	return bytes.IndexByte(data, 0) < 0 && utf8.Valid(data)
}

func isValidUTF8TextPrefix(prefix []byte) bool {
	if bytes.IndexByte(prefix, 0) >= 0 {
		return false
	}
	// Trim up to 3 trailing bytes that may be an incomplete multi-byte UTF-8 rune
	// split at the prefix read boundary.
	for trim := 0; trim < 4 && len(prefix) > 0; trim++ {
		if utf8.Valid(prefix) {
			return true
		}
		prefix = prefix[:len(prefix)-1]
	}
	return false
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func isAgentsPath(slashRel string) bool {
	return slashRel == ".agents" || strings.HasPrefix(slashRel, ".agents/")
}
