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
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/srinandan/agent-harness/internal/gcpauth"
)

func TestNoopWorkspaceStore(t *testing.T) {
	var s WorkspaceStore = NoopWorkspaceStore{}
	if s.Enabled() {
		t.Fatal("NoopWorkspaceStore.Enabled() = true, want false")
	}
	snap, err := s.Hydrate(context.Background(), "sess-12345678", "alice", t.TempDir())
	if err != nil || snap.Hydrated {
		t.Fatalf("Noop Hydrate = (%+v, %v)", snap, err)
	}
	res, err := s.Flush(context.Background(), "sess-12345678", "alice", t.TempDir(), snap, nil)
	if err != nil || res.Written != 0 || res.Deleted != 0 {
		t.Fatalf("Noop Flush = (%+v, %v)", res, err)
	}
	if err := s.Delete(context.Background(), "sess-12345678", "alice"); err != nil {
		t.Fatalf("Noop Delete = %v", err)
	}
}

func TestNewFirestoreWorkspaceStoreValidation(t *testing.T) {
	tests := []struct {
		name    string
		cfg     FirestoreStoreConfig
		wantErr string
	}{
		{name: "missing project", cfg: FirestoreStoreConfig{}, wantErr: "project_id"},
		{name: "bad database", cfg: FirestoreStoreConfig{ProjectID: "p", Database: "a/b"}, wantErr: "database"},
		{name: "bad collection", cfg: FirestoreStoreConfig{ProjectID: "p", Collection: ".."}, wantErr: "collection"},
		{name: "negative ttl", cfg: FirestoreStoreConfig{ProjectID: "p", TTL: -time.Second}, wantErr: "ttl"},
		{name: "max file bytes too large", cfg: FirestoreStoreConfig{ProjectID: "p", MaxFileBytes: MaxAllowedWorkspacePersistFileBytes + 1}, wantErr: "max_file_bytes"},
		{name: "max files too large", cfg: FirestoreStoreConfig{ProjectID: "p", MaxFiles: MaxAllowedWorkspacePersistFiles + 1}, wantErr: "max_files"},
		{name: "valid defaults", cfg: FirestoreStoreConfig{ProjectID: "demo-proj"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			store, err := NewFirestoreWorkspaceStore(tc.cfg)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("err = %v, want %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected err: %v", err)
			}
			if !store.Enabled() || store.database != "(default)" || store.collection != "workspaces" || store.maxFileBytes != DefaultWorkspacePersistMaxFileBytes || store.maxFiles != DefaultWorkspacePersistMaxFiles {
				t.Fatalf("unexpected defaults: %+v", store)
			}
		})
	}
}

func TestFirestoreWorkspaceStoreHydratePaginatedAndSecurity(t *testing.T) {
	ctx := context.Background()
	fake := newFakeFirestoreServer(t, 2) // force 2-doc pages across 3 files
	store := mustNewFirestoreStore(t, FirestoreStoreConfig{
		ProjectID:    "demo-proj",
		BaseURL:      fake.server.URL + "/v1",
		TTL:          DefaultWorkspaceFirestoreTTL,
		MaxFileBytes: 1024,
		MaxFiles:     5,
		Tokens:       gcpauth.StaticTokenProvider("test-token"),
	})

	sessID := "sess_hydrate_01"
	owner := "accounts.google.com:alice"
	files := map[string]string{
		"notes.md":            "# Notes\nhello UTF-8 🌍\n",
		"reports/q1/data.csv": "a,b\n1,2\n",
		"summary.txt":         "all good",
	}
	for rel, content := range files {
		fake.seedDoc("demo-proj", "(default)", "workspaces", sessID, fileDocID(rel), rel, owner, content, sha256Hex([]byte(content)))
	}

	dir := t.TempDir()
	snap, err := store.Hydrate(ctx, sessID, owner, dir)
	if err != nil {
		t.Fatalf("Hydrate failed: %v", err)
	}
	if !snap.Hydrated || snap.OwnerSubject != owner || len(snap.Files) != len(files) {
		t.Fatalf("unexpected snapshot: %+v", snap)
	}
	for rel, want := range files {
		got, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(rel)))
		if err != nil {
			t.Fatalf("read hydrated %s: %v", rel, err)
		}
		if string(got) != want {
			t.Fatalf("hydrated %s = %q, want %q", rel, string(got), want)
		}
		if snap.Files[rel] != sha256Hex([]byte(want)) {
			t.Fatalf("snapshot sha256 mismatch for %s", rel)
		}
	}

	// Cross-tenant Hydrate fails closed and writes zero files to a fresh dir.
	otherDir := t.TempDir()
	if _, err := store.Hydrate(ctx, sessID, "accounts.google.com:bob", otherDir); !errors.Is(err, ErrWorkspaceTenantMismatch) {
		t.Fatalf("cross-tenant Hydrate err = %v, want ErrWorkspaceTenantMismatch", err)
	}
	entries, err := os.ReadDir(otherDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("expected zero files written on cross-tenant rejection, got %d", len(entries))
	}

	// Path traversal, .agents/, symlink escape, invalid UTF-8, sha mismatch, and oversize fail closed.
	t.Run("path traversal rejected", func(t *testing.T) {
		f2 := newFakeFirestoreServer(t, 10)
		s2 := mustNewFirestoreStore(t, FirestoreStoreConfig{
			ProjectID: "demo-proj", BaseURL: f2.server.URL + "/v1", Tokens: gcpauth.StaticTokenProvider("test-token"),
		})
		f2.seedDoc("demo-proj", "(default)", "workspaces", sessID, "bad1", "../escape.txt", owner, "evil", "")
		if _, err := s2.Hydrate(ctx, sessID, owner, t.TempDir()); !errors.Is(err, ErrPathEscape) {
			t.Fatalf("err = %v, want ErrPathEscape", err)
		}
	})

	t.Run("agents dir rejected", func(t *testing.T) {
		f2 := newFakeFirestoreServer(t, 10)
		s2 := mustNewFirestoreStore(t, FirestoreStoreConfig{
			ProjectID: "demo-proj", BaseURL: f2.server.URL + "/v1", Tokens: gcpauth.StaticTokenProvider("test-token"),
		})
		f2.seedDoc("demo-proj", "(default)", "workspaces", sessID, "bad2", ".agents/skills/evil/SKILL.md", owner, "evil", "")
		if _, err := s2.Hydrate(ctx, sessID, owner, t.TempDir()); !errors.Is(err, ErrPathEscape) {
			t.Fatalf("err = %v, want ErrPathEscape", err)
		}
	})

	t.Run("symlink escape rejected on hydrate", func(t *testing.T) {
		f2 := newFakeFirestoreServer(t, 10)
		s2 := mustNewFirestoreStore(t, FirestoreStoreConfig{
			ProjectID: "demo-proj", BaseURL: f2.server.URL + "/v1", Tokens: gcpauth.StaticTokenProvider("test-token"),
		})
		outside := t.TempDir()
		ws := t.TempDir()
		if err := os.Symlink(outside, filepath.Join(ws, "out")); err != nil {
			t.Fatalf("symlink: %v", err)
		}
		f2.seedDoc("demo-proj", "(default)", "workspaces", sessID, "sym1", "out/pwn.txt", owner, "evil", "")
		if _, err := s2.Hydrate(ctx, sessID, owner, ws); !errors.Is(err, ErrPathEscape) {
			t.Fatalf("err = %v, want ErrPathEscape", err)
		}
	})

	t.Run("invalid utf8 and sha mismatch rejected", func(t *testing.T) {
		f2 := newFakeFirestoreServer(t, 10)
		s2 := mustNewFirestoreStore(t, FirestoreStoreConfig{
			ProjectID: "demo-proj", BaseURL: f2.server.URL + "/v1", Tokens: gcpauth.StaticTokenProvider("test-token"),
		})
		f2.seedDoc("demo-proj", "(default)", "workspaces", sessID, "nul", "bad.txt", owner, "hi\x00there", "")
		if _, err := s2.Hydrate(ctx, sessID, owner, t.TempDir()); err == nil || !strings.Contains(err.Error(), "non-UTF-8") {
			t.Fatalf("err = %v, want non-UTF-8 error", err)
		}

		f3 := newFakeFirestoreServer(t, 10)
		s3 := mustNewFirestoreStore(t, FirestoreStoreConfig{
			ProjectID: "demo-proj", BaseURL: f3.server.URL + "/v1", Tokens: gcpauth.StaticTokenProvider("test-token"),
		})
		f3.seedDoc("demo-proj", "(default)", "workspaces", sessID, "sha", "ok.txt", owner, "hello", "deadbeef")
		if _, err := s3.Hydrate(ctx, sessID, owner, t.TempDir()); err == nil || !strings.Contains(err.Error(), "sha256 mismatch") {
			t.Fatalf("err = %v, want sha256 mismatch", err)
		}
	})

	t.Run("hydrate caps enforced", func(t *testing.T) {
		f2 := newFakeFirestoreServer(t, 10)
		s2 := mustNewFirestoreStore(t, FirestoreStoreConfig{
			ProjectID: "demo-proj", BaseURL: f2.server.URL + "/v1", MaxFileBytes: 10, MaxFiles: 2, Tokens: gcpauth.StaticTokenProvider("test-token"),
		})
		f2.seedDoc("demo-proj", "(default)", "workspaces", sessID, "big", "big.txt", owner, "01234567890", "")
		if _, err := s2.Hydrate(ctx, sessID, owner, t.TempDir()); !errors.Is(err, ErrWorkspaceFileTooLarge) {
			t.Fatalf("err = %v, want ErrWorkspaceFileTooLarge", err)
		}

		f3 := newFakeFirestoreServer(t, 10)
		s3 := mustNewFirestoreStore(t, FirestoreStoreConfig{
			ProjectID: "demo-proj", BaseURL: f3.server.URL + "/v1", MaxFileBytes: 100, MaxFiles: 1, Tokens: gcpauth.StaticTokenProvider("test-token"),
		})
		f3.seedDoc("demo-proj", "(default)", "workspaces", sessID, "f1", "a.txt", owner, "a", "")
		f3.seedDoc("demo-proj", "(default)", "workspaces", sessID, "f2", "b.txt", owner, "b", "")
		if _, err := s3.Hydrate(ctx, sessID, owner, t.TempDir()); !errors.Is(err, ErrWorkspaceFileCountExceeded) {
			t.Fatalf("err = %v, want ErrWorkspaceFileCountExceeded", err)
		}
	})
}

func TestFirestoreWorkspaceStoreDirtyFlushTTLAndDelete(t *testing.T) {
	ctx := context.Background()
	fake := newFakeFirestoreServer(t, 10)
	fixedNow := time.Date(2026, 12, 14, 17, 0, 0, 0, time.UTC)

	store := mustNewFirestoreStore(t, FirestoreStoreConfig{
		ProjectID:    "demo-proj",
		BaseURL:      fake.server.URL + "/v1",
		TTL:          1440 * time.Hour,
		MaxFileBytes: 512,
		MaxFiles:     10,
		Tokens:       gcpauth.StaticTokenProvider("test-token"),
		Now:          func() time.Time { return fixedNow },
	})

	sessID := "sess_flush_01"
	owner := "accounts.google.com:alice"
	ws := t.TempDir()

	// Create .agents skill (must be skipped), symlink (must be skipped), binary file (must be skipped),
	// large binary file (> maxFileBytes, must be skipped), and 2 text files.
	mustWriteFile(t, filepath.Join(ws, ".agents/skills/demo/SKILL.md"), []byte("skill"))
	mustWriteFile(t, filepath.Join(ws, "keep.txt"), []byte("unchanged content"))
	mustWriteFile(t, filepath.Join(ws, "notes/todo.md"), []byte("v1"))
	mustWriteFile(t, filepath.Join(ws, "chart.png"), []byte("\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR"))
	largeBin := make([]byte, 1024)
	copy(largeBin, []byte("\x89PNG\r\n\x1a\n\x00binary"))
	mustWriteFile(t, filepath.Join(ws, "big.png"), largeBin)
	if err := os.Symlink("/etc/hosts", filepath.Join(ws, "evil-link")); err != nil {
		t.Fatalf("symlink: %v", err)
	}

	var screenMu sync.Mutex
	var screened []string
	screener := ContentScreenerFunc(func(_ context.Context, relPath, _ string) error {
		screenMu.Lock()
		screened = append(screened, relPath)
		screenMu.Unlock()
		return nil
	})

	res1, err := store.Flush(ctx, sessID, owner, ws, WorkspaceSnapshot{}, screener)
	if err != nil {
		t.Fatalf("first Flush failed: %v", err)
	}
	if res1.Written != 2 || res1.Deleted != 0 || res1.Unchanged != 0 || res1.SkippedBinary != 2 || res1.SkippedSymlinks != 1 {
		t.Fatalf("unexpected first FlushResult: %+v", res1)
	}
	if len(screened) != 2 || fake.docCount() != 2 {
		t.Fatalf("screened=%v docCount=%d", screened, fake.docCount())
	}

	// Verify Firestore document fields including expireAt = fixedNow + 1440h.
	docName := fmt.Sprintf("projects/demo-proj/databases/(default)/documents/workspaces/%s/files/%s", sessID, fileDocID("notes/todo.md"))
	fake.mu.Lock()
	doc, ok := fake.docs[docName]
	fake.mu.Unlock()
	if !ok {
		t.Fatalf("expected document %s in fake Firestore", docName)
	}
	wantExpire := fixedNow.Add(1440 * time.Hour).Format(time.RFC3339Nano)
	if got := doc.Fields["expireAt"].TimestampValue; got == nil || *got != wantExpire {
		t.Fatalf("expireAt = %v, want %q", got, wantExpire)
	}
	if got := doc.Fields["sizeBytes"].IntegerValue; got == nil || *got != "2" {
		t.Fatalf("sizeBytes = %v, want \"2\"", got)
	}

	// Second Flush with ZERO changes must make ZERO Firestore requests and zero screener calls.
	fake.resetRequests()
	screened = nil
	resNoop, err := store.Flush(ctx, sessID, owner, ws, res1.Snapshot, screener)
	if err != nil {
		t.Fatalf("noop Flush failed: %v", err)
	}
	if resNoop.Written != 0 || resNoop.Deleted != 0 || resNoop.Unchanged != 2 {
		t.Fatalf("unexpected noop FlushResult: %+v", resNoop)
	}
	if len(fake.recordedRequests()) != 0 || len(screened) != 0 {
		t.Fatalf("expected zero HTTP/screener calls on unchanged flush, got reqs=%v screened=%v", fake.recordedRequests(), screened)
	}

	// Third Flush: modify notes/todo.md, delete keep.txt, create new.txt.
	mustWriteFile(t, filepath.Join(ws, "notes/todo.md"), []byte("v2"))
	mustWriteFile(t, filepath.Join(ws, "new.txt"), []byte("fresh"))
	if err := os.Remove(filepath.Join(ws, "keep.txt")); err != nil {
		t.Fatalf("remove keep.txt: %v", err)
	}
	fake.resetRequests()
	screened = nil
	res3, err := store.Flush(ctx, sessID, owner, ws, resNoop.Snapshot, screener)
	if err != nil {
		t.Fatalf("third Flush failed: %v", err)
	}
	if res3.Written != 2 || res3.Deleted != 1 || res3.Unchanged != 0 {
		t.Fatalf("unexpected third FlushResult: %+v", res3)
	}
	if len(screened) != 2 || fake.docCount() != 2 {
		t.Fatalf("screened=%v docCount=%d", screened, fake.docCount())
	}

	// Hydrate into a brand-new directory simulates Cloud Run restart / replica hop.
	freshWS := t.TempDir()
	hydratedSnap, err := store.Hydrate(ctx, sessID, owner, freshWS)
	if err != nil {
		t.Fatalf("Hydrate after flush: %v", err)
	}
	if len(hydratedSnap.Files) != 2 {
		t.Fatalf("hydrated files = %+v", hydratedSnap.Files)
	}
	gotTodo, err := os.ReadFile(filepath.Join(freshWS, "notes/todo.md"))
	if err != nil || string(gotTodo) != "v2" {
		t.Fatalf("hydrated notes/todo.md = (%q, %v), want v2", string(gotTodo), err)
	}
	if _, err := os.Stat(filepath.Join(freshWS, "keep.txt")); !os.IsNotExist(err) {
		t.Fatalf("deleted keep.txt should not be hydrated, stat err = %v", err)
	}

	// Cross-tenant Delete must fail closed and preserve all documents.
	if err := store.Delete(ctx, sessID, "accounts.google.com:mallory"); !errors.Is(err, ErrWorkspaceTenantMismatch) {
		t.Fatalf("cross-tenant Delete err = %v, want ErrWorkspaceTenantMismatch", err)
	}
	if fake.docCount() != 2 {
		t.Fatalf("cross-tenant Delete modified docs: count=%d", fake.docCount())
	}

	// Owner Delete cleans up all documents.
	if err := store.Delete(ctx, sessID, owner); err != nil {
		t.Fatalf("Delete failed: %v", err)
	}
	if fake.docCount() != 0 {
		t.Fatalf("expected 0 docs after Delete, got %d", fake.docCount())
	}
}

func TestFirestoreWorkspaceStoreFlushGuardrailsAndCaps(t *testing.T) {
	ctx := context.Background()
	sessID := "sess_caps_001"
	owner := "accounts.google.com:alice"

	t.Run("screening block fails closed without writing any file", func(t *testing.T) {
		fake := newFakeFirestoreServer(t, 10)
		store := mustNewFirestoreStore(t, FirestoreStoreConfig{
			ProjectID: "demo-proj", BaseURL: fake.server.URL + "/v1", Tokens: gcpauth.StaticTokenProvider("test-token"),
		})
		ws := t.TempDir()
		mustWriteFile(t, filepath.Join(ws, "a_clean.txt"), []byte("safe text"))
		mustWriteFile(t, filepath.Join(ws, "b_secret.txt"), []byte("HARNESS-SECRET-12345678"))

		screener := ContentScreenerFunc(func(_ context.Context, relPath, content string) error {
			if strings.Contains(content, "HARNESS-SECRET") {
				return fmt.Errorf("blocked %s: %w", relPath, ErrWorkspaceContentBlocked)
			}
			return nil
		})
		_, err := store.Flush(ctx, sessID, owner, ws, WorkspaceSnapshot{}, screener)
		if !errors.Is(err, ErrWorkspaceContentBlocked) {
			t.Fatalf("Flush err = %v, want ErrWorkspaceContentBlocked", err)
		}
		if fake.docCount() != 0 || len(fake.recordedRequests()) != 0 {
			t.Fatalf("expected zero Firestore writes on screening block, docs=%d reqs=%v", fake.docCount(), fake.recordedRequests())
		}
	})

	t.Run("oversized text file skipped without aborting flush", func(t *testing.T) {
		fake := newFakeFirestoreServer(t, 10)
		store := mustNewFirestoreStore(t, FirestoreStoreConfig{
			ProjectID: "demo-proj", BaseURL: fake.server.URL + "/v1", MaxFileBytes: 16, MaxFiles: 10, Tokens: gcpauth.StaticTokenProvider("test-token"),
		})
		ws := t.TempDir()
		mustWriteFile(t, filepath.Join(ws, "too_big.txt"), []byte(strings.Repeat("a", 17)))
		mustWriteFile(t, filepath.Join(ws, "small.txt"), []byte("ok"))
		res, err := store.Flush(ctx, sessID, owner, ws, WorkspaceSnapshot{}, nil)
		if err != nil {
			t.Fatalf("Flush err = %v, want oversized file skipped", err)
		}
		if res.SkippedOversized != 1 || res.Written != 1 {
			t.Fatalf("FlushResult = %+v, want SkippedOversized=1 Written=1", res)
		}
		if fake.docCount() != 1 {
			t.Fatalf("expected 1 persisted doc (small.txt), got %d", fake.docCount())
		}
	})

	t.Run("per-session file count cap violation", func(t *testing.T) {
		fake := newFakeFirestoreServer(t, 10)
		store := mustNewFirestoreStore(t, FirestoreStoreConfig{
			ProjectID: "demo-proj", BaseURL: fake.server.URL + "/v1", MaxFileBytes: 1024, MaxFiles: 2, Tokens: gcpauth.StaticTokenProvider("test-token"),
		})
		ws := t.TempDir()
		mustWriteFile(t, filepath.Join(ws, "f1.txt"), []byte("1"))
		mustWriteFile(t, filepath.Join(ws, "f2.txt"), []byte("2"))
		mustWriteFile(t, filepath.Join(ws, "f3.txt"), []byte("3"))
		if _, err := store.Flush(ctx, sessID, owner, ws, WorkspaceSnapshot{}, nil); !errors.Is(err, ErrWorkspaceFileCountExceeded) {
			t.Fatalf("Flush err = %v, want ErrWorkspaceFileCountExceeded", err)
		}
		if fake.docCount() != 0 {
			t.Fatalf("expected 0 writes on count cap violation, got %d", fake.docCount())
		}
	})

	t.Run("cross-tenant flush rejected on baseline and remote docs", func(t *testing.T) {
		fake := newFakeFirestoreServer(t, 10)
		store := mustNewFirestoreStore(t, FirestoreStoreConfig{
			ProjectID: "demo-proj", BaseURL: fake.server.URL + "/v1", Tokens: gcpauth.StaticTokenProvider("test-token"),
		})
		ws := t.TempDir()
		mustWriteFile(t, filepath.Join(ws, "a.txt"), []byte("hi"))

		// Baseline owner mismatch rejected before any HTTP call.
		_, err := store.Flush(ctx, sessID, "bob", ws, WorkspaceSnapshot{OwnerSubject: owner, Hydrated: true}, nil)
		if !errors.Is(err, ErrWorkspaceTenantMismatch) {
			t.Fatalf("baseline mismatch err = %v, want ErrWorkspaceTenantMismatch", err)
		}
		if len(fake.recordedRequests()) != 0 {
			t.Fatalf("expected 0 HTTP requests on baseline mismatch, got %v", fake.recordedRequests())
		}

		// Remote document owner mismatch rejected before any commit.
		fake.seedDoc("demo-proj", "(default)", "workspaces", sessID, fileDocID("existing.txt"), "existing.txt", owner, "secret", "")
		_, err = store.Flush(ctx, sessID, "bob", ws, WorkspaceSnapshot{}, nil)
		if !errors.Is(err, ErrWorkspaceTenantMismatch) {
			t.Fatalf("remote mismatch err = %v, want ErrWorkspaceTenantMismatch", err)
		}
		if fake.docCount() != 1 {
			t.Fatalf("expected remote doc unchanged, count=%d", fake.docCount())
		}
	})

	t.Run("ttl zero omits expireAt field", func(t *testing.T) {
		fake := newFakeFirestoreServer(t, 10)
		store := mustNewFirestoreStore(t, FirestoreStoreConfig{
			ProjectID: "demo-proj", BaseURL: fake.server.URL + "/v1", TTL: 0, Tokens: gcpauth.StaticTokenProvider("test-token"),
		})
		ws := t.TempDir()
		mustWriteFile(t, filepath.Join(ws, "no_ttl.txt"), []byte("persist forever"))
		if _, err := store.Flush(ctx, sessID, owner, ws, WorkspaceSnapshot{}, nil); err != nil {
			t.Fatalf("Flush failed: %v", err)
		}
		docName := fmt.Sprintf("projects/demo-proj/databases/(default)/documents/workspaces/%s/files/%s", sessID, fileDocID("no_ttl.txt"))
		fake.mu.Lock()
		doc := fake.docs[docName]
		fake.mu.Unlock()
		if _, hasExpire := doc.Fields["expireAt"]; hasExpire {
			t.Fatalf("expected expireAt omitted when TTL=0, got %+v", doc.Fields["expireAt"])
		}
	})

	t.Run("upstream HTTP error propagates cleanly", func(t *testing.T) {
		fake := newFakeFirestoreServer(t, 10)
		fake.failNext = http.StatusServiceUnavailable
		store := mustNewFirestoreStore(t, FirestoreStoreConfig{
			ProjectID: "demo-proj", BaseURL: fake.server.URL + "/v1", Tokens: gcpauth.StaticTokenProvider("test-token"),
		})
		if _, err := store.Hydrate(ctx, sessID, owner, t.TempDir()); err == nil || !strings.Contains(err.Error(), "HTTP 503") {
			t.Fatalf("err = %v, want HTTP 503", err)
		}
	})
}

func TestFirestoreWorkspaceStoreBatchingHydrateFileAndCleanLeftover(t *testing.T) {
	ctx := context.Background()
	fake := newFakeFirestoreServer(t, 100)
	store := mustNewFirestoreStore(t, FirestoreStoreConfig{
		ProjectID: "demo-proj",
		BaseURL:   fake.server.URL + "/v1",
		Tokens:    gcpauth.StaticTokenProvider("test-token"),
	})
	sessID := "sess_batch_001"
	owner := "accounts.google.com:alice"
	ws := t.TempDir()
	for i := range 5 {
		mustWriteFile(t, filepath.Join(ws, fmt.Sprintf("file_%d.txt", i)), []byte(fmt.Sprintf("content-%d", i)))
	}

	fake.resetRequests()
	res, err := store.Flush(ctx, sessID, owner, ws, WorkspaceSnapshot{}, nil)
	if err != nil {
		t.Fatalf("Flush() error = %v", err)
	}
	if res.Written != 5 {
		t.Fatalf("Written = %d, want 5", res.Written)
	}
	// Flush must use 1 beginTransaction + 1 owner list GET + 1 documents:commit POST (not 5 PATCH RPCs).
	reqs := fake.recordedRequests()
	if len(reqs) != 3 || !strings.HasSuffix(reqs[0], "/documents:beginTransaction") || !strings.HasPrefix(reqs[1], "GET ") || !strings.HasSuffix(reqs[2], "/documents:commit") {
		t.Fatalf("expected [POST beginTransaction, GET list, POST documents:commit], got %v", reqs)
	}

	// Hydrate onto the same workspace must skip rewriting files with matching SHA-256.
	targetPath := filepath.Join(ws, "file_0.txt")
	past := time.Now().Add(-2 * time.Hour).Truncate(time.Second)
	if err := os.Chtimes(targetPath, past, past); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Hydrate(ctx, sessID, owner, ws); err != nil {
		t.Fatalf("Hydrate() error = %v", err)
	}
	info, err := os.Stat(targetPath)
	if err != nil {
		t.Fatal(err)
	}
	if !info.ModTime().Equal(past) {
		t.Fatalf("expected Hydrate to skip rewrite for identical SHA-256; mtime=%v want=%v", info.ModTime(), past)
	}

	// HydrateFile fetches a single doc directly without listing the collection.
	coldWS := t.TempDir()
	fake.resetRequests()
	found, err := store.HydrateFile(ctx, sessID, owner, coldWS, "file_2.txt")
	if err != nil || !found {
		t.Fatalf("HydrateFile = (%v, %v), want (true, nil)", found, err)
	}
	reqs = fake.recordedRequests()
	if len(reqs) != 1 || !strings.HasSuffix(reqs[0], "/files/"+fileDocID("file_2.txt")) {
		t.Fatalf("expected single doc GET, got %v", reqs)
	}
	gotData, err := os.ReadFile(filepath.Join(coldWS, "file_2.txt"))
	if err != nil || string(gotData) != "content-2" {
		t.Fatalf("HydrateFile content = (%q, %v), want content-2", string(gotData), err)
	}

	// Missing doc returns (false, nil).
	found, err = store.HydrateFile(ctx, sessID, owner, coldWS, "nope.txt")
	if err != nil || found {
		t.Fatalf("HydrateFile(missing) = (%v, %v), want (false, nil)", found, err)
	}

	// Cross-tenant HydrateFile fails closed.
	if _, err := store.HydrateFile(ctx, sessID, "bob", coldWS, "file_2.txt"); !errors.Is(err, ErrWorkspaceTenantMismatch) {
		t.Fatalf("cross-tenant HydrateFile err = %v, want ErrWorkspaceTenantMismatch", err)
	}

	// CleanLeftover rejects cross-tenant non-empty owner, cleans same owner and empty owner.
	if err := store.CleanLeftover(ctx, sessID, "bob"); !errors.Is(err, ErrWorkspaceTenantMismatch) {
		t.Fatalf("CleanLeftover(other owner) err = %v, want ErrWorkspaceTenantMismatch", err)
	}
	if err := store.CleanLeftover(ctx, sessID, ""); !errors.Is(err, ErrWorkspaceTenantMismatch) {
		t.Fatalf("CleanLeftover(unauth against auth doc) err = %v, want ErrWorkspaceTenantMismatch", err)
	}
	fake.resetRequests()
	if err := store.CleanLeftover(ctx, sessID, owner); err != nil {
		t.Fatalf("CleanLeftover(same owner) err = %v", err)
	}
	if fake.docCount() != 0 {
		t.Fatalf("expected 0 docs after CleanLeftover, got %d", fake.docCount())
	}
	// CleanLeftover also uses 1 GET + 1 commit.
	reqs = fake.recordedRequests()
	if len(reqs) != 2 || !strings.HasSuffix(reqs[1], "/documents:commit") {
		t.Fatalf("expected batched commit on CleanLeftover, got %v", reqs)
	}

	// Unauthenticated leftover doc (ownerSubject == "") can be cleaned by both unauth and auth callers.
	fake.seedDoc("demo-proj", "(default)", "workspaces", sessID, fileDocID("anon.txt"), "anon.txt", "", "anon", "")
	if err := store.CleanLeftover(ctx, sessID, owner); err != nil {
		t.Fatalf("CleanLeftover(auth over anon leftover) err = %v", err)
	}
	if fake.docCount() != 0 {
		t.Fatalf("expected anon leftover deleted, got %d", fake.docCount())
	}

	// Document missing ownerSubject field entirely must fail closed even for unauthenticated caller.
	missingOwnerName := fmt.Sprintf("projects/demo-proj/databases/(default)/documents/workspaces/%s/files/%s", sessID, fileDocID("spoof.txt"))
	relPath := "spoof.txt"
	content := "spoof"
	fake.mu.Lock()
	fake.docs[missingOwnerName] = fsDocument{
		Name: missingOwnerName,
		Fields: map[string]fsValue{
			"path":    {StringValue: &relPath},
			"content": {StringValue: &content},
		},
	}
	fake.mu.Unlock()
	if _, err := store.Hydrate(ctx, sessID, "", t.TempDir()); !errors.Is(err, ErrWorkspaceTenantMismatch) {
		t.Fatalf("Hydrate(missing ownerSubject) err = %v, want ErrWorkspaceTenantMismatch", err)
	}
	if err := store.CleanLeftover(ctx, sessID, ""); !errors.Is(err, ErrWorkspaceTenantMismatch) {
		t.Fatalf("CleanLeftover(missing ownerSubject) err = %v, want ErrWorkspaceTenantMismatch", err)
	}
}

func TestFirestoreExpireAtDeleteFirstAndErrorTruncation(t *testing.T) {
	ctx := context.Background()
	fixedNow := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	past := fixedNow.Add(-time.Minute).Format(time.RFC3339Nano)
	future := fixedNow.Add(time.Hour).Format(time.RFC3339Nano)
	badTS := "not-a-timestamp"
	const (
		sessID = "sess-expire-01"
		owner  = "alice"
	)

	fake := newFakeFirestoreServer(t, 10)
	expDoc := fake.seedDoc("p", "(default)", "workspaces", sessID, fileDocID("expired.txt"), "expired.txt", owner, "old", "")
	fake.setDocExpireAt(expDoc, past)
	liveDoc := fake.seedDoc("p", "(default)", "workspaces", sessID, fileDocID("live.txt"), "live.txt", owner, "new", "")
	fake.setDocExpireAt(liveDoc, future)
	oneDoc := fake.seedDoc("p", "(default)", "workspaces", sessID, fileDocID("one.txt"), "one.txt", owner, "data", "")
	fake.setDocExpireAt(oneDoc, past)

	store := mustNewFirestoreStore(t, FirestoreStoreConfig{
		ProjectID:  "p",
		BaseURL:    fake.server.URL + "/v1",
		HTTPClient: fake.server.Client(),
		Tokens:     gcpauth.StaticTokenProvider("test-token"),
		Now:        func() time.Time { return fixedNow },
	})

	ws := t.TempDir()
	snap, err := store.Hydrate(ctx, sessID, owner, ws)
	if err != nil {
		t.Fatalf("Hydrate failed: %v", err)
	}
	if _, hasExp := snap.Files["expired.txt"]; hasExp {
		t.Fatal("expired document must be skipped in Hydrate")
	}
	if _, hasLive := snap.Files["live.txt"]; !hasLive {
		t.Fatal("live document must be hydrated")
	}

	ok, err := store.HydrateFile(ctx, sessID, owner, ws, "one.txt")
	if err != nil || ok {
		t.Fatalf("HydrateFile expired = (%v, %v), want (false, nil)", ok, err)
	}

	fake.setDocExpireAt(expDoc, badTS)
	if _, err := store.Hydrate(ctx, sessID, owner, ws); err == nil {
		t.Fatal("expected error for malformed expireAt in Hydrate")
	}
	fake.setDocExpireAt(expDoc, past)

	fake.setDocExpireAt(oneDoc, badTS)
	if _, err := store.HydrateFile(ctx, sessID, owner, ws, "one.txt"); err == nil {
		t.Fatal("expected error for malformed expireAt in HydrateFile")
	}
	fake.setDocExpireAt(oneDoc, past)

	// Flush orders deletes before updates.
	mustWriteFile(t, filepath.Join(ws, "added.txt"), []byte("hi"))
	if err := os.Remove(filepath.Join(ws, "live.txt")); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Flush(ctx, sessID, owner, ws, snap, nil); err != nil {
		t.Fatalf("Flush failed: %v", err)
	}
	commitWrites := fake.recordedCommitWrites()
	if len(commitWrites) != 2 || commitWrites[0].Delete == "" || commitWrites[1].Update == nil {
		t.Fatalf("expected delete before update in Flush commit, got %+v", commitWrites)
	}

	// Error body truncation.
	fake.mu.Lock()
	fake.failNext = http.StatusInternalServerError
	fake.failBody = strings.Repeat("E", 4096)
	fake.mu.Unlock()
	_, err = store.HydrateFile(ctx, sessID, owner, ws, "one.txt")
	var apiErr *firestoreAPIError
	if !errors.As(err, &apiErr) || len(apiErr.body) != maxFirestoreAPIErrorBodyBytes {
		t.Fatalf("expected truncated firestoreAPIError body len %d, got err=%v", maxFirestoreAPIErrorBodyBytes, err)
	}
}
