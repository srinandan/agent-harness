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
	"testing"
	"time"

	"github.com/srinandan/agent-harness/internal/gcpauth"
)

func TestFirestoreFlushTransactionalPreconditionsAndConflicts(t *testing.T) {
	ctx := context.Background()
	const (
		sessID = "sess_tx_01"
		owner  = "accounts.google.com:alice"
	)

	newStore := func(fake *fakeFirestoreServer, maxFiles int) *FirestoreWorkspaceStore {
		t.Helper()
		return mustNewFirestoreStore(t, FirestoreStoreConfig{
			ProjectID: "demo-proj",
			BaseURL:   fake.server.URL + "/v1",
			MaxFiles:  maxFiles,
			Tokens:    gcpauth.StaticTokenProvider("test-token"),
			Now:       func() time.Time { return time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC) },
		})
	}

	t.Run("concurrent modification fails with ErrWorkspaceConflict", func(t *testing.T) {
		fake := newFakeFirestoreServer(t, 10)
		store := newStore(fake, 10)
		fake.seedDoc("demo-proj", "(default)", "workspaces", sessID, fileDocID("note.txt"), "note.txt", owner, "v1", sha256Hex([]byte("v1")))

		wsA := t.TempDir()
		wsB := t.TempDir()
		snapA, err := store.Hydrate(ctx, sessID, owner, wsA)
		if err != nil {
			t.Fatal(err)
		}
		snapB, err := store.Hydrate(ctx, sessID, owner, wsB)
		if err != nil {
			t.Fatal(err)
		}

		mustWriteFile(t, filepath.Join(wsA, "note.txt"), []byte("v2-from-A"))
		mustWriteFile(t, filepath.Join(wsB, "note.txt"), []byte("v2-from-B"))

		if _, err := store.Flush(ctx, sessID, owner, wsA, snapA, nil); err != nil {
			t.Fatalf("replica A flush failed: %v", err)
		}
		if _, err := store.Flush(ctx, sessID, owner, wsB, snapB, nil); !errors.Is(err, ErrWorkspaceConflict) {
			t.Fatalf("replica B flush err = %v, want ErrWorkspaceConflict", err)
		}

		// Verify replica A's content was preserved.
		checkWS := t.TempDir()
		if _, err := store.Hydrate(ctx, sessID, owner, checkWS); err != nil {
			t.Fatal(err)
		}
		got, err := os.ReadFile(filepath.Join(checkWS, "note.txt"))
		if err != nil || string(got) != "v2-from-A" {
			t.Fatalf("persisted note.txt = %q (%v), want v2-from-A", got, err)
		}
	})

	t.Run("concurrent creation of same file fails with ErrWorkspaceConflict", func(t *testing.T) {
		fake := newFakeFirestoreServer(t, 10)
		store := newStore(fake, 10)
		wsA := t.TempDir()
		wsB := t.TempDir()
		snapA, err := store.Hydrate(ctx, sessID, owner, wsA)
		if err != nil {
			t.Fatalf("Hydrate A: %v", err)
		}
		snapB, err := store.Hydrate(ctx, sessID, owner, wsB)
		if err != nil {
			t.Fatalf("Hydrate B: %v", err)
		}

		mustWriteFile(t, filepath.Join(wsA, "new.txt"), []byte("from-A"))
		mustWriteFile(t, filepath.Join(wsB, "new.txt"), []byte("from-B"))

		if _, err := store.Flush(ctx, sessID, owner, wsA, snapA, nil); err != nil {
			t.Fatalf("replica A flush failed: %v", err)
		}
		if _, err := store.Flush(ctx, sessID, owner, wsB, snapB, nil); !errors.Is(err, ErrWorkspaceConflict) {
			t.Fatalf("replica B create err = %v, want ErrWorkspaceConflict", err)
		}
	})

	t.Run("concurrent delete fails update and rollback occurs on tenant mismatch or maxFiles", func(t *testing.T) {
		fake := newFakeFirestoreServer(t, 10)
		store := newStore(fake, 2)
		fake.seedDoc("demo-proj", "(default)", "workspaces", sessID, fileDocID("a.txt"), "a.txt", owner, "v1", sha256Hex([]byte("v1")))

		wsA := t.TempDir()
		wsB := t.TempDir()
		snapA, err := store.Hydrate(ctx, sessID, owner, wsA)
		if err != nil {
			t.Fatalf("Hydrate A: %v", err)
		}
		snapB, err := store.Hydrate(ctx, sessID, owner, wsB)
		if err != nil {
			t.Fatalf("Hydrate B: %v", err)
		}

		_ = os.Remove(filepath.Join(wsA, "a.txt"))
		mustWriteFile(t, filepath.Join(wsB, "a.txt"), []byte("edited"))
		if _, err := store.Flush(ctx, sessID, owner, wsA, snapA, nil); err != nil {
			t.Fatalf("replica A delete failed: %v", err)
		}
		if _, err := store.Flush(ctx, sessID, owner, wsB, snapB, nil); !errors.Is(err, ErrWorkspaceConflict) {
			t.Fatalf("replica B edit-after-delete err = %v, want ErrWorkspaceConflict", err)
		}

		// Projected maxFiles overflow (remote already has 2, local adds a 3rd) rolls back.
		fake.seedDoc("demo-proj", "(default)", "workspaces", sessID, fileDocID("r1.txt"), "r1.txt", owner, "1", sha256Hex([]byte("1")))
		fake.seedDoc("demo-proj", "(default)", "workspaces", sessID, fileDocID("r2.txt"), "r2.txt", owner, "2", sha256Hex([]byte("2")))
		wsC := t.TempDir()
		mustWriteFile(t, filepath.Join(wsC, "r3.txt"), []byte("3"))
		_, err = store.Flush(ctx, sessID, owner, wsC, WorkspaceSnapshot{OwnerSubject: owner, Hydrated: true}, nil)
		if !errors.Is(err, ErrWorkspaceFileCountExceeded) {
			t.Fatalf("maxFiles overflow err = %v, want ErrWorkspaceFileCountExceeded", err)
		}

		// Tenant mismatch rolls back.
		_, err = store.Flush(ctx, sessID, "accounts.google.com:bob", wsC, WorkspaceSnapshot{}, nil)
		if !errors.Is(err, ErrWorkspaceTenantMismatch) {
			t.Fatalf("tenant mismatch err = %v, want ErrWorkspaceTenantMismatch", err)
		}

		fake.mu.Lock()
		active := len(fake.activeTxs)
		rolled := len(fake.rolledBack)
		listTxs := len(fake.listTxParams)
		fake.mu.Unlock()
		if active != 0 || rolled != 2 || listTxs == 0 {
			t.Fatalf("tx hygiene active=%d rolledBack=%d listTxParams=%d", active, rolled, listTxs)
		}
	})

	t.Run("overwriting an expired doc skipped during Hydrate succeeds with recorded updateTime", func(t *testing.T) {
		fake := newFakeFirestoreServer(t, 10)
		store := newStore(fake, 10)
		docName := fmt.Sprintf("projects/demo-proj/databases/(default)/documents/workspaces/%s/files/%s", sessID, fileDocID("stale.txt"))
		past := time.Date(2026, 12, 16, 11, 0, 0, 0, time.UTC).Format(time.RFC3339Nano)
		pathVal, ownerVal, contentVal := "stale.txt", owner, "old"
		fake.mu.Lock()
		fake.docs[docName] = fsDocument{
			Name:       docName,
			UpdateTime: fake.nextVersionLocked(),
			Fields: map[string]fsValue{
				"path":         {StringValue: &pathVal},
				"ownerSubject": {StringValue: &ownerVal},
				"content":      {StringValue: &contentVal},
				"expireAt":     {TimestampValue: &past},
			},
		}
		fake.mu.Unlock()

		ws := t.TempDir()
		snap, err := store.Hydrate(ctx, sessID, owner, ws)
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := snap.Files["stale.txt"]; ok {
			t.Fatal("expired doc must not be hydrated")
		}
		mustWriteFile(t, filepath.Join(ws, "stale.txt"), []byte("fresh"))
		if _, err := store.Flush(ctx, sessID, owner, ws, snap, nil); err != nil {
			t.Fatalf("re-creating expired file failed: %v", err)
		}
	})

	t.Run("isFirestoreConflict distinguishes FAILED_PRECONDITION from INVALID_ARGUMENT", func(t *testing.T) {
		cases := []struct {
			err  error
			want bool
		}{
			{&firestoreAPIError{status: http.StatusConflict, body: `{"error":{"status":"ABORTED"}}`}, true},
			{&firestoreAPIError{status: http.StatusConflict, body: `plain`}, true},
			{&firestoreAPIError{status: http.StatusBadRequest, body: `{"error":{"status":"FAILED_PRECONDITION"}}`}, true},
			{&firestoreAPIError{status: http.StatusNotFound, body: `{"error":{"status":"NOT_FOUND"}}`}, true},
			{&firestoreAPIError{status: http.StatusBadRequest, body: `{"error":{"status":"INVALID_ARGUMENT"}}`}, false},
			{&firestoreAPIError{status: http.StatusInternalServerError, body: `{"error":{"status":"INTERNAL"}}`}, false},
			{errors.New("other"), false},
		}
		for _, tc := range cases {
			if got := isFirestoreConflict(tc.err); got != tc.want {
				t.Errorf("isFirestoreConflict(%v) = %v, want %v", tc.err, got, tc.want)
			}
		}
	})
}
