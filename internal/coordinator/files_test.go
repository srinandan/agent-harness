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

package coordinator

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/srinandan/agent-harness/internal/auth"
	"github.com/srinandan/agent-harness/internal/hands"
)

type failPrepareHands struct {
	hands.Executor
	err error
}

func (f failPrepareHands) PrepareWorkspace(context.Context, string) (string, error) {
	return "", f.err
}

func TestSessionFileReadWriteAndErrorMapping(t *testing.T) {
	ctx := context.Background()
	alice := auth.CallerIdentity{Subject: "sub-alice"}
	bob := auth.CallerIdentity{Subject: "sub-bob"}

	coord, _, _ := newTestCoordinator(t, nil)
	sess, err := coord.CreateSession(ctx, CreateSessionRequest{OwnerSubject: alice.Subject})
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}

	rel, err := coord.WriteSessionFile(ctx, sess.SessionID, "inputs/data.csv", []byte("a,b\n1,2\n"), alice)
	if err != nil || rel != "inputs/data.csv" {
		t.Fatalf("WriteSessionFile = (%q, %v)", rel, err)
	}
	gotData, gotRel, err := coord.ReadSessionFile(ctx, sess.SessionID, "inputs/data.csv", alice)
	if err != nil || gotRel != "inputs/data.csv" || string(gotData) != "a,b\n1,2\n" {
		t.Fatalf("ReadSessionFile = (%q, %q, %v)", string(gotData), gotRel, err)
	}

	fileErrCases := []struct {
		name     string
		call     func() error
		wantKind ErrorKind
	}{
		{
			name: "bob cross-owner write forbidden",
			call: func() error {
				_, e := coord.WriteSessionFile(ctx, sess.SessionID, "inputs/x.txt", []byte("no"), bob)
				return e
			},
			wantKind: KindForbidden,
		},
		{
			name: "bob cross-owner read forbidden",
			call: func() error {
				_, _, e := coord.ReadSessionFile(ctx, sess.SessionID, "inputs/data.csv", bob)
				return e
			},
			wantKind: KindForbidden,
		},
		{
			name: "traversal path rejected",
			call: func() error {
				_, e := coord.WriteSessionFile(ctx, sess.SessionID, "../escape.txt", []byte("no"), alice)
				return e
			},
			wantKind: KindInvalidRequest,
		},
		{
			name: "reserved .agents path rejected",
			call: func() error {
				_, e := coord.WriteSessionFile(ctx, sess.SessionID, ".agents/skills/evil/SKILL.md", []byte("no"), alice)
				return e
			},
			wantKind: KindInvalidRequest,
		},
		{
			name: "oversize file rejected",
			call: func() error {
				_, e := coord.WriteSessionFile(ctx, sess.SessionID, "big.bin", make([]byte, MaxWorkspaceFileBytes+1), alice)
				return e
			},
			wantKind: KindTooLarge,
		},
		{
			name: "missing file returns not found",
			call: func() error {
				_, _, e := coord.ReadSessionFile(ctx, sess.SessionID, "missing.txt", alice)
				return e
			},
			wantKind: KindNotFound,
		},
	}
	for _, tc := range fileErrCases {
		t.Run(tc.name, func(t *testing.T) {
			var ce *Error
			err := tc.call()
			if !errors.As(err, &ce) || ce.Kind != tc.wantKind {
				t.Fatalf("err = %v, want coordinator.Error with Kind=%v", err, tc.wantKind)
			}
			if ce.Error() == "" {
				t.Fatal("Error() must return non-empty message")
			}
		})
	}
}

func TestReadSessionFileMapsOversizeAndNonRegularErrors(t *testing.T) {
	coord, _, exec := newTestCoordinator(t, nil)
	sess, err := coord.CreateSession(context.Background(), CreateSessionRequest{Scope: "file-errors"})
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	dir, err := exec.PrepareWorkspace(context.Background(), sess.SessionID)
	if err != nil {
		t.Fatalf("PrepareWorkspace: %v", err)
	}

	if err := os.MkdirAll(filepath.Join(dir, "subdir"), 0o755); err != nil {
		t.Fatal(err)
	}
	_, _, err = coord.ReadSessionFile(context.Background(), sess.SessionID, "subdir", auth.CallerIdentity{})
	var ce *Error
	if !errors.As(err, &ce) || ce.Kind != KindInvalidRequest || ce.Code != "invalid_path" {
		t.Fatalf("directory ReadSessionFile err = %v, want invalid_request invalid_path", err)
	}

	sparsePath := filepath.Join(dir, "sparse.bin")
	f, err := os.Create(sparsePath)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(256 << 20); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	_ = f.Close()

	_, _, err = coord.ReadSessionFile(context.Background(), sess.SessionID, "sparse.bin", auth.CallerIdentity{})
	if !errors.As(err, &ce) || ce.Kind != KindTooLarge || ce.Code != "file_too_large" {
		t.Fatalf("sparse file ReadSessionFile err = %v, want too_large file_too_large", err)
	}
}

func TestWriteSessionFileAndDeleteSessionSerializeWithoutOrphanDir(t *testing.T) {
	rootDir := t.TempDir()
	coord, _, _ := newTestCoordinator(t, func(d *Dependencies) {
		d.Hands = hands.NewLocalExecutor(rootDir)
		d.HandsMCP = startTestHandsMCP(t, d.Hands)
	})
	caller := auth.CallerIdentity{Subject: "sub-a"}
	sess, err := coord.CreateSession(context.Background(), CreateSessionRequest{OwnerSubject: caller.Subject})
	if err != nil {
		t.Fatal(err)
	}

	writeErrCh := make(chan error, 1)
	delErrCh := make(chan error, 1)
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, wErr := coord.WriteSessionFile(context.Background(), sess.SessionID, "a.txt", []byte("data"), caller)
		writeErrCh <- wErr
	}()
	go func() {
		defer wg.Done()
		delErrCh <- coord.DeleteSession(context.Background(), sess.SessionID, caller)
	}()
	wg.Wait()

	if dErr := <-delErrCh; dErr != nil {
		t.Fatalf("DeleteSession failed: %v", dErr)
	}
	if wErr := <-writeErrCh; wErr != nil {
		var ce *Error
		if !errors.As(wErr, &ce) || ce.Kind != KindNotFound {
			t.Fatalf("concurrent WriteSessionFile failed with unexpected error: %v", wErr)
		}
	}
	if _, statErr := os.Stat(filepath.Join(rootDir, sess.SessionID)); !os.IsNotExist(statErr) {
		t.Fatalf("orphan workspace directory remained after DeleteSession + concurrent WriteSessionFile: %v", statErr)
	}
}

func TestWriteSessionFileBlocksWhileTurnLockHeld(t *testing.T) {
	coord, _, _ := newTestCoordinator(t, func(d *Dependencies) {
		d.HandsMCP = &fakeHandsBridge{}
		d.Harness = &funcHarness{}
	})
	caller := auth.CallerIdentity{Subject: "accounts.google.com:alice"}
	sess, err := coord.CreateSession(context.Background(), CreateSessionRequest{OwnerSubject: caller.Subject})
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}

	release, err := coord.AcquireSessionTurn(context.Background(), sess.SessionID)
	if err != nil {
		t.Fatalf("AcquireSessionTurn: %v", err)
	}
	writeDone := make(chan error, 1)
	go func() {
		_, wErr := coord.WriteSessionFile(context.Background(), sess.SessionID, "note.txt", []byte("hi"), caller)
		writeDone <- wErr
	}()
	select {
	case err := <-writeDone:
		t.Fatalf("WriteSessionFile completed while turn lock was held: err=%v", err)
	case <-time.After(60 * time.Millisecond):
	}
	release()
	if err := <-writeDone; err != nil {
		t.Fatalf("WriteSessionFile after release: %v", err)
	}
}

func TestWorkspaceQuotaFailsClosedAndIgnoresSymlinkTargetSize(t *testing.T) {
	ctx := context.Background()
	alice := auth.CallerIdentity{Subject: "alice"}

	coordFail, _, baseExec := newTestCoordinator(t, func(d *Dependencies) {
		d.MaxWorkspaceBytesPerSession = 100
	})
	sess, err := coordFail.CreateSession(ctx, CreateSessionRequest{OwnerSubject: "alice"})
	if err != nil {
		t.Fatal(err)
	}
	coordFail.deps.Hands = failPrepareHands{Executor: baseExec, err: errors.New("disk offline")}
	if _, err := coordFail.WriteSessionFile(ctx, sess.SessionID, "a.txt", []byte("hi"), alice); err == nil {
		t.Fatal("expected quota check to fail closed when PrepareWorkspace fails")
	}

	wsRoot := t.TempDir()
	coord, _, _ := newTestCoordinator(t, func(d *Dependencies) {
		d.Hands = hands.NewLocalExecutor(wsRoot)
		d.MaxWorkspaceBytesPerSession = 100
	})
	sess2, err := coord.CreateSession(ctx, CreateSessionRequest{OwnerSubject: "alice"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := coord.WriteSessionFile(ctx, sess2.SessionID, "real.txt", bytes.Repeat([]byte("a"), 80), alice); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(wsRoot, sess2.SessionID)
	if err := os.Symlink(filepath.Join(dir, "real.txt"), filepath.Join(dir, "link.txt")); err != nil {
		t.Fatal(err)
	}
	_, err = coord.WriteSessionFile(ctx, sess2.SessionID, "link.txt", bytes.Repeat([]byte("b"), 60), alice)
	var ce *Error
	if !errors.As(err, &ce) || ce.Code != "workspace_quota_exceeded" {
		t.Fatalf("expected workspace_quota_exceeded when overwriting symlink, got %v", err)
	}
}

func TestLockedUploadScreeningAndAgentsReadDenied(t *testing.T) {
	ctx := context.Background()
	alice := auth.CallerIdentity{Subject: "alice"}
	wsRoot := t.TempDir()
	exec := hands.NewLocalExecutor(wsRoot)

	coord, _, _ := newTestCoordinator(t, func(d *Dependencies) {
		d.Hands = exec
		d.Guardrail = blockToolOutputGuardrail("BLOCKED-UPLOAD", nil)
	})
	sess, err := coord.CreateSession(ctx, CreateSessionRequest{OwnerSubject: "alice"})
	if err != nil {
		t.Fatal(err)
	}
	_, err = coord.WriteSessionFileLocked(ctx, sess.SessionID, "uploads/evil.txt", []byte("contains BLOCKED-UPLOAD"), alice)
	var ce *Error
	if !errors.As(err, &ce) || ce.Kind != KindForbidden || ce.Code != "guardrail_blocked" {
		t.Fatalf("WriteSessionFileLocked = %v, want KindForbidden guardrail_blocked", err)
	}
	if _, statErr := os.Stat(filepath.Join(wsRoot, sess.SessionID, "uploads", "evil.txt")); !os.IsNotExist(statErr) {
		t.Fatalf("blocked locked upload must not be written to disk: %v", statErr)
	}

	if err := exec.WriteFile(ctx, sess.SessionID, ".agents/skills/demo/SKILL.md", []byte("# Demo")); err != nil {
		t.Fatal(err)
	}
	_, _, err = coord.ReadSessionFile(ctx, sess.SessionID, ".agents/skills/demo/SKILL.md", alice)
	if !errors.As(err, &ce) || ce.Kind != KindInvalidRequest {
		t.Fatalf("ReadSessionFile(.agents/...) = %v, want KindInvalidRequest", err)
	}
}
