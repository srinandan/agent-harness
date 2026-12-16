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
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

func TestLocalExecutorExecAndCredentialStripping(t *testing.T) {
	t.Setenv("GEMINI_API_KEY", "super-secret-key")
	t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", "/tmp/secret-sa.json")

	root := t.TempDir()
	exec := NewLocalExecutor(root)
	ctx := context.Background()
	sessionID := "sess_local_01"

	if err := exec.WriteFile(ctx, sessionID, "notes/hello.txt", []byte("hello sandbox")); err != nil {
		t.Fatalf("WriteFile failed: %v", err)
	}
	gotBytes, err := exec.ReadFile(ctx, sessionID, "notes/hello.txt")
	if err != nil || string(gotBytes) != "hello sandbox" {
		t.Fatalf("ReadFile = (%q, %v)", string(gotBytes), err)
	}

	// Verify command runs inside session dir and sees ZERO Brain secrets.
	res, err := exec.Exec(ctx, sessionID, ExecRequest{
		Command: []string{"sh", "-c", "cat notes/hello.txt; echo '|'; env"},
	})
	if err != nil {
		t.Fatalf("Exec failed: %v", err)
	}
	if res.ExitCode != 0 || res.TimedOut {
		t.Fatalf("unexpected exec result: %+v", res)
	}
	if !strings.Contains(res.Stdout, "hello sandbox") {
		t.Fatalf("stdout missing workspace file content: %q", res.Stdout)
	}
	if strings.Contains(res.Stdout, "GEMINI_API_KEY") || strings.Contains(res.Stdout, "super-secret-key") || strings.Contains(res.Stdout, "GOOGLE_APPLICATION_CREDENTIALS") {
		t.Fatalf("secret leaked into local sandbox env: %q", res.Stdout)
	}

	// Non-zero exit code is returned in ExecResult, not as an infrastructure error.
	failRes, err := exec.Exec(ctx, sessionID, ExecRequest{Command: []string{"sh", "-c", "echo boom >&2; exit 7"}})
	if err != nil {
		t.Fatalf("non-zero command returned unexpected error: %v", err)
	}
	if failRes.ExitCode != 7 || !strings.Contains(failRes.Stderr, "boom") {
		t.Fatalf("unexpected non-zero result: %+v", failRes)
	}

	// Empty command rejected.
	if _, err := exec.Exec(ctx, sessionID, ExecRequest{}); !errors.Is(err, ErrCommandRequired) {
		t.Fatalf("empty command err = %v, want ErrCommandRequired", err)
	}

	// Timeout enforcement.
	toRes, err := exec.Exec(ctx, sessionID, ExecRequest{
		Command: []string{"sleep", "5"},
		Timeout: 50 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("timeout command returned unexpected error: %v", err)
	}
	if !toRes.TimedOut || toRes.ExitCode != -1 {
		t.Fatalf("expected timed out result, got %+v", toRes)
	}
}

func TestAtomicWorkspaceWritesNeverInterleave(t *testing.T) {
	exec := NewLocalExecutor(t.TempDir())
	payloadA := bytes.Repeat([]byte("A"), 64*1024)
	payloadB := bytes.Repeat([]byte("B"), 64*1024)

	var wg sync.WaitGroup
	for i := range 16 {
		wg.Add(1)
		data := payloadA
		if i%2 == 1 {
			data = payloadB
		}
		go func(buf []byte) {
			defer wg.Done()
			if err := exec.WriteFile(context.Background(), "sess-atomic-1", "shared/out.bin", buf); err != nil {
				t.Errorf("WriteFile failed: %v", err)
			}
		}(data)
	}
	wg.Wait()

	got, err := exec.ReadFile(context.Background(), "sess-atomic-1", "shared/out.bin")
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if !bytes.Equal(got, payloadA) && !bytes.Equal(got, payloadB) {
		t.Fatalf("concurrent WriteFile produced mixed/corrupt content (len=%d)", len(got))
	}
}

func TestWriteFileSupportsMax255ByteFileName(t *testing.T) {
	exec := NewLocalExecutor(t.TempDir())
	longName := strings.Repeat("a", 251) + ".txt"
	payload := []byte("long-filename-payload")
	if err := exec.WriteFile(context.Background(), "sess-longname-1", longName, payload); err != nil {
		t.Fatalf("WriteFile 255-byte name failed: %v", err)
	}
	got, err := exec.ReadFile(context.Background(), "sess-longname-1", longName)
	if err != nil || string(got) != string(payload) {
		t.Fatalf("ReadFile = (%q, %v), want %q", string(got), err, string(payload))
	}
}

func TestLocalExecKillsChildProcessGroupOnTimeout(t *testing.T) {
	exec := NewLocalExecutor(t.TempDir())
	start := time.Now()
	res, err := exec.Exec(context.Background(), "sess-pgid-01", ExecRequest{
		Command: []string{"sh", "-c", "sleep 30 & wait"},
		Timeout: 150 * time.Millisecond,
	})
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("Exec returned unexpected error: %v", err)
	}
	if !res.TimedOut {
		t.Fatalf("expected TimedOut=true, got %+v", res)
	}
	if elapsed > 4*time.Second {
		t.Fatalf("local exec hung waiting on grandchild stdout: elapsed=%s", elapsed)
	}
}

func TestLocalExecutorOpenRootBlocksSymlinkEscape(t *testing.T) {
	root := t.TempDir()
	outside := filepath.Join(t.TempDir(), "secret.txt")
	if err := os.WriteFile(outside, []byte("top-secret"), 0o600); err != nil {
		t.Fatal(err)
	}

	exec := NewLocalExecutor(root)
	dir, err := exec.PrepareWorkspace(context.Background(), "sess_symlink_01")
	if err != nil {
		t.Fatal(err)
	}
	linkPath := filepath.Join(dir, "leak.txt")
	if err := os.Symlink(outside, linkPath); err != nil {
		t.Fatal(err)
	}

	if _, err := exec.ReadFile(context.Background(), "sess_symlink_01", "leak.txt"); err == nil {
		t.Fatal("expected symlink ReadFile escape to fail")
	}
	if err := exec.WriteFile(context.Background(), "sess_symlink_01", "leak.txt", []byte("overwrite")); err == nil {
		t.Fatal("expected symlink WriteFile escape to fail")
	}
	if err := exec.WriteFile(context.Background(), "sess_symlink_01", "nested/dir/ok.txt", []byte("safe")); err != nil {
		t.Fatalf("expected valid nested WriteFile to succeed, got %v", err)
	}
	got, err := exec.ReadFile(context.Background(), "sess_symlink_01", "nested/dir/ok.txt")
	if err != nil || string(got) != "safe" {
		t.Fatalf("ReadFile nested = (%q, %v), want (safe, nil)", string(got), err)
	}
}

func TestReadFileRejectsSparseOverflowDirectoryAndFIFO(t *testing.T) {
	wsRoot := t.TempDir()
	exec := NewLocalExecutor(wsRoot)
	dir, err := exec.PrepareWorkspace(context.Background(), "sess_bounds_01")
	if err != nil {
		t.Fatal(err)
	}

	// 1. 256 MiB sparse file is rejected before allocating bytes.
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
	if _, err := exec.ReadFile(context.Background(), "sess_bounds_01", "sparse.bin"); !errors.Is(err, ErrFileTooLarge) {
		t.Fatalf("sparse ReadFile err = %v, want ErrFileTooLarge", err)
	}

	// 2. Directory is rejected with ErrNotRegularFile.
	if err := os.MkdirAll(filepath.Join(dir, "adir"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := exec.ReadFile(context.Background(), "sess_bounds_01", "adir"); !errors.Is(err, ErrNotRegularFile) {
		t.Fatalf("dir ReadFile err = %v, want ErrNotRegularFile", err)
	}

	// 3. Named FIFO returns immediately (non-blocking) with ErrNotRegularFile.
	fifoPath := filepath.Join(dir, "pipe.fifo")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatalf("Mkfifo: %v", err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := exec.ReadFile(context.Background(), "sess_bounds_01", "pipe.fifo")
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, ErrNotRegularFile) {
			t.Fatalf("FIFO ReadFile err = %v, want ErrNotRegularFile", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("FIFO ReadFile blocked instead of returning ErrNotRegularFile immediately")
	}

	// 4. 2 MiB file is readable via ReadFile (10 MiB cap) but rejected by sandbox_read_file (1 MiB cap).
	twoMiB := bytes.Repeat([]byte("x"), 2<<20)
	if err := exec.WriteFile(context.Background(), "sess_bounds_01", "two_mib.txt", twoMiB); err != nil {
		t.Fatal(err)
	}
	if got, err := exec.ReadFile(context.Background(), "sess_bounds_01", "two_mib.txt"); err != nil || len(got) != len(twoMiB) {
		t.Fatalf("2 MiB ReadFile = (len=%d, err=%v), want 2 MiB, nil", len(got), err)
	}

	srv, err := StartMCPServer(exec)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Close(ctx)
	})
	resp := srv.callSandboxReadFile(context.Background(), "sess_bounds_01", 1, json.RawMessage(`{"path":"two_mib.txt"}`))
	rawResp, _ := json.Marshal(resp)
	if !strings.Contains(string(rawResp), `"isError":true`) || !strings.Contains(string(rawResp), "maximum allowed size") {
		t.Fatalf("expected sandbox_read_file to reject 2 MiB file, got %s", string(rawResp))
	}
}
