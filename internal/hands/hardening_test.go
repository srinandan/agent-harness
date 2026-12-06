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
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestHandsMCPPerSessionHMACTokenIsolation(t *testing.T) {
	exec := NewLocalExecutor(t.TempDir())
	srv, err := StartMCPServer(exec)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Close(ctx)
	})

	urlA, hdrA := srv.EndpointForSession("sess_hands_aaaa")
	urlB, hdrB := srv.EndpointForSession("sess_hands_bbbb")
	if hdrA["Authorization"] == hdrB["Authorization"] {
		t.Fatal("expected distinct per-session HMAC bearer tokens")
	}

	// Session A's bearer token must return 401 when presented to Session B's endpoint.
	req, _ := http.NewRequest(http.MethodPost, urlB, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	req.Header.Set("Authorization", hdrA["Authorization"])
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("cross-session hands token status = %d, want 401", resp.StatusCode)
	}

	// Session A's own token succeeds on Session A's endpoint.
	okReq, _ := http.NewRequest(http.MethodPost, urlA, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	okReq.Header.Set("Authorization", hdrA["Authorization"])
	okResp, err := http.DefaultClient.Do(okReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = okResp.Body.Close()
	if okResp.StatusCode != http.StatusOK {
		t.Fatalf("same-session hands token status = %d, want 200", okResp.StatusCode)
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
