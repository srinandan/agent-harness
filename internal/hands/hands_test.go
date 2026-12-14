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
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestValidateSessionID(t *testing.T) {
	tests := []struct {
		id      string
		wantErr bool
	}{
		{"sess_01234567", false},
		{"abc-123_XYZ", false},
		{"short", true},
		{"../escape", true},
		{"sess/nested", true},
		{"sess with spaces", true},
		{strings.Repeat("a", 65), true},
	}
	for _, tc := range tests {
		err := ValidateSessionID(tc.id)
		if (err != nil) != tc.wantErr {
			t.Errorf("ValidateSessionID(%q) err=%v, wantErr=%v", tc.id, err, tc.wantErr)
		}
		if tc.wantErr && !errors.Is(err, ErrInvalidSessionID) {
			t.Errorf("ValidateSessionID(%q) err=%v, want ErrInvalidSessionID", tc.id, err)
		}
	}
}

func TestResolvePathSecurityBoundary(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	outsideFile := filepath.Join(outside, "secret.txt")
	if err := os.WriteFile(outsideFile, []byte("top-secret"), 0o600); err != nil {
		t.Fatal(err)
	}

	sessionDir, err := EnsureSessionDir(root, "sess_security01")
	if err != nil {
		t.Fatal(err)
	}

	// Create a symlink inside the session pointing outside.
	if err := os.Symlink(outside, filepath.Join(sessionDir, "escape_dir")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideFile, filepath.Join(sessionDir, "escape_file")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside, "nonexistent"), filepath.Join(sessionDir, "broken_escape")); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name    string
		relPath string
		wantErr bool
	}{
		{"simple relative file", "output/forecast.json", false},
		{"nested new path", "a/b/c/data.txt", false},
		{"empty path", "", true},
		{"dot only", ".", true},
		{"parent traversal", "../other_session/data.txt", true},
		{"nested traversal", "sub/../../outside.txt", true},
		{"absolute path", "/etc/passwd", true},
		{"null byte", "foo\x00bar", true},
		{"symlink file escape", "escape_file", true},
		{"symlink dir read escape", "escape_dir/secret.txt", true},
		{"symlink dir write escape", "escape_dir/new_file.txt", true},
		{"broken symlink escape", "broken_escape", true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ResolvePath(sessionDir, tc.relPath)
			if tc.wantErr {
				if !errors.Is(err, ErrPathEscape) {
					t.Fatalf("ResolvePath(%q) = (%q, %v), want ErrPathEscape", tc.relPath, got, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("ResolvePath(%q) unexpected error: %v", tc.relPath, err)
			}
			if !strings.HasPrefix(got, sessionDir) {
				t.Fatalf("resolved path %q outside sessionDir %q", got, sessionDir)
			}
		})
	}
}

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

func TestCloudRunSandboxExecutorInvocation(t *testing.T) {
	root := t.TempDir()
	exec := NewCloudRunSandboxExecutor(root, "/usr/local/gcp/bin/sandbox", "hands-python")

	var gotBin string
	var gotArgs []string
	var gotEnv []string
	exec.runner = func(_ context.Context, name string, args []string, env []string) (ExecResult, error) {
		gotBin = name
		gotArgs = args
		gotEnv = env
		return ExecResult{ExitCode: 0, Stdout: "forecast ok", Template: "hands-python"}, nil
	}

	sessionID := "sess_cloudrun_01"
	res, err := exec.Exec(context.Background(), sessionID, ExecRequest{
		Command: []string{"python3", "scripts/fetch.py", "Tokyo"},
	})
	if err != nil {
		t.Fatalf("Exec failed: %v", err)
	}
	if res.Stdout != "forecast ok" || res.Template != "hands-python" {
		t.Fatalf("unexpected result: %+v", res)
	}
	if gotBin != "/usr/local/gcp/bin/sandbox" {
		t.Fatalf("bin = %q, want /usr/local/gcp/bin/sandbox", gotBin)
	}
	wantArgs := []string{"do", "--stdin=false", "--template", "hands-python", "--template-var", "SESSION_DIR=sess_cloudrun_01", "--", "python3", "scripts/fetch.py", "Tokyo"}
	if strings.Join(gotArgs, "|") != strings.Join(wantArgs, "|") {
		t.Fatalf("args = %v, want %v", gotArgs, wantArgs)
	}

	// Verify opt-in --allow-egress flag when enabled.
	egressExec := NewCloudRunSandboxExecutor(root, "/usr/local/gcp/bin/sandbox", "hands-python", true)
	var egressArgs []string
	egressExec.runner = func(_ context.Context, _ string, args []string, _ []string) (ExecResult, error) {
		egressArgs = args
		return ExecResult{ExitCode: 0}, nil
	}
	if _, err := egressExec.Exec(context.Background(), sessionID, ExecRequest{Command: []string{"python3", "a.py"}}); err != nil {
		t.Fatalf("egress Exec failed: %v", err)
	}
	wantEgress := []string{"do", "--stdin=false", "--template", "hands-python", "--template-var", "SESSION_DIR=sess_cloudrun_01", "--allow-egress", "--", "python3", "a.py"}
	if strings.Join(egressArgs, "|") != strings.Join(wantEgress, "|") {
		t.Fatalf("egress args = %v, want %v", egressArgs, wantEgress)
	}

	// Verify session subPath directory was pre-created on the shared volume.
	if info, err := os.Stat(filepath.Join(root, sessionID)); err != nil || !info.IsDir() {
		t.Fatalf("expected session subPath dir to be created: %v", err)
	}

	// Verify zero credentials in sandbox launcher env.
	for _, kv := range gotEnv {
		if strings.HasPrefix(kv, "GEMINI_") || strings.HasPrefix(kv, "GOOGLE_") {
			t.Fatalf("unexpected credential env var passed to sandbox: %q", kv)
		}
	}

	// PrepareWorkspace, WriteFile, ReadFile work on shared subPath volume.
	wsDir, err := exec.PrepareWorkspace(context.Background(), sessionID)
	if err != nil || !strings.HasSuffix(wsDir, sessionID) {
		t.Fatalf("PrepareWorkspace = (%q, %v)", wsDir, err)
	}
	if err := exec.WriteFile(context.Background(), sessionID, "sub/a.txt", []byte("hi")); err != nil {
		t.Fatalf("WriteFile failed: %v", err)
	}
	data, err := exec.ReadFile(context.Background(), sessionID, "sub/a.txt")
	if err != nil || string(data) != "hi" {
		t.Fatalf("ReadFile = (%q, %v)", string(data), err)
	}

	// Empty command and runner failure error paths.
	if _, err := exec.Exec(context.Background(), sessionID, ExecRequest{}); !errors.Is(err, ErrCommandRequired) {
		t.Fatalf("empty command err = %v, want ErrCommandRequired", err)
	}
	exec.runner = func(_ context.Context, _ string, _ []string, _ []string) (ExecResult, error) {
		return ExecResult{}, errors.New("sandbox binary missing")
	}
	if _, err := exec.Exec(context.Background(), sessionID, ExecRequest{Command: []string{"echo"}}); err == nil {
		t.Fatal("expected runner error")
	}
	if clampTimeout(5*time.Minute) != maxExecTimeout {
		t.Fatalf("expected timeout clamped to %v", maxExecTimeout)
	}
	if len(SanitizedEnv("")) == 0 {
		t.Fatal("expected default sanitized env")
	}
}

func TestLimitedBufferTruncation(t *testing.T) {
	lb := &limitedBuffer{limit: 5}
	_, _ = lb.Write([]byte("123456789"))
	_, _ = lb.Write([]byte("more"))
	if got := lb.String(); got != "12345\n...[truncated]" {
		t.Fatalf("limitedBuffer = %q, want truncated", got)
	}
}

func TestRemoveWorkspaceSecurityAndIdempotency(t *testing.T) {
	root := t.TempDir()
	exec := NewLocalExecutor(root)
	const sessID = "sess_rm_test_01"

	if err := exec.WriteFile(context.Background(), sessID, "notes.txt", []byte("hi")); err != nil {
		t.Fatal(err)
	}
	if err := exec.RemoveWorkspace(context.Background(), sessID); err != nil {
		t.Fatalf("RemoveWorkspace failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, sessID)); !os.IsNotExist(err) {
		t.Fatalf("expected session dir removed, stat err = %v", err)
	}

	// Idempotent on missing directory and missing root.
	if err := exec.RemoveWorkspace(context.Background(), sessID); err != nil {
		t.Fatalf("repeat RemoveWorkspace failed: %v", err)
	}
	if err := RemoveSessionDir(filepath.Join(root, "does-not-exist"), sessID); err != nil {
		t.Fatalf("RemoveSessionDir missing root failed: %v", err)
	}

	// Rejects invalid session IDs / path traversal.
	if err := exec.RemoveWorkspace(context.Background(), "../escape"); !errors.Is(err, ErrInvalidSessionID) {
		t.Fatalf("traversal RemoveWorkspace err = %v, want ErrInvalidSessionID", err)
	}

	// Refuses to follow a symlinked session directory outside root.
	outside := t.TempDir()
	symSession := "sess_symlink_01"
	if err := os.Symlink(outside, filepath.Join(root, symSession)); err != nil {
		t.Fatal(err)
	}
	if err := exec.RemoveWorkspace(context.Background(), symSession); !errors.Is(err, ErrPathEscape) {
		t.Fatalf("symlink RemoveWorkspace err = %v, want ErrPathEscape", err)
	}
	if _, err := os.Stat(outside); err != nil {
		t.Fatalf("outside directory must remain intact: %v", err)
	}
}

func TestEnsureSessionDirTraversalPermissions(t *testing.T) {
	root := t.TempDir()
	dir, err := EnsureSessionDir(root, "sess_perm_01")
	if err != nil {
		t.Fatalf("EnsureSessionDir: %v", err)
	}
	info, err := os.Stat(dir)
	if err != nil {
		t.Fatalf("Stat(%q): %v", dir, err)
	}
	if got := info.Mode().Perm(); got&0o005 != 0o005 {
		t.Fatalf("session dir mode = %o, want world read+traverse bits (0755) for Cloud Run Sandbox subPath mount", got)
	}
}
