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

func TestCloudRunSandboxExecutorRemoveAndReadFileBounded(t *testing.T) {
	root := t.TempDir()
	exec := NewCloudRunSandboxExecutor(root, "/usr/bin/false", "hands-python", true)
	sessionID := "sess_cloudrun_01"

	dir, err := exec.PrepareWorkspace(context.Background(), sessionID)
	if err != nil {
		t.Fatalf("PrepareWorkspace() error = %v", err)
	}
	if err := exec.WriteFile(context.Background(), sessionID, "notes/hello.txt", []byte("0123456789")); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}

	got, err := exec.ReadFileBounded(context.Background(), sessionID, "notes/hello.txt", 16)
	if err != nil {
		t.Fatalf("ReadFileBounded(within cap) error = %v", err)
	}
	if string(got) != "0123456789" {
		t.Fatalf("ReadFileBounded = %q, want 0123456789", string(got))
	}

	if _, err := exec.ReadFileBounded(context.Background(), sessionID, "notes/hello.txt", 4); !errors.Is(err, ErrFileTooLarge) {
		t.Fatalf("ReadFileBounded(over cap) error = %v, want ErrFileTooLarge", err)
	}

	if err := exec.RemoveWorkspace(context.Background(), sessionID); err != nil {
		t.Fatalf("RemoveWorkspace() error = %v", err)
	}
	if _, statErr := os.Stat(dir); !os.IsNotExist(statErr) {
		t.Fatalf("expected session dir %q to be removed, statErr=%v", dir, statErr)
	}
	// Idempotent remove on already-removed session.
	if err := exec.RemoveWorkspace(context.Background(), sessionID); err != nil {
		t.Fatalf("second RemoveWorkspace() error = %v", err)
	}
	if err := exec.RemoveWorkspace(context.Background(), "../escape"); !errors.Is(err, ErrInvalidSessionID) {
		t.Fatalf("invalid RemoveWorkspace() error = %v, want ErrInvalidSessionID", err)
	}
}

func TestDefaultSandboxRunner(t *testing.T) {
	script := filepath.Join(t.TempDir(), "fake-sandbox.sh")
	body := `#!/bin/sh
echo "args=$*"
echo "err-line" >&2
if [ "$1" = "fail" ]; then
  exit 7
fi
if [ "$1" = "sleep" ]; then
  sleep 5
fi
`
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}

	runner := defaultSandboxRunner("hands-python")

	t.Run("success", func(t *testing.T) {
		res, err := runner(context.Background(), script, []string{"ok", "--flag"}, SanitizedEnv("/workspace"))
		if err != nil {
			t.Fatalf("runner() error = %v", err)
		}
		if res.ExitCode != 0 || res.TimedOut || res.Template != "hands-python" {
			t.Fatalf("unexpected ExecResult: %+v", res)
		}
		if !strings.Contains(res.Stdout, "args=ok --flag") || !strings.Contains(res.Stderr, "err-line") {
			t.Fatalf("unexpected stdout/stderr: %+v", res)
		}
	})

	t.Run("non-zero exit", func(t *testing.T) {
		res, err := runner(context.Background(), script, []string{"fail"}, SanitizedEnv("/workspace"))
		if err != nil {
			t.Fatalf("runner() error = %v", err)
		}
		if res.ExitCode != 7 || res.TimedOut {
			t.Fatalf("expected exit code 7, got %+v", res)
		}
	})

	t.Run("timeout", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
		defer cancel()
		res, err := runner(ctx, script, []string{"sleep"}, SanitizedEnv("/workspace"))
		if err != nil {
			t.Fatalf("runner() timeout error = %v", err)
		}
		if !res.TimedOut || res.ExitCode != -1 {
			t.Fatalf("expected TimedOut=true ExitCode=-1, got %+v", res)
		}
	})
}

func TestCloudRunDefaultSandboxRunnerKillsProcessGroup(t *testing.T) {
	runner := defaultSandboxRunner("test-tmpl")
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	start := time.Now()
	res, err := runner(ctx, "sh", []string{"-c", "sleep 30 & wait"}, SanitizedEnv("/tmp"))
	elapsed := time.Since(start)
	if err != nil || !res.TimedOut {
		t.Fatalf("expected timed out result without error, got res=%+v err=%v", res, err)
	}
	if elapsed > 4*time.Second {
		t.Fatalf("runner hung on grandchild process: elapsed=%s", elapsed)
	}
}
