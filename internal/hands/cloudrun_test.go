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
