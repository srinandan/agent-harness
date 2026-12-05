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
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

// LocalExecutor implements Executor against a per-session local directory for
// offline development and tests. Host/GCP credentials are stripped from child
// process environments.
type LocalExecutor struct {
	workspaceRoot string
}

// NewLocalExecutor creates a LocalExecutor rooted at workspaceRoot.
func NewLocalExecutor(workspaceRoot string) *LocalExecutor {
	return &LocalExecutor{workspaceRoot: workspaceRoot}
}

// PrepareWorkspace creates and returns the confined directory for sessionID.
func (e *LocalExecutor) PrepareWorkspace(_ context.Context, sessionID string) (string, error) {
	return EnsureSessionDir(e.workspaceRoot, sessionID)
}

// RemoveWorkspace deletes the confined directory for sessionID.
func (e *LocalExecutor) RemoveWorkspace(_ context.Context, sessionID string) error {
	return RemoveSessionDir(e.workspaceRoot, sessionID)
}

// Exec runs req.Command inside the session directory with a sanitized env.
func (e *LocalExecutor) Exec(ctx context.Context, sessionID string, req ExecRequest) (ExecResult, error) {
	if len(req.Command) == 0 {
		return ExecResult{}, ErrCommandRequired
	}
	dir, err := EnsureSessionDir(e.workspaceRoot, sessionID)
	if err != nil {
		return ExecResult{}, err
	}

	timeout := clampTimeout(req.Timeout)
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	start := time.Now()
	cmd := exec.CommandContext(runCtx, req.Command[0], req.Command[1:]...)
	cmd.Dir = dir
	cmd.Env = SanitizedEnv(dir)

	stdout := &limitedBuffer{limit: maxOutputBytes}
	stderr := &limitedBuffer{limit: maxOutputBytes}
	cmd.Stdout = stdout
	cmd.Stderr = stderr

	err = cmd.Run()
	elapsed := time.Since(start).Milliseconds()

	return buildExecResult(runCtx, err, stdout, stderr, elapsed, "local")
}

// ReadFile reads relPath confined to the session workspace.
func (e *LocalExecutor) ReadFile(_ context.Context, sessionID string, relPath string) ([]byte, error) {
	return readWorkspaceFile(e.workspaceRoot, sessionID, relPath)
}

// WriteFile writes relPath confined to the session workspace.
func (e *LocalExecutor) WriteFile(_ context.Context, sessionID string, relPath string, data []byte) error {
	return writeWorkspaceFile(e.workspaceRoot, sessionID, relPath, data)
}

func readWorkspaceFile(root, sessionID, relPath string) ([]byte, error) {
	dir, err := EnsureSessionDir(root, sessionID)
	if err != nil {
		return nil, err
	}
	target, err := ResolvePath(dir, relPath)
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(target)
	if err != nil {
		return nil, fmt.Errorf("read workspace file %q: %w", relPath, err)
	}
	return data, nil
}

func writeWorkspaceFile(root, sessionID, relPath string, data []byte) error {
	dir, err := EnsureSessionDir(root, sessionID)
	if err != nil {
		return err
	}
	target, err := ResolvePath(dir, relPath)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		return fmt.Errorf("create parent dir for %q: %w", relPath, err)
	}
	if err := os.WriteFile(target, data, 0o644); err != nil {
		return fmt.Errorf("write workspace file %q: %w", relPath, err)
	}
	return nil
}

func buildExecResult(
	runCtx context.Context,
	runErr error,
	stdout, stderr *limitedBuffer,
	elapsedMs int64,
	template string,
) (ExecResult, error) {
	res := ExecResult{
		Stdout:     stdout.String(),
		Stderr:     stderr.String(),
		DurationMs: elapsedMs,
		Template:   template,
	}
	if runErr == nil {
		return res, nil
	}
	if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
		res.TimedOut = true
		res.ExitCode = -1
		return res, nil
	}
	var exitErr *exec.ExitError
	if errors.As(runErr, &exitErr) {
		res.ExitCode = exitErr.ExitCode()
		return res, nil
	}
	return ExecResult{}, fmt.Errorf("execute command: %w", runErr)
}
