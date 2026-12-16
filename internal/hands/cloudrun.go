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
	"fmt"
	"os/exec"
	"syscall"
	"time"
)

// CommandRunner runs a host launcher command (swappable in tests).
type CommandRunner func(ctx context.Context, name string, args []string, env []string) (ExecResult, error)

// CloudRunSandboxExecutor executes Hands commands inside ephemeral Cloud Run
// Sandboxes via `/usr/local/gcp/bin/sandbox do --template ...`.
type CloudRunSandboxExecutor struct {
	workspaceRoot string
	sandboxBin    string
	template      string
	allowEgress   bool
	runner        CommandRunner
}

// NewCloudRunSandboxExecutor creates an executor backed by Cloud Run Sandbox.
func NewCloudRunSandboxExecutor(workspaceRoot, sandboxBin, template string, allowEgress ...bool) *CloudRunSandboxExecutor {
	egress := len(allowEgress) > 0 && allowEgress[0]
	return &CloudRunSandboxExecutor{
		workspaceRoot: workspaceRoot,
		sandboxBin:    sandboxBin,
		template:      template,
		allowEgress:   egress,
		runner:        defaultSandboxRunner(template),
	}
}

// PrepareWorkspace creates the session subPath directory required by Cloud Run
// Sandbox before any `sandbox do` invocation.
func (e *CloudRunSandboxExecutor) PrepareWorkspace(_ context.Context, sessionID string) (string, error) {
	return EnsureSessionDir(e.workspaceRoot, sessionID)
}

// RemoveWorkspace deletes the session subPath directory on the shared volume.
func (e *CloudRunSandboxExecutor) RemoveWorkspace(_ context.Context, sessionID string) error {
	return RemoveSessionDir(e.workspaceRoot, sessionID)
}

// Exec prepares the per-session subPath directory and invokes the Cloud Run
// Sandbox launcher with a sanitized environment.
func (e *CloudRunSandboxExecutor) Exec(ctx context.Context, sessionID string, req ExecRequest) (ExecResult, error) {
	if len(req.Command) == 0 {
		return ExecResult{}, ErrCommandRequired
	}
	if _, err := EnsureSessionDir(e.workspaceRoot, sessionID); err != nil {
		return ExecResult{}, err
	}

	args := buildSandboxArgs(e.template, sessionID, e.allowEgress, req.Command)
	timeout := clampTimeout(req.Timeout)
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	res, err := e.runner(runCtx, e.sandboxBin, args, SanitizedEnv("/workspace"))
	if err != nil {
		return ExecResult{}, fmt.Errorf("cloud run sandbox exec: %w", err)
	}
	if res.Template == "" {
		res.Template = e.template
	}
	return res, nil
}

// ReadFile reads a file from the shared session subPath volume (up to MaxReadFileBytes).
func (e *CloudRunSandboxExecutor) ReadFile(_ context.Context, sessionID string, relPath string) ([]byte, error) {
	return readWorkspaceFileBounded(e.workspaceRoot, sessionID, relPath, MaxReadFileBytes)
}

// ReadFileBounded reads a file from the shared session subPath volume,
// enforcing regular-file type and maxBytes before and during the read.
func (e *CloudRunSandboxExecutor) ReadFileBounded(_ context.Context, sessionID string, relPath string, maxBytes int64) ([]byte, error) {
	return readWorkspaceFileBounded(e.workspaceRoot, sessionID, relPath, maxBytes)
}

// WriteFile writes a file into the shared session subPath volume.
func (e *CloudRunSandboxExecutor) WriteFile(_ context.Context, sessionID string, relPath string, data []byte) error {
	return writeWorkspaceFile(e.workspaceRoot, sessionID, relPath, data)
}

func buildSandboxArgs(template, sessionID string, allowEgress bool, command []string) []string {
	args := make([]string, 0, 8+len(command))
	args = append(args,
		"do",
		"--stdin=false",
		"--template", template,
		"--template-var", "SESSION_DIR="+sessionID,
	)
	if allowEgress {
		args = append(args, "--allow-egress")
	}
	args = append(args, "--")
	return append(args, command...)
}

func defaultSandboxRunner(template string) CommandRunner {
	return func(ctx context.Context, name string, args []string, env []string) (ExecResult, error) {
		start := time.Now()
		cmd := exec.CommandContext(ctx, name, args...) //nolint:gosec // Invokes fixed Cloud Run Sandbox CLI with validated template and explicit argv.
		cmd.Env = env
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		cmd.Cancel = func() error {
			if cmd.Process == nil {
				return nil
			}
			return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
		cmd.WaitDelay = 500 * time.Millisecond

		stdout := &limitedBuffer{limit: maxOutputBytes}
		stderr := &limitedBuffer{limit: maxOutputBytes}
		cmd.Stdout = stdout
		cmd.Stderr = stderr

		err := cmd.Run()
		elapsed := time.Since(start).Milliseconds()
		return buildExecResult(ctx, err, stdout, stderr, elapsed, template)
	}
}
