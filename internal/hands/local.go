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
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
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
	cmd := exec.CommandContext(runCtx, req.Command[0], req.Command[1:]...) //nolint:gosec // Local dev HandsExecutor executes explicit argv without a shell in a sanitized env.
	cmd.Dir = dir
	cmd.Env = SanitizedEnv(dir)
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

	err = cmd.Run()
	elapsed := time.Since(start).Milliseconds()

	return buildExecResult(runCtx, err, stdout, stderr, elapsed, "local")
}

// ReadFile reads relPath confined to the session workspace (up to MaxReadFileBytes).
func (e *LocalExecutor) ReadFile(_ context.Context, sessionID string, relPath string) ([]byte, error) {
	return readWorkspaceFileBounded(e.workspaceRoot, sessionID, relPath, MaxReadFileBytes)
}

// ReadFileBounded reads relPath confined to the session workspace, enforcing
// regular-file type and maxBytes before and during the read.
func (e *LocalExecutor) ReadFileBounded(_ context.Context, sessionID string, relPath string, maxBytes int64) ([]byte, error) {
	return readWorkspaceFileBounded(e.workspaceRoot, sessionID, relPath, maxBytes)
}

// WriteFile writes relPath confined to the session workspace.
func (e *LocalExecutor) WriteFile(_ context.Context, sessionID string, relPath string, data []byte) error {
	return writeWorkspaceFile(e.workspaceRoot, sessionID, relPath, data)
}

func readWorkspaceFileBounded(root, sessionID, relPath string, maxBytes int64) ([]byte, error) {
	if maxBytes <= 0 {
		maxBytes = MaxReadFileBytes
	}
	dir, err := EnsureSessionDir(root, sessionID)
	if err != nil {
		return nil, err
	}
	if _, err := ResolvePath(dir, relPath); err != nil {
		return nil, err
	}
	rfs, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("open workspace root: %w", err)
	}
	defer func() { _ = rfs.Close() }()

	cleanRel := filepath.Clean(relPath)
	// O_NONBLOCK ensures opening a FIFO inside the workspace never blocks the handler.
	f, err := rfs.OpenFile(cleanRel, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, fmt.Errorf("read workspace file %q: %w", relPath, err)
	}
	defer func() { _ = f.Close() }()

	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat workspace file %q: %w", relPath, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("read workspace file %q: %w", relPath, ErrNotRegularFile)
	}
	if info.Size() > maxBytes {
		return nil, fmt.Errorf("read workspace file %q (%d bytes > %d): %w", relPath, info.Size(), maxBytes, ErrFileTooLarge)
	}

	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read workspace file %q: %w", relPath, err)
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("read workspace file %q (>%d bytes): %w", relPath, maxBytes, ErrFileTooLarge)
	}
	return data, nil
}

func writeWorkspaceFile(root, sessionID, relPath string, data []byte) error {
	dir, err := EnsureSessionDir(root, sessionID)
	if err != nil {
		return err
	}
	return writeWorkspaceFileInDir(dir, relPath, data)
}

func writeWorkspaceFileInDir(dir, relPath string, data []byte) error {
	if _, err := ResolvePath(dir, relPath); err != nil {
		return err
	}
	rfs, err := os.OpenRoot(dir)
	if err != nil {
		return fmt.Errorf("open workspace root: %w", err)
	}
	defer func() { _ = rfs.Close() }()
	return writeWorkspaceFileInRoot(rfs, relPath, data)
}

func writeWorkspaceFileInRoot(rfs *os.Root, relPath string, data []byte) error {
	cleanRel := filepath.Clean(relPath)
	parent := filepath.Dir(cleanRel)
	if parent != "." && parent != "" {
		if err := mkdirAllInRoot(rfs, parent); err != nil {
			return fmt.Errorf("create parent dir for %q: %w", relPath, err)
		}
	}
	// Write to a unique fixed-length sibling temporary file inside *os.Root and
	// atomically rename over cleanRel so concurrent writes never interleave
	// bytes (C-6) and long 234..255 byte filenames never hit ENAMETOOLONG (C-8).
	var suffix [8]byte
	_, _ = rand.Read(suffix[:])
	tmpName := fmt.Sprintf(".ah-tmp-%s", hex.EncodeToString(suffix[:]))
	tmpRel := tmpName
	if parent != "." && parent != "" {
		tmpRel = filepath.Join(parent, tmpName)
	}
	f, err := rfs.OpenFile(tmpRel, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return fmt.Errorf("write workspace file %q: %w", relPath, err)
	}
	_, writeErr := f.Write(data)
	closeErr := f.Close()
	if writeErr != nil {
		_ = rfs.Remove(tmpRel)
		return fmt.Errorf("write workspace file %q: %w", relPath, writeErr)
	}
	if closeErr != nil {
		_ = rfs.Remove(tmpRel)
		return fmt.Errorf("write workspace file %q: %w", relPath, closeErr)
	}
	if err := rfs.Rename(tmpRel, cleanRel); err != nil {
		_ = rfs.Remove(tmpRel)
		return fmt.Errorf("commit workspace file %q: %w", relPath, err)
	}
	return nil
}

func mkdirAllInRoot(rfs *os.Root, relDir string) error {
	parts := strings.Split(filepath.ToSlash(filepath.Clean(relDir)), "/")
	cur := ""
	for _, part := range parts {
		if part == "" || part == "." {
			continue
		}
		if cur == "" {
			cur = part
		} else {
			cur = filepath.Join(cur, part)
		}
		if err := rfs.Mkdir(cur, 0o755); err != nil && !os.IsExist(err) {
			return err
		}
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
