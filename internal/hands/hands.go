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
	"errors"
	"time"

	"github.com/srinandan/agent-harness/internal/state"
)

const (
	defaultExecTimeout = 30 * time.Second
	maxExecTimeout     = 120 * time.Second
	maxOutputBytes     = 1 << 20 // 1 MiB per stream
	// MaxReadFileBytes is the default hard read cap for Executor.ReadFile (10 MiB).
	MaxReadFileBytes = 10 << 20
	// MaxSandboxToolReadBytes caps sandbox_read_file MCP tool reads to 1 MiB.
	MaxSandboxToolReadBytes = 1 << 20
)

var (
	// ErrInvalidSessionID indicates a session ID failed allowlist validation.
	ErrInvalidSessionID = state.ErrInvalidSessionID
	// ErrPathEscape indicates a path attempts to escape the session workspace.
	ErrPathEscape = errors.New("path escapes session workspace")
	// ErrCommandRequired indicates an ExecRequest contained no command tokens.
	ErrCommandRequired = errors.New("command is required")
	// ErrFileTooLarge indicates a workspace file exceeds the configured read cap.
	ErrFileTooLarge = errors.New("workspace file exceeds maximum allowed size")
	// ErrNotRegularFile indicates a workspace path is a directory, FIFO, socket, or device.
	ErrNotRegularFile = errors.New("workspace path is not a regular file")
)

// ExecRequest specifies one command execution inside a session workspace.
type ExecRequest struct {
	Command []string      `json:"command"`
	Timeout time.Duration `json:"timeout,omitempty"`
}

// ExecResult holds the outcome of a sandboxed command invocation.
type ExecResult struct {
	ExitCode   int    `json:"exit_code"`
	Stdout     string `json:"stdout"`
	Stderr     string `json:"stderr"`
	TimedOut   bool   `json:"timed_out"`
	DurationMs int64  `json:"duration_ms"`
	Template   string `json:"template,omitempty"`
}

// Executor is the Hands seam isolating untrusted command and file operations
// inside a per-session workspace (Cloud Run Sandbox in prod, local dir in dev).
type Executor interface {
	PrepareWorkspace(ctx context.Context, sessionID string) (string, error)
	RemoveWorkspace(ctx context.Context, sessionID string) error
	Exec(ctx context.Context, sessionID string, req ExecRequest) (ExecResult, error)
	ReadFile(ctx context.Context, sessionID string, relPath string) ([]byte, error)
	WriteFile(ctx context.Context, sessionID string, relPath string, data []byte) error
}

// BoundedFileReader is an optional interface implemented by Executors that
// enforce a caller-specified maximum byte cap before and during reads.
type BoundedFileReader interface {
	ReadFileBounded(ctx context.Context, sessionID string, relPath string, maxBytes int64) ([]byte, error)
}

func clampTimeout(d time.Duration) time.Duration {
	if d <= 0 {
		return defaultExecTimeout
	}
	if d > maxExecTimeout {
		return maxExecTimeout
	}
	return d
}

// limitedBuffer caps captured bytes so runaway command output cannot OOM the
// Brain container.
type limitedBuffer struct {
	buf       bytes.Buffer
	limit     int
	truncated bool
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	remaining := l.limit - l.buf.Len()
	if remaining <= 0 {
		l.truncated = true
		return len(p), nil
	}
	if len(p) > remaining {
		l.buf.Write(p[:remaining])
		l.truncated = true
		return len(p), nil
	}
	return l.buf.Write(p)
}

func (l *limitedBuffer) String() string {
	if l.truncated {
		return l.buf.String() + "\n...[truncated]"
	}
	return l.buf.String()
}
