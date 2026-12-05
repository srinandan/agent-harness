package hands

import (
	"bytes"
	"context"
	"errors"
	"time"
)

const (
	defaultExecTimeout = 30 * time.Second
	maxExecTimeout     = 120 * time.Second
	maxOutputBytes     = 1 << 20 // 1 MiB per stream
)

var (
	// ErrInvalidSessionID indicates a session ID failed allowlist validation.
	ErrInvalidSessionID = errors.New("invalid session id")
	// ErrPathEscape indicates a path attempts to escape the session workspace.
	ErrPathEscape = errors.New("path escapes session workspace")
	// ErrCommandRequired indicates an ExecRequest contained no command tokens.
	ErrCommandRequired = errors.New("command is required")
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
