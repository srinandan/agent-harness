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

package coordinator

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/srinandan/agent-harness/internal/auth"
	"github.com/srinandan/agent-harness/internal/guardrails"
	"github.com/srinandan/agent-harness/internal/hands"
	"github.com/srinandan/agent-harness/internal/state"
	"github.com/srinandan/agent-harness/internal/telemetry"
)

const workspaceFlushTimeout = 15 * time.Second

// WriteSessionFile writes raw bytes (up to MaxWorkspaceFileBytes) into relPath
// inside sessionID's confined workspace, serializing against session deletion
// and active turns via AcquireSessionTurn (C-6).
func (c *Coordinator) WriteSessionFile(ctx context.Context, sessionID, relPath string, data []byte, caller auth.CallerIdentity) (string, error) {
	if err := hands.ValidateSessionID(sessionID); err != nil {
		return "", &Error{Code: "invalid_session_id", Kind: KindInvalidRequest, Message: "invalid session_id format", Err: err}
	}
	releaseTurn, err := c.AcquireSessionTurn(ctx, sessionID)
	if err != nil {
		return "", &Error{Code: "request_canceled", Kind: KindCanceled, Message: "canceled while waiting for active turn on session", Err: err}
	}
	defer releaseTurn()

	return c.writeSessionFile(ctx, sessionID, relPath, data, caller, true)
}

// WriteSessionFileLocked writes raw bytes into relPath inside sessionID's
// confined workspace for callers that already hold AcquireSessionTurn (e.g.,
// A2A inline FilePart staging, whose turn-end flush persists staged files).
func (c *Coordinator) WriteSessionFileLocked(ctx context.Context, sessionID, relPath string, data []byte, caller auth.CallerIdentity) (string, error) {
	return c.writeSessionFile(ctx, sessionID, relPath, data, caller, false)
}

func (c *Coordinator) writeSessionFile(ctx context.Context, sessionID, relPath string, data []byte, caller auth.CallerIdentity, flushAfterWrite bool) (string, error) {
	sess, err := c.GetSessionMetadata(ctx, sessionID, caller)
	if err != nil {
		return "", err
	}
	if len(data) > MaxWorkspaceFileBytes {
		return "", &Error{Code: "file_too_large", Kind: KindTooLarge, Message: fmt.Sprintf("file exceeds maximum size of %d bytes", MaxWorkspaceFileBytes)}
	}
	cleanRel, err := sanitizeWorkspaceRelPath(relPath, true)
	if err != nil {
		return "", &Error{Code: "invalid_path", Kind: KindInvalidRequest, Message: err.Error(), Err: err}
	}

	var (
		workDir  string
		baseline hands.WorkspaceSnapshot
	)
	if flushAfterWrite && c.deps.WorkspaceStore.Enabled() {
		dir, dirErr := c.deps.Hands.PrepareWorkspace(ctx, sessionID)
		if dirErr != nil {
			c.deps.Logger.ErrorContext(ctx, "prepare workspace before write failed", "session_id", sessionID, "path", cleanRel, "error", dirErr)
			return "", &Error{Code: "workspace_error", Kind: KindInternal, Message: "failed to prepare workspace", Err: dirErr}
		}
		workDir = dir
		snap, hydErr := c.hydrateWorkspace(ctx, sess, workDir)
		if hydErr != nil {
			return "", hydErr
		}
		baseline = snap
	}

	if c.deps.MaxWorkspaceBytesPerSession > 0 {
		dir := workDir
		var dirErr error
		if dir == "" {
			dir, dirErr = c.deps.Hands.PrepareWorkspace(ctx, sessionID)
		}
		if dirErr == nil {
			used, sizeErr := hands.WorkspaceDirSize(dir)
			var existingSize int64
			if resolved, resErr := hands.ResolvePath(dir, cleanRel); resErr == nil {
				if info, statErr := os.Stat(resolved); statErr == nil && info.Mode().IsRegular() {
					existingSize = info.Size()
				}
			}
			if sizeErr == nil && used-existingSize+int64(len(data)) > c.deps.MaxWorkspaceBytesPerSession {
				return "", &Error{
					Code:    "workspace_quota_exceeded",
					Kind:    KindTooLarge,
					Message: fmt.Sprintf("session workspace exceeds maximum quota of %d bytes", c.deps.MaxWorkspaceBytesPerSession),
				}
			}
		}
	}
	if err := c.deps.Hands.WriteFile(ctx, sessionID, cleanRel, data); err != nil {
		if errors.Is(err, hands.ErrPathEscape) {
			return "", &Error{Code: "invalid_path", Kind: KindInvalidRequest, Message: "invalid workspace file path", Err: err}
		}
		c.deps.Logger.ErrorContext(ctx, "write session file failed", "session_id", sessionID, "path", cleanRel, "error", err)
		return "", &Error{Code: "workspace_error", Kind: KindInternal, Message: "failed to write workspace file", Err: err}
	}

	if flushAfterWrite && c.deps.WorkspaceStore.Enabled() {
		res, flushErr := c.deps.WorkspaceStore.Flush(ctx, sess.SessionID, sess.OwnerSubject, workDir, baseline, c.workspaceFileScreener(c.genAI(), sess.SessionID))
		if flushErr != nil {
			switch {
			case errors.Is(flushErr, hands.ErrWorkspaceContentBlocked):
				if _, existed := baseline.Files[cleanRel]; !existed {
					if resolved, resErr := hands.ResolvePath(workDir, cleanRel); resErr == nil {
						_ = os.Remove(resolved)
					}
				}
				return "", &Error{Code: "guardrail_blocked", Kind: KindForbidden, Message: "workspace file blocked by Model Armor guardrail", Err: flushErr}
			case errors.Is(flushErr, hands.ErrWorkspaceTenantMismatch):
				return "", &Error{Code: "forbidden", Kind: KindForbidden, Message: "workspace belongs to a different caller", Err: flushErr}
			default:
				c.deps.Logger.WarnContext(ctx, "workspace persistence flush after write failed", "session_id", sessionID, "path", cleanRel, "error", flushErr)
			}
		} else if res.Written > 0 || res.Deleted > 0 {
			c.deps.Logger.DebugContext(ctx, "workspace persisted after file write", "session_id", sessionID, "written", res.Written, "deleted", res.Deleted)
		}
	}
	return cleanRel, nil
}

// ReadSessionFile reads raw bytes (up to MaxWorkspaceFileBytes) from relPath
// inside sessionID's confined workspace after verifying ownership.
func (c *Coordinator) ReadSessionFile(ctx context.Context, sessionID, relPath string, caller auth.CallerIdentity) ([]byte, string, error) {
	sess, err := c.GetSessionMetadata(ctx, sessionID, caller)
	if err != nil {
		return nil, "", err
	}
	cleanRel, err := sanitizeWorkspaceRelPath(relPath, false)
	if err != nil {
		return nil, "", &Error{Code: "invalid_path", Kind: KindInvalidRequest, Message: err.Error(), Err: err}
	}
	if c.deps.WorkspaceStore.Enabled() && !c.isTurnActive(sessionID) {
		dir, dirErr := c.deps.Hands.PrepareWorkspace(ctx, sessionID)
		if dirErr != nil {
			c.deps.Logger.ErrorContext(ctx, "prepare workspace before read failed", "session_id", sessionID, "path", cleanRel, "error", dirErr)
			return nil, "", &Error{Code: "workspace_error", Kind: KindInternal, Message: "failed to prepare workspace", Err: dirErr}
		}
		if _, hydErr := c.hydrateWorkspace(ctx, sess, dir); hydErr != nil {
			return nil, "", hydErr
		}
	}
	var data []byte
	if br, ok := c.deps.Hands.(hands.BoundedFileReader); ok {
		data, err = br.ReadFileBounded(ctx, sessionID, cleanRel, MaxWorkspaceFileBytes)
	} else {
		data, err = c.deps.Hands.ReadFile(ctx, sessionID, cleanRel)
	}
	if err != nil {
		switch {
		case errors.Is(err, hands.ErrPathEscape):
			return nil, "", &Error{Code: "invalid_path", Kind: KindInvalidRequest, Message: "invalid workspace file path", Err: err}
		case errors.Is(err, hands.ErrNotRegularFile):
			return nil, "", &Error{Code: "invalid_path", Kind: KindInvalidRequest, Message: "workspace path must be a regular file", Err: err}
		case errors.Is(err, hands.ErrFileTooLarge):
			return nil, "", &Error{Code: "file_too_large", Kind: KindTooLarge, Message: fmt.Sprintf("file exceeds maximum size of %d bytes", MaxWorkspaceFileBytes), Err: err}
		case errors.Is(err, os.ErrNotExist):
			return nil, "", &Error{Code: "not_found", Kind: KindNotFound, Message: "workspace file not found", Err: err}
		default:
			c.deps.Logger.ErrorContext(ctx, "read session file failed", "session_id", sessionID, "path", cleanRel, "error", err)
			return nil, "", &Error{Code: "workspace_error", Kind: KindInternal, Message: "failed to read workspace file", Err: err}
		}
	}
	if len(data) > MaxWorkspaceFileBytes {
		return nil, "", &Error{Code: "file_too_large", Kind: KindTooLarge, Message: fmt.Sprintf("file exceeds maximum size of %d bytes", MaxWorkspaceFileBytes)}
	}
	return data, cleanRel, nil
}

func sanitizeWorkspaceRelPath(raw string, forbidAgentsDir bool) (string, error) {
	p := strings.TrimSpace(raw)
	if p == "" || strings.ContainsRune(p, 0) {
		return "", errors.New("file path is required")
	}
	if strings.HasPrefix(p, "/") || strings.HasPrefix(p, "\\") {
		return "", errors.New("file path must be relative to workspace")
	}
	cleaned := filepath.Clean(p)
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, ".."+string(filepath.Separator)) || filepath.IsAbs(cleaned) {
		return "", errors.New("invalid workspace file path")
	}
	slashed := filepath.ToSlash(cleaned)
	if forbidAgentsDir && (slashed == ".agents" || strings.HasPrefix(slashed, ".agents/")) {
		return "", errors.New("writes under .agents/ are not permitted")
	}
	return slashed, nil
}

func (c *Coordinator) genAI() *telemetry.GenAI {
	if c.deps.Telemetry == nil {
		return nil
	}
	return c.deps.Telemetry.GenAI
}

func (c *Coordinator) hydrateWorkspace(ctx context.Context, sess state.Session, workDir string) (hands.WorkspaceSnapshot, error) {
	if !c.deps.WorkspaceStore.Enabled() {
		return hands.WorkspaceSnapshot{}, nil
	}
	snap, err := c.deps.WorkspaceStore.Hydrate(ctx, sess.SessionID, sess.OwnerSubject, workDir)
	if err != nil {
		if errors.Is(err, hands.ErrWorkspaceTenantMismatch) {
			return hands.WorkspaceSnapshot{}, &Error{Code: "forbidden", Kind: KindForbidden, Message: "workspace belongs to a different caller", Err: err}
		}
		c.deps.Logger.ErrorContext(ctx, "hydrate workspace failed", "session_id", sess.SessionID, "error", err)
		return hands.WorkspaceSnapshot{}, &Error{Code: "workspace_error", Kind: KindInternal, Message: "failed to hydrate session workspace", Err: err}
	}
	return snap, nil
}

func (c *Coordinator) flushWorkspaceOnTurn(
	ctx context.Context,
	genAI *telemetry.GenAI,
	sess state.Session,
	workDir string,
	baseline hands.WorkspaceSnapshot,
) (TurnOutcome, bool) {
	if !c.deps.WorkspaceStore.Enabled() || strings.TrimSpace(workDir) == "" {
		return TurnOutcome{}, false
	}
	flushCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), workspaceFlushTimeout)
	defer cancel()

	res, err := c.deps.WorkspaceStore.Flush(flushCtx, sess.SessionID, sess.OwnerSubject, workDir, baseline, c.workspaceFileScreener(genAI, sess.SessionID))
	if err != nil {
		if errors.Is(err, hands.ErrWorkspaceContentBlocked) {
			return TurnOutcome{
				GuardrailBlocked: true,
				BlockStage:       guardrails.StageToolOutput,
				BlockReason:      "workspace_persistence_blocked",
				BlockFilters:     []string{},
				BlockMessage:     "Workspace file persistence blocked by Model Armor guardrail.",
			}, true
		}
		c.deps.Logger.WarnContext(flushCtx, "workspace persistence flush failed", "session_id", sess.SessionID, "error", err)
		return TurnOutcome{}, false
	}
	if res.Written > 0 || res.Deleted > 0 || res.SkippedBinary > 0 || res.SkippedSymlinks > 0 {
		c.deps.Logger.InfoContext(flushCtx, "workspace_flushed",
			"session_id", sess.SessionID,
			"written", res.Written,
			"deleted", res.Deleted,
			"unchanged", res.Unchanged,
			"skipped_binary", res.SkippedBinary,
			"skipped_symlinks", res.SkippedSymlinks,
		)
	}
	return TurnOutcome{}, false
}
