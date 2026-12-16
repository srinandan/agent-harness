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
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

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
	cleanRel, _, err := c.WriteSessionFileFrom(ctx, sessionID, relPath, caller, func() ([]byte, error) {
		return data, nil
	})
	return cleanRel, err
}

// WriteSessionFileFrom validates sessionID, relPath, and caller ownership under
// the per-session turn lock BEFORE invoking readData, preventing unauthenticated
// or cross-owner callers from forcing large upload buffers (C-4) while avoiding
// duplicate session metadata lookups.
func (c *Coordinator) WriteSessionFileFrom(
	ctx context.Context,
	sessionID, relPath string,
	caller auth.CallerIdentity,
	readData func() ([]byte, error),
) (string, int, error) {
	if err := state.ValidateSessionID(sessionID); err != nil {
		return "", 0, &Error{Code: "invalid_session_id", Kind: KindInvalidRequest, Message: "invalid session_id format", Err: err}
	}
	cleanRel, err := sanitizeWorkspaceRelPath(relPath, true)
	if err != nil {
		return "", 0, &Error{Code: "invalid_path", Kind: KindInvalidRequest, Message: err.Error(), Err: err}
	}
	releaseTurn, err := c.AcquireSessionTurn(ctx, sessionID)
	if err != nil {
		return "", 0, &Error{Code: "request_canceled", Kind: KindCanceled, Message: "canceled while waiting for active turn on session", Err: err}
	}
	defer releaseTurn()

	sess, err := c.GetSessionMetadata(ctx, sessionID, caller)
	if err != nil {
		return "", 0, err
	}
	data, err := readData()
	if err != nil {
		return "", 0, err
	}
	writtenPath, err := c.writeSessionFileWithSession(ctx, sess, cleanRel, data, true)
	if err != nil {
		return "", 0, err
	}
	return writtenPath, len(data), nil
}

// WriteSessionFileLocked writes raw bytes into relPath inside sessionID's
// confined workspace for callers that already hold AcquireSessionTurn (e.g.,
// A2A inline FilePart staging, whose turn-end flush persists staged files).
func (c *Coordinator) WriteSessionFileLocked(ctx context.Context, sessionID, relPath string, data []byte, caller auth.CallerIdentity) (string, error) {
	cleanRel, err := sanitizeWorkspaceRelPath(relPath, true)
	if err != nil {
		return "", &Error{Code: "invalid_path", Kind: KindInvalidRequest, Message: err.Error(), Err: err}
	}
	sess, err := c.GetSessionMetadata(ctx, sessionID, caller)
	if err != nil {
		return "", err
	}
	return c.writeSessionFileWithSession(ctx, sess, cleanRel, data, false)
}

func (c *Coordinator) writeSessionFileWithSession(ctx context.Context, sess state.Session, cleanRel string, data []byte, flushAfterWrite bool) (string, error) {
	sessionID := sess.SessionID
	if len(data) > MaxWorkspaceFileBytes {
		return "", &Error{Code: "file_too_large", Kind: KindTooLarge, Message: fmt.Sprintf("file exceeds maximum size of %d bytes", MaxWorkspaceFileBytes)}
	}

	// S5(d): Screen UTF-8 uploaded content via Model Armor / guardrails BEFORE
	// writing to disk so blocked uploads (including locked A2A FileParts) never
	// pollute the local workspace or reach the Brain.
	if isUTF8TextBytes(data) {
		if screener := c.workspaceFileScreener(c.genAI(), sess.SessionID); screener != nil {
			if err := screener.ScreenWorkspaceFile(ctx, cleanRel, string(data)); err != nil {
				return "", &Error{Code: "guardrail_blocked", Kind: KindForbidden, Message: "workspace file blocked by Model Armor guardrail", Err: err}
			}
		}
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
		if dir == "" {
			var dirErr error
			dir, dirErr = c.deps.Hands.PrepareWorkspace(ctx, sessionID)
			if dirErr != nil {
				c.deps.Logger.ErrorContext(ctx, "prepare workspace for quota check failed", "session_id", sessionID, "path", cleanRel, "error", dirErr)
				return "", &Error{Code: "workspace_error", Kind: KindInternal, Message: "failed to prepare workspace", Err: dirErr}
			}
		}
		used, sizeErr := hands.WorkspaceDirSize(dir)
		if sizeErr != nil {
			c.deps.Logger.ErrorContext(ctx, "measure workspace size for quota check failed", "session_id", sessionID, "path", cleanRel, "error", sizeErr)
			return "", &Error{Code: "workspace_error", Kind: KindInternal, Message: "failed to measure session workspace size", Err: sizeErr}
		}
		var existingSize int64
		if resolved, resErr := hands.ResolvePath(dir, cleanRel); resErr == nil {
			if info, statErr := os.Lstat(resolved); statErr == nil && info.Mode().IsRegular() {
				existingSize = info.Size()
			}
		}
		if used-existingSize+int64(len(data)) > c.deps.MaxWorkspaceBytesPerSession {
			return "", &Error{
				Code:    "workspace_quota_exceeded",
				Kind:    KindTooLarge,
				Message: fmt.Sprintf("session workspace exceeds maximum quota of %d bytes", c.deps.MaxWorkspaceBytesPerSession),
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
				c.reconcileWorkspaceAfterAbort(ctx, sess, workDir, baseline)
				return "", &Error{Code: "guardrail_blocked", Kind: KindForbidden, Message: "workspace file blocked by Model Armor guardrail", Err: flushErr}
			case errors.Is(flushErr, hands.ErrWorkspaceTenantMismatch):
				return "", &Error{Code: "forbidden", Kind: KindForbidden, Message: "workspace belongs to a different caller", Err: flushErr}
			case errors.Is(flushErr, hands.ErrWorkspaceConflict):
				c.reconcileWorkspaceAfterAbort(ctx, sess, workDir, baseline)
				return "", &Error{Code: "workspace_conflict", Kind: KindConflict, Message: "workspace was modified concurrently; retry the request", Err: flushErr}
			default:
				c.deps.Logger.WarnContext(ctx, "workspace persistence flush after write failed", "session_id", sessionID, "path", cleanRel, "error", flushErr)
			}
		} else if res.Written > 0 || res.Deleted > 0 {
			c.deps.Logger.DebugContext(ctx, "workspace persisted after file write", "session_id", sessionID, "written", res.Written, "deleted", res.Deleted)
		}
	}
	return cleanRel, nil
}

// ReadSessionFile acquires the per-session turn lock (S5a) and reads raw bytes
// (up to MaxWorkspaceFileBytes) from relPath inside sessionID's confined
// workspace after verifying ownership and hydrating persisted state if needed.
func (c *Coordinator) ReadSessionFile(ctx context.Context, sessionID, relPath string, caller auth.CallerIdentity) ([]byte, string, error) {
	if err := state.ValidateSessionID(sessionID); err != nil {
		return nil, "", &Error{Code: "invalid_session_id", Kind: KindInvalidRequest, Message: "invalid session_id format", Err: err}
	}
	releaseTurn, err := c.AcquireSessionTurn(ctx, sessionID)
	if err != nil {
		return nil, "", &Error{Code: "request_canceled", Kind: KindCanceled, Message: "canceled while waiting for active turn on session", Err: err}
	}
	defer releaseTurn()

	return c.readSessionFile(ctx, sessionID, relPath, caller, true)
}

// ReadSessionFileLocked reads raw bytes (up to MaxWorkspaceFileBytes) from
// relPath for callers that ALREADY hold AcquireSessionTurn (for example,
// loading A2A output artifacts inside RunTurn's AfterExecute hook).
func (c *Coordinator) ReadSessionFileLocked(ctx context.Context, sessionID, relPath string, caller auth.CallerIdentity) ([]byte, string, error) {
	return c.readSessionFile(ctx, sessionID, relPath, caller, false)
}

func (c *Coordinator) readSessionFile(ctx context.Context, sessionID, relPath string, caller auth.CallerIdentity, allowRemoteHydrate bool) ([]byte, string, error) {
	sess, err := c.GetSessionMetadata(ctx, sessionID, caller)
	if err != nil {
		return nil, "", err
	}
	cleanRel, err := sanitizeWorkspaceRelPath(relPath, true)
	if err != nil {
		return nil, "", &Error{Code: "invalid_path", Kind: KindInvalidRequest, Message: err.Error(), Err: err}
	}
	if allowRemoteHydrate && c.deps.WorkspaceStore.Enabled() {
		dir, dirErr := c.deps.Hands.PrepareWorkspace(ctx, sessionID)
		if dirErr != nil {
			c.deps.Logger.ErrorContext(ctx, "prepare workspace before read failed", "session_id", sessionID, "path", cleanRel, "error", dirErr)
			return nil, "", &Error{Code: "workspace_error", Kind: KindInternal, Message: "failed to prepare workspace", Err: dirErr}
		}
		if hydrator, ok := c.deps.WorkspaceStore.(hands.WorkspaceFileHydrator); ok {
			if _, hydErr := hydrator.HydrateFile(ctx, sess.SessionID, sess.OwnerSubject, dir, cleanRel); hydErr != nil {
				if errors.Is(hydErr, hands.ErrWorkspaceTenantMismatch) {
					return nil, "", &Error{Code: "forbidden", Kind: KindForbidden, Message: "workspace belongs to a different caller", Err: hydErr}
				}
				c.deps.Logger.ErrorContext(ctx, "hydrate single workspace file failed", "session_id", sess.SessionID, "path", cleanRel, "error", hydErr)
				return nil, "", &Error{Code: "workspace_error", Kind: KindInternal, Message: "failed to hydrate session workspace", Err: hydErr}
			}
		} else if _, hydErr := c.hydrateWorkspace(ctx, sess, dir); hydErr != nil {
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

func isUTF8TextBytes(data []byte) bool {
	return bytes.IndexByte(data, 0) < 0 && utf8.Valid(data)
}

// reconcileWorkspaceAfterAbort evicts local workspace state when a turn is
// guardrail-blocked or aborted so dirty/blocked files left on local disk can
// never poison subsequent turns on this replica (S5d). When durable workspace
// persistence is enabled, the next turn or ReadSessionFile re-hydrates clean
// pre-turn state from WorkspaceStore.
func (c *Coordinator) reconcileWorkspaceAfterAbort(ctx context.Context, sess state.Session, _ string, _ hands.WorkspaceSnapshot) {
	if !c.deps.WorkspaceStore.Enabled() || strings.TrimSpace(sess.SessionID) == "" {
		return
	}
	cleanCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if err := c.deps.Hands.RemoveWorkspace(cleanCtx, sess.SessionID); err != nil {
		c.deps.Logger.WarnContext(cleanCtx, "reconcile local workspace after aborted turn failed", "session_id", sess.SessionID, "error", err)
	}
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
		return "", errors.New("access under .agents/ is not permitted")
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
		if errors.Is(err, hands.ErrWorkspaceConflict) {
			c.deps.Logger.WarnContext(flushCtx, "workspace persistence flush conflicted with concurrent writer", "session_id", sess.SessionID, "error", err)
			return TurnOutcome{}, false
		}
		c.deps.Logger.WarnContext(flushCtx, "workspace persistence flush failed", "session_id", sess.SessionID, "error", err)
		return TurnOutcome{}, false
	}
	if res.Written > 0 || res.Deleted > 0 || res.SkippedBinary > 0 || res.SkippedSymlinks > 0 || res.SkippedOversized > 0 {
		c.deps.Logger.InfoContext(flushCtx, "workspace_flushed",
			"session_id", sess.SessionID,
			"written", res.Written,
			"deleted", res.Deleted,
			"unchanged", res.Unchanged,
			"skipped_binary", res.SkippedBinary,
			"skipped_symlinks", res.SkippedSymlinks,
			"skipped_oversized", res.SkippedOversized,
		)
	}
	return TurnOutcome{}, false
}
