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
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/srinandan/agent-harness/internal/auth"
	"github.com/srinandan/agent-harness/internal/brain"
	"github.com/srinandan/agent-harness/internal/guardrails"
	"github.com/srinandan/agent-harness/internal/hands"
	"github.com/srinandan/agent-harness/internal/providers"
	"github.com/srinandan/agent-harness/internal/state"
)

type memWorkspaceStore struct {
	mu                sync.Mutex
	owners            map[string]string
	files             map[string]map[string]string // sessionID -> relPath -> content
	hydrateCalls      int
	hydrateFileCalls  int
	flushCalls        int
	deleteCalls       int
	cleanLeftoverCall int
	hydrateErr        error
	flushErr          error
	deleteErr         error
}

func newMemWorkspaceStore() *memWorkspaceStore {
	return &memWorkspaceStore{
		owners: make(map[string]string),
		files:  make(map[string]map[string]string),
	}
}

func (*memWorkspaceStore) Enabled() bool { return true }

func (m *memWorkspaceStore) Hydrate(_ context.Context, sessionID, ownerSubject, sessionDir string) (hands.WorkspaceSnapshot, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.hydrateCalls++
	if m.hydrateErr != nil {
		return hands.WorkspaceSnapshot{}, m.hydrateErr
	}
	owner := strings.TrimSpace(ownerSubject)
	if storedOwner, ok := m.owners[sessionID]; ok && storedOwner != owner {
		return hands.WorkspaceSnapshot{}, hands.ErrWorkspaceTenantMismatch
	}
	snap := hands.WorkspaceSnapshot{
		OwnerSubject: owner,
		Hydrated:     true,
		Files:        make(map[string]string),
	}
	for rel, content := range m.files[sessionID] {
		dst := filepath.Join(sessionDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(dst), 0o750); err != nil {
			return hands.WorkspaceSnapshot{}, err
		}
		if err := os.WriteFile(dst, []byte(content), 0o600); err != nil {
			return hands.WorkspaceSnapshot{}, err
		}
		sum := sha256.Sum256([]byte(content))
		snap.Files[rel] = hex.EncodeToString(sum[:])
	}
	return snap, nil
}

func (m *memWorkspaceStore) Flush(ctx context.Context, sessionID, ownerSubject, sessionDir string, baseline hands.WorkspaceSnapshot, screener hands.ContentScreener) (hands.FlushResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.flushCalls++
	if m.flushErr != nil {
		return hands.FlushResult{}, m.flushErr
	}
	owner := strings.TrimSpace(ownerSubject)
	if storedOwner, ok := m.owners[sessionID]; ok && storedOwner != owner {
		return hands.FlushResult{}, hands.ErrWorkspaceTenantMismatch
	}

	current := make(map[string]string)
	currentContent := make(map[string]string)
	var dirty []string
	var res hands.FlushResult
	err := filepath.WalkDir(sessionDir, func(p string, d os.DirEntry, walkErr error) error {
		if walkErr != nil || p == sessionDir {
			return walkErr
		}
		rel, _ := filepath.Rel(sessionDir, p)
		slashRel := filepath.ToSlash(rel)
		if slashRel == ".agents" || strings.HasPrefix(slashRel, ".agents/") {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			return nil
		}
		data, rErr := os.ReadFile(p)
		if rErr != nil {
			return rErr
		}
		sum := sha256.Sum256(data)
		digest := hex.EncodeToString(sum[:])
		current[slashRel] = digest
		currentContent[slashRel] = string(data)
		if baseline.Files[slashRel] == digest {
			res.Unchanged++
		} else {
			dirty = append(dirty, slashRel)
		}
		return nil
	})
	if err != nil {
		return hands.FlushResult{}, err
	}

	if screener != nil {
		for _, rel := range dirty {
			if sErr := screener.ScreenWorkspaceFile(ctx, rel, currentContent[rel]); sErr != nil {
				return hands.FlushResult{}, sErr
			}
		}
	}

	if m.files[sessionID] == nil {
		m.files[sessionID] = make(map[string]string)
	}
	m.owners[sessionID] = owner
	for _, rel := range dirty {
		m.files[sessionID][rel] = currentContent[rel]
		res.Written++
	}
	for rel := range baseline.Files {
		if _, ok := current[rel]; !ok {
			delete(m.files[sessionID], rel)
			res.Deleted++
		}
	}
	res.Snapshot = hands.WorkspaceSnapshot{OwnerSubject: owner, Hydrated: true, Files: current}
	return res, nil
}

func (m *memWorkspaceStore) HydrateFile(_ context.Context, sessionID, ownerSubject, sessionDir, relPath string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.hydrateFileCalls++
	if m.hydrateErr != nil {
		return false, m.hydrateErr
	}
	owner := strings.TrimSpace(ownerSubject)
	if storedOwner, ok := m.owners[sessionID]; ok && storedOwner != owner {
		return false, hands.ErrWorkspaceTenantMismatch
	}
	content, ok := m.files[sessionID][relPath]
	if !ok {
		return false, nil
	}
	dst := filepath.Join(sessionDir, filepath.FromSlash(relPath))
	if err := os.MkdirAll(filepath.Dir(dst), 0o750); err != nil {
		return false, err
	}
	if err := os.WriteFile(dst, []byte(content), 0o600); err != nil {
		return false, err
	}
	return true, nil
}

func (m *memWorkspaceStore) CleanLeftover(_ context.Context, sessionID, ownerSubject string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.cleanLeftoverCall++
	if m.deleteErr != nil {
		return m.deleteErr
	}
	owner := strings.TrimSpace(ownerSubject)
	if storedOwner, ok := m.owners[sessionID]; ok && storedOwner != owner && storedOwner != "" {
		return hands.ErrWorkspaceTenantMismatch
	}
	delete(m.files, sessionID)
	delete(m.owners, sessionID)
	return nil
}

func (m *memWorkspaceStore) Delete(_ context.Context, sessionID, ownerSubject string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.deleteCalls++
	if m.deleteErr != nil {
		return m.deleteErr
	}
	owner := strings.TrimSpace(ownerSubject)
	if storedOwner, ok := m.owners[sessionID]; ok && storedOwner != owner {
		return hands.ErrWorkspaceTenantMismatch
	}
	delete(m.files, sessionID)
	delete(m.owners, sessionID)
	return nil
}

func (m *memWorkspaceStore) snapshot(sessionID string) map[string]string {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make(map[string]string, len(m.files[sessionID]))
	for k, v := range m.files[sessionID] {
		out[k] = v
	}
	return out
}

type wsFuncHarness struct {
	run func(ctx context.Context, req brain.TurnRequest, emit func(brain.Event)) (brain.TurnResult, error)
}

func (wsFuncHarness) Name() string                { return "ws-fake" }
func (wsFuncHarness) Start(context.Context) error { return nil }
func (wsFuncHarness) Close() error                { return nil }
func (h wsFuncHarness) RunTurn(ctx context.Context, req brain.TurnRequest, emit func(brain.Event)) (brain.TurnResult, error) {
	return h.run(ctx, req, emit)
}

type wsToolGuardrail struct {
	blockSubstr string
	err         error
}

func (wsToolGuardrail) Enabled() bool { return true }
func (wsToolGuardrail) ScreenUserPrompt(context.Context, string) (guardrails.Decision, error) {
	return guardrails.Decision{Allowed: true, Stage: guardrails.StageUserPrompt}, nil
}
func (wsToolGuardrail) ScreenModelResponse(context.Context, string, string) (guardrails.Decision, error) {
	return guardrails.Decision{Allowed: true, Stage: guardrails.StageModelResponse}, nil
}
func (g wsToolGuardrail) ScreenToolOutput(_ context.Context, _, output string) (guardrails.Decision, error) {
	if g.err != nil {
		return guardrails.Decision{}, g.err
	}
	if g.blockSubstr != "" && strings.Contains(output, g.blockSubstr) {
		return guardrails.Decision{
			Allowed:        false,
			Stage:          guardrails.StageToolOutput,
			Reason:         "blocked secret in workspace file",
			MatchedFilters: []string{"sdp:secret"},
		}, nil
	}
	return guardrails.Decision{Allowed: true, Stage: guardrails.StageToolOutput}, nil
}

func TestCoordinatorWorkspacePersistenceLifecycleAcrossRestart(t *testing.T) {
	ctx := context.Background()
	memState := state.NewInMemoryStore()
	wsStore := newMemWorkspaceStore()
	alice := auth.CallerIdentity{Subject: "accounts.google.com:alice"}

	// Replica 1 writes two files during Turn 1.
	coord1 := New(Dependencies{
		Sessions:       memState,
		Memories:       memState,
		Hands:          hands.NewLocalExecutor(t.TempDir()),
		WorkspaceStore: wsStore,
		Harness: wsFuncHarness{run: func(_ context.Context, req brain.TurnRequest, _ func(brain.Event)) (brain.TurnResult, error) {
			if err := os.MkdirAll(filepath.Join(req.WorkDir, "notes"), 0o750); err != nil {
				return brain.TurnResult{}, err
			}
			if err := os.WriteFile(filepath.Join(req.WorkDir, "notes/plan.md"), []byte("step 1"), 0o600); err != nil {
				return brain.TurnResult{}, err
			}
			if err := os.WriteFile(filepath.Join(req.WorkDir, "temp.txt"), []byte("ephemeral"), 0o600); err != nil {
				return brain.TurnResult{}, err
			}
			return brain.TurnResult{Model: "auto", FinalText: "created files"}, nil
		}},
	})
	if !coord1.Health().WorkspacePersistenceEnabled {
		t.Fatal("Health().WorkspacePersistenceEnabled = false, want true")
	}

	sess, outcome, err := coord1.RunTurn(ctx, RunTurnRequest{
		SessionID:       "sess_persist_01",
		Message:         "create notes",
		CreateIfMissing: true,
		Options:         TurnOptions{Caller: alice},
	}, TurnCallbacks{})
	if err != nil || outcome.Err != nil {
		t.Fatalf("Turn 1 failed: err=%v outcome=%+v", err, outcome)
	}
	persisted := wsStore.snapshot(sess.SessionID)
	if persisted["notes/plan.md"] != "step 1" || persisted["temp.txt"] != "ephemeral" {
		t.Fatalf("unexpected persisted files after Turn 1: %+v", persisted)
	}

	// Replica 2 starts with a brand-new empty workspace root (simulating cold start).
	var sawHydratedPlan string
	coord2 := New(Dependencies{
		Sessions:       memState,
		Memories:       memState,
		Hands:          hands.NewLocalExecutor(t.TempDir()),
		WorkspaceStore: wsStore,
		Harness: wsFuncHarness{run: func(_ context.Context, req brain.TurnRequest, _ func(brain.Event)) (brain.TurnResult, error) {
			b, rErr := os.ReadFile(filepath.Join(req.WorkDir, "notes/plan.md"))
			if rErr != nil {
				return brain.TurnResult{}, fmt.Errorf("expected hydrated notes/plan.md: %w", rErr)
			}
			sawHydratedPlan = string(b)
			if err := os.WriteFile(filepath.Join(req.WorkDir, "notes/plan.md"), []byte("step 1 + step 2"), 0o600); err != nil {
				return brain.TurnResult{}, err
			}
			if err := os.Remove(filepath.Join(req.WorkDir, "temp.txt")); err != nil {
				return brain.TurnResult{}, err
			}
			return brain.TurnResult{Model: "auto", FinalText: "updated plan"}, nil
		}},
	})

	// ReadSessionFile on cold replica hydrates and returns the persisted file.
	data, rel, err := coord2.ReadSessionFile(ctx, sess.SessionID, "notes/plan.md", alice)
	if err != nil || rel != "notes/plan.md" || string(data) != "step 1" {
		t.Fatalf("ReadSessionFile on cold replica = (%q, %q, %v)", string(data), rel, err)
	}

	// Turn 2 on cold replica modifies notes/plan.md and deletes temp.txt.
	_, outcome2, err := coord2.RunTurn(ctx, RunTurnRequest{
		SessionID: sess.SessionID,
		Message:   "update notes",
		Options:   TurnOptions{Caller: alice},
	}, TurnCallbacks{})
	if err != nil || outcome2.Err != nil {
		t.Fatalf("Turn 2 failed: err=%v outcome=%+v", err, outcome2)
	}
	if sawHydratedPlan != "step 1" {
		t.Fatalf("Turn 2 saw hydrated plan %q, want \"step 1\"", sawHydratedPlan)
	}
	persisted2 := wsStore.snapshot(sess.SessionID)
	if persisted2["notes/plan.md"] != "step 1 + step 2" || len(persisted2) != 1 {
		t.Fatalf("unexpected persisted files after Turn 2: %+v", persisted2)
	}

	// WriteSessionFile persists directly to WorkspaceStore.
	if _, err := coord2.WriteSessionFile(ctx, sess.SessionID, "uploads/input.csv", []byte("x,y\n1,2\n"), alice); err != nil {
		t.Fatalf("WriteSessionFile failed: %v", err)
	}
	if wsStore.snapshot(sess.SessionID)["uploads/input.csv"] != "x,y\n1,2\n" {
		t.Fatalf("WriteSessionFile did not flush to store: %+v", wsStore.snapshot(sess.SessionID))
	}

	// DeleteSession cleans up persisted workspace files as well as session metadata.
	if err := coord2.DeleteSession(ctx, sess.SessionID, alice); err != nil {
		t.Fatalf("DeleteSession failed: %v", err)
	}
	if len(wsStore.snapshot(sess.SessionID)) != 0 || wsStore.deleteCalls != 1 {
		t.Fatalf("expected persisted files deleted, snapshot=%+v deleteCalls=%d", wsStore.snapshot(sess.SessionID), wsStore.deleteCalls)
	}
}

func TestCoordinatorWorkspacePersistenceScreeningAndPauseFlush(t *testing.T) {
	ctx := context.Background()
	alice := auth.CallerIdentity{Subject: "accounts.google.com:alice"}

	t.Run("turn-end guardrail blocks dirty file persistence fail-closed", func(t *testing.T) {
		memState := state.NewInMemoryStore()
		wsStore := newMemWorkspaceStore()
		coord := New(Dependencies{
			Sessions:       memState,
			Memories:       memState,
			Hands:          hands.NewLocalExecutor(t.TempDir()),
			WorkspaceStore: wsStore,
			Guardrail:      wsToolGuardrail{blockSubstr: "HARNESS-SECRET"},
			Harness: wsFuncHarness{run: func(_ context.Context, req brain.TurnRequest, _ func(brain.Event)) (brain.TurnResult, error) {
				_ = os.WriteFile(filepath.Join(req.WorkDir, "leak.txt"), []byte("token=HARNESS-SECRET-ABCD1234"), 0o600)
				return brain.TurnResult{Model: "auto", FinalText: "saved"}, nil
			}},
		})

		sess, outcome, err := coord.RunTurn(ctx, RunTurnRequest{
			SessionID:       "sess_screen_01",
			Message:         "save file",
			CreateIfMissing: true,
			Options:         TurnOptions{Caller: alice},
		}, TurnCallbacks{})
		if err != nil {
			t.Fatalf("RunTurn err = %v", err)
		}
		if !outcome.GuardrailBlocked || outcome.BlockStage != guardrails.StageToolOutput {
			t.Fatalf("expected GuardrailBlocked on tool_output stage, got %+v", outcome)
		}
		if len(wsStore.snapshot(sess.SessionID)) != 0 {
			t.Fatalf("blocked file must not be written to WorkspaceStore: %+v", wsStore.snapshot(sess.SessionID))
		}
	})

	t.Run("WriteSessionFile guardrail block fails closed and cleans up local file", func(t *testing.T) {
		memState := state.NewInMemoryStore()
		wsStore := newMemWorkspaceStore()
		wsRoot := t.TempDir()
		coord := New(Dependencies{
			Sessions:       memState,
			Memories:       memState,
			Hands:          hands.NewLocalExecutor(wsRoot),
			WorkspaceStore: wsStore,
			Guardrail:      wsToolGuardrail{blockSubstr: "HARNESS-SECRET"},
			Harness:        brain.StubHarness{},
		})
		sess, err := coord.CreateSession(ctx, CreateSessionRequest{SessionID: "sess_put_block", OwnerSubject: alice.Subject})
		if err != nil {
			t.Fatalf("CreateSession: %v", err)
		}
		_, err = coord.WriteSessionFile(ctx, sess.SessionID, "bad.txt", []byte("HARNESS-SECRET-99999999"), alice)
		var ce *Error
		if !errors.As(err, &ce) || ce.Kind != KindForbidden || ce.Code != "guardrail_blocked" {
			t.Fatalf("WriteSessionFile err = %v, want KindForbidden guardrail_blocked", err)
		}
		if len(wsStore.snapshot(sess.SessionID)) != 0 {
			t.Fatalf("blocked file must not be persisted: %+v", wsStore.snapshot(sess.SessionID))
		}
		if _, statErr := os.Stat(filepath.Join(wsRoot, sess.SessionID, "bad.txt")); !os.IsNotExist(statErr) {
			t.Fatalf("blocked file should be removed locally, statErr=%v", statErr)
		}
	})

	t.Run("guardrail screening error respects fail-closed vs fail-open", func(t *testing.T) {
		for _, failOpen := range []bool{false, true} {
			memState := state.NewInMemoryStore()
			wsStore := newMemWorkspaceStore()
			coord := New(Dependencies{
				Sessions:          memState,
				Memories:          memState,
				Hands:             hands.NewLocalExecutor(t.TempDir()),
				WorkspaceStore:    wsStore,
				Guardrail:         wsToolGuardrail{err: errors.New("model armor unavailable")},
				GuardrailFailOpen: failOpen,
				Harness:           brain.StubHarness{},
			})
			sess, _ := coord.CreateSession(ctx, CreateSessionRequest{SessionID: "sess_err_mode1", OwnerSubject: alice.Subject})
			_, err := coord.WriteSessionFile(ctx, sess.SessionID, "note.txt", []byte("hello"), alice)
			if failOpen && err != nil {
				t.Fatalf("fail-open WriteSessionFile err = %v, want nil", err)
			}
			if !failOpen && err == nil {
				t.Fatal("fail-closed WriteSessionFile err = nil, want guardrail_blocked")
			}
		}
	})

	t.Run("plan approval pause flushes BeforeExecute staged files", func(t *testing.T) {
		memState := state.NewInMemoryStore()
		wsStore := newMemWorkspaceStore()
		coord := New(Dependencies{
			Sessions:       memState,
			Memories:       memState,
			Hands:          hands.NewLocalExecutor(t.TempDir()),
			WorkspaceStore: wsStore,
			Harness: wsFuncHarness{run: func(_ context.Context, _ brain.TurnRequest, _ func(brain.Event)) (brain.TurnResult, error) {
				return brain.TurnResult{Model: "auto", FinalText: `{"steps":["read brief"],"acceptance_criteria":["done"]}`}, nil
			}},
		})
		sess, outcome, err := coord.RunTurn(ctx, RunTurnRequest{
			SessionID:       "sess_plan_flush",
			Message:         "plan it",
			CreateIfMissing: true,
			Options: TurnOptions{
				Caller:              alice,
				ExecutionMode:       ExecutionModePlanExecuteReview,
				RequirePlanApproval: true,
			},
			BeforeExecute: func(c context.Context, s state.Session, msg string) (context.Context, string, func(), error) {
				_, wErr := coord.WriteSessionFileLocked(c, s.SessionID, "uploads/brief.txt", []byte("project brief"), alice)
				return c, msg, nil, wErr
			},
		}, TurnCallbacks{})
		if err != nil || !outcome.PlanPendingApproval {
			t.Fatalf("expected PlanPendingApproval, err=%v outcome=%+v", err, outcome)
		}
		if wsStore.snapshot(sess.SessionID)["uploads/brief.txt"] != "project brief" {
			t.Fatalf("expected staged file flushed before plan approval pause, got %+v", wsStore.snapshot(sess.SessionID))
		}
	})

	t.Run("cross-tenant hydrate error maps to KindForbidden", func(t *testing.T) {
		memState := state.NewInMemoryStore()
		wsStore := newMemWorkspaceStore()
		wsStore.hydrateErr = hands.ErrWorkspaceTenantMismatch
		coord := New(Dependencies{
			Sessions:       memState,
			Memories:       memState,
			Hands:          hands.NewLocalExecutor(t.TempDir()),
			WorkspaceStore: wsStore,
			Harness:        brain.StubHarness{},
		})
		sess, _ := coord.CreateSession(ctx, CreateSessionRequest{SessionID: "sess_tenant_01", OwnerSubject: alice.Subject})
		_, _, err := coord.ReadSessionFile(ctx, sess.SessionID, "a.txt", alice)
		var ce *Error
		if !errors.As(err, &ce) || ce.Kind != KindForbidden {
			t.Fatalf("ReadSessionFile tenant mismatch err = %v, want KindForbidden", err)
		}
		_, _, err = coord.RunTurn(ctx, RunTurnRequest{
			SessionID: sess.SessionID,
			Message:   "hi",
			Options:   TurnOptions{Caller: alice},
		}, TurnCallbacks{})
		if !errors.As(err, &ce) || ce.Kind != KindForbidden {
			t.Fatalf("RunTurn tenant mismatch err = %v, want KindForbidden", err)
		}

		// Non-tenant hydrate error maps to KindInternal workspace_error.
		wsStore.hydrateErr = errors.New("firestore 503")
		_, _, err = coord.ReadSessionFile(ctx, sess.SessionID, "a.txt", alice)
		if !errors.As(err, &ce) || ce.Kind != KindInternal || ce.Code != "workspace_error" {
			t.Fatalf("ReadSessionFile backend err = %v, want KindInternal workspace_error", err)
		}
	})

	t.Run("plan approval pause fails closed when guardrail blocks staged file", func(t *testing.T) {
		memState := state.NewInMemoryStore()
		wsStore := newMemWorkspaceStore()
		handsExec := hands.NewLocalExecutor(t.TempDir())
		coord := New(Dependencies{
			Sessions:       memState,
			Memories:       memState,
			Hands:          handsExec,
			WorkspaceStore: wsStore,
			Guardrail:      wsToolGuardrail{blockSubstr: "HARNESS-SECRET"},
			Harness: wsFuncHarness{run: func(_ context.Context, _ brain.TurnRequest, _ func(brain.Event)) (brain.TurnResult, error) {
				return brain.TurnResult{Model: "auto", FinalText: `{"steps":["step 1"],"acceptance_criteria":["done"]}`}, nil
			}},
		})
		sess, outcome, err := coord.RunTurn(ctx, RunTurnRequest{
			SessionID:       "sess_plan_blk1",
			Message:         "plan it",
			CreateIfMissing: true,
			Options: TurnOptions{
				Caller:              alice,
				ExecutionMode:       ExecutionModePlanExecuteReview,
				RequirePlanApproval: true,
			},
			BeforeExecute: func(c context.Context, s state.Session, msg string) (context.Context, string, func(), error) {
				// Write directly via Hands to simulate a pre-existing/sandbox dirty
				// file (WriteSessionFileLocked now blocks UTF-8 uploads upfront).
				wErr := handsExec.WriteFile(c, s.SessionID, "uploads/secret.txt", []byte("HARNESS-SECRET-11112222"))
				return c, msg, nil, wErr
			},
		}, TurnCallbacks{})
		if err != nil {
			t.Fatalf("RunTurn err = %v", err)
		}
		if !outcome.GuardrailBlocked || outcome.PlanPendingApproval {
			t.Fatalf("expected GuardrailBlocked on plan pause, got %+v", outcome)
		}
		if len(wsStore.snapshot(sess.SessionID)) != 0 {
			t.Fatalf("blocked file must not persist: %+v", wsStore.snapshot(sess.SessionID))
		}
	})

	t.Run("non-guardrail flush and delete errors degrade gracefully without breaking local turn", func(t *testing.T) {
		memState := state.NewInMemoryStore()
		wsStore := newMemWorkspaceStore()
		coord := New(Dependencies{
			Sessions:       memState,
			Memories:       memState,
			Hands:          hands.NewLocalExecutor(t.TempDir()),
			WorkspaceStore: wsStore,
			Harness: wsFuncHarness{run: func(_ context.Context, req brain.TurnRequest, _ func(brain.Event)) (brain.TurnResult, error) {
				_ = os.WriteFile(filepath.Join(req.WorkDir, "out.txt"), []byte("hello"), 0o600)
				return brain.TurnResult{Model: "auto", FinalText: "ok"}, nil
			}},
		})
		sess, _ := coord.CreateSession(ctx, CreateSessionRequest{SessionID: "sess_degrade1", OwnerSubject: alice.Subject})

		// Tenant mismatch on WriteSessionFile flush fails closed with KindForbidden.
		wsStore.flushErr = hands.ErrWorkspaceTenantMismatch
		_, err := coord.WriteSessionFile(ctx, sess.SessionID, "a.txt", []byte("data"), alice)
		var ce *Error
		if !errors.As(err, &ce) || ce.Kind != KindForbidden {
			t.Fatalf("WriteSessionFile tenant mismatch err = %v, want KindForbidden", err)
		}

		// Concurrent write conflict on WriteSessionFile flush fails closed with KindConflict.
		wsStore.flushErr = hands.ErrWorkspaceConflict
		_, err = coord.WriteSessionFile(ctx, sess.SessionID, "a.txt", []byte("data"), alice)
		if !errors.As(err, &ce) || ce.Kind != KindConflict || ce.Code != "workspace_conflict" {
			t.Fatalf("WriteSessionFile conflict err = %v, want KindConflict", err)
		}

		// File-too-large persistence cap error on WriteSessionFile keeps local file usable.
		wsStore.flushErr = hands.ErrWorkspaceFileTooLarge
		if _, err := coord.WriteSessionFile(ctx, sess.SessionID, "big.txt", []byte("large-local-file"), alice); err != nil {
			t.Fatalf("WriteSessionFile with persistence cap error should keep local file: %v", err)
		}

		// Turn-end transient Firestore error logs warning and completes turn.
		_, outcome, err := coord.RunTurn(ctx, RunTurnRequest{
			SessionID: sess.SessionID,
			Message:   "run",
			Options:   TurnOptions{Caller: alice},
		}, TurnCallbacks{})
		if err != nil || outcome.Err != nil || outcome.FinalText != "ok" {
			t.Fatalf("expected graceful turn completion on flush error, err=%v outcome=%+v", err, outcome)
		}

		// DeleteSession warns on WorkspaceStore.Delete error but still deletes the session.
		wsStore.deleteErr = errors.New("firestore delete timeout")
		if err := coord.DeleteSession(ctx, sess.SessionID, alice); err != nil {
			t.Fatalf("DeleteSession should succeed best-effort on workspace delete error: %v", err)
		}
	})
}

func TestCoordinatorS5WorkspaceHardeningAndBounds(t *testing.T) {
	ctx := context.Background()
	alice := auth.CallerIdentity{Subject: "accounts.google.com:alice"}
	bob := auth.CallerIdentity{Subject: "accounts.google.com:bob"}

	t.Run("S5(a) ReadSessionFile serializes with active turn and uses HydrateFile", func(t *testing.T) {
		memState := state.NewInMemoryStore()
		wsStore := newMemWorkspaceStore()
		coord := New(Dependencies{
			Sessions:       memState,
			Memories:       memState,
			Hands:          hands.NewLocalExecutor(t.TempDir()),
			WorkspaceStore: wsStore,
			Harness:        brain.StubHarness{},
		})
		sess, err := coord.CreateSession(ctx, CreateSessionRequest{SessionID: "sess_s5a_lock1", OwnerSubject: alice.Subject})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := coord.WriteSessionFile(ctx, sess.SessionID, "a.txt", []byte("hello"), alice); err != nil {
			t.Fatal(err)
		}

		release, err := coord.AcquireSessionTurn(ctx, sess.SessionID)
		if err != nil {
			t.Fatal(err)
		}
		readDone := make(chan error, 1)
		go func() {
			_, _, rErr := coord.ReadSessionFile(ctx, sess.SessionID, "a.txt", alice)
			readDone <- rErr
		}()
		select {
		case rErr := <-readDone:
			t.Fatalf("ReadSessionFile returned while turn lock held: err=%v", rErr)
		case <-time.After(40 * time.Millisecond):
		}
		// ReadSessionFileLocked works while holding the turn lock without deadlocking.
		got, _, err := coord.ReadSessionFileLocked(ctx, sess.SessionID, "a.txt", alice)
		if err != nil || string(got) != "hello" {
			t.Fatalf("ReadSessionFileLocked = (%q, %v), want hello", string(got), err)
		}
		release()
		if rErr := <-readDone; rErr != nil {
			t.Fatalf("ReadSessionFile after release failed: %v", rErr)
		}
		if wsStore.hydrateFileCalls == 0 {
			t.Fatalf("expected single-file HydrateFile to be used on ReadSessionFile")
		}
	})

	t.Run("S5(b) CreateSession cleans leftover same/unauth docs and rejects cross-tenant", func(t *testing.T) {
		memState := state.NewInMemoryStore()
		wsStore := newMemWorkspaceStore()
		coord := New(Dependencies{
			Sessions:       memState,
			Memories:       memState,
			Hands:          hands.NewLocalExecutor(t.TempDir()),
			WorkspaceStore: wsStore,
			Harness:        brain.StubHarness{},
		})
		// Seed leftover unauthenticated docs.
		wsStore.owners["sess_s5b_reuse"] = ""
		wsStore.files["sess_s5b_reuse"] = map[string]string{"old.txt": "leaked"}
		if _, err := coord.CreateSession(ctx, CreateSessionRequest{SessionID: "sess_s5b_reuse", OwnerSubject: ""}); err != nil {
			t.Fatalf("unauth CreateSession reuse failed: %v", err)
		}
		if len(wsStore.snapshot("sess_s5b_reuse")) != 0 {
			t.Fatalf("expected unauth leftover docs cleaned, got %+v", wsStore.snapshot("sess_s5b_reuse"))
		}

		// Seed leftover docs owned by alice; bob must be rejected with KindForbidden.
		wsStore.owners["sess_s5b_other"] = alice.Subject
		wsStore.files["sess_s5b_other"] = map[string]string{"secret.txt": "alice-only"}
		_, err := coord.CreateSession(ctx, CreateSessionRequest{SessionID: "sess_s5b_other", OwnerSubject: bob.Subject})
		var ce *Error
		if !errors.As(err, &ce) || ce.Kind != KindForbidden {
			t.Fatalf("cross-tenant CreateSession err = %v, want KindForbidden", err)
		}
		// Alice reusing her own vanished session ID cleans leftover docs cleanly.
		if _, err := coord.CreateSession(ctx, CreateSessionRequest{SessionID: "sess_s5b_other", OwnerSubject: alice.Subject}); err != nil {
			t.Fatalf("same-owner CreateSession reuse failed: %v", err)
		}
		if len(wsStore.snapshot("sess_s5b_other")) != 0 {
			t.Fatalf("expected same-owner leftover docs cleaned, got %+v", wsStore.snapshot("sess_s5b_other"))
		}
	})

	t.Run("S5(d) blocked turn reconciles dirty local file so next turn is not bricked", func(t *testing.T) {
		memState := state.NewInMemoryStore()
		wsStore := newMemWorkspaceStore()
		wsRoot := t.TempDir()
		turnNum := 0
		coord := New(Dependencies{
			Sessions:       memState,
			Memories:       memState,
			Hands:          hands.NewLocalExecutor(wsRoot),
			WorkspaceStore: wsStore,
			Guardrail:      wsToolGuardrail{blockSubstr: "HARNESS-SECRET"},
			Harness: wsFuncHarness{run: func(_ context.Context, req brain.TurnRequest, _ func(brain.Event)) (brain.TurnResult, error) {
				turnNum++
				switch turnNum {
				case 1:
					_ = os.WriteFile(filepath.Join(req.WorkDir, "clean.txt"), []byte("safe-v1"), 0o600)
					return brain.TurnResult{Model: "auto", FinalText: "turn1 ok"}, nil
				case 2:
					// Dirty new file AND dirty modification to clean.txt.
					_ = os.WriteFile(filepath.Join(req.WorkDir, "poison.txt"), []byte("HARNESS-SECRET-123"), 0o600)
					_ = os.WriteFile(filepath.Join(req.WorkDir, "clean.txt"), []byte("HARNESS-SECRET-MOD"), 0o600)
					return brain.TurnResult{Model: "auto", FinalText: "turn2"}, nil
				default:
					b, _ := os.ReadFile(filepath.Join(req.WorkDir, "clean.txt"))
					return brain.TurnResult{Model: "auto", FinalText: "clean=" + string(b)}, nil
				}
			}},
		})
		sess, out1, err := coord.RunTurn(ctx, RunTurnRequest{
			SessionID:       "sess_s5d_recov",
			Message:         "t1",
			CreateIfMissing: true,
			Options:         TurnOptions{Caller: alice},
		}, TurnCallbacks{})
		if err != nil || out1.Err != nil {
			t.Fatalf("turn1 failed: err=%v out=%+v", err, out1)
		}
		_, out2, err := coord.RunTurn(ctx, RunTurnRequest{
			SessionID: sess.SessionID,
			Message:   "t2",
			Options:   TurnOptions{Caller: alice},
		}, TurnCallbacks{})
		if err != nil || !out2.GuardrailBlocked {
			t.Fatalf("expected turn2 guardrail blocked, err=%v out=%+v", err, out2)
		}
		// Turn 3 must succeed and see original clean.txt without being bricked by poison.txt!
		_, out3, err := coord.RunTurn(ctx, RunTurnRequest{
			SessionID: sess.SessionID,
			Message:   "t3",
			Options:   TurnOptions{Caller: alice},
		}, TurnCallbacks{})
		if err != nil || out3.GuardrailBlocked || out3.FinalText != "clean=safe-v1" {
			t.Fatalf("turn3 should recover cleanly, err=%v out=%+v", err, out3)
		}
	})

	t.Run("sessionSkills deduplicates and bounds entries, and AgentCardSkills lists static skills", func(t *testing.T) {
		memState := state.NewInMemoryStore()
		skillsDir := t.TempDir()
		if err := os.MkdirAll(filepath.Join(skillsDir, "alpha"), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(skillsDir, "alpha", "SKILL.md"), []byte("---\nname: alpha\ndescription: Alpha skill\n---\nBody"), 0o600); err != nil {
			t.Fatal(err)
		}
		coord := New(Dependencies{
			Sessions:     memState,
			Memories:     memState,
			Hands:        hands.NewLocalExecutor(t.TempDir()),
			Harness:      brain.StubHarness{},
			StaticSkills: providers.NewStaticSkillProvider(skillsDir),
		})
		cards := coord.AgentCardSkills(ctx)
		if len(cards) != 1 || cards[0].ID != "alpha" || cards[0].Description != "Alpha skill" {
			t.Fatalf("AgentCardSkills = %+v", cards)
		}
		prov := brain.SkillProvenance{Name: "alpha", UID: "u1", RevisionID: "r1"}
		coord.appendSessionSkill("sess_dedup_01", prov)
		coord.appendSessionSkill("sess_dedup_01", prov)
		if got := coord.getSessionSkills("sess_dedup_01"); len(got) != 1 {
			t.Fatalf("expected deduplicated sessionSkills len=1, got %d", len(got))
		}
		for i := range maxSessionSkillsEntries + 20 {
			coord.setSessionSkills(fmt.Sprintf("sess_lru_%04d", i), []brain.SkillProvenance{prov})
		}
		coord.sessionSkillsMu.Lock()
		n := len(coord.sessionSkills)
		coord.sessionSkillsMu.Unlock()
		if n > maxSessionSkillsEntries {
			t.Fatalf("sessionSkills grew to %d > %d", n, maxSessionSkillsEntries)
		}
	})
}
