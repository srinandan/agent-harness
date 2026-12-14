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
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/srinandan/agent-harness/internal/auth"
	"github.com/srinandan/agent-harness/internal/brain"
	"github.com/srinandan/agent-harness/internal/eval"
	"github.com/srinandan/agent-harness/internal/hands"
	"github.com/srinandan/agent-harness/internal/state"
)

type batch3Harness struct {
	run func(ctx context.Context, req brain.TurnRequest, emit func(brain.Event)) (brain.TurnResult, error)
}

func (h batch3Harness) Name() string                { return "batch3-harness" }
func (h batch3Harness) Start(context.Context) error { return nil }
func (h batch3Harness) Close() error                { return nil }
func (h batch3Harness) RunTurn(ctx context.Context, req brain.TurnRequest, emit func(brain.Event)) (brain.TurnResult, error) {
	return h.run(ctx, req, emit)
}

type failingAssistantStore struct {
	*state.InMemoryStore
	failAssistant atomic.Bool
}

func (s *failingAssistantStore) AppendEvent(ctx context.Context, sessionID string, ev state.TurnEvent) error {
	if ev.Role == "assistant" && s.failAssistant.Load() {
		return errors.New("simulated assistant append failure")
	}
	return s.InMemoryStore.AppendEvent(ctx, sessionID, ev)
}

type alwaysReviseReviewer struct{}

func (alwaysReviseReviewer) Name() string  { return "revise" }
func (alwaysReviseReviewer) Enabled() bool { return true }
func (alwaysReviseReviewer) Review(_ context.Context, _ eval.ReviewRequest) (eval.ReviewVerdict, error) {
	return eval.ReviewVerdict{Verdict: "revise", Score: 0.4, Critique: "needs more detail"}, nil
}

func TestBatch3PreExecutionToolCapAndMidTurnUsageBudget(t *testing.T) {
	store := state.NewInMemoryStore()
	exec := hands.NewLocalExecutor(t.TempDir())
	handsMCP, err := hands.StartMCPServer(exec)
	if err != nil {
		t.Fatalf("StartMCPServer: %v", err)
	}
	defer func() { _ = handsMCP.Close(context.Background()) }()

	// B-3: Pre-execution tool cap (N=1) blocks call #2 BEFORE HandsMCP runs it.
	var secondCallBody string
	coord := New(Dependencies{
		Sessions:            store,
		Memories:            store,
		Hands:               exec,
		HandsMCP:            handsMCP,
		MaxToolCallsPerTurn: 1,
		Harness: batch3Harness{run: func(ctx context.Context, req brain.TurnRequest, _ func(brain.Event)) (brain.TurnResult, error) {
			var handsSpec brain.MCPServerSpec
			for _, s := range req.MCPServers {
				if s.Name == "hands" {
					handsSpec = s
				}
			}
			callWrite := func(name string) string {
				body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"sandbox_write_file","arguments":{"path":"` + name + `","content":"ok"}}}`
				r, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, handsSpec.URL, strings.NewReader(body))
				for k, v := range handsSpec.Headers {
					r.Header.Set(k, v)
				}
				resp, err := http.DefaultClient.Do(r)
				if err != nil {
					return err.Error()
				}
				defer func() { _ = resp.Body.Close() }()
				var out map[string]any
				_ = json.NewDecoder(resp.Body).Decode(&out)
				b, _ := json.Marshal(out)
				return string(b)
			}
			first := callWrite("first.txt")
			if strings.Contains(first, `"isError":true`) {
				t.Errorf("first tool call unexpectedly failed: %s", first)
			}
			secondCallBody = callWrite("second.txt")
			return brain.TurnResult{}, ctx.Err()
		}},
	})

	sess, err := coord.CreateSession(context.Background(), CreateSessionRequest{OwnerSubject: "sub-a"})
	if err != nil {
		t.Fatal(err)
	}
	_, outcome, err := coord.RunTurn(context.Background(), RunTurnRequest{
		SessionID: sess.SessionID,
		Message:   "write two files",
		Options: TurnOptions{
			Caller: auth.CallerIdentity{Subject: "sub-a"},
		},
	}, TurnCallbacks{})
	if err != nil {
		t.Fatal(err)
	}
	if outcome.ErrCode != "budget_exceeded" {
		t.Fatalf("outcome.ErrCode = %q, want budget_exceeded", outcome.ErrCode)
	}
	if !strings.Contains(secondCallBody, "max_tool_calls_per_turn") {
		t.Fatalf("expected 2nd tool call blocked before execution, got: %s", secondCallBody)
	}
	if _, err := exec.ReadFile(context.Background(), sess.SessionID, "second.txt"); err == nil {
		t.Fatal("second.txt was written despite MaxToolCallsPerTurn=1!")
	}

	// B-3: Mid-turn OnUsageUpdate cancels turn immediately when per-turn growth
	// (used - baseline) exceeds MaxTokensPerTurn, without tripping on pre-existing
	// context occupancy.
	coordTok := New(Dependencies{
		Sessions:         store,
		Memories:         store,
		Hands:            exec,
		HandsMCP:         handsMCP,
		MaxTokensPerTurn: 500,
		Harness: batch3Harness{run: func(ctx context.Context, req brain.TurnRequest, _ func(brain.Event)) (brain.TurnResult, error) {
			if req.OnUsageUpdate != nil {
				req.OnUsageUpdate(2000, 100000)
				req.OnUsageUpdate(2700, 100000)
			}
			<-ctx.Done()
			return brain.TurnResult{}, ctx.Err()
		}},
	})
	_, tokOutcome, err := coordTok.RunTurn(context.Background(), RunTurnRequest{
		SessionID: sess.SessionID,
		Message:   "big prompt",
		Options: TurnOptions{
			Caller: auth.CallerIdentity{Subject: "sub-a"},
		},
	}, TurnCallbacks{})
	if err != nil {
		t.Fatal(err)
	}
	if tokOutcome.ErrCode != "budget_exceeded" || !strings.Contains(tokOutcome.Err.Error(), "max_tokens_per_turn") {
		t.Fatalf("mid-turn usage cap outcome = %+v, want budget_exceeded max_tokens_per_turn", tokOutcome)
	}
}

func TestBatch3PlanModePreservesLastCompletedCandidateOnIter2Timeout(t *testing.T) {
	store := state.NewInMemoryStore()
	exec := hands.NewLocalExecutor(t.TempDir())
	handsMCP, err := hands.StartMCPServer(exec)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = handsMCP.Close(context.Background()) }()

	var calls atomic.Int32
	coord := New(Dependencies{
		Sessions:    store,
		Memories:    store,
		Hands:       exec,
		HandsMCP:    handsMCP,
		Reviewer:    alwaysReviseReviewer{},
		TurnTimeout: 120 * time.Millisecond,
		Harness: batch3Harness{run: func(ctx context.Context, _ brain.TurnRequest, _ func(brain.Event)) (brain.TurnResult, error) {
			n := calls.Add(1)
			switch n {
			case 1:
				return brain.TurnResult{FinalText: "1. Step one", Model: "m"}, nil
			case 2:
				return brain.TurnResult{FinalText: "Completed candidate from iteration 1", Model: "m"}, nil
			default:
				<-ctx.Done()
				return brain.TurnResult{}, ctx.Err()
			}
		}},
	})

	sess, err := coord.CreateSession(context.Background(), CreateSessionRequest{
		OwnerSubject:  "sub-a",
		ExecutionMode: ExecutionModePlanExecuteReview,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, outcome, err := coord.RunTurn(context.Background(), RunTurnRequest{
		SessionID: sess.SessionID,
		Message:   "analyze",
		Options: TurnOptions{
			ExecutionMode: ExecutionModePlanExecuteReview,
			MaxIterations: 3,
			Caller:        auth.CallerIdentity{Subject: "sub-a"},
		},
	}, TurnCallbacks{})
	if err != nil {
		t.Fatal(err)
	}
	if outcome.Err != nil {
		t.Fatalf("expected iteration 1 candidate preserved on iter 2 timeout, got err=%v (code=%s)", outcome.Err, outcome.ErrCode)
	}
	if outcome.FinalText != "Completed candidate from iteration 1" {
		t.Fatalf("FinalText = %q, want Completed candidate from iteration 1", outcome.FinalText)
	}
}

func TestBatch3FailedAssistantAppendReportsStateErrorAndUploadDeleteSerializes(t *testing.T) {
	baseStore := state.NewInMemoryStore()
	store := &failingAssistantStore{InMemoryStore: baseStore}
	store.failAssistant.Store(true)

	rootDir := t.TempDir()
	exec := hands.NewLocalExecutor(rootDir)
	handsMCP, err := hands.StartMCPServer(exec)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = handsMCP.Close(context.Background()) }()

	coord := New(Dependencies{
		Sessions: store,
		Memories: store,
		Hands:    exec,
		HandsMCP: handsMCP,
		Harness:  brain.StubHarness{},
	})

	sess, err := coord.CreateSession(context.Background(), CreateSessionRequest{OwnerSubject: "sub-a"})
	if err != nil {
		t.Fatal(err)
	}
	_, outcome, err := coord.RunTurn(context.Background(), RunTurnRequest{
		SessionID: sess.SessionID,
		Message:   "hi",
		Options: TurnOptions{
			Caller: auth.CallerIdentity{Subject: "sub-a"},
		},
	}, TurnCallbacks{})
	if err != nil {
		t.Fatalf("RunTurn returned unexpected error: %v", err)
	}
	if outcome.ErrCode != "state_error" || outcome.Err == nil {
		t.Fatalf("expected state_error when assistant AppendEvent fails, got %+v", outcome)
	}

	// C-6: DeleteSession and WriteSessionFile serialize cleanly; after delete
	// completes, no orphan workspace directory may remain.
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = coord.WriteSessionFile(context.Background(), sess.SessionID, "a.txt", []byte("data"), auth.CallerIdentity{Subject: "sub-a"})
	}()
	go func() {
		defer wg.Done()
		_ = coord.DeleteSession(context.Background(), sess.SessionID, auth.CallerIdentity{Subject: "sub-a"})
	}()
	wg.Wait()
	if _, statErr := os.Stat(filepath.Join(rootDir, sess.SessionID)); !os.IsNotExist(statErr) {
		t.Fatalf("orphan workspace directory remained after DeleteSession + concurrent WriteSessionFile: %v", statErr)
	}
}
