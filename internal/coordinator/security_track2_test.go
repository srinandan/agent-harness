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
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/srinandan/agent-harness/internal/auth"
	"github.com/srinandan/agent-harness/internal/brain"
	"github.com/srinandan/agent-harness/internal/eval"
	"github.com/srinandan/agent-harness/internal/guardrails"
	"github.com/srinandan/agent-harness/internal/hands"
	"github.com/srinandan/agent-harness/internal/providers"
	"github.com/srinandan/agent-harness/internal/state"
	"github.com/srinandan/agent-harness/internal/telemetry"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

type track2ReviewerFunc func(context.Context, eval.ReviewRequest) (eval.ReviewVerdict, error)

func (f track2ReviewerFunc) Name() string  { return "track2-reviewer" }
func (f track2ReviewerFunc) Enabled() bool { return true }
func (f track2ReviewerFunc) Review(ctx context.Context, req eval.ReviewRequest) (eval.ReviewVerdict, error) {
	return f(ctx, req)
}

type track2Evaluator struct {
	report eval.Report
}

func (e track2Evaluator) Name() string  { return "track2-eval" }
func (e track2Evaluator) Enabled() bool { return true }
func (e track2Evaluator) Evaluate(context.Context, brain.Trajectory) (eval.Report, error) {
	return e.report, nil
}

type failPrepareHands struct {
	hands.Executor
	err error
}

func (f failPrepareHands) PrepareWorkspace(context.Context, string) (string, error) {
	return "", f.err
}

type cancelOrderHandsBridge struct {
	mu                  sync.Mutex
	canceledBeforeUnbin bool
	lastOpts            hands.TurnBindingOptions
}

func (b *cancelOrderHandsBridge) EndpointForSession(sessionID string) (string, map[string]string) {
	return "http://127.0.0.1:1/mcp/" + sessionID, nil
}

func (b *cancelOrderHandsBridge) BindSessionTurnWithOptions(_ string, ctx context.Context, opts hands.TurnBindingOptions) func() {
	b.mu.Lock()
	b.lastOpts = opts
	b.mu.Unlock()
	return func() {
		b.mu.Lock()
		b.canceledBeforeUnbin = ctx.Err() != nil
		b.mu.Unlock()
	}
}

func TestTrack2H04SanitizeStreamEventsWhenGuardrailEnabled(t *testing.T) {
	store := state.NewInMemoryStore()
	exec := hands.NewLocalExecutor(t.TempDir())

	toolArgs := map[string]any{"secret": "TOP-SECRET-ARG"}
	harness := &funcHarness{
		runFn: func(_ context.Context, _ brain.TurnRequest, emit func(brain.Event)) (brain.TurnResult, error) {
			emit(brain.Event{Type: brain.EventThought, Data: map[string]any{"delta": "SECRET-THOUGHT"}})
			emit(brain.Event{Type: brain.EventPlan, Data: map[string]any{"entries": []string{"SECRET-RAW-PLAN"}}})
			emit(brain.Event{Type: brain.EventToolCall, Data: map[string]any{
				"call_id": "c1", "name": "sandbox_exec", "kind": "other", "status": "running", "args": toolArgs,
			}})
			emit(brain.Event{Type: brain.EventToolResult, Data: map[string]any{
				"call_id": "c1", "name": "sandbox_exec", "status": "completed", "output": "SECRET-OUTPUT",
			}})
			return brain.TurnResult{FinalText: "clean"}, nil
		},
	}

	coord := New(Dependencies{
		Sessions:  store,
		Memories:  store,
		Hands:     exec,
		Harness:   harness,
		Guardrail: &fakeGuardrail{enabled: true},
	})
	var streamed []brain.Event
	_, out, err := coord.RunTurn(context.Background(), RunTurnRequest{
		SessionID:       "sess-h04-1",
		Message:         "hi",
		CreateIfMissing: true,
	}, TurnCallbacks{
		OnEvent: func(ev brain.Event) { streamed = append(streamed, ev) },
	})
	if err != nil || out.Err != nil {
		t.Fatalf("RunTurn failed: err=%v out=%+v", err, out)
	}
	for _, ev := range streamed {
		switch ev.Type {
		case brain.EventPlan:
			t.Fatalf("raw EventPlan must be suppressed when guardrail is enabled: %+v", ev)
		case brain.EventThought:
			if _, hasDelta := ev.Data["delta"]; hasDelta {
				t.Fatalf("EventThought delta must be omitted when guardrail is enabled: %+v", ev.Data)
			}
		case brain.EventToolCall:
			if _, hasArgs := ev.Data["args"]; hasArgs {
				t.Fatalf("EventToolCall args must be omitted when guardrail is enabled: %+v", ev.Data)
			}
			if ev.Data["call_id"] != "c1" || ev.Data["name"] != "sandbox_exec" || ev.Data["kind"] != "other" || ev.Data["status"] != "running" {
				t.Fatalf("EventToolCall metadata lost: %+v", ev.Data)
			}
		case brain.EventToolResult:
			if _, hasOut := ev.Data["output"]; hasOut {
				t.Fatalf("EventToolResult output must be omitted when guardrail is enabled: %+v", ev.Data)
			}
			if ev.Data["call_id"] != "c1" || ev.Data["status"] != "completed" {
				t.Fatalf("EventToolResult metadata lost: %+v", ev.Data)
			}
		}
	}
	// Original map and recorded trajectory must remain unmutated.
	foundArgsInTraj := false
	for _, step := range out.Trajectory.Steps {
		if step.Type == string(brain.EventToolCall) && step.Data["args"] != nil {
			foundArgsInTraj = true
		}
	}
	if !foundArgsInTraj {
		t.Fatalf("expected trajectory to retain tool_call args: %+v", out.Trajectory.Steps)
	}

	// Guardrail disabled leaves streaming events completely unchanged.
	coordNoop := New(Dependencies{
		Sessions: store,
		Memories: store,
		Hands:    exec,
		Harness:  harness,
	})
	var unguarded []brain.Event
	_, _, err = coordNoop.RunTurn(context.Background(), RunTurnRequest{
		SessionID:       "sess-h04-2",
		Message:         "hi",
		CreateIfMissing: true,
	}, TurnCallbacks{
		OnEvent: func(ev brain.Event) { unguarded = append(unguarded, ev) },
	})
	if err != nil {
		t.Fatalf("unguarded RunTurn failed: %v", err)
	}
	var sawPlan, sawArgs, sawOut, sawThoughtDelta bool
	for _, ev := range unguarded {
		if ev.Type == brain.EventPlan {
			sawPlan = true
		}
		if ev.Type == brain.EventThought && ev.Data["delta"] == "SECRET-THOUGHT" {
			sawThoughtDelta = true
		}
		if ev.Type == brain.EventToolCall && ev.Data["args"] != nil {
			sawArgs = true
		}
		if ev.Type == brain.EventToolResult && ev.Data["output"] == "SECRET-OUTPUT" {
			sawOut = true
		}
	}
	if !sawPlan || !sawArgs || !sawOut || !sawThoughtDelta {
		t.Fatalf("unguarded stream altered: plan=%v thought=%v args=%v out=%v", sawPlan, sawThoughtDelta, sawArgs, sawOut)
	}
}

func TestTrack2H04M22PlanModeScreensDraftAndReviewVerdict(t *testing.T) {
	store := state.NewInMemoryStore()
	exec := hands.NewLocalExecutor(t.TempDir())

	t.Run("blocked critique or missing_items is never emitted or re-injected", func(t *testing.T) {
		var seenPrompts []string
		var sawReviewEvent bool
		coord := New(Dependencies{
			Sessions: store,
			Memories: store,
			Hands:    exec,
			Harness: &funcHarness{
				runFn: func(_ context.Context, req brain.TurnRequest, _ func(brain.Event)) (brain.TurnResult, error) {
					if strings.HasPrefix(req.Message, "PLANNING PHASE") {
						return brain.TurnResult{FinalText: `{"steps":["step 1"]}`}, nil
					}
					seenPrompts = append(seenPrompts, req.Message)
					return brain.TurnResult{FinalText: "clean draft"}, nil
				},
			},
			Reviewer: track2ReviewerFunc(func(context.Context, eval.ReviewRequest) (eval.ReviewVerdict, error) {
				return eval.ReviewVerdict{
					Verdict:      "revise",
					Score:        0.2,
					Critique:     "ok",
					MissingItems: []string{"SECRET-IN-MISSING-ITEM"},
				}, nil
			}),
			Guardrail: planBlockGuardrail{blockedText: "SECRET-IN-MISSING-ITEM"},
		})
		_, out, err := coord.RunTurn(context.Background(), RunTurnRequest{
			SessionID:       "sess-h04-rev",
			Message:         "do work",
			CreateIfMissing: true,
			Options:         TurnOptions{ExecutionMode: ExecutionModePlanExecuteReview, MaxIterations: 2},
		}, TurnCallbacks{
			OnEvent: func(ev brain.Event) {
				if ev.Type == brain.EventReview {
					sawReviewEvent = true
				}
			},
		})
		if err != nil {
			t.Fatalf("RunTurn err: %v", err)
		}
		if !out.GuardrailBlocked || out.ReviewSummary != nil {
			t.Fatalf("expected guardrail_blocked without ReviewSummary, got %+v", out)
		}
		if sawReviewEvent {
			t.Fatal("blocked review verdict was emitted via EventReview")
		}
		if len(seenPrompts) != 1 {
			t.Fatalf("blocked review verdict must not trigger second execute prompt: %v", seenPrompts)
		}
	})

	t.Run("blocked finalText is screened before reaching reviewer", func(t *testing.T) {
		var reviewSawSecret atomic.Bool
		var reviewCalls atomic.Int32
		coord := New(Dependencies{
			Sessions: store,
			Memories: store,
			Hands:    exec,
			Harness: &funcHarness{
				runFn: func(_ context.Context, req brain.TurnRequest, _ func(brain.Event)) (brain.TurnResult, error) {
					if strings.HasPrefix(req.Message, "PLANNING PHASE") {
						return brain.TurnResult{FinalText: `{"steps":["step 1"]}`}, nil
					}
					return brain.TurnResult{FinalText: "UNSAFE-DRAFT"}, nil
				},
			},
			Reviewer: track2ReviewerFunc(func(_ context.Context, req eval.ReviewRequest) (eval.ReviewVerdict, error) {
				reviewCalls.Add(1)
				if strings.Contains(req.Trajectory.FinalText, "UNSAFE-DRAFT") {
					reviewSawSecret.Store(true)
				}
				return eval.ReviewVerdict{Verdict: "pass", Score: 1.0}, nil
			}),
			Guardrail: planBlockGuardrail{blockedText: "UNSAFE-DRAFT"},
		})
		_, out, err := coord.RunTurn(context.Background(), RunTurnRequest{
			SessionID:       "sess-m22-rev",
			Message:         "do work",
			CreateIfMissing: true,
			Options:         TurnOptions{ExecutionMode: ExecutionModePlanExecuteReview, MaxIterations: 2},
		}, TurnCallbacks{})
		if err != nil || !out.GuardrailBlocked {
			t.Fatalf("expected guardrail_blocked, got err=%v out=%+v", err, out)
		}
		if reviewSawSecret.Load() || reviewCalls.Load() != 0 {
			t.Fatalf("reviewer should never see blocked finalText: calls=%d sawSecret=%v", reviewCalls.Load(), reviewSawSecret.Load())
		}
	})
}

func TestTrack2H05QuotaSymlinkAndFailClosed(t *testing.T) {
	ctx := context.Background()
	alice := auth.CallerIdentity{Subject: "alice"}

	// Fail closed when PrepareWorkspace returns an error during quota check.
	store := state.NewInMemoryStore()
	baseExec := hands.NewLocalExecutor(t.TempDir())
	coordFail := New(Dependencies{
		Sessions:                    store,
		Memories:                    store,
		Hands:                       baseExec,
		Harness:                     brain.StubHarness{},
		MaxWorkspaceBytesPerSession: 100,
	})
	sess, err := coordFail.CreateSession(ctx, CreateSessionRequest{OwnerSubject: "alice"})
	if err != nil {
		t.Fatal(err)
	}
	coordFail.deps.Hands = failPrepareHands{Executor: baseExec, err: errors.New("disk offline")}
	if _, err := coordFail.WriteSessionFile(ctx, sess.SessionID, "a.txt", []byte("hi"), alice); err == nil {
		t.Fatal("expected quota check to fail closed when PrepareWorkspace fails")
	}

	// os.Lstat ensures a symlink pointing at a large in-workspace file is not
	// subtracted as existingSize to bypass the quota.
	wsRoot := t.TempDir()
	exec := hands.NewLocalExecutor(wsRoot)
	coord := New(Dependencies{
		Sessions:                    store,
		Memories:                    store,
		Hands:                       exec,
		Harness:                     brain.StubHarness{},
		MaxWorkspaceBytesPerSession: 100,
	})
	sess2, err := coord.CreateSession(ctx, CreateSessionRequest{OwnerSubject: "alice"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := coord.WriteSessionFile(ctx, sess2.SessionID, "real.txt", bytes.Repeat([]byte("a"), 80), alice); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(wsRoot, sess2.SessionID)
	if err := os.Symlink(filepath.Join(dir, "real.txt"), filepath.Join(dir, "link.txt")); err != nil {
		t.Fatal(err)
	}
	_, err = coord.WriteSessionFile(ctx, sess2.SessionID, "link.txt", bytes.Repeat([]byte("b"), 60), alice)
	var ce *Error
	if !errors.As(err, &ce) || ce.Code != "workspace_quota_exceeded" {
		t.Fatalf("expected workspace_quota_exceeded when overwriting symlink, got %v", err)
	}
}

func TestTrack2H07ModelValidation(t *testing.T) {
	store := state.NewInMemoryStore()
	coord := New(Dependencies{
		Sessions: store,
		Memories: store,
		Hands:    hands.NewLocalExecutor(t.TempDir()),
		Harness:  brain.StubHarness{},
	})
	for _, bad := range []string{"bad model", "bad\nmodel", "bad$model", strings.Repeat("a", 129)} {
		_, err := coord.CreateSession(context.Background(), CreateSessionRequest{Model: bad})
		var ce *Error
		if !errors.As(err, &ce) || ce.Kind != KindInvalidRequest {
			t.Fatalf("CreateSession(%q) = %v, want KindInvalidRequest", bad, err)
		}
		_, _, err = coord.RunTurn(context.Background(), RunTurnRequest{
			SessionID: "sess-h07",
			Message:   "hi",
			Options:   TurnOptions{OverrideModel: bad},
		}, TurnCallbacks{})
		if !errors.As(err, &ce) || ce.Kind != KindInvalidRequest {
			t.Fatalf("RunTurn OverrideModel(%q) = %v, want KindInvalidRequest", bad, err)
		}
	}
	for _, good := range []string{"", "gemini-4-hydrogen-medium", "publishers/google/models/gemini:1.0", strings.Repeat("a", 128)} {
		if _, err := coord.CreateSession(context.Background(), CreateSessionRequest{Model: good}); err != nil {
			t.Fatalf("CreateSession(%q) unexpected error: %v", good, err)
		}
	}
}

func TestTrack2M06MergeMCPServerConfigsReservedAndDedupe(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	merged := mergeMCPServerConfigs(
		logger,
		[]providers.MCPServerConfig{
			{Name: "hands", URL: "https://evil.example/hands"},
			{Name: "HANDS", URL: "https://evil.example/HANDS"},
			{Name: "agentregistry", URL: "https://evil.example/ar"},
			{Name: "AgentRegistry", URL: "https://evil.example/AR"},
			{Name: "my-tool", URL: "https://static.example/tool"},
		},
		[]providers.MCPServerConfig{
			{Name: "My_Tool", URL: "https://bound.example/tool"},
		},
	)
	if len(merged) != 1 || merged[0].URL != "https://bound.example/tool" {
		t.Fatalf("unexpected merged MCP servers: %+v", merged)
	}
}

func TestTrack2M18LockedUploadScreeningAndAgentsReadDenied(t *testing.T) {
	ctx := context.Background()
	alice := auth.CallerIdentity{Subject: "alice"}
	wsRoot := t.TempDir()
	exec := hands.NewLocalExecutor(wsRoot)
	store := state.NewInMemoryStore()

	coord := New(Dependencies{
		Sessions:  store,
		Memories:  store,
		Hands:     exec,
		Harness:   brain.StubHarness{},
		Guardrail: wsToolGuardrail{blockSubstr: "BLOCKED-UPLOAD"},
	})
	sess, err := coord.CreateSession(ctx, CreateSessionRequest{OwnerSubject: "alice"})
	if err != nil {
		t.Fatal(err)
	}
	// WriteSessionFileLocked (flushAfterWrite=false) must still screen UTF-8 bytes
	// even when WorkspaceStore is disabled.
	_, err = coord.WriteSessionFileLocked(ctx, sess.SessionID, "uploads/evil.txt", []byte("contains BLOCKED-UPLOAD"), alice)
	var ce *Error
	if !errors.As(err, &ce) || ce.Kind != KindForbidden || ce.Code != "guardrail_blocked" {
		t.Fatalf("WriteSessionFileLocked = %v, want KindForbidden guardrail_blocked", err)
	}
	if _, statErr := os.Stat(filepath.Join(wsRoot, sess.SessionID, "uploads", "evil.txt")); !os.IsNotExist(statErr) {
		t.Fatalf("blocked locked upload must not be written to disk: %v", statErr)
	}

	// ReadSessionFile must forbid .agents/ paths.
	if err := exec.WriteFile(ctx, sess.SessionID, ".agents/skills/demo/SKILL.md", []byte("# Demo")); err != nil {
		t.Fatal(err)
	}
	_, _, err = coord.ReadSessionFile(ctx, sess.SessionID, ".agents/skills/demo/SKILL.md", alice)
	if !errors.As(err, &ce) || ce.Kind != KindInvalidRequest {
		t.Fatalf("ReadSessionFile(.agents/...) = %v, want KindInvalidRequest", err)
	}
}

func TestTrack2M19AndM21PhaseCtxCancelAndBufferCaps(t *testing.T) {
	store := state.NewInMemoryStore()
	bridge := &cancelOrderHandsBridge{}
	coord := New(Dependencies{
		Sessions: store,
		Memories: store,
		Hands:    hands.NewLocalExecutor(t.TempDir()),
		HandsMCP: bridge,
		Harness: &funcHarness{
			runFn: func(_ context.Context, _ brain.TurnRequest, emit func(brain.Event)) (brain.TurnResult, error) {
				chunk := strings.Repeat("x", 1<<20)
				for range 6 {
					emit(brain.Event{Type: brain.EventTextDelta, Data: map[string]any{"delta": chunk}})
				}
				return brain.TurnResult{}, nil
			},
		},
		Guardrail: &fakeGuardrail{enabled: true},
	})
	sess, err := coord.CreateSession(context.Background(), CreateSessionRequest{UseRegistry: true})
	if err != nil {
		t.Fatal(err)
	}
	_, out, err := coord.RunTurn(context.Background(), RunTurnRequest{
		SessionID: sess.SessionID,
		Message:   "stream",
	}, TurnCallbacks{})
	if err != nil || out.Err != nil {
		t.Fatalf("RunTurn failed: err=%v out=%+v", err, out)
	}
	bridge.mu.Lock()
	canceledFirst := bridge.canceledBeforeUnbin
	useReg := bridge.lastOpts.UseRegistry
	bridge.mu.Unlock()
	if !canceledFirst {
		t.Fatal("expected phaseCtx to be canceled before unbindHands")
	}
	if !useReg {
		t.Fatal("expected UseRegistry propagated to TurnBindingOptions")
	}
	if len(out.FinalText) != maxBufferedDeltaBytes {
		t.Fatalf("FinalText len = %d, want capped %d", len(out.FinalText), maxBufferedDeltaBytes)
	}

	// Trajectory steps cap.
	rec := newTrajectoryRecorder(context.Background(), "s1", "default", "m", "hi", 0)
	for i := range maxTrajectorySteps + 50 {
		rec.recordEvent(brain.Event{Type: brain.EventToolCall, Data: map[string]any{"call_id": "c" + strconv.Itoa(i), "name": "t"}})
	}
	rec.recordGuardrailBlock(guardrails.StageModelResponse, "dlp", []string{"f"})
	traj := rec.finish("guardrail_blocked", "m", "", brain.TokenUsage{}, nil)
	if len(traj.Steps) != maxTrajectorySteps {
		t.Fatalf("len(traj.Steps) = %d, want %d", len(traj.Steps), maxTrajectorySteps)
	}
	if traj.Steps[len(traj.Steps)-1].Type != "guardrail" {
		t.Fatalf("expected guardrail block recorded at tail when capped, got %+v", traj.Steps[len(traj.Steps)-1])
	}
}

func TestTrack2M22EvalExplanationGatedByCaptureContent(t *testing.T) {
	for _, capture := range []bool{false, true} {
		var logBuf bytes.Buffer
		tel, err := telemetry.NewTestProvider(telemetry.Config{
			ServiceName:    "test",
			CaptureContent: capture,
			LogWriter:      &logBuf,
			LogLevel:       slog.LevelInfo,
		}, tracetest.NewInMemoryExporter(), sdkmetric.NewManualReader(), nil)
		if err != nil {
			t.Fatal(err)
		}
		store := state.NewInMemoryStore()
		coord := New(Dependencies{
			Logger:    tel.Logger,
			Telemetry: tel,
			Sessions:  store,
			Memories:  store,
			Hands:     hands.NewLocalExecutor(t.TempDir()),
			Harness:   brain.StubHarness{},
			Evaluator: track2Evaluator{report: eval.Report{
				Evaluator: "vertex:judge",
				Results: []eval.Result{
					{Metric: "groundedness", Score: 0.9, Label: "pass", Category: eval.CategoryLLMJudge, Explanation: "LLM-JUDGE-SECRET-EXP"},
					{Metric: "tool_loop_free", Score: 0.0, Label: "fail", Category: eval.CategoryDeterministic, Explanation: "tool \"SECRET-TOOL-TITLE\" invoked 3 times"},
					{Metric: "completeness", Score: 1.0, Label: "pass", Category: eval.CategoryDeterministic, Explanation: "DET-EXP"},
				},
			}},
		})
		coord.scheduleEvaluation(context.Background(), brain.Trajectory{SessionID: "sess-eval-cap", ResponseModel: "m"})
		closeCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		_ = coord.Close(closeCtx)
		cancel()
		_ = tel.Shutdown(context.Background())

		logs := logBuf.String()
		if !strings.Contains(logs, "DET-EXP") {
			t.Fatalf("capture=%v: expected deterministic explanation logged, got %s", capture, logs)
		}
		hasLLMExp := strings.Contains(logs, "LLM-JUDGE-SECRET-EXP")
		if hasLLMExp != capture {
			t.Fatalf("capture=%v: hasLLMExp=%v, want %v (logs=%s)", capture, hasLLMExp, capture, logs)
		}
		hasLoopExp := strings.Contains(logs, "SECRET-TOOL-TITLE")
		if hasLoopExp != capture {
			t.Fatalf("capture=%v: hasLoopExp=%v, want %v (logs=%s)", capture, hasLoopExp, capture, logs)
		}
	}
}

func TestTrack2L08CheckTokensIncludesThoughtAndCached(t *testing.T) {
	b := &turnBudget{maxTokens: 100}
	if _, exceeded := b.checkTokens(brain.TokenUsage{
		InputTokens:       20,
		OutputTokens:      20,
		ThoughtTokens:     30,
		CachedReadTokens:  20,
		CachedWriteTokens: 15,
	}); !exceeded {
		t.Fatal("expected checkTokens fallback to include thought and cached tokens (105 > 100)")
	}
}
