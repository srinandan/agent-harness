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
	"sync"
	"testing"
	"time"

	"github.com/srinandan/agent-harness/internal/auth"
	"github.com/srinandan/agent-harness/internal/brain"
	"github.com/srinandan/agent-harness/internal/hands"
	"github.com/srinandan/agent-harness/internal/state"
	"github.com/srinandan/agent-harness/internal/telemetry"
)

// lateEventHarness intentionally fires concurrent tool-call/result events
// around and after RunTurn returns on cancellation to exercise C-1 callback
// synchronization.
type lateEventHarness struct {
	wg *sync.WaitGroup
}

func (h lateEventHarness) Name() string                { return "late-event-fake" }
func (h lateEventHarness) Start(context.Context) error { return nil }
func (h lateEventHarness) Close() error                { return nil }
func (h lateEventHarness) RunTurn(ctx context.Context, _ brain.TurnRequest, emit func(brain.Event)) (brain.TurnResult, error) {
	h.wg.Add(1)
	go func() {
		defer h.wg.Done()
		for i := range 200 {
			id := fmt.Sprintf("call-%d", i)
			emit(brain.Event{
				Type: brain.EventToolCall,
				Data: map[string]any{"call_id": id, "name": "hands/sandbox_exec"},
			})
			if i%2 == 0 {
				emit(brain.Event{
					Type: brain.EventToolResult,
					Data: map[string]any{"call_id": id, "status": "completed", "output": "ok"},
				})
			}
		}
	}()
	time.Sleep(time.Millisecond)
	return brain.TurnResult{}, context.Canceled
}

func TestExecuteTurnCancelCallbackDoesNotRaceOpenTools(t *testing.T) {
	tel, err := telemetry.Setup(context.Background(), telemetry.Config{Mode: "noop"})
	if err != nil {
		t.Fatalf("telemetry.Setup: %v", err)
	}
	t.Cleanup(func() { _ = tel.Shutdown(context.Background()) })

	store := state.NewInMemoryStore()
	exec := hands.NewLocalExecutor(t.TempDir())
	handsMCP, err := hands.StartMCPServer(exec)
	if err != nil {
		t.Fatalf("StartMCPServer: %v", err)
	}
	t.Cleanup(func() { _ = handsMCP.Close(context.Background()) })

	var wg sync.WaitGroup
	coord := New(Dependencies{
		Sessions:  store,
		Memories:  store,
		Hands:     exec,
		HandsMCP:  handsMCP,
		Harness:   lateEventHarness{wg: &wg},
		Telemetry: tel,
	})

	sess, err := coord.CreateSession(context.Background(), CreateSessionRequest{Scope: "c1-race"})
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	workDir, err := coord.deps.Hands.PrepareWorkspace(context.Background(), sess.SessionID)
	if err != nil {
		t.Fatalf("PrepareWorkspace: %v", err)
	}

	for range 10 {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		_ = coord.executeTurnWithBaseline(ctx, sess, workDir, hands.WorkspaceSnapshot{}, "cancel me", TurnOptions{}, nil, TurnCallbacks{
			OnEvent: func(brain.Event) {},
		})
	}
	wg.Wait()
}

func TestReadSessionFileMapsOversizeAndNonRegularErrors(t *testing.T) {
	store := state.NewInMemoryStore()
	wsRoot := t.TempDir()
	exec := hands.NewLocalExecutor(wsRoot)
	coord := New(Dependencies{
		Sessions: store,
		Memories: store,
		Hands:    exec,
		Harness:  brain.StubHarness{},
	})

	sess, err := coord.CreateSession(context.Background(), CreateSessionRequest{Scope: "c2-check"})
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	dir, err := exec.PrepareWorkspace(context.Background(), sess.SessionID)
	if err != nil {
		t.Fatalf("PrepareWorkspace: %v", err)
	}

	// 1. Directory path maps to 400 invalid_path (not 500).
	if err := os.MkdirAll(filepath.Join(dir, "subdir"), 0o755); err != nil {
		t.Fatal(err)
	}
	_, _, err = coord.ReadSessionFile(context.Background(), sess.SessionID, "subdir", auth.CallerIdentity{})
	var ce *Error
	if !errors.As(err, &ce) || ce.Kind != KindInvalidRequest || ce.Code != "invalid_path" {
		t.Fatalf("directory ReadSessionFile err = %v, want invalid_request invalid_path", err)
	}

	// 2. 256 MiB sparse file maps to 413 file_too_large without allocating 256 MiB.
	sparsePath := filepath.Join(dir, "sparse.bin")
	f, err := os.Create(sparsePath)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(256 << 20); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	_ = f.Close()

	_, _, err = coord.ReadSessionFile(context.Background(), sess.SessionID, "sparse.bin", auth.CallerIdentity{})
	if !errors.As(err, &ce) || ce.Kind != KindTooLarge || ce.Code != "file_too_large" {
		t.Fatalf("sparse file ReadSessionFile err = %v, want too_large file_too_large", err)
	}
}
