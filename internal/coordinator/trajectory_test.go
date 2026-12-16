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
	"strconv"
	"testing"

	"github.com/srinandan/agent-harness/internal/brain"
	"github.com/srinandan/agent-harness/internal/guardrails"
)

func TestTrajectoryRecorderCapsStepsAndPreservesGuardrailBlock(t *testing.T) {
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
