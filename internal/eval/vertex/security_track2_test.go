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

package vertex

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/srinandan/agent-harness/internal/brain"
	"github.com/srinandan/agent-harness/internal/eval"
	"github.com/srinandan/agent-harness/internal/gcpauth"
)

func TestTrack2H07M22JudgeSeparationAllowlistAndCaps(t *testing.T) {
	var lastReq map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		lastReq = nil
		_ = json.Unmarshal(raw, &lastReq)

		body := string(raw)
		if strings.Contains(body, "untrusted_execution_trajectory") {
			missing := make([]string, 30)
			for i := range missing {
				missing[i] = strings.Repeat("m", 400)
			}
			payload, _ := json.Marshal(map[string]any{
				"verdict":       "revise",
				"score":         0.5,
				"critique":      "needs work",
				"missing_items": missing,
			})
			_ = json.NewEncoder(w).Encode(map[string]any{
				"candidates": []map[string]any{{"content": map[string]any{"parts": []map[string]any{{"text": string(payload)}}}}},
			})
			return
		}

		var items []map[string]any
		items = append(items, map[string]any{"metric": "attacker_high_cardinality_12345", "score": 1.0, "label": "pass", "explanation": "bad"})
		for range 25 {
			items = append(items, map[string]any{"metric": "groundedness", "score": 0.8, "label": "pass", "explanation": "ok"})
		}
		payload, _ := json.Marshal(map[string]any{"results": items})
		_ = json.NewEncoder(w).Encode(map[string]any{
			"candidates": []map[string]any{{"content": map[string]any{"parts": []map[string]any{{"text": string(payload)}}}}},
		})
	}))
	defer srv.Close()

	j, err := NewJudge(Config{
		ProjectID:  "p",
		BaseURL:    srv.URL,
		HTTPClient: srv.Client(),
		Tokens:     gcpauth.StaticTokenProvider("tok"),
	})
	if err != nil {
		t.Fatal(err)
	}

	rep, err := j.Evaluate(context.Background(), brain.Trajectory{UserMessage: "hi"})
	if err != nil {
		t.Fatalf("Evaluate failed: %v", err)
	}
	if _, hasSys := lastReq["systemInstruction"]; !hasSys {
		t.Fatalf("Evaluate request missing systemInstruction: %+v", lastReq)
	}
	rawReq, _ := json.Marshal(lastReq)
	if !strings.Contains(string(rawReq), "untrusted_trajectory_json") || !strings.Contains(string(rawReq), `"enum":["trajectory_tool_use","groundedness","instruction_following","memory_adherence"]`) {
		t.Fatalf("Evaluate request missing delimiters or metric enum: %s", rawReq)
	}
	if len(rep.Results) != maxJudgeResults {
		t.Fatalf("len(rep.Results) = %d, want capped %d", len(rep.Results), maxJudgeResults)
	}
	for _, r := range rep.Results {
		if r.Metric == "attacker_high_cardinality_12345" {
			t.Fatal("unknown metric should have been filtered out")
		}
	}

	verdict, err := j.Review(context.Background(), eval.ReviewRequest{Goal: "goal", Iteration: 1})
	if err != nil {
		t.Fatalf("Review failed: %v", err)
	}
	if _, hasSys := lastReq["systemInstruction"]; !hasSys {
		t.Fatalf("Review request missing systemInstruction: %+v", lastReq)
	}
	if len(verdict.MissingItems) != maxReviewMissingItems {
		t.Fatalf("len(MissingItems) = %d, want %d", len(verdict.MissingItems), maxReviewMissingItems)
	}
	for i, item := range verdict.MissingItems {
		if len(item) > maxReviewMissingItemBytes {
			t.Fatalf("MissingItems[%d] len = %d, want <= %d", i, len(item), maxReviewMissingItemBytes)
		}
	}
}
