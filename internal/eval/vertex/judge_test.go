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

func TestNewJudgeValidationAndEndpoints(t *testing.T) {
	if _, err := NewJudge(Config{}); err == nil {
		t.Fatal("expected error when project_id and base_url are both empty")
	}

	defaultJudge, err := NewJudge(Config{ProjectID: "p1"})
	if err != nil {
		t.Fatal(err)
	}
	wantGlobal := "https://aiplatform.googleapis.com/v1/projects/p1/locations/global/publishers/google/models/gemini-4-hydrogen:generateContent"
	if defaultJudge.endpoint != wantGlobal || !defaultJudge.Enabled() || defaultJudge.Name() != "vertex:gemini-4-hydrogen" || defaultJudge.thinkingLevel != "LOW" {
		t.Fatalf("unexpected default judge: endpoint=%q name=%q thinking=%q", defaultJudge.endpoint, defaultJudge.Name(), defaultJudge.thinkingLevel)
	}

	regional, err := NewJudge(Config{ProjectID: "p1", Location: "us-central1", Model: "gemini-4-hydrogen", ThinkingLevel: "NONE"})
	if err != nil {
		t.Fatal(err)
	}
	wantRegional := "https://us-central1-aiplatform.googleapis.com/v1/projects/p1/locations/us-central1/publishers/google/models/gemini-4-hydrogen:generateContent"
	if regional.endpoint != wantRegional || regional.thinkingLevel != "" {
		t.Fatalf("unexpected regional judge: endpoint=%q thinking=%q", regional.endpoint, regional.thinkingLevel)
	}
}

func TestJudgeEvaluateSuccessAndEdgeCases(t *testing.T) {
	var gotAuth, gotQuota, gotPath, gotPrompt string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotQuota = r.Header.Get("x-goog-user-project")
		gotPath = r.URL.Path
		raw, _ := io.ReadAll(r.Body)
		gotPrompt = string(raw)

		switch {
		case strings.Contains(gotPrompt, "TRIGGER_500"):
			http.Error(w, "backend unavailable", http.StatusInternalServerError)
		case strings.Contains(gotPrompt, "TRIGGER_EMPTY"):
			_, _ = w.Write([]byte(`{"candidates":[]}`))
		case strings.Contains(gotPrompt, "TRIGGER_BAD_JSON"):
			_, _ = w.Write([]byte(`{"candidates":[{"content":{"parts":[{"text":"not json"}]}}]}`))
		default:
			payload := "```json\n" + `{
				"results": [
					{"metric": "trajectory_tool_use", "score": 1.4, "label": "pass", "explanation": "Picked right skill"},
					{"metric": "groundedness", "score": -0.2, "label": "unknown", "explanation": "Hallucinated temp"},
					{"metric": "memory_adherence", "score": 0.9, "label": "pass", "explanation": "Used Celsius"}
				]
			}` + "\n```"
			_ = json.NewEncoder(w).Encode(map[string]any{
				"candidates": []map[string]any{
					{"content": map[string]any{"parts": []map[string]any{
						{"text": "internal thought process", "thought": true},
						{"text": payload},
					}}},
				},
			})
		}
	}))
	defer srv.Close()

	judge, err := NewJudge(Config{
		ProjectID:  "demo-proj",
		BaseURL:    srv.URL,
		HTTPClient: srv.Client(),
		Tokens:     gcpauth.StaticTokenProvider("judge-tok"),
	})
	if err != nil {
		t.Fatal(err)
	}

	rep, err := judge.Evaluate(context.Background(), brain.Trajectory{
		SessionID:        "sess-judge-1",
		UserMessage:      "10-day forecast for Tokyo",
		FinalText:        "Tokyo is 20C.",
		MemoriesInjected: 2,
		Status:           "ok",
	})
	if err != nil {
		t.Fatalf("Evaluate failed: %v", err)
	}
	if gotAuth != "Bearer judge-tok" || gotQuota != "demo-proj" {
		t.Fatalf("unexpected auth headers: auth=%q quota=%q", gotAuth, gotQuota)
	}
	if !strings.HasSuffix(gotPath, "/locations/global/publishers/google/models/gemini-4-hydrogen:generateContent") {
		t.Fatalf("unexpected path: %q", gotPath)
	}
	if !strings.Contains(gotPrompt, `"thinkingLevel":"LOW"`) {
		t.Fatalf("expected thinkingConfig.thinkingLevel=LOW in request: %s", gotPrompt)
	}
	if !strings.Contains(gotPrompt, "memory_adherence") {
		t.Fatal("expected memory_adherence rubric included when MemoriesInjected > 0")
	}
	if len(rep.Results) != 3 {
		t.Fatalf("expected 3 results, got %+v", rep.Results)
	}
	if rep.Results[0].Score != 1.0 || rep.Results[0].Category != eval.CategoryLLMJudge {
		t.Fatalf("expected score clamped to 1.0 and category llm_judge: %+v", rep.Results[0])
	}
	if rep.Results[1].Score != 0.0 || rep.Results[1].Label != "fail" {
		t.Fatalf("expected negative score clamped to 0.0 and label normalized to fail: %+v", rep.Results[1])
	}

	// Error paths.
	for _, trigger := range []string{"TRIGGER_500", "TRIGGER_EMPTY", "TRIGGER_BAD_JSON"} {
		if _, err := judge.Evaluate(context.Background(), brain.Trajectory{UserMessage: trigger}); err == nil {
			t.Fatalf("expected error for %s", trigger)
		}
	}
}

func TestJudgeReviewVerdicts(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		body := string(raw)
		if strings.Contains(body, "REVISE_ME") {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"candidates": []map[string]any{
					{"content": map[string]any{"parts": []map[string]any{{
						"text": `{"verdict":"revise","score":0.4,"critique":"Missing Celsius conversion","missing_items":["Convert temperatures to Celsius"]}`,
					}}}},
				},
			})
			return
		}
		if strings.Contains(body, "ERR_500") {
			http.Error(w, "unavailable", http.StatusInternalServerError)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"candidates": []map[string]any{
				{"content": map[string]any{"parts": []map[string]any{{
					"text": `{"verdict":"pass","score":1.2,"critique":"All plan criteria met"}`,
				}}}},
			},
		})
	}))
	defer srv.Close()

	judge, err := NewJudge(Config{
		ProjectID:  "demo-proj",
		BaseURL:    srv.URL,
		HTTPClient: srv.Client(),
		Tokens:     gcpauth.StaticTokenProvider("tok"),
	})
	if err != nil {
		t.Fatal(err)
	}

	pass, err := judge.Review(context.Background(), eval.ReviewRequest{
		Goal:      "Tokyo weather",
		Plan:      eval.Plan{Steps: []string{"Fetch forecast"}},
		Iteration: 1,
	})
	if err != nil || pass.Verdict != "pass" || pass.Score != 1.0 {
		t.Fatalf("expected clamped pass verdict, got (%+v, %v)", pass, err)
	}

	revise, err := judge.Review(context.Background(), eval.ReviewRequest{
		Goal:      "REVISE_ME",
		Iteration: 1,
	})
	if err != nil || revise.Verdict != "revise" || len(revise.MissingItems) != 1 {
		t.Fatalf("expected revise verdict, got (%+v, %v)", revise, err)
	}

	if _, err := judge.Review(context.Background(), eval.ReviewRequest{Goal: "ERR_500"}); err == nil {
		t.Fatal("expected HTTP 500 error from reviewer")
	}
}
