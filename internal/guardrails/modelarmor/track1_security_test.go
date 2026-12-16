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

package modelarmor

import (
	"testing"

	"github.com/srinandan/agent-harness/internal/guardrails"
)

func TestEvaluateResultFailClosedOnUnspecifiedAndMismatchedStates(t *testing.T) {
	const tmpl = "projects/p/locations/us-central1/templates/t"

	errCases := []struct {
		name string
		sr   *sanitizationResult
	}{
		{
			name: "empty filterMatchState and invocationResult",
			sr:   &sanitizationResult{},
		},
		{
			name: "unspecified filterMatchState with SUCCESS",
			sr: &sanitizationResult{
				FilterMatchState: "FILTER_MATCH_STATE_UNSPECIFIED",
				InvocationResult: "SUCCESS",
			},
		},
		{
			name: "empty filterMatchState with SUCCESS",
			sr: &sanitizationResult{
				FilterMatchState: "",
				InvocationResult: "SUCCESS",
			},
		},
		{
			name: "unknown filterMatchState with SUCCESS",
			sr: &sanitizationResult{
				FilterMatchState: "FUTURE_STATE",
				InvocationResult: "SUCCESS",
			},
		},
		{
			name: "NO_MATCH_FOUND with empty invocationResult",
			sr: &sanitizationResult{
				FilterMatchState: "NO_MATCH_FOUND",
				InvocationResult: "",
			},
		},
		{
			name: "NO_MATCH_FOUND with INVOCATION_RESULT_UNSPECIFIED",
			sr: &sanitizationResult{
				FilterMatchState: "NO_MATCH_FOUND",
				InvocationResult: "INVOCATION_RESULT_UNSPECIFIED",
			},
		},
		{
			name: "PARTIAL ignored but filterMatchState empty",
			sr: &sanitizationResult{
				FilterMatchState:     "",
				InvocationResult:     "PARTIAL",
				SanitizationMetadata: &sanitizationMetadata{IgnorePartialInvocationFailures: true},
			},
		},
	}

	for _, tc := range errCases {
		t.Run(tc.name, func(t *testing.T) {
			if dec, err := evaluateResult(guardrails.StageToolOutput, tmpl, tc.sr); err == nil {
				t.Fatalf("evaluateResult(%+v) = (%+v, nil), want error", tc.sr, dec)
			}
		})
	}

	t.Run("matched child filter blocks even when top-level filterMatchState is NO_MATCH_FOUND", func(t *testing.T) {
		sr := &sanitizationResult{
			FilterMatchState: "NO_MATCH_FOUND",
			InvocationResult: "SUCCESS",
			FilterResults: map[string]filterResult{
				"pi": {PIAndJailbreakFilterResult: &simpleFilterResult{MatchState: "MATCH_FOUND"}},
			},
		}
		dec, err := evaluateResult(guardrails.StageToolOutput, tmpl, sr)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if dec.Allowed {
			t.Fatalf("expected Allowed=false when child filter matched, got %+v", dec)
		}
	})
}
