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

package guardrails

import "context"

// Stage identifies which turn boundary is being screened.
type Stage string

const (
	// StageUserPrompt screens incoming user text before persistence or Brain execution.
	StageUserPrompt Stage = "user_prompt"
	// StageModelResponse screens completed assistant text before streaming or persistence.
	StageModelResponse Stage = "model_response"
	// StageToolOutput screens untrusted sandbox command/file outputs before returning them to the Brain.
	StageToolOutput Stage = "tool_output"
)

// Decision is the outcome of a guardrail screening check.
type Decision struct {
	Allowed        bool     `json:"allowed"`
	Stage          Stage    `json:"stage"`
	Template       string   `json:"template,omitempty"`
	Reason         string   `json:"reason,omitempty"`
	MatchedFilters []string `json:"matched_filters,omitempty"`
}

// Guardrail screens untrusted user prompts, tool outputs, and model responses
// at the control-plane boundary.
type Guardrail interface {
	Enabled() bool
	ScreenUserPrompt(ctx context.Context, prompt string) (Decision, error)
	ScreenModelResponse(ctx context.Context, prompt, response string) (Decision, error)
	ScreenToolOutput(ctx context.Context, toolName, output string) (Decision, error)
}

// Noop is a pass-through guardrail used when Model Armor is disabled or unconfigured.
type Noop struct{}

// Enabled reports false so callers skip buffering and screening overhead.
func (Noop) Enabled() bool { return false }

// ScreenUserPrompt always allows the prompt.
func (Noop) ScreenUserPrompt(_ context.Context, _ string) (Decision, error) {
	return Decision{Allowed: true, Stage: StageUserPrompt}, nil
}

// ScreenModelResponse always allows the response.
func (Noop) ScreenModelResponse(_ context.Context, _, _ string) (Decision, error) {
	return Decision{Allowed: true, Stage: StageModelResponse}, nil
}

// ScreenToolOutput always allows the tool output.
func (Noop) ScreenToolOutput(_ context.Context, _, _ string) (Decision, error) {
	return Decision{Allowed: true, Stage: StageToolOutput}, nil
}
