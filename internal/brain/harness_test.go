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

package brain

import (
	"context"
	"strings"
	"testing"
)

func TestStubHarness(t *testing.T) {
	h := StubHarness{}
	if h.Name() != "stub" {
		t.Fatalf("Name() = %q, want stub", h.Name())
	}
	if err := h.Start(context.Background()); err != nil {
		t.Fatalf("Start() error: %v", err)
	}
	var events []Event
	res, err := h.RunTurn(context.Background(), TurnRequest{Message: "tokyo weather"}, func(ev Event) {
		events = append(events, ev)
	})
	if err != nil {
		t.Fatalf("RunTurn() error: %v", err)
	}
	if !strings.Contains(res.FinalText, "tokyo weather") {
		t.Fatalf("FinalText = %q, want substring tokyo weather", res.FinalText)
	}
	if len(events) != 1 || events[0].Type != EventTextDelta {
		t.Fatalf("unexpected emitted events: %+v", events)
	}
	if err := h.Close(); err != nil {
		t.Fatalf("Close() error: %v", err)
	}
}
