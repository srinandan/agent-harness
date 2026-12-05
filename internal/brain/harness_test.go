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
