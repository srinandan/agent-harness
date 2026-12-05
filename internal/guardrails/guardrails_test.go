package guardrails

import (
	"context"
	"testing"
)

func TestNoopGuardrail(t *testing.T) {
	var g Guardrail = Noop{}
	if g.Enabled() {
		t.Fatal("Noop.Enabled() = true, want false")
	}

	d, err := g.ScreenUserPrompt(context.Background(), "hello")
	if err != nil {
		t.Fatalf("ScreenUserPrompt error: %v", err)
	}
	if !d.Allowed || d.Stage != StageUserPrompt {
		t.Fatalf("unexpected prompt decision: %+v", d)
	}

	d, err = g.ScreenModelResponse(context.Background(), "hello", "world")
	if err != nil {
		t.Fatalf("ScreenModelResponse error: %v", err)
	}
	if !d.Allowed || d.Stage != StageModelResponse {
		t.Fatalf("unexpected response decision: %+v", d)
	}
}
