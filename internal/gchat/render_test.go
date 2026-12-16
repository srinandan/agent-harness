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

package gchat

import (
	"encoding/base64"
	"strings"
	"testing"
)

func TestRenderTaskOutcomeSanitizesMentions(t *testing.T) {
	markdown := "Hi <users/all> and <users/123456> and <chat-user data-user=\"users/all\">team</chat-user>, see **bold**, `code`, and:\n- item 1\n- [docs](https://example.com)"

	t.Run("completed task strips mentions and preserves markdown", func(t *testing.T) {
		out := RenderTaskOutcome(A2ATask{
			ID:     "t1",
			Status: A2ATaskStatus{State: TaskStateCompleted},
			Artifacts: []A2AArtifact{{
				Name:  "response",
				Parts: []A2APart{{Text: markdown}},
			}},
		}, "", "Bot", "gt1", "")
		if strings.Contains(out.Text, "<users/all>") || strings.Contains(out.Text, "<users/123456>") || strings.Contains(out.Text, "<chat-user") {
			t.Fatalf("completed task leaked raw Chat mention: %q", out.Text)
		}
		if !strings.Contains(out.Text, "**bold**") || !strings.Contains(out.Text, "`code`") || !strings.Contains(out.Text, "[docs](https://example.com)") {
			t.Fatalf("completed task broke normal markdown: %q", out.Text)
		}
	})

	t.Run("failed task strips mentions", func(t *testing.T) {
		out := RenderTaskOutcome(A2ATask{
			ID: "t2",
			Status: A2ATaskStatus{
				State:   TaskStateFailed,
				Message: &A2AMessage{Parts: []A2APart{{Text: "Failed for <users/all> with **details**"}}},
			},
			Metadata: map[string]any{"error_code": "err_<users/all>"},
		}, "", "Bot", "gt2", "")
		if strings.Contains(out.Text, "<users/all>") {
			t.Fatalf("failed task leaked raw Chat mention: %q", out.Text)
		}
		if !strings.Contains(out.Text, "**details**") {
			t.Fatalf("failed task broke normal markdown: %q", out.Text)
		}
	})

	t.Run("rejected task strips mentions and falls back when only mention", func(t *testing.T) {
		out := RenderTaskOutcome(A2ATask{
			ID: "t3",
			Status: A2ATaskStatus{
				State:   TaskStateRejected,
				Message: &A2AMessage{Parts: []A2APart{{Text: "Blocked <USERS/ALL> request"}}},
			},
		}, "", "Bot", "gt3", "")
		if strings.Contains(strings.ToLower(out.Text), "users/all") {
			t.Fatalf("rejected task leaked raw Chat mention: %q", out.Text)
		}

		onlyMention := RenderTaskOutcome(A2ATask{
			ID: "t4",
			Status: A2ATaskStatus{
				State:   TaskStateRejected,
				Message: &A2AMessage{Parts: []A2APart{{Text: "<users/all>"}}},
			},
		}, "", "Bot", "gt4", "")
		if !strings.Contains(onlyMention.Text, "guardrails") {
			t.Fatalf("expected fallback rejected text when sanitized text is empty, got %q", onlyMention.Text)
		}
	})
}

func TestSanitizeMarkdownEchoAndEscaping(t *testing.T) {
	for _, input := range []string{
		"<<users/all>users/all>",
		`<chat-<users/all>user data-user="users/all">hi</chat-user>`,
		strings.Repeat("<", 20) + "users/all" + strings.Repeat(">", 20),
	} {
		got := SanitizeMarkdownEcho(input)
		if strings.Contains(strings.ToLower(got), "<users/") || strings.Contains(strings.ToLower(got), "<chat-user") {
			t.Fatalf("SanitizeMarkdownEcho(%q) leaked mention tag: %q", input, got)
		}
	}

	card := AgentCard{
		Name:        "Bot",
		Description: "Welcome <users/all>!",
		Skills:      []AgentCardSkill{{ID: "s1", Name: "Skill", Description: "Does <<users/all>users/all> work"}},
	}
	user := &User{Name: "users/1", DisplayName: "Bob `code` [click](https://evil) *bold* _it_ ~st~ \\end\n# H1"}
	welcome := RenderWelcome(card, Config{}, user, "")
	if strings.Contains(welcome.Text, "users/all") {
		t.Fatalf("RenderWelcome leaked description mention: %q", welcome.Text)
	}
	if strings.Contains(welcome.Text, "[click](https://evil)") || strings.Contains(welcome.Text, "\n# H1") {
		t.Fatalf("RenderWelcome did not escape displayName markdown: %q", welcome.Text)
	}

	help := RenderHelp(card, Config{}, "")
	if strings.Contains(help.Text, "users/all") {
		t.Fatalf("RenderHelp leaked mention: %q", help.Text)
	}

	status := RenderStatus(card, Config{AsyncMode: AsyncModeCardRefresh}, "ctx_1` [x](https://evil)\nboom", nil, "")
	if !strings.Contains(status.Text, "ctx_1") {
		t.Fatalf("RenderStatus altered underscore identifier: %q", status.Text)
	}
	if strings.Contains(status.Text, "[x](https://evil)") || strings.Contains(status.Text, "\nboom") {
		t.Fatalf("RenderStatus allowed markdown breakout in contextID: %q", status.Text)
	}

	failed := RenderTaskOutcome(A2ATask{
		Status:   A2ATaskStatus{State: TaskStateFailed},
		Metadata: map[string]any{"error_code": "output_schema_violation` [x](https://evil)"},
	}, "", "Bot", "gt1", "")
	if !strings.Contains(failed.Text, "output_schema_violation") {
		t.Fatalf("renderFailedTask altered error_code underscore: %q", failed.Text)
	}
	if strings.Contains(failed.Text, "[x](https://evil)") {
		t.Fatalf("renderFailedTask allowed markdown breakout in errCode: %q", failed.Text)
	}
}

func TestRenderFilePreviewTruncationAndBinary(t *testing.T) {
	bigText := strings.Repeat("a", maxFilePreviewBytes+50000)
	textPreview := renderFilePreview(A2APart{
		Filename:  "big.txt",
		MediaType: "text/plain",
		Raw:       base64.StdEncoding.EncodeToString([]byte(bigText)),
	})
	if textPreview != strings.Repeat("a", maxFilePreviewBytes)+"\n...(truncated)" {
		t.Fatalf("unexpected text preview length=%d", len(textPreview))
	}

	bigBin := make([]byte, 100000)
	binPreview := renderFilePreview(A2APart{
		Filename:  "big.bin",
		MediaType: "application/octet-stream",
		Raw:       base64.StdEncoding.EncodeToString(bigBin),
	})
	if binPreview != "Binary file big.bin (application/octet-stream, 100000 bytes)" {
		t.Fatalf("unexpected binary preview: %q", binPreview)
	}

	badPreview := renderFilePreview(A2APart{Filename: "bad.bin", MediaType: "application/octet-stream", Raw: "!!!"})
	if badPreview != "Attachment bad.bin (application/octet-stream)" {
		t.Fatalf("unexpected invalid base64 preview: %q", badPreview)
	}
}
