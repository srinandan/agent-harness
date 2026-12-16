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
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/srinandan/agent-harness/internal/gcpauth"
)

func TestTrack3_M15_RESTChatClientResourceValidation(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"name":"spaces/AAA/messages/t1.m1"}`))
	}))
	defer srv.Close()

	client := NewRESTChatClient(srv.URL, srv.Client(), gcpauth.StaticTokenProvider("tok"))

	badSpaces := []string{
		"",
		"spaces/",
		"spaces/AAA/messages",
		"spaces/AAA?x=1",
		"spaces/AAA#frag",
		"spaces/AAA%2F..",
		"spaces/..",
		"spaces/.",
		"spaces/AAA BBB",
		"spaces/AAA\nBBB",
		"spaces/AAA.BBB",
		"other/AAA",
	}
	for _, s := range badSpaces {
		if _, err := client.CreateMessage(context.Background(), s, OutgoingMessage{Text: "hi"}); err == nil {
			t.Fatalf("CreateMessage(%q) succeeded, want error", s)
		}
	}

	badMessages := []string{
		"",
		"spaces/AAA",
		"spaces/AAA/messages/",
		"spaces/AAA/messages/.",
		"spaces/AAA/messages/..",
		"spaces/AAA/messages/m1?x=1",
		"spaces/AAA/messages/m1#frag",
		"spaces/AAA/messages/m1%2F..",
		"spaces/AAA/messages/a/b",
		"spaces/AAA/messages/m1 m2",
		"spaces/AAA/messages/m1\nm2",
		"spaces/../BBB/messages/m1",
	}
	for _, m := range badMessages {
		if err := client.PatchMessage(context.Background(), m, OutgoingMessage{Text: "hi"}); err == nil {
			t.Fatalf("PatchMessage(%q) succeeded, want error", m)
		}
	}
	if err := client.PatchMessage(context.Background(), "spaces/AAA/messages/thread-1.msg_2", OutgoingMessage{Text: "hi"}); err != nil {
		t.Fatalf("PatchMessage valid dotted message id failed: %v", err)
	}
}

func TestTrack3_M16_SanitizeMarkdownEchoAndEscaping(t *testing.T) {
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

type blockingPatchPoster struct {
	mu          sync.Mutex
	patchCalls  int
	createCalls int
	onPatch     func() error
}

func (p *blockingPatchPoster) CreateMessage(_ context.Context, spaceName string, _ OutgoingMessage) (string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.createCalls++
	return spaceName + "/messages/ack1", nil
}

func (p *blockingPatchPoster) PatchMessage(_ context.Context, _ string, _ OutgoingMessage) error {
	p.mu.Lock()
	p.patchCalls++
	fn := p.onPatch
	p.mu.Unlock()
	if fn != nil {
		return fn()
	}
	return nil
}

func TestTrack3_L09_NilSpaceButtonThreadEpochRandomIDAndPreview(t *testing.T) {
	cfg := validTestConfig()
	cfg.MultiuserSpaces = true
	h, err := NewHandler(HandlerDeps{Config: cfg, Verifier: stubVerifier{}, Agent: &stubAgentClient{}})
	if err != nil {
		t.Fatal(err)
	}
	if h.spaceAllowed(nil) {
		t.Fatal("spaceAllowed(nil) must return false even when MultiuserSpaces=true")
	}

	// handleButtonClicked rejects empty rec.SpaceName and mismatched threadName.
	emptySpaceRec, err := h.tasks.Create("users/alice", "", "", "hi", false)
	if err != nil {
		t.Fatal(err)
	}
	resp := decodeSync(t, postEvent(t, h.Routes(), Event{
		CommonEventObject: &CommonEventObject{Parameters: map[string]string{"action": actionRefresh, "task_id": emptySpaceRec.LocalID}},
		Chat:              &ChatEvent{User: &User{Name: "users/alice"}, ButtonClickedPayload: &ButtonClickedPayload{Space: &Space{Name: "spaces/S1"}}},
	}))
	if !strings.Contains(resp.HostAppDataAction.ChatDataAction.CreateMessageAction.Message.Text, "Only the user who started") {
		t.Fatalf("expected denial for task with empty SpaceName, got %+v", resp)
	}

	threadedRec, err := h.tasks.Create("users/alice", "spaces/S1", "spaces/S1/threads/T1", "hi", false)
	if err != nil {
		t.Fatal(err)
	}
	h.tasks.Complete(threadedRec.LocalID, A2ATask{ID: "t1"}, OutgoingMessage{Text: "ok"}, "")
	wrongThreadResp := decodeSync(t, postEvent(t, h.Routes(), Event{
		CommonEventObject: &CommonEventObject{Parameters: map[string]string{"action": actionRefresh, "task_id": threadedRec.LocalID}},
		Chat: &ChatEvent{
			User: &User{Name: "users/alice"},
			ButtonClickedPayload: &ButtonClickedPayload{
				Space:   &Space{Name: "spaces/S1"},
				Message: &IncomingMessage{Thread: &Thread{Name: "spaces/S1/threads/T2"}},
			},
		},
	}))
	if !strings.Contains(wrongThreadResp.HostAppDataAction.ChatDataAction.CreateMessageAction.Message.Text, "Only the user who started") {
		t.Fatalf("expected denial for mismatched threadName, got %+v", wrongThreadResp)
	}
	rightThreadResp := decodeSync(t, postEvent(t, h.Routes(), Event{
		CommonEventObject: &CommonEventObject{Parameters: map[string]string{"action": actionRefresh, "task_id": threadedRec.LocalID}},
		Chat: &ChatEvent{
			User: &User{Name: "users/alice"},
			ButtonClickedPayload: &ButtonClickedPayload{
				Space:   &Space{Name: "spaces/S1"},
				Message: &IncomingMessage{Thread: &Thread{Name: "spaces/S1/threads/T1"}},
			},
		},
	}))
	if rightThreadResp.HostAppDataAction.ChatDataAction.UpdateMessageAction == nil || rightThreadResp.HostAppDataAction.ChatDataAction.UpdateMessageAction.Message.Text != "ok" {
		t.Fatalf("expected success for matching threadName, got %+v", rightThreadResp)
	}

	// runBackgroundAndPost skips PatchMessage and CreateMessage after PurgeSpace increments epoch.
	space := &Space{Name: "spaces/EPOCH1", SingleUserBotDm: true}
	user := &User{Name: "users/alice"}
	started := make(chan struct{})
	release := make(chan struct{})
	poster := &blockingPatchPoster{}
	asyncCfg := validTestConfig()
	asyncCfg.AsyncMode = AsyncModeChatAPI
	asyncH, err := NewHandler(HandlerDeps{
		Config:   asyncCfg,
		Verifier: stubVerifier{},
		Poster:   poster,
		Agent: &stubAgentClient{
			sendFn: func(_ context.Context, _ A2ASendRequest) (A2ATask, error) {
				close(started)
				<-release
				return A2ATask{ID: "t1", Status: A2ATaskStatus{State: TaskStateCompleted}}, nil
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	epoch := asyncH.sessions.SpaceEpoch(space.Name)
	done := make(chan struct{})
	go func() {
		defer close(done)
		asyncH.runBackgroundAndPost(space, user, user.Name, "", "local-1", "Bot", A2ASendRequest{Text: "hi"}, "spaces/EPOCH1/messages/ack1", epoch)
	}()
	<-started
	asyncH.sessions.PurgeSpace(space.Name)
	close(release)
	<-done
	poster.mu.Lock()
	if poster.patchCalls != 0 || poster.createCalls != 0 {
		t.Fatalf("expected 0 post calls after space removal, got patch=%d create=%d", poster.patchCalls, poster.createCalls)
	}
	poster.mu.Unlock()

	// Fallback CreateMessage is also skipped if space is removed during a failing PatchMessage.
	poster2 := &blockingPatchPoster{}
	epoch2 := asyncH.sessions.SpaceEpoch(space.Name)
	asyncH.agent = &stubAgentClient{}
	asyncH.poster = poster2
	poster2.onPatch = func() error {
		asyncH.sessions.PurgeSpace(space.Name)
		return errors.New("patch failed")
	}
	asyncH.runBackgroundAndPost(space, user, user.Name, "", "local-2", "Bot", A2ASendRequest{Text: "hi"}, "spaces/EPOCH1/messages/ack2", epoch2)
	poster2.mu.Lock()
	if poster2.patchCalls != 1 || poster2.createCalls != 0 {
		t.Fatalf("expected patch=1 create=0 when removed during patch, got patch=%d create=%d", poster2.patchCalls, poster2.createCalls)
	}
	poster2.mu.Unlock()

	// randomID uses 16 random bytes (32 hex chars).
	id1, id2 := randomID("gt"), randomID("gt")
	if !strings.HasPrefix(id1, "gt_") || len(strings.TrimPrefix(id1, "gt_")) != 32 || id1 == id2 {
		t.Fatalf("unexpected randomID values: %q, %q", id1, id2)
	}

	// renderFilePreview streams large text (truncated at maxFilePreviewBytes) and counts large binary payloads.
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
