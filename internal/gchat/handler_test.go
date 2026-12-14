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
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/srinandan/agent-harness/internal/gcpauth"
)

type stubVerifier struct {
	err error
}

func (s stubVerifier) VerifyRequest(_ context.Context, _ *http.Request) (gcpauth.VerifiedClaims, error) {
	if s.err != nil {
		return gcpauth.VerifiedClaims{}, s.err
	}
	return gcpauth.VerifiedClaims{Subject: "sa1", Email: "service-123@gcp-sa-gsuiteaddons.iam.gserviceaccount.com", EmailVerified: true}, nil
}

type stubAgentClient struct {
	mu       sync.Mutex
	card     AgentCard
	sendFn   func(ctx context.Context, req A2ASendRequest) (A2ATask, error)
	cancelFn func(ctx context.Context, taskID string) (A2ATask, error)
	sent     []A2ASendRequest
	canceled []string
}

func (s *stubAgentClient) FetchAgentCard(_ context.Context) (AgentCard, error) {
	return s.card, nil
}

func (s *stubAgentClient) SendMessage(ctx context.Context, req A2ASendRequest) (A2ATask, error) {
	s.mu.Lock()
	s.sent = append(s.sent, req)
	fn := s.sendFn
	s.mu.Unlock()
	if fn != nil {
		return fn(ctx, req)
	}
	return A2ATask{
		ID:        "task_ctx1_1",
		ContextID: "ctx1",
		Status:    A2ATaskStatus{State: TaskStateCompleted},
		Artifacts: []A2AArtifact{{Name: "response", Parts: []A2APart{{Text: "Hello from agent"}}}},
	}, nil
}

func (s *stubAgentClient) CancelTask(ctx context.Context, taskID string) (A2ATask, error) {
	s.mu.Lock()
	s.canceled = append(s.canceled, taskID)
	fn := s.cancelFn
	s.mu.Unlock()
	if fn != nil {
		return fn(ctx, taskID)
	}
	return A2ATask{ID: taskID, Status: A2ATaskStatus{State: TaskStateCanceled}}, nil
}

type stubPoster struct {
	mu        sync.Mutex
	posted    []OutgoingMessage
	spaces    []string
	patched   map[string]OutgoingMessage
	createErr error
}

func (s *stubPoster) CreateMessage(_ context.Context, spaceName string, msg OutgoingMessage) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.createErr != nil {
		return "", s.createErr
	}
	s.spaces = append(s.spaces, spaceName)
	s.posted = append(s.posted, msg)
	return spaceName + "/messages/m1", nil
}

func (s *stubPoster) PatchMessage(_ context.Context, name string, msg OutgoingMessage) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.patched == nil {
		s.patched = map[string]OutgoingMessage{}
	}
	s.patched[name] = msg
	return nil
}

func postEvent(t *testing.T, h http.Handler, ev Event) *httptest.ResponseRecorder {
	t.Helper()
	raw, err := json.Marshal(ev)
	if err != nil {
		t.Fatalf("marshal event: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func decodeSync(t *testing.T, rec *httptest.ResponseRecorder) SyncResponse {
	t.Helper()
	if rec.Code != http.StatusOK {
		t.Fatalf("expected HTTP 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var out SyncResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode SyncResponse: %v (body=%s)", err, rec.Body.String())
	}
	return out
}

func TestHandlerHTTPMethodAuthAndHealth(t *testing.T) {
	cfg := validTestConfig()
	agent := &stubAgentClient{card: AgentCard{Name: "Demo Agent"}}

	h, err := NewHandler(HandlerDeps{Config: cfg, Verifier: stubVerifier{}, Agent: agent})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	routes := h.Routes()

	// Health check works on GET and rejects POST.
	rec := httptest.NewRecorder()
	routes.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/health", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"status":"ok"`) {
		t.Fatalf("health check failed: %d %s", rec.Code, rec.Body.String())
	}

	rec = httptest.NewRecorder()
	routes.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 for GET /, got %d", rec.Code)
	}

	// Unauthorized returns 401.
	hUnauth, _ := NewHandler(HandlerDeps{Config: cfg, Verifier: stubVerifier{err: &AuthError{Code: "caller_not_allowed"}}, Agent: agent})
	rec = postEvent(t, hUnauth.Routes(), Event{})
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", rec.Code)
	}

	// Malformed JSON returns 400.
	badReq := httptest.NewRequest(http.MethodPost, "/", strings.NewReader("{bad"))
	rec = httptest.NewRecorder()
	routes.ServeHTTP(rec, badReq)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", rec.Code)
	}

	// Oversized payload returns 413.
	cfgSmall := cfg
	cfgSmall.MaxBodyBytes = 16
	hSmall, _ := NewHandler(HandlerDeps{Config: cfgSmall, Verifier: stubVerifier{}, Agent: agent})
	bigReq := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"commonEventObject":{"hostApp":"CHAT"}}`))
	rec = httptest.NewRecorder()
	hSmall.Routes().ServeHTTP(rec, bigReq)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413, got %d", rec.Code)
	}
}

func TestHandlerLifecycleCommandsAndSanitization(t *testing.T) {
	cfg := validTestConfig()
	agent := &stubAgentClient{
		card: AgentCard{
			Name:        "Finance Assistant",
			Description: "Portfolio helper",
			Version:     "0.9.0",
			Skills:      []AgentCardSkill{{ID: "holdings", Name: "Holdings", Description: "Inspect portfolio"}},
		},
	}
	h, err := NewHandler(HandlerDeps{Config: cfg, Verifier: stubVerifier{}, Agent: agent})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	routes := h.Routes()
	dmSpace := &Space{Name: "spaces/DM1", SingleUserBotDm: true}
	user := &User{Name: "users/1", DisplayName: "Alice <chat-user data-user=\"users/all\"> <users/all>", DomainID: "dom1"}

	// 1. addedToSpacePayload with interactionAdd=true returns empty {}.
	rec := postEvent(t, routes, Event{Chat: &ChatEvent{
		User:                user,
		AddedToSpacePayload: &AddedToSpacePayload{Space: dmSpace, InteractionAdd: true},
	}})
	if strings.TrimSpace(rec.Body.String()) != "{}" {
		t.Fatalf("expected {} on interactionAdd=true, got %s", rec.Body.String())
	}

	// 2. addedToSpacePayload without interactionAdd returns sanitized welcome.
	rec = postEvent(t, routes, Event{Chat: &ChatEvent{
		User:                user,
		AddedToSpacePayload: &AddedToSpacePayload{Space: dmSpace},
	}})
	welcome := decodeSync(t, rec).HostAppDataAction.ChatDataAction.CreateMessageAction.Message
	if !strings.Contains(welcome.Text, "Finance Assistant") || strings.Contains(welcome.Text, "users/all") {
		t.Fatalf("unexpected welcome text: %q", welcome.Text)
	}

	// 3. Send a message (using argumentText over text), verifying session contextId capture.
	rec = postEvent(t, routes, Event{Chat: &ChatEvent{
		User: user,
		MessagePayload: &MessagePayload{
			Space:   dmSpace,
			Message: &IncomingMessage{Text: "@Bot check balance", ArgumentText: "  check balance  "},
		},
	}})
	reply := decodeSync(t, rec).HostAppDataAction.ChatDataAction.CreateMessageAction.Message
	if reply.Text != "Hello from agent" || reply.MarkupSyntax != MarkupSyntaxMarkdown {
		t.Fatalf("unexpected message reply: %+v", reply)
	}
	if len(agent.sent) != 1 || agent.sent[0].Text != "check balance" {
		t.Fatalf("expected argumentText prompt, got %+v", agent.sent)
	}

	// 4. /status reports active session ctx1; /help renders skills; /new resets session.
	rec = postEvent(t, routes, Event{Chat: &ChatEvent{
		User: user,
		AppCommandPayload: &AppCommandPayload{
			Space:              dmSpace,
			AppCommandMetadata: &AppCommandMetadata{AppCommandID: CommandIDStatus},
		},
	}})
	statusMsg := decodeSync(t, rec).HostAppDataAction.ChatDataAction.CreateMessageAction.Message
	if !strings.Contains(statusMsg.Text, "ctx1") {
		t.Fatalf("expected ctx1 in /status, got %q", statusMsg.Text)
	}

	rec = postEvent(t, routes, Event{Chat: &ChatEvent{
		User: user,
		AppCommandPayload: &AppCommandPayload{
			Space:              dmSpace,
			AppCommandMetadata: &AppCommandMetadata{AppCommandID: CommandIDHelp},
		},
	}})
	helpMsg := decodeSync(t, rec).HostAppDataAction.ChatDataAction.CreateMessageAction.Message
	if !strings.Contains(helpMsg.Text, "Holdings") || !strings.Contains(helpMsg.Text, "/new") {
		t.Fatalf("unexpected /help text: %q", helpMsg.Text)
	}

	rec = postEvent(t, routes, Event{Chat: &ChatEvent{
		User: user,
		AppCommandPayload: &AppCommandPayload{
			Space:              dmSpace,
			AppCommandMetadata: &AppCommandMetadata{AppCommandID: CommandIDNew},
		},
	}})
	_ = decodeSync(t, rec)
	if got := h.sessions.Get(dmSpace, user, ""); got != "" {
		t.Fatalf("expected session reset after /new, got %q", got)
	}

	// 5. Multi-user Space rejected when MultiuserSpaces=false.
	sharedSpace := &Space{Name: "spaces/ROOM1", SpaceType: "SPACE", SingleUserBotDm: false}
	rec = postEvent(t, routes, Event{Chat: &ChatEvent{
		User: user,
		MessagePayload: &MessagePayload{
			Space:   sharedSpace,
			Message: &IncomingMessage{Text: "hi"},
		},
	}})
	denied := decodeSync(t, rec).HostAppDataAction.ChatDataAction.CreateMessageAction.Message
	if !strings.Contains(denied.Text, "1:1 direct messages only") {
		t.Fatalf("expected 1:1 DM restriction message, got %q", denied.Text)
	}

	// 6. HISTORY_OFF never persists session contextId.
	offSpace := &Space{Name: "spaces/DM_OFF", SingleUserBotDm: true, SpaceHistoryState: HistoryStateOff}
	_ = postEvent(t, routes, Event{Chat: &ChatEvent{
		User:           user,
		MessagePayload: &MessagePayload{Space: offSpace, Message: &IncomingMessage{Text: "secret"}},
	}})
	if got := h.sessions.Get(offSpace, user, ""); got != "" {
		t.Fatalf("HISTORY_OFF space must not persist session")
	}

	// 7. removedFromSpacePayload purges all stored state for the space.
	h.sessions.Set(dmSpace, user, "", "ctx-to-purge")
	rec = postEvent(t, routes, Event{Chat: &ChatEvent{
		User:                    user,
		RemovedFromSpacePayload: &RemovedFromSpacePayload{Space: dmSpace},
	}})
	if strings.TrimSpace(rec.Body.String()) != "{}" {
		t.Fatalf("expected {} on removedFromSpacePayload, got %s", rec.Body.String())
	}
	if got := h.sessions.Get(dmSpace, user, ""); got != "" {
		t.Fatalf("expected purged session, got %q", got)
	}
}

func TestHandlerCardRefreshAndButtonAuthz(t *testing.T) {
	cfg := validTestConfig()
	cfg.SyncBudget = 30 * time.Millisecond

	release := make(chan struct{})
	agent := &stubAgentClient{
		card: AgentCard{Name: "Slow Bot"},
		sendFn: func(_ context.Context, _ A2ASendRequest) (A2ATask, error) {
			<-release
			return A2ATask{
				ID:        "task_ctx2_slow",
				ContextID: "ctx2",
				Status:    A2ATaskStatus{State: TaskStateCompleted},
				Artifacts: []A2AArtifact{
					{Name: "response", Parts: []A2APart{{Text: "Completed after delay"}}},
					{Name: "summary", Parts: []A2APart{{Data: map[string]any{"score": 99}}}},
					{Name: "report", Parts: []A2APart{{
						Filename:  "out.txt",
						MediaType: "text/plain",
						Raw:       base64.StdEncoding.EncodeToString([]byte("hello file")),
					}}},
				},
			}, nil
		},
	}

	h, err := NewHandler(HandlerDeps{Config: cfg, Verifier: stubVerifier{}, Agent: agent})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	routes := h.Routes()
	dm := &Space{Name: "spaces/DM2", SingleUserBotDm: true}
	alice := &User{Name: "users/alice", DomainID: "dom1"}
	bob := &User{Name: "users/bob", DomainID: "dom1"}

	// First request exceeds 30ms SyncBudget and returns a Working + Check result card.
	rec := postEvent(t, routes, Event{Chat: &ChatEvent{
		User:           alice,
		MessagePayload: &MessagePayload{Space: dm, Message: &IncomingMessage{Text: "run deep analysis"}},
	}})
	working := decodeSync(t, rec).HostAppDataAction.ChatDataAction.CreateMessageAction.Message
	if len(working.CardsV2) != 1 || working.FallbackText == "" {
		t.Fatalf("expected working card with fallbackText, got %+v", working)
	}
	btn := working.CardsV2[0].Card.Sections[0].Widgets[1].ButtonList.Buttons[0]
	if btn.OnClick.Action.Function != cfg.HTTPEndpoint {
		t.Fatalf("button function must be full https endpoint, got %q", btn.OnClick.Action.Function)
	}
	taskID := ""
	for _, p := range btn.OnClick.Action.Parameters {
		if p.Key == "task_id" {
			taskID = p.Value
		}
	}
	if taskID == "" {
		t.Fatalf("missing task_id parameter")
	}

	// Bob cannot click Alice's card button.
	rec = postEvent(t, routes, Event{
		CommonEventObject: &CommonEventObject{Parameters: map[string]string{"action": actionRefresh, "task_id": taskID}},
		Chat:              &ChatEvent{User: bob, ButtonClickedPayload: &ButtonClickedPayload{Space: dm}},
	})
	bobResp := decodeSync(t, rec).HostAppDataAction.ChatDataAction.CreateMessageAction.Message
	if !strings.Contains(bobResp.Text, "Only the user who started") {
		t.Fatalf("expected authorization denial for bob, got %+v", bobResp)
	}

	// Unblock background A2A turn and wait for completion.
	close(release)
	h.Wait()

	// Verify elapsed-time rendering helper shows seconds when >= 1s.
	elapsedCard := RenderWorkingCard(cfg.HTTPEndpoint, "Slow Bot", taskID, "", 32*time.Second)
	if !strings.Contains(elapsedCard.CardsV2[0].Card.Header.Subtitle, "32s elapsed") ||
		!strings.Contains(elapsedCard.CardsV2[0].Card.Sections[0].Widgets[0].TextParagraph.Text, "32s elapsed") {
		t.Fatalf("expected 32s elapsed in working card, got %+v", elapsedCard.CardsV2[0])
	}

	// Alice clicks Check result and receives updateMessageAction with text + DataPart/FilePart card.
	rec = postEvent(t, routes, Event{
		CommonEventObject: &CommonEventObject{Parameters: map[string]string{"action": actionRefresh, "task_id": taskID}},
		Chat:              &ChatEvent{User: alice, ButtonClickedPayload: &ButtonClickedPayload{Space: dm}},
	})
	updated := decodeSync(t, rec).HostAppDataAction.ChatDataAction.UpdateMessageAction.Message
	if updated.Text != "Completed after delay" || len(updated.CardsV2) != 1 || len(updated.CardsV2[0].Card.Sections) != 2 {
		t.Fatalf("unexpected refreshed message: %+v", updated)
	}
}

func TestHandlerAuthRequiredPlanApprovalAndChatAPIMode(t *testing.T) {
	cfg := validTestConfig()
	dm := &Space{Name: "spaces/DM3", SingleUserBotDm: true}
	alice := &User{Name: "users/alice", DomainID: "dom1"}

	// 1. Auth required with valid https:// URL vs unsafe javascript: URL.
	t.Run("auth_required url validation and resume", func(t *testing.T) {
		calls := 0
		agent := &stubAgentClient{
			sendFn: func(_ context.Context, req A2ASendRequest) (A2ATask, error) {
				calls++
				if calls == 1 {
					return A2ATask{
						ID:        "task_auth_1",
						ContextID: "ctx_auth",
						Status:    A2ATaskStatus{State: TaskStateAuthRequired},
						Metadata:  map[string]any{"auth_required": map[string]any{"consent_url": "https://accounts.google.com/o/oauth2/auth"}},
					}, nil
				}
				return A2ATask{
					ID:        req.TaskID,
					ContextID: req.ContextID,
					Status:    A2ATaskStatus{State: TaskStateCompleted},
					Artifacts: []A2AArtifact{{Name: "response", Parts: []A2APart{{Text: "Authorized and done"}}}},
				}, nil
			},
		}
		h, _ := NewHandler(HandlerDeps{Config: cfg, Verifier: stubVerifier{}, Agent: agent})
		rec := postEvent(t, h.Routes(), Event{Chat: &ChatEvent{
			User:           alice,
			MessagePayload: &MessagePayload{Space: dm, Message: &IncomingMessage{Text: "check calendar"}},
		}})
		authMsg := decodeSync(t, rec).HostAppDataAction.ChatDataAction.CreateMessageAction.Message
		buttons := authMsg.CardsV2[0].Card.Sections[0].Widgets[1].ButtonList.Buttons
		if len(buttons) != 2 || buttons[0].OnClick.OpenLink.URL != "https://accounts.google.com/o/oauth2/auth" {
			t.Fatalf("unexpected auth buttons: %+v", buttons)
		}
		localID := buttons[1].OnClick.Action.Parameters[1].Value
		rec = postEvent(t, h.Routes(), Event{
			CommonEventObject: &CommonEventObject{Parameters: map[string]string{"action": actionAuthResume, "task_id": localID}},
			Chat:              &ChatEvent{User: alice, ButtonClickedPayload: &ButtonClickedPayload{Space: dm}},
		})
		resumed := decodeSync(t, rec).HostAppDataAction.ChatDataAction.UpdateMessageAction.Message
		if resumed.Text != "Authorized and done" {
			t.Fatalf("unexpected resumed text: %q", resumed.Text)
		}

		// Unsafe consent URL must never be placed in openLink.
		unsafe := RenderTaskOutcome(A2ATask{
			ID:       "t_unsafe",
			Status:   A2ATaskStatus{State: TaskStateAuthRequired},
			Metadata: map[string]any{"auth_required": map[string]any{"consent_url": "javascript:alert(1)"}},
		}, "", "Bot", "gt1", "")
		raw, _ := json.Marshal(unsafe)
		if strings.Contains(string(raw), "javascript:") {
			t.Fatalf("unsafe scheme leaked into card: %s", string(raw))
		}
	})

	// 2. Plan approval & rejection.
	t.Run("plan approve and reject", func(t *testing.T) {
		agent := &stubAgentClient{
			sendFn: func(_ context.Context, req A2ASendRequest) (A2ATask, error) {
				if _, ok := req.Metadata["plan_decision"]; ok {
					return A2ATask{
						ID:        req.TaskID,
						ContextID: req.ContextID,
						Status:    A2ATaskStatus{State: TaskStateCompleted},
						Artifacts: []A2AArtifact{{Name: "response", Parts: []A2APart{{Text: "Plan executed"}}}},
					}, nil
				}
				return A2ATask{
					ID:        "task_plan_1",
					ContextID: "ctx_plan",
					Status: A2ATaskStatus{
						State:   TaskStateInputRequired,
						Message: &A2AMessage{Parts: []A2APart{{Text: "Step 1: run <b>script</b>"}}},
					},
				}, nil
			},
		}
		h, _ := NewHandler(HandlerDeps{Config: cfg, Verifier: stubVerifier{}, Agent: agent})
		rec := postEvent(t, h.Routes(), Event{Chat: &ChatEvent{
			User:           alice,
			MessagePayload: &MessagePayload{Space: dm, Message: &IncomingMessage{Text: "plan it"}},
		}})
		planMsg := decodeSync(t, rec).HostAppDataAction.ChatDataAction.CreateMessageAction.Message
		// Verify HTML escaping in Card v2 textParagraph.
		para := planMsg.CardsV2[0].Card.Sections[0].Widgets[0].TextParagraph.Text
		if !strings.Contains(para, "&lt;b&gt;script&lt;/b&gt;") {
			t.Fatalf("expected HTML-escaped plan text, got %q", para)
		}
		localID := planMsg.CardsV2[0].Card.Sections[0].Widgets[1].ButtonList.Buttons[0].OnClick.Action.Parameters[1].Value

		// Approve plan.
		rec = postEvent(t, h.Routes(), Event{
			CommonEventObject: &CommonEventObject{Parameters: map[string]string{"action": actionPlanApprove, "task_id": localID}},
			Chat:              &ChatEvent{User: alice, ButtonClickedPayload: &ButtonClickedPayload{Space: dm}},
		})
		approved := decodeSync(t, rec).HostAppDataAction.ChatDataAction.UpdateMessageAction.Message
		if approved.Text != "Plan executed" {
			t.Fatalf("expected Plan executed, got %q", approved.Text)
		}

		// Reject plan triggers CancelTask.
		rec = postEvent(t, h.Routes(), Event{
			CommonEventObject: &CommonEventObject{Parameters: map[string]string{"action": actionPlanReject, "task_id": localID}},
			Chat:              &ChatEvent{User: alice, ButtonClickedPayload: &ButtonClickedPayload{Space: dm}},
		})
		rejected := decodeSync(t, rec).HostAppDataAction.ChatDataAction.UpdateMessageAction.Message
		if !strings.Contains(rejected.Text, "canceled") || len(agent.canceled) != 1 || agent.canceled[0] != "task_plan_1" {
			t.Fatalf("unexpected reject outcome: %+v canceled=%v", rejected, agent.canceled)
		}
	})

	// 3. chat_api async mode acks immediately and posts via ChatPoster.
	t.Run("chat_api async mode", func(t *testing.T) {
		cfgAsync := validTestConfig()
		cfgAsync.AsyncMode = AsyncModeChatAPI
		poster := &stubPoster{}
		agent := &stubAgentClient{
			sendFn: func(_ context.Context, _ A2ASendRequest) (A2ATask, error) {
				return A2ATask{
					ID:        "task_async_1",
					ContextID: "ctx_async",
					Status:    A2ATaskStatus{State: TaskStateCompleted},
					Artifacts: []A2AArtifact{{Name: "response", Parts: []A2APart{{Text: "Async result"}}}},
				}, nil
			},
		}
		h, err := NewHandler(HandlerDeps{Config: cfgAsync, Verifier: stubVerifier{}, Agent: agent, Poster: poster})
		if err != nil {
			t.Fatalf("NewHandler chat_api: %v", err)
		}
		rec := postEvent(t, h.Routes(), Event{Chat: &ChatEvent{
			User: alice,
			MessagePayload: &MessagePayload{Space: dm, Message: &IncomingMessage{
				Text:   "hello async",
				Thread: &Thread{Name: "spaces/DM3/threads/t1"},
			}},
		}})
		// The acknowledgement goes through the Chat API into the thread, so
		// the webhook response is empty.
		if sync := decodeSync(t, rec); sync.HostAppDataAction != nil {
			t.Fatalf("expected an empty sync response, got %+v", sync.HostAppDataAction)
		}
		h.Wait()
		if len(poster.posted) != 1 || !strings.Contains(poster.posted[0].Text, "Working") || poster.spaces[0] != "spaces/DM3" {
			t.Fatalf("expected one working ack in spaces/DM3, got spaces=%v posted=%+v", poster.spaces, poster.posted)
		}
		if th := poster.posted[0].Thread; th == nil || th.Name != "spaces/DM3/threads/t1" {
			t.Fatalf("expected the ack in the asker's thread, got %+v", th)
		}
		if got := poster.patched["spaces/DM3/messages/m1"]; got.Text != "Async result" {
			t.Fatalf("expected the result to replace the ack, got patched=%+v", poster.patched)
		}
	})

	// 3b. If the Chat API refuses the acknowledgement, it falls back to the
	// synchronous response.
	t.Run("chat_api ack falls back to sync", func(t *testing.T) {
		cfgAsync := validTestConfig()
		cfgAsync.AsyncMode = AsyncModeChatAPI
		poster := &stubPoster{createErr: errors.New("chat api down")}
		agent := &stubAgentClient{
			sendFn: func(_ context.Context, _ A2ASendRequest) (A2ATask, error) {
				return A2ATask{ID: "task_async_2", Status: A2ATaskStatus{State: TaskStateCompleted}}, nil
			},
		}
		h, err := NewHandler(HandlerDeps{Config: cfgAsync, Verifier: stubVerifier{}, Agent: agent, Poster: poster})
		if err != nil {
			t.Fatalf("NewHandler chat_api: %v", err)
		}
		rec := postEvent(t, h.Routes(), Event{Chat: &ChatEvent{
			User:           alice,
			MessagePayload: &MessagePayload{Space: dm, Message: &IncomingMessage{Text: "hello async"}},
		}})
		h.Wait()
		ack := decodeSync(t, rec).HostAppDataAction.ChatDataAction.CreateMessageAction.Message
		if !strings.Contains(ack.Text, "Working") {
			t.Fatalf("expected the sync working ack, got %q", ack.Text)
		}
		if len(poster.patched) != 0 {
			t.Fatalf("expected no patch without an ack, got %+v", poster.patched)
		}
	})

	// 4. Failed and rejected task rendering.
	t.Run("failed and rejected tasks", func(t *testing.T) {
		agent := &stubAgentClient{
			sendFn: func(_ context.Context, _ A2ASendRequest) (A2ATask, error) {
				return A2ATask{}, errors.New("boom")
			},
		}
		h, _ := NewHandler(HandlerDeps{Config: cfg, Verifier: stubVerifier{}, Agent: agent})
		rec := postEvent(t, h.Routes(), Event{Chat: &ChatEvent{
			User:           alice,
			MessagePayload: &MessagePayload{Space: dm, Message: &IncomingMessage{Text: "fail"}},
		}})
		msg := decodeSync(t, rec).HostAppDataAction.ChatDataAction.CreateMessageAction.Message
		if !strings.Contains(msg.Text, "encountered an error") {
			t.Fatalf("unexpected error reply: %q", msg.Text)
		}

		rej := RenderTaskOutcome(A2ATask{Status: A2ATaskStatus{State: TaskStateRejected}}, "", "Bot", "gt", "")
		if !strings.Contains(rej.Text, "guardrails") {
			t.Fatalf("unexpected rejected text: %q", rej.Text)
		}
		failed := RenderTaskOutcome(A2ATask{
			Status:   A2ATaskStatus{State: TaskStateFailed},
			Metadata: map[string]any{"error_code": "output_schema_violation"},
		}, "", "Bot", "gt", "")
		if !strings.Contains(failed.Text, "output_schema_violation") {
			t.Fatalf("expected error_code in failed message: %q", failed.Text)
		}
	})
}

func TestHandlerMultiuserThreadsCapacityAndEdgeCases(t *testing.T) {
	cfg := validTestConfig()
	cfg.MultiuserSpaces = true
	cfg.MaxInflightTasks = 1

	callNum := 0
	agent := &stubAgentClient{
		card: AgentCard{Name: "Space Bot"},
		sendFn: func(_ context.Context, req A2ASendRequest) (A2ATask, error) {
			callNum++
			ctxID := req.ContextID
			if ctxID == "" {
				ctxID = "ctx_" + req.Text
			}
			return A2ATask{
				ID:        "task_" + ctxID,
				ContextID: ctxID,
				Status:    A2ATaskStatus{State: TaskStateCompleted},
				Artifacts: []A2AArtifact{
					{Name: "response", Parts: []A2APart{{Text: "Echo " + req.Text}}},
					{Name: "bin", Parts: []A2APart{{
						Filename:  "img.png",
						MediaType: "image/png",
						Raw:       base64.StdEncoding.EncodeToString([]byte{0x89, 0x50, 0x4e, 0x47}),
					}}},
				},
			}, nil
		},
	}

	h, err := NewHandler(HandlerDeps{Config: cfg, Verifier: stubVerifier{}, Agent: agent})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	routes := h.Routes()
	space := &Space{
		Name:                "spaces/TEAM1",
		SpaceType:           "SPACE",
		Customer:            "customers/C01",
		SpaceThreadingState: ThreadingThreaded,
	}
	user := &User{Name: "users/1", DomainID: "dom1"}

	// Two threads in the same shared space receive independent A2A contextIds,
	// and second completed turn evicts the oldest completed task cleanly (MaxInflightTasks=1).
	rec1 := postEvent(t, routes, Event{Chat: &ChatEvent{
		User: user,
		MessagePayload: &MessagePayload{
			Space:   space,
			Message: &IncomingMessage{Text: "t1", Thread: &Thread{Name: "spaces/TEAM1/threads/A"}},
		},
	}})
	msg1 := decodeSync(t, rec1).HostAppDataAction.ChatDataAction.CreateMessageAction.Message
	if msg1.Thread == nil || msg1.Thread.Name != "spaces/TEAM1/threads/A" {
		t.Fatalf("expected thread A on reply, got %+v", msg1.Thread)
	}
	if len(msg1.CardsV2) != 1 || !strings.Contains(msg1.CardsV2[0].Card.Sections[0].Widgets[0].TextParagraph.Text, "Binary file img.png") {
		t.Fatalf("expected binary file preview, got %+v", msg1.CardsV2)
	}

	rec2 := postEvent(t, routes, Event{Chat: &ChatEvent{
		User: user,
		MessagePayload: &MessagePayload{
			Space:   space,
			Message: &IncomingMessage{Text: "t2", Thread: &Thread{Name: "spaces/TEAM1/threads/B"}},
		},
	}})
	_ = decodeSync(t, rec2)

	if gotA, gotB := h.sessions.Get(space, user, "spaces/TEAM1/threads/A"), h.sessions.Get(space, user, "spaces/TEAM1/threads/B"); gotA == "" || gotB == "" || gotA == gotB {
		t.Fatalf("expected distinct thread sessions, got A=%q B=%q", gotA, gotB)
	}

	// Unknown command, empty prompt, and expired button click.
	recUnknown := postEvent(t, routes, Event{Chat: &ChatEvent{
		User: user,
		AppCommandPayload: &AppCommandPayload{
			Space:              space,
			AppCommandMetadata: &AppCommandMetadata{AppCommandID: 99},
		},
	}})
	if !strings.Contains(decodeSync(t, recUnknown).HostAppDataAction.ChatDataAction.CreateMessageAction.Message.Text, "Unknown command") {
		t.Fatalf("expected unknown command message")
	}

	recEmpty := postEvent(t, routes, Event{Chat: &ChatEvent{
		User:           user,
		MessagePayload: &MessagePayload{Space: space, Message: &IncomingMessage{Text: "   "}},
	}})
	if !strings.Contains(decodeSync(t, recEmpty).HostAppDataAction.ChatDataAction.CreateMessageAction.Message.Text, "Please include a message") {
		t.Fatalf("expected empty prompt guidance")
	}

	recExpired := postEvent(t, routes, Event{
		CommonEventObject: &CommonEventObject{Parameters: map[string]string{"action": actionRefresh, "task_id": "gt_missing"}},
		Chat:              &ChatEvent{User: user, ButtonClickedPayload: &ButtonClickedPayload{Space: space}},
	})
	if !strings.Contains(decodeSync(t, recExpired).HostAppDataAction.ChatDataAction.UpdateMessageAction.Message.Text, "expired") {
		t.Fatalf("expected expired task message")
	}
}

func TestAppCommandIDStringAndNumericJSON(t *testing.T) {
	cfg := validTestConfig()
	agent := &stubAgentClient{
		card: AgentCard{Name: "Slash Bot", Description: "Tests slash commands"},
	}
	h, err := NewHandler(HandlerDeps{Config: cfg, Verifier: stubVerifier{}, Agent: agent})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	routes := h.Routes()

	cases := []struct {
		name     string
		rawID    string
		wantCode int
		wantText string
	}{
		{
			name:     "string /new (ProtoJSON)",
			rawID:    `"1"`,
			wantCode: http.StatusOK,
			wantText: "fresh conversation session",
		},
		{
			name:     "string /help (ProtoJSON)",
			rawID:    `"2"`,
			wantCode: http.StatusOK,
			wantText: "Slash Bot",
		},
		{
			name:     "string /status (ProtoJSON)",
			rawID:    `"3"`,
			wantCode: http.StatusOK,
			wantText: "Slash Bot status",
		},
		{
			name:     "numeric /help",
			rawID:    `2`,
			wantCode: http.StatusOK,
			wantText: "Slash Bot",
		},
		{
			name:     "null appCommandId",
			rawID:    `null`,
			wantCode: http.StatusOK,
			wantText: "Unknown command",
		},
		{
			name:     "empty string appCommandId",
			rawID:    `""`,
			wantCode: http.StatusOK,
			wantText: "Unknown command",
		},
		{
			name:     "non-integer string rejected",
			rawID:    `"not-a-number"`,
			wantCode: http.StatusBadRequest,
		},
		{
			name:     "boolean appCommandId rejected",
			rawID:    `true`,
			wantCode: http.StatusBadRequest,
		},
		{
			name:     "float appCommandId rejected",
			rawID:    `1.5`,
			wantCode: http.StatusBadRequest,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw := `{"commonEventObject":{"hostApp":"CHAT"},"chat":{"user":{"name":"users/1","domainId":"dom1"},"appCommandPayload":{"appCommandMetadata":{"appCommandId":` + tc.rawID + `,"appCommandType":"SLASH_COMMAND"},"space":{"name":"spaces/DM1","singleUserBotDm":true}}}}`
			req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(raw))
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()
			routes.ServeHTTP(rec, req)

			if rec.Code != tc.wantCode {
				t.Fatalf("expected HTTP %d, got %d: %s", tc.wantCode, rec.Code, rec.Body.String())
			}
			if tc.wantCode == http.StatusOK {
				msg := decodeSync(t, rec).HostAppDataAction.ChatDataAction.CreateMessageAction.Message
				if !strings.Contains(msg.Text, tc.wantText) {
					t.Fatalf("expected response containing %q, got %q", tc.wantText, msg.Text)
				}
			}
		})
	}
}

func TestExecuteTurnA2AScopeIsolation(t *testing.T) {
	tests := []struct {
		name            string
		multiuserSpaces bool
		user            *User
		space           *Space
		wantScope       string
		wantPrefix      string
	}{
		{
			name:      "1:1 DM scopes by Chat user",
			user:      &User{Name: "users/42", Email: "alice@example.com"},
			space:     &Space{Name: "spaces/dm_alice", Type: "DM", SingleUserBotDm: true},
			wantScope: "gchat:users/42",
		},
		{
			name:      "distinct DM user gets distinct scope",
			user:      &User{Name: "users/99", Email: "bob@example.com"},
			space:     &Space{Name: "spaces/dm_bob", Type: "DM", SingleUserBotDm: true},
			wantScope: "gchat:users/99",
		},
		{
			name:      "DM trims whitespace around user name",
			user:      &User{Name: "  users/42  "},
			space:     &Space{Name: "spaces/dm_alice", Type: "DM", SingleUserBotDm: true},
			wantScope: "gchat:users/42",
		},
		{
			name:      "DM with blank user name falls back to space name",
			user:      &User{Name: "   "},
			space:     &Space{Name: "spaces/dm_anon", Type: "DM", SingleUserBotDm: true},
			wantScope: "gchat:spaces/dm_anon",
		},
		{
			name:            "multi-user Space scopes by space not starter user",
			multiuserSpaces: true,
			user:            &User{Name: "users/42", Email: "alice@example.com"},
			space:           &Space{Name: "spaces/TEAM_1", Type: "ROOM", SingleUserBotDm: false},
			wantScope:       "gchat:spaces/TEAM_1",
		},
		{
			name:       "HISTORY_OFF DM uses ephemeral per-turn scope",
			user:       &User{Name: "users/42", Email: "alice@example.com"},
			space:      &Space{Name: "spaces/dm_off", Type: "DM", SingleUserBotDm: true, SpaceHistoryState: HistoryStateOff},
			wantPrefix: "gchat:ephemeral:gt_",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var got A2ASendRequest
			agent := &stubAgentClient{
				sendFn: func(_ context.Context, req A2ASendRequest) (A2ATask, error) {
					got = req
					return A2ATask{
						ID:        "t1",
						ContextID: "c1",
						Status:    A2ATaskStatus{State: TaskStateCompleted},
						Artifacts: []A2AArtifact{{Name: "response", Parts: []A2APart{{Text: "ok"}}}},
					}, nil
				},
			}
			cfg := validTestConfig()
			cfg.MultiuserSpaces = tc.multiuserSpaces
			h, err := NewHandler(HandlerDeps{Config: cfg, Verifier: stubVerifier{}, Agent: agent})
			if err != nil {
				t.Fatalf("NewHandler: %v", err)
			}
			postEvent(t, h.Routes(), Event{Chat: &ChatEvent{
				User: tc.user,
				MessagePayload: &MessagePayload{
					Space:   tc.space,
					Message: &IncomingMessage{Text: "hi", Thread: &Thread{Name: "spaces/TEAM_1/threads/th1"}},
				},
			}})

			gotScope, _ := got.Metadata["scope"].(string)
			if tc.wantScope != "" && gotScope != tc.wantScope {
				t.Fatalf("scope = %q, want %q", gotScope, tc.wantScope)
			}
			if tc.wantPrefix != "" && !strings.HasPrefix(gotScope, tc.wantPrefix) {
				t.Fatalf("scope = %q, want prefix %q", gotScope, tc.wantPrefix)
			}
		})
	}

	t.Run("HISTORY_OFF turns produce distinct ephemeral scopes", func(t *testing.T) {
		var scopes []string
		agent := &stubAgentClient{
			sendFn: func(_ context.Context, req A2ASendRequest) (A2ATask, error) {
				s, _ := req.Metadata["scope"].(string)
				scopes = append(scopes, s)
				return A2ATask{
					ID:        "t1",
					ContextID: "c1",
					Status:    A2ATaskStatus{State: TaskStateCompleted},
					Artifacts: []A2AArtifact{{Name: "response", Parts: []A2APart{{Text: "ok"}}}},
				}, nil
			},
		}
		h, _ := NewHandler(HandlerDeps{Config: validTestConfig(), Verifier: stubVerifier{}, Agent: agent})
		ev := Event{Chat: &ChatEvent{
			User: &User{Name: "users/42"},
			MessagePayload: &MessagePayload{
				Space:   &Space{Name: "spaces/dm_off", SingleUserBotDm: true, SpaceHistoryState: HistoryStateOff},
				Message: &IncomingMessage{Text: "secret"},
			},
		}}
		postEvent(t, h.Routes(), ev)
		postEvent(t, h.Routes(), ev)
		if len(scopes) != 2 || scopes[0] == scopes[1] {
			t.Fatalf("expected two distinct ephemeral scopes, got %v", scopes)
		}
	})

	t.Run("preserves existing non-empty scope without mutating caller metadata", func(t *testing.T) {
		var got A2ASendRequest
		agent := &stubAgentClient{
			sendFn: func(_ context.Context, req A2ASendRequest) (A2ATask, error) {
				got = req
				return A2ATask{
					ID:        "t1",
					ContextID: "c1",
					Status:    A2ATaskStatus{State: TaskStateCompleted},
					Artifacts: []A2AArtifact{{Name: "response", Parts: []A2APart{{Text: "ok"}}}},
				}, nil
			},
		}
		h, _ := NewHandler(HandlerDeps{Config: validTestConfig(), Verifier: stubVerifier{}, Agent: agent})
		origMeta := map[string]any{"plan_decision": map[string]any{"decision": "approve"}}
		_, _ = h.executeTurn(context.Background(), &Space{Name: "spaces/dm", SingleUserBotDm: true}, &User{Name: "users/42"}, "", A2ASendRequest{
			Text:     "approve",
			Metadata: origMeta,
		}, false)
		if _, mutated := origMeta["scope"]; mutated {
			t.Fatalf("caller metadata map was mutated: %v", origMeta)
		}
		if got.Metadata["scope"] != "gchat:users/42" {
			t.Fatalf("got scope = %v, want gchat:users/42", got.Metadata["scope"])
		}
		if _, hasPlan := got.Metadata["plan_decision"]; !hasPlan {
			t.Fatalf("plan_decision was dropped from metadata: %v", got.Metadata)
		}

		_, _ = h.executeTurn(context.Background(), &Space{Name: "spaces/dm", SingleUserBotDm: true}, &User{Name: "users/42"}, "", A2ASendRequest{
			Text:     "custom",
			Metadata: map[string]any{"scope": "custom-scope"},
		}, false)
		if got.Metadata["scope"] != "custom-scope" {
			t.Fatalf("got scope = %v, want custom-scope", got.Metadata["scope"])
		}
	})
}
