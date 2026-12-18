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
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/srinandan/agent-harness/internal/gcpauth"
	"go.opentelemetry.io/otel/trace"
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
	mu               sync.Mutex
	card             AgentCard
	sendFn           func(ctx context.Context, req A2ASendRequest) (A2ATask, error)
	cancelFn         func(ctx context.Context, taskID, userAssertion string) (A2ATask, error)
	sent             []A2ASendRequest
	canceled         []string
	cancelAssertions []string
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

func (s *stubAgentClient) CancelTask(ctx context.Context, taskID, userAssertion string) (A2ATask, error) {
	s.mu.Lock()
	s.canceled = append(s.canceled, taskID)
	s.cancelAssertions = append(s.cancelAssertions, userAssertion)
	fn := s.cancelFn
	s.mu.Unlock()
	if fn != nil {
		return fn(ctx, taskID, userAssertion)
	}
	return A2ATask{ID: taskID, Status: A2ATaskStatus{State: TaskStateCanceled}}, nil
}

type stubPoster struct {
	mu         sync.Mutex
	posted     []OutgoingMessage
	spaces     []string
	patched    map[string]OutgoingMessage
	patchCalls int
	createErr  error
	patchFn    func() error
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
	s.patchCalls++
	if s.patched == nil {
		s.patched = map[string]OutgoingMessage{}
	}
	s.patched[name] = msg
	fn := s.patchFn
	s.mu.Unlock()
	if fn != nil {
		return fn()
	}
	return nil
}

func tryPostEvent(h http.Handler, ev Event) (*httptest.ResponseRecorder, error) {
	raw, err := json.Marshal(ev)
	if err != nil {
		return nil, fmt.Errorf("marshal event: %w", err)
	}
	req := httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec, nil
}

func postEvent(t *testing.T, h http.Handler, ev Event) *httptest.ResponseRecorder {
	t.Helper()
	rec, err := tryPostEvent(h, ev)
	if err != nil {
		t.Fatal(err)
	}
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
	if err := h.Wait(context.Background()); err != nil {
		t.Fatalf("Wait: %v", err)
	}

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

	// 1. Auth required with valid https:// URL vs unsafe javascript: URL (when explicitly opted in).
	t.Run("auth_required url validation and resume", func(t *testing.T) {
		authCfg := cfg
		authCfg.AllowSharedSA3LO = true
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
		h, _ := NewHandler(HandlerDeps{Config: authCfg, Verifier: stubVerifier{}, Agent: agent})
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

		// Unsafe consent URL must never be placed in openLink even when 3LO is enabled.
		unsafe := renderTaskOutcome(A2ATask{
			ID:       "t_unsafe",
			Status:   A2ATaskStatus{State: TaskStateAuthRequired},
			Metadata: map[string]any{"auth_required": map[string]any{"consent_url": "javascript:alert(1)"}},
		}, "", "Bot", "gt1", "", true)
		if len(unsafe.CardsV2) != 1 || unsafe.CardsV2[0].Card.Header.Subtitle != "Authorization required" {
			t.Fatalf("expected auth card without link when opted in, got %+v", unsafe)
		}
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

		// Duplicate action on an already-acted task is rejected without firing another RPC.
		recDup := postEvent(t, h.Routes(), Event{
			CommonEventObject: &CommonEventObject{Parameters: map[string]string{"action": actionPlanReject, "task_id": localID}},
			Chat:              &ChatEvent{User: alice, ButtonClickedPayload: &ButtonClickedPayload{Space: dm}},
		})
		dupMsg := decodeSync(t, recDup).HostAppDataAction.ChatDataAction.CreateMessageAction.Message
		if !strings.Contains(dupMsg.Text, "already been submitted") || len(agent.canceled) != 0 {
			t.Fatalf("expected duplicate action rejection without cancel RPC, got %+v canceled=%v", dupMsg, agent.canceled)
		}

		// Reject a fresh pending plan triggers CancelTask.
		rec2 := postEvent(t, h.Routes(), Event{Chat: &ChatEvent{
			User:           alice,
			MessagePayload: &MessagePayload{Space: dm, Message: &IncomingMessage{Text: "plan it again"}},
		}})
		planMsg2 := decodeSync(t, rec2).HostAppDataAction.ChatDataAction.CreateMessageAction.Message
		localID2 := planMsg2.CardsV2[0].Card.Sections[0].Widgets[1].ButtonList.Buttons[0].OnClick.Action.Parameters[1].Value

		rec = postEvent(t, h.Routes(), Event{
			CommonEventObject: &CommonEventObject{Parameters: map[string]string{"action": actionPlanReject, "task_id": localID2}},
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
		if err := h.Wait(context.Background()); err != nil {
			t.Fatalf("Wait: %v", err)
		}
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
		if err := h.Wait(context.Background()); err != nil {
			t.Fatalf("Wait: %v", err)
		}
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

func TestSharedSpacePlainTextApprovalOwnerEnforcement(t *testing.T) {
	cfg := validTestConfig()
	cfg.MultiuserSpaces = true

	var sendCalls atomic.Int32
	agent := &stubAgentClient{
		card: AgentCard{Name: "Space Bot"},
		sendFn: func(_ context.Context, req A2ASendRequest) (A2ATask, error) {
			sendCalls.Add(1)
			switch req.Text {
			case "deploy production":
				return A2ATask{
					ID:        "task_plan_shared",
					ContextID: "ctx_shared_1",
					Status: A2ATaskStatus{
						State:   TaskStateInputRequired,
						Message: &A2AMessage{Parts: []A2APart{{Text: "Plan: deploy v2"}}},
					},
				}, nil
			case "approve":
				return A2ATask{
					ID:        "task_plan_shared",
					ContextID: "ctx_shared_1",
					Status:    A2ATaskStatus{State: TaskStateCompleted},
					Artifacts: []A2AArtifact{{Name: "response", Parts: []A2APart{{Text: "Deployment complete"}}}},
				}, nil
			default:
				return A2ATask{
					ID:        "task_normal",
					ContextID: "ctx_shared_1",
					Status:    A2ATaskStatus{State: TaskStateCompleted},
					Artifacts: []A2AArtifact{{Name: "response", Parts: []A2APart{{Text: "Normal reply: " + req.Text}}}},
				}, nil
			}
		},
	}

	h, err := NewHandler(HandlerDeps{Config: cfg, Verifier: stubVerifier{}, Agent: agent})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	routes := h.Routes()

	space := &Space{Name: "spaces/TEAM_OPS", SpaceType: "SPACE", Customer: "customers/C01", SingleUserBotDm: false}
	thread := &Thread{Name: "spaces/TEAM_OPS/threads/th1"}
	alice := &User{Name: "users/alice", DisplayName: "Alice", DomainID: "dom1"}
	bob := &User{Name: "users/bob", DisplayName: "Bob", DomainID: "dom1"}

	// 1. Alice triggers a plan awaiting approval.
	rec := postEvent(t, routes, Event{Chat: &ChatEvent{
		User: alice,
		MessagePayload: &MessagePayload{
			Space:   space,
			Message: &IncomingMessage{Text: "@Bot deploy production", ArgumentText: "deploy production", Thread: thread},
		},
	}})
	_ = decodeSync(t, rec)
	if sendCalls.Load() != 1 {
		t.Fatalf("expected 1 Brain call, got %d", sendCalls.Load())
	}

	// 2. Bob tries to approve, reject, or revise in plain text -> all must be blocked without calling Brain.
	for _, attempt := range []string{"approve", "yes", "cancel", "revise to drop db"} {
		recBob := postEvent(t, routes, Event{Chat: &ChatEvent{
			User: bob,
			MessagePayload: &MessagePayload{
				Space:   space,
				Message: &IncomingMessage{Text: "@Bot " + attempt, ArgumentText: attempt, Thread: thread},
			},
		}})
		msg := decodeSync(t, recBob).HostAppDataAction.ChatDataAction.CreateMessageAction.Message
		if !strings.Contains(msg.Text, "Only the user who started it") {
			t.Fatalf("expected owner enforcement notice for Bob's %q, got %q", attempt, msg.Text)
		}
	}
	if sendCalls.Load() != 1 {
		t.Fatalf("Brain must not be called for non-owner plain-text attempts, got %d calls", sendCalls.Load())
	}

	// 3. Alice (the owner) types "@Bot approve" -> succeeds and clears pending owner.
	recAlice := postEvent(t, routes, Event{Chat: &ChatEvent{
		User: alice,
		MessagePayload: &MessagePayload{
			Space:   space,
			Message: &IncomingMessage{Text: "@Bot approve", ArgumentText: "approve", Thread: thread},
		},
	}})
	approvedMsg := decodeSync(t, recAlice).HostAppDataAction.ChatDataAction.CreateMessageAction.Message
	if approvedMsg.Text != "Deployment complete" {
		t.Fatalf("expected Alice's plain-text approve to succeed, got %q", approvedMsg.Text)
	}
	if sendCalls.Load() != 2 {
		t.Fatalf("expected 2 Brain calls after Alice's approve, got %d", sendCalls.Load())
	}

	// 4. After plan resolution, Bob can send normal turns in the same thread.
	recBobAfter := postEvent(t, routes, Event{Chat: &ChatEvent{
		User: bob,
		MessagePayload: &MessagePayload{
			Space:   space,
			Message: &IncomingMessage{Text: "@Bot status check", ArgumentText: "status check", Thread: thread},
		},
	}})
	bobReply := decodeSync(t, recBobAfter).HostAppDataAction.ChatDataAction.CreateMessageAction.Message
	if bobReply.Text != "Normal reply: status check" {
		t.Fatalf("expected Bob's post-resolution turn to succeed, got %q", bobReply.Text)
	}
}

func TestDuplicateButtonClicksGuarded(t *testing.T) {
	cfg := validTestConfig()
	started := make(chan struct{})
	release := make(chan struct{})
	var releaseOnce sync.Once
	defer releaseOnce.Do(func() { close(release) })
	var approveCalls atomic.Int32
	var cancelCalls atomic.Int32
	var failFirstCancel atomic.Bool
	failFirstCancel.Store(true)

	agent := &stubAgentClient{
		sendFn: func(_ context.Context, req A2ASendRequest) (A2ATask, error) {
			if _, ok := req.Metadata["plan_decision"]; ok {
				if approveCalls.Add(1) == 1 {
					close(started)
					<-release
				}
				return A2ATask{
					ID:        req.TaskID,
					ContextID: req.ContextID,
					Status:    A2ATaskStatus{State: TaskStateCompleted},
					Artifacts: []A2AArtifact{{Name: "response", Parts: []A2APart{{Text: "Executed once"}}}},
				}, nil
			}
			return A2ATask{
				ID:        "task_dup_1",
				ContextID: "ctx_dup",
				Status:    A2ATaskStatus{State: TaskStateInputRequired},
			}, nil
		},
		cancelFn: func(_ context.Context, taskID, _ string) (A2ATask, error) {
			cancelCalls.Add(1)
			if failFirstCancel.Swap(false) {
				return A2ATask{}, errors.New("transient cancel error")
			}
			return A2ATask{ID: taskID, Status: A2ATaskStatus{State: TaskStateCanceled}}, nil
		},
	}

	h, err := NewHandler(HandlerDeps{Config: cfg, Verifier: stubVerifier{}, Agent: agent})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	routes := h.Routes()
	dm := &Space{Name: "spaces/DM_DUP", SingleUserBotDm: true}
	alice := &User{Name: "users/alice", DomainID: "dom1"}

	// Create pending plan card.
	rec := postEvent(t, routes, Event{Chat: &ChatEvent{
		User:           alice,
		MessagePayload: &MessagePayload{Space: dm, Message: &IncomingMessage{Text: "plan"}},
	}})
	planMsg := decodeSync(t, rec).HostAppDataAction.ChatDataAction.CreateMessageAction.Message
	localID := planMsg.CardsV2[0].Card.Sections[0].Widgets[1].ButtonList.Buttons[0].OnClick.Action.Parameters[1].Value

	// Fire 5 concurrent Approve clicks under -race; exactly 1 should hit Brain.
	const clicks = 5
	var wg sync.WaitGroup
	dupNotices := atomic.Int32{}
	postErrs := make(chan error, clicks)
	finished := make(chan struct{}, clicks)
	wg.Add(clicks)
	for range clicks {
		go func() {
			defer wg.Done()
			defer func() { finished <- struct{}{} }()
			r, err := tryPostEvent(routes, Event{
				CommonEventObject: &CommonEventObject{Parameters: map[string]string{"action": actionPlanApprove, "task_id": localID}},
				Chat:              &ChatEvent{User: alice, ButtonClickedPayload: &ButtonClickedPayload{Space: dm}},
			})
			if err != nil {
				postErrs <- err
				return
			}
			body := r.Body.String()
			if strings.Contains(body, "already been submitted") {
				dupNotices.Add(1)
			}
		}()
	}
	// Wait for the winning RPC to enter Brain and the remaining clicks to finish ClaimAction.
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for winning approve RPC")
	}
	for range clicks - 1 {
		select {
		case <-finished:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for duplicate approve clicks to complete")
		}
	}
	releaseOnce.Do(func() { close(release) })
	wg.Wait()
	close(postErrs)
	for err := range postErrs {
		t.Fatal(err)
	}

	if approveCalls.Load() != 1 {
		t.Fatalf("expected exactly 1 approve RPC to Brain, got %d", approveCalls.Load())
	}
	if dupNotices.Load() != clicks-1 {
		t.Fatalf("expected %d duplicate notices, got %d", clicks-1, dupNotices.Load())
	}

	// Verify transient CancelTask failure releases action so retry succeeds, and second cancel is blocked.
	rec2 := postEvent(t, routes, Event{Chat: &ChatEvent{
		User:           alice,
		MessagePayload: &MessagePayload{Space: dm, Message: &IncomingMessage{Text: "plan 2"}},
	}})
	planMsg2 := decodeSync(t, rec2).HostAppDataAction.ChatDataAction.CreateMessageAction.Message
	localID2 := planMsg2.CardsV2[0].Card.Sections[0].Widgets[1].ButtonList.Buttons[0].OnClick.Action.Parameters[1].Value

	rFail := postEvent(t, routes, Event{
		CommonEventObject: &CommonEventObject{Parameters: map[string]string{"action": actionPlanReject, "task_id": localID2}},
		Chat:              &ChatEvent{User: alice, ButtonClickedPayload: &ButtonClickedPayload{Space: dm}},
	})
	if !strings.Contains(rFail.Body.String(), "Failed to cancel") {
		t.Fatalf("expected transient cancel error message, got %s", rFail.Body.String())
	}
	rRetry := postEvent(t, routes, Event{
		CommonEventObject: &CommonEventObject{Parameters: map[string]string{"action": actionPlanReject, "task_id": localID2}},
		Chat:              &ChatEvent{User: alice, ButtonClickedPayload: &ButtonClickedPayload{Space: dm}},
	})
	if !strings.Contains(rRetry.Body.String(), "canceled") {
		t.Fatalf("expected retry cancel to succeed, got %s", rRetry.Body.String())
	}
	rDupCancel := postEvent(t, routes, Event{
		CommonEventObject: &CommonEventObject{Parameters: map[string]string{"action": actionPlanReject, "task_id": localID2}},
		Chat:              &ChatEvent{User: alice, ButtonClickedPayload: &ButtonClickedPayload{Space: dm}},
	})
	if !strings.Contains(rDupCancel.Body.String(), "already been submitted") {
		t.Fatalf("expected second cancel after success to be blocked, got %s", rDupCancel.Body.String())
	}
	if cancelCalls.Load() != 2 {
		t.Fatalf("expected 2 CancelTask calls (1 failed + 1 retry), got %d", cancelCalls.Load())
	}
}

func TestPurgeSpaceRaceUnblocksReadyAndPreventsStaleSession(t *testing.T) {
	cfg := validTestConfig()
	cfg.SyncBudget = 5 * time.Second // Long enough to prove PurgeSpace unblocks rec.ready immediately.

	started := make(chan struct{})
	release := make(chan struct{})
	agent := &stubAgentClient{
		sendFn: func(_ context.Context, _ A2ASendRequest) (A2ATask, error) {
			close(started)
			<-release
			return A2ATask{
				ID:        "task_stale",
				ContextID: "ctx_stale_after_purge",
				Status:    A2ATaskStatus{State: TaskStateInputRequired},
			}, nil
		},
	}

	h, err := NewHandler(HandlerDeps{Config: cfg, Verifier: stubVerifier{}, Agent: agent})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	routes := h.Routes()
	space := &Space{Name: "spaces/PURGE_RACE", SingleUserBotDm: true}
	user := &User{Name: "users/alice", DomainID: "dom1"}

	turnDone := make(chan time.Duration, 1)
	turnErr := make(chan error, 1)
	go func() {
		t0 := time.Now()
		_, err := tryPostEvent(routes, Event{Chat: &ChatEvent{
			User:           user,
			MessagePayload: &MessagePayload{Space: space, Message: &IncomingMessage{Text: "slow turn"}},
		}})
		turnErr <- err
		turnDone <- time.Since(t0)
	}()

	<-started
	// Remove app from space while turn is in flight -> must unblock executeTurn immediately.
	_ = postEvent(t, routes, Event{Chat: &ChatEvent{
		User:                    user,
		RemovedFromSpacePayload: &RemovedFromSpacePayload{Space: space},
	}})

	select {
	case elapsed := <-turnDone:
		if err := <-turnErr; err != nil {
			t.Fatal(err)
		}
		if elapsed >= 2*time.Second {
			t.Fatalf("executeTurn took %v; expected immediate unblock on PurgeSpace", elapsed)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("executeTurn hung after PurgeSpace instead of unblocking rec.ready")
	}

	// Now let the in-flight background turn finish -> must NOT panic (no double-close)
	// and must NOT re-insert the stale session or pending owner.
	close(release)
	if err := h.Wait(context.Background()); err != nil {
		t.Fatalf("Wait: %v", err)
	}
	if got := h.sessions.Get(space, user, ""); got != "" {
		t.Fatalf("stale session re-inserted after PurgeSpace: %q", got)
	}
	if owner := h.sessions.PendingOwner(space, user, ""); owner != "" {
		t.Fatalf("stale pending owner re-inserted after PurgeSpace: %q", owner)
	}

	// Concurrent PurgeSpace + Complete stress test under -race (no double-close panic).
	tracker := NewTaskTracker(64, time.Minute, nil)
	for range 25 {
		rec, err := tracker.Create("users/a", "spaces/RACE", "", "hi", false)
		if err != nil {
			t.Fatalf("Create: %v", err)
		}
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			tracker.Complete(rec.LocalID, A2ATask{ID: "t1"}, OutgoingMessage{Text: "ok"}, "")
		}()
		go func() {
			defer wg.Done()
			tracker.PurgeSpace("spaces/RACE")
		}()
		wg.Wait()
	}
}

func TestHandlerCancelBackgroundAndBoundedWait(t *testing.T) {
	cfg := validTestConfig()
	cfg.SyncBudget = 20 * time.Millisecond

	canceledCh := make(chan struct{})
	agent := &stubAgentClient{
		sendFn: func(ctx context.Context, _ A2ASendRequest) (A2ATask, error) {
			<-ctx.Done()
			close(canceledCh)
			return A2ATask{}, ctx.Err()
		},
	}

	baseCtx, cancelBase := context.WithCancel(context.Background())
	defer cancelBase()
	h, err := NewHandler(HandlerDeps{
		Config:      cfg,
		Verifier:    stubVerifier{},
		Agent:       agent,
		BaseContext: baseCtx,
	})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}

	dm := &Space{Name: "spaces/DM_SHUT", SingleUserBotDm: true}
	user := &User{Name: "users/alice", DomainID: "dom1"}
	_ = postEvent(t, h.Routes(), Event{Chat: &ChatEvent{
		User:           user,
		MessagePayload: &MessagePayload{Space: dm, Message: &IncomingMessage{Text: "long turn"}},
	}})

	// Canceling background turns unblocks the in-flight A2A RPC and Wait returns nil promptly.
	h.CancelBackground()
	waitCtx, cancelWait := context.WithTimeout(context.Background(), time.Second)
	defer cancelWait()
	if err := h.Wait(waitCtx); err != nil {
		t.Fatalf("expected Wait to succeed after CancelBackground, got %v", err)
	}
	select {
	case <-canceledCh:
	default:
		t.Fatalf("expected agent SendMessage context to be canceled")
	}

	// If an agent ignores context cancellation, Wait(ctx) must still respect ctx deadline.
	releaseStuck := make(chan struct{})
	defer close(releaseStuck)
	stuckAgent := &stubAgentClient{
		sendFn: func(_ context.Context, _ A2ASendRequest) (A2ATask, error) {
			<-releaseStuck
			return A2ATask{}, errors.New("stuck")
		},
	}
	hStuck, err := NewHandler(HandlerDeps{Config: cfg, Verifier: stubVerifier{}, Agent: stuckAgent})
	if err != nil {
		t.Fatalf("NewHandler stuck: %v", err)
	}
	_ = postEvent(t, hStuck.Routes(), Event{Chat: &ChatEvent{
		User:           user,
		MessagePayload: &MessagePayload{Space: dm, Message: &IncomingMessage{Text: "stuck turn"}},
	}})
	shortCtx, cancelShort := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancelShort()
	if err := hStuck.Wait(shortCtx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected DeadlineExceeded on stuck Wait, got %v", err)
	}
}

func TestDMThreadSessionIsolation(t *testing.T) {
	var seq atomic.Int64
	agent := &stubAgentClient{
		sendFn: func(_ context.Context, req A2ASendRequest) (A2ATask, error) {
			ctxID := req.ContextID
			if ctxID == "" {
				ctxID = fmt.Sprintf("ctx-%d", seq.Add(1))
			}
			return A2ATask{
				ID:        "task-" + ctxID,
				ContextID: ctxID,
				Status:    A2ATaskStatus{State: TaskStateCompleted},
				Artifacts: []A2AArtifact{{Parts: []A2APart{{Text: "reply:" + req.Text}}}},
			}, nil
		},
	}

	cfg := validTestConfig()
	h, err := NewHandler(HandlerDeps{Config: cfg, Verifier: stubVerifier{}, Agent: agent})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	routes := h.Routes()
	dm := &Space{Name: "spaces/DM_TH", SingleUserBotDm: true}
	user := &User{Name: "users/1", DomainID: "dom1"}
	threadA := &Thread{Name: "spaces/DM_TH/threads/A"}
	threadB := &Thread{Name: "spaces/DM_TH/threads/B"}

	// 1. First question in DM thread A creates ctx-1 and replies in thread A.
	rec1 := postEvent(t, routes, Event{Chat: &ChatEvent{
		User: user,
		MessagePayload: &MessagePayload{
			Space:   dm,
			Message: &IncomingMessage{Text: "count apples", Thread: threadA},
		},
	}})
	msg1 := decodeSync(t, rec1).HostAppDataAction.ChatDataAction.CreateMessageAction.Message
	if msg1.Thread == nil || msg1.Thread.Name != threadA.Name {
		t.Fatalf("expected reply in thread A, got %+v", msg1.Thread)
	}

	// 2. Follow-up inside DM thread A reuses ctx-1.
	_ = postEvent(t, routes, Event{Chat: &ChatEvent{
		User: user,
		MessagePayload: &MessagePayload{
			Space:   dm,
			Message: &IncomingMessage{Text: "actually it is 12", Thread: threadA},
		},
	}})

	// 3. New question outside thread A (DM thread B) starts a fresh session (ctx-2),
	// while keeping the same per-user Memory Bank scope gchat:users/1.
	rec3 := postEvent(t, routes, Event{Chat: &ChatEvent{
		User: user,
		MessagePayload: &MessagePayload{
			Space:   dm,
			Message: &IncomingMessage{Text: "count oranges", Thread: threadB},
		},
	}})
	msg3 := decodeSync(t, rec3).HostAppDataAction.ChatDataAction.CreateMessageAction.Message
	if msg3.Thread == nil || msg3.Thread.Name != threadB.Name {
		t.Fatalf("expected reply in thread B, got %+v", msg3.Thread)
	}

	// 4. Unthreaded DM message stays isolated from thread A and thread B.
	_ = postEvent(t, routes, Event{Chat: &ChatEvent{
		User: user,
		MessagePayload: &MessagePayload{
			Space:   dm,
			Message: &IncomingMessage{Text: "unthreaded"},
		},
	}})

	if len(agent.sent) != 4 {
		t.Fatalf("expected 4 A2A sends, got %d", len(agent.sent))
	}
	if agent.sent[0].ContextID != "" {
		t.Fatalf("expected empty contextId on thread A turn 1, got %q", agent.sent[0].ContextID)
	}
	if agent.sent[1].ContextID != "ctx-1" {
		t.Fatalf("expected thread A follow-up to reuse ctx-1, got %q", agent.sent[1].ContextID)
	}
	if agent.sent[2].ContextID != "" {
		t.Fatalf("expected new DM thread B to start fresh session, got %q", agent.sent[2].ContextID)
	}
	if agent.sent[3].ContextID != "" {
		t.Fatalf("expected unthreaded DM message to start fresh session, got %q", agent.sent[3].ContextID)
	}
	for i, req := range agent.sent {
		if got := req.Metadata["scope"]; got != "gchat:users/1" {
			t.Fatalf("send %d: expected per-user DM scope gchat:users/1, got %v", i, got)
		}
	}

	// 5. /status and /new are scoped per DM thread (resetting A leaves B intact).
	recStatusA := postEvent(t, routes, Event{Chat: &ChatEvent{
		User: user,
		AppCommandPayload: &AppCommandPayload{
			Space:              dm,
			Message:            &IncomingMessage{Thread: threadA},
			AppCommandMetadata: &AppCommandMetadata{AppCommandID: CommandIDStatus},
		},
	}})
	if text := decodeSync(t, recStatusA).HostAppDataAction.ChatDataAction.CreateMessageAction.Message.Text; !strings.Contains(text, "ctx-1") {
		t.Fatalf("expected thread A /status to report ctx-1, got %q", text)
	}

	_ = postEvent(t, routes, Event{Chat: &ChatEvent{
		User: user,
		AppCommandPayload: &AppCommandPayload{
			Space:              dm,
			Message:            &IncomingMessage{Thread: threadA},
			AppCommandMetadata: &AppCommandMetadata{AppCommandID: CommandIDNew},
		},
	}})
	if got := h.sessions.Get(dm, user, threadA.Name); got != "" {
		t.Fatalf("expected thread A session reset after /new, got %q", got)
	}
	if got := h.sessions.Get(dm, user, threadB.Name); got != "ctx-2" {
		t.Fatalf("expected thread B session ctx-2 untouched by thread A /new, got %q", got)
	}
}

func TestDMThreadSessionIsolationChatAPI(t *testing.T) {
	var seq atomic.Int64
	agent := &stubAgentClient{
		sendFn: func(_ context.Context, req A2ASendRequest) (A2ATask, error) {
			ctxID := req.ContextID
			if ctxID == "" {
				ctxID = fmt.Sprintf("chat-ctx-%d", seq.Add(1))
			}
			return A2ATask{
				ID:        "task-" + ctxID,
				ContextID: ctxID,
				Status:    A2ATaskStatus{State: TaskStateCompleted},
				Artifacts: []A2AArtifact{{Parts: []A2APart{{Text: "answer:" + req.Text}}}},
			}, nil
		},
	}
	poster := &stubPoster{}
	cfg := validTestConfig()
	cfg.AsyncMode = AsyncModeChatAPI
	h, err := NewHandler(HandlerDeps{Config: cfg, Verifier: stubVerifier{}, Agent: agent, Poster: poster})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	routes := h.Routes()
	dm := &Space{Name: "spaces/DM_CHATAPI", SingleUserBotDm: true}
	user := &User{Name: "users/1", DomainID: "dom1"}

	for _, tc := range []struct {
		text   string
		thread string
	}{
		{text: "thread A q1", thread: "spaces/DM_CHATAPI/threads/A"},
		{text: "thread B q1", thread: "spaces/DM_CHATAPI/threads/B"},
	} {
		rec := postEvent(t, routes, Event{Chat: &ChatEvent{
			User: user,
			MessagePayload: &MessagePayload{
				Space:   dm,
				Message: &IncomingMessage{Text: tc.text, Thread: &Thread{Name: tc.thread}},
			},
		}})
		if strings.TrimSpace(rec.Body.String()) != "{}" {
			t.Fatalf("expected empty sync response in chat_api mode, got %s", rec.Body.String())
		}
	}

	waitCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := h.Wait(waitCtx); err != nil {
		t.Fatalf("Wait: %v", err)
	}

	gotA := h.sessions.Get(dm, user, "spaces/DM_CHATAPI/threads/A")
	gotB := h.sessions.Get(dm, user, "spaces/DM_CHATAPI/threads/B")
	if gotA == "" || gotB == "" || gotA == gotB {
		t.Fatalf("expected distinct DM thread sessions in chat_api mode, got A=%q B=%q", gotA, gotB)
	}
	poster.mu.Lock()
	defer poster.mu.Unlock()
	if len(poster.posted) != 2 {
		t.Fatalf("expected 2 in-thread ack posts, got %d", len(poster.posted))
	}
	if poster.posted[0].Thread == nil || poster.posted[0].Thread.Name != "spaces/DM_CHATAPI/threads/A" {
		t.Fatalf("expected ack 0 in thread A, got %+v", poster.posted[0].Thread)
	}
	if poster.posted[1].Thread == nil || poster.posted[1].Thread.Name != "spaces/DM_CHATAPI/threads/B" {
		t.Fatalf("expected ack 1 in thread B, got %+v", poster.posted[1].Thread)
	}
}

func TestHandlerBlocksSharedSA3LOByDefault(t *testing.T) {
	const (
		consentURL   = "https://accounts.google.com/o/oauth2/auth?state=do-not-leak-state"
		consentNonce = "nonce-do-not-leak"
	)
	authTask := A2ATask{
		ID:        "task_auth_blocked",
		ContextID: "ctx_auth_blocked",
		Status: A2ATaskStatus{
			State:   TaskStateAuthRequired,
			Message: &A2AMessage{Parts: []A2APart{{Text: "Sign in at " + consentURL}}},
		},
		Metadata: map[string]any{
			"auth_required": map[string]any{
				"consent_url":   consentURL,
				"consent_nonce": consentNonce,
				"uid":           "uid-123",
			},
		},
	}

	assertBlockedMsg := func(t *testing.T, msg OutgoingMessage, wantThread string) {
		t.Helper()
		if msg.Text != authDisabledText {
			t.Fatalf("unexpected blocked text: %q", msg.Text)
		}
		if len(msg.CardsV2) != 0 {
			t.Fatalf("expected no Card v2 on blocked auth message, got %+v", msg.CardsV2)
		}
		if wantThread != "" && (msg.Thread == nil || msg.Thread.Name != wantThread) {
			t.Fatalf("expected thread %q, got %+v", wantThread, msg.Thread)
		}
		raw, err := json.Marshal(msg)
		if err != nil {
			t.Fatalf("marshal msg: %v", err)
		}
		s := string(raw)
		for _, forbidden := range []string{consentURL, "do-not-leak", consentNonce, actionAuthResume, "Authorize access"} {
			if strings.Contains(s, forbidden) {
				t.Fatalf("blocked message leaked %q: %s", forbidden, s)
			}
		}
	}

	t.Run("RenderTaskOutcome fails closed", func(t *testing.T) {
		out := RenderTaskOutcome(authTask, "https://adapter.example.com", "Bot", "gt_direct", "spaces/DM/threads/t1")
		assertBlockedMsg(t, out, "spaces/DM/threads/t1")
	})

	t.Run("sync mode blocks auth_required and omits resumable task record and secrets from logs", func(t *testing.T) {
		cfg := validTestConfig() // AllowSharedSA3LO defaults to false
		var logBuf bytes.Buffer
		var logMu sync.Mutex
		logger := slog.New(slog.NewJSONHandler(&lockedWriter{mu: &logMu, w: &logBuf}, &slog.HandlerOptions{Level: slog.LevelWarn}))

		var sendCalls atomic.Int32
		agent := &stubAgentClient{
			sendFn: func(_ context.Context, _ A2ASendRequest) (A2ATask, error) {
				sendCalls.Add(1)
				return authTask, nil
			},
		}
		h, err := NewHandler(HandlerDeps{Config: cfg, Verifier: stubVerifier{}, Agent: agent, Logger: logger})
		if err != nil {
			t.Fatalf("NewHandler: %v", err)
		}
		dm := &Space{Name: "spaces/DM_BLK1", SingleUserBotDm: true}
		alice := &User{Name: "users/alice", DomainID: "dom1"}

		rec := postEvent(t, h.Routes(), Event{Chat: &ChatEvent{
			User:           alice,
			MessagePayload: &MessagePayload{Space: dm, Message: &IncomingMessage{Text: "check calendar"}},
		}})
		msg := decodeSync(t, rec).HostAppDataAction.ChatDataAction.CreateMessageAction.Message
		assertBlockedMsg(t, msg, "")

		if owner := h.sessions.PendingOwner(dm, alice, ""); owner != "" {
			t.Fatalf("expected no pending owner after blocked auth_required, got %q", owner)
		}

		// Inspect TaskTracker to confirm no resumable auth_required record or consent URL was saved.
		h.tasks.mu.Lock()
		var localID string
		for id, r := range h.tasks.records {
			localID = id
			if r.A2ATaskID != "" || r.A2AContextID != "" || r.A2AState == TaskStateAuthRequired {
				h.tasks.mu.Unlock()
				t.Fatalf("expected non-resumable task record, got %+v", *r)
			}
		}
		h.tasks.mu.Unlock()
		if localID == "" {
			t.Fatalf("expected completed task record")
		}

		// Forged auth_resume click on the blocked task is rejected without calling Brain.
		rec = postEvent(t, h.Routes(), Event{
			CommonEventObject: &CommonEventObject{Parameters: map[string]string{"action": actionAuthResume, "task_id": localID}},
			Chat:              &ChatEvent{User: alice, ButtonClickedPayload: &ButtonClickedPayload{Space: dm}},
		})
		assertBlockedMsg(t, decodeSync(t, rec).HostAppDataAction.ChatDataAction.UpdateMessageAction.Message, "")

		// Forged auth_resume click with an unknown task ID is also rejected without calling Brain.
		rec = postEvent(t, h.Routes(), Event{
			CommonEventObject: &CommonEventObject{Parameters: map[string]string{"action": actionAuthResume, "task_id": "gt_unknown"}},
			Chat:              &ChatEvent{User: alice, ButtonClickedPayload: &ButtonClickedPayload{Space: dm}},
		})
		assertBlockedMsg(t, decodeSync(t, rec).HostAppDataAction.ChatDataAction.UpdateMessageAction.Message, "")

		if got := sendCalls.Load(); got != 1 {
			t.Fatalf("expected exactly 1 SendMessage call, got %d", got)
		}

		logMu.Lock()
		logs := logBuf.String()
		logMu.Unlock()
		if !strings.Contains(logs, "GCHAT_ALLOW_SHARED_SA_3LO") {
			t.Fatalf("expected warning mentioning GCHAT_ALLOW_SHARED_SA_3LO, got: %s", logs)
		}
		for _, secret := range []string{consentURL, "do-not-leak", consentNonce} {
			if strings.Contains(logs, secret) {
				t.Fatalf("warning log leaked %q: %s", secret, logs)
			}
		}
	})

	t.Run("card_refresh async mode blocks auth_required on refresh and rejects resume", func(t *testing.T) {
		cfg := validTestConfig()
		cfg.SyncBudget = 20 * time.Millisecond
		release := make(chan struct{})
		var sendCalls atomic.Int32
		agent := &stubAgentClient{
			sendFn: func(_ context.Context, _ A2ASendRequest) (A2ATask, error) {
				sendCalls.Add(1)
				<-release
				return authTask, nil
			},
		}
		h, err := NewHandler(HandlerDeps{Config: cfg, Verifier: stubVerifier{}, Agent: agent})
		if err != nil {
			t.Fatalf("NewHandler: %v", err)
		}
		dm := &Space{Name: "spaces/DM_BLK2", SingleUserBotDm: true}
		alice := &User{Name: "users/alice", DomainID: "dom1"}

		rec := postEvent(t, h.Routes(), Event{Chat: &ChatEvent{
			User:           alice,
			MessagePayload: &MessagePayload{Space: dm, Message: &IncomingMessage{Text: "slow auth"}},
		}})
		working := decodeSync(t, rec).HostAppDataAction.ChatDataAction.CreateMessageAction.Message
		taskID := working.CardsV2[0].Card.Sections[0].Widgets[1].ButtonList.Buttons[0].OnClick.Action.Parameters[1].Value

		close(release)
		waitCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if err := h.Wait(waitCtx); err != nil {
			t.Fatalf("Wait: %v", err)
		}

		snap, ok := h.tasks.Get(taskID)
		if !ok || snap.A2ATaskID != "" || snap.A2AState == TaskStateAuthRequired {
			t.Fatalf("expected non-resumable completed snapshot, got ok=%v snap=%+v", ok, snap)
		}

		rec = postEvent(t, h.Routes(), Event{
			CommonEventObject: &CommonEventObject{Parameters: map[string]string{"action": actionRefresh, "task_id": taskID}},
			Chat:              &ChatEvent{User: alice, ButtonClickedPayload: &ButtonClickedPayload{Space: dm}},
		})
		assertBlockedMsg(t, decodeSync(t, rec).HostAppDataAction.ChatDataAction.UpdateMessageAction.Message, "")

		rec = postEvent(t, h.Routes(), Event{
			CommonEventObject: &CommonEventObject{Parameters: map[string]string{"action": actionAuthResume, "task_id": taskID}},
			Chat:              &ChatEvent{User: alice, ButtonClickedPayload: &ButtonClickedPayload{Space: dm}},
		})
		assertBlockedMsg(t, decodeSync(t, rec).HostAppDataAction.ChatDataAction.UpdateMessageAction.Message, "")

		if got := sendCalls.Load(); got != 1 {
			t.Fatalf("expected exactly 1 SendMessage call, got %d", got)
		}
	})

	t.Run("chat_api async mode blocks auth_required", func(t *testing.T) {
		cfg := validTestConfig()
		cfg.AsyncMode = AsyncModeChatAPI
		poster := &stubPoster{}
		agent := &stubAgentClient{
			sendFn: func(_ context.Context, _ A2ASendRequest) (A2ATask, error) {
				return authTask, nil
			},
		}
		h, err := NewHandler(HandlerDeps{Config: cfg, Verifier: stubVerifier{}, Agent: agent, Poster: poster})
		if err != nil {
			t.Fatalf("NewHandler: %v", err)
		}
		dm := &Space{Name: "spaces/DM_BLK3", SingleUserBotDm: true}
		alice := &User{Name: "users/alice", DomainID: "dom1"}

		postEvent(t, h.Routes(), Event{Chat: &ChatEvent{
			User: alice,
			MessagePayload: &MessagePayload{
				Space:   dm,
				Message: &IncomingMessage{Text: "async auth", Thread: &Thread{Name: "spaces/DM_BLK3/threads/t1"}},
			},
		}})
		waitCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if err := h.Wait(waitCtx); err != nil {
			t.Fatalf("Wait: %v", err)
		}

		poster.mu.Lock()
		patched, ok := poster.patched["spaces/DM_BLK3/messages/m1"]
		poster.mu.Unlock()
		if !ok {
			t.Fatalf("expected patched ack message")
		}
		assertBlockedMsg(t, patched, "spaces/DM_BLK3/threads/t1")
	})

	t.Run("stale pre-existing auth_required task record cannot be resumed or refreshed", func(t *testing.T) {
		cfg := validTestConfig()
		var sendCalls atomic.Int32
		agent := &stubAgentClient{
			sendFn: func(_ context.Context, _ A2ASendRequest) (A2ATask, error) {
				sendCalls.Add(1)
				return A2ATask{Status: A2ATaskStatus{State: TaskStateCompleted}}, nil
			},
		}
		h, err := NewHandler(HandlerDeps{Config: cfg, Verifier: stubVerifier{}, Agent: agent})
		if err != nil {
			t.Fatalf("NewHandler: %v", err)
		}
		dm := &Space{Name: "spaces/DM_BLK4", SingleUserBotDm: true}
		alice := &User{Name: "users/alice", DomainID: "dom1"}
		bob := &User{Name: "users/bob", DomainID: "dom1"}

		staleRec, err := h.tasks.Create(alice.Name, dm.Name, "spaces/DM_BLK4/threads/t1", "check calendar", false)
		if err != nil {
			t.Fatalf("tasks.Create: %v", err)
		}
		staleCard := renderAuthRequiredCard(authTask, cfg.HTTPEndpoint, "Bot", staleRec.LocalID, staleRec.ThreadName)
		h.tasks.Complete(staleRec.LocalID, authTask, staleCard, "")

		// Non-owner still receives ownership denial via CreateMessageAction.
		rec := postEvent(t, h.Routes(), Event{
			CommonEventObject: &CommonEventObject{Parameters: map[string]string{"action": actionAuthResume, "task_id": staleRec.LocalID}},
			Chat: &ChatEvent{
				User: bob,
				ButtonClickedPayload: &ButtonClickedPayload{
					Space:   dm,
					Message: &IncomingMessage{Thread: &Thread{Name: staleRec.ThreadName}},
				},
			},
		})
		bobResp := decodeSync(t, rec).HostAppDataAction.ChatDataAction.CreateMessageAction
		if bobResp == nil || !strings.Contains(bobResp.Message.Text, "Only the user who started") {
			t.Fatalf("expected non-owner denial via CreateMessageAction, got %+v", decodeSync(t, rec))
		}

		for _, act := range []string{actionAuthResume, actionRefresh, actionPlanApprove} {
			rec = postEvent(t, h.Routes(), Event{
				CommonEventObject: &CommonEventObject{Parameters: map[string]string{"action": act, "task_id": staleRec.LocalID}},
				Chat: &ChatEvent{
					User: alice,
					ButtonClickedPayload: &ButtonClickedPayload{
						Space:   dm,
						Message: &IncomingMessage{Thread: &Thread{Name: staleRec.ThreadName}},
					},
				},
			})
			assertBlockedMsg(t, decodeSync(t, rec).HostAppDataAction.ChatDataAction.UpdateMessageAction.Message, staleRec.ThreadName)
		}

		if got := sendCalls.Load(); got != 0 {
			t.Fatalf("expected 0 SendMessage calls on stale auth_required task, got %d", got)
		}
	})
}

func TestHandlerRejectsNilSpaceAndMismatchedButtonThread(t *testing.T) {
	var logBuf bytes.Buffer
	cfg := validTestConfig()
	cfg.MultiuserSpaces = true
	cfg.AsyncMode = AsyncModeChatAPI
	h, err := NewHandler(HandlerDeps{
		Config:   cfg,
		Verifier: stubVerifier{},
		Poster:   &stubPoster{},
		Agent:    &stubAgentClient{},
		Logger:   slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelWarn})),
	})
	if err != nil {
		t.Fatal(err)
	}
	if h.spaceAllowed(nil) {
		t.Fatal("spaceAllowed(nil) must return false even when MultiuserSpaces=true")
	}

	// handleButtonClicked rejects empty rec.SpaceName and mismatched threadName in threaded chat_api spaces.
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
	if got := logBuf.String(); !strings.Contains(got, "reason=space") || strings.Contains(got, "users/alice") {
		t.Fatalf("expected non-PII reason=space warning, got %q", got)
	}

	threadedRec, err := h.tasks.Create("users/alice", "spaces/S1", "spaces/S1/threads/T1", "hi", false)
	if err != nil {
		t.Fatal(err)
	}
	h.tasks.Complete(threadedRec.LocalID, A2ATask{ID: "t1"}, OutgoingMessage{Text: "ok"}, "")
	logBuf.Reset()
	wrongThreadResp := decodeSync(t, postEvent(t, h.Routes(), Event{
		CommonEventObject: &CommonEventObject{Parameters: map[string]string{"action": actionRefresh, "task_id": threadedRec.LocalID}},
		Chat: &ChatEvent{
			User: &User{Name: "users/alice"},
			ButtonClickedPayload: &ButtonClickedPayload{
				Space:   &Space{Name: "spaces/S1", SpaceThreadingState: ThreadingThreaded},
				Message: &IncomingMessage{Thread: &Thread{Name: "spaces/S1/threads/T2"}},
			},
		},
	}))
	if !strings.Contains(wrongThreadResp.HostAppDataAction.ChatDataAction.CreateMessageAction.Message.Text, "Only the user who started") {
		t.Fatalf("expected denial for mismatched threadName, got %+v", wrongThreadResp)
	}
	if got := logBuf.String(); !strings.Contains(got, "reason=thread") || strings.Contains(got, "users/alice") {
		t.Fatalf("expected non-PII reason=thread warning, got %q", got)
	}
	rightThreadResp := decodeSync(t, postEvent(t, h.Routes(), Event{
		CommonEventObject: &CommonEventObject{Parameters: map[string]string{"action": actionRefresh, "task_id": threadedRec.LocalID}},
		Chat: &ChatEvent{
			User: &User{Name: "users/alice"},
			ButtonClickedPayload: &ButtonClickedPayload{
				Space:   &Space{Name: "spaces/S1", SpaceThreadingState: ThreadingThreaded},
				Message: &IncomingMessage{Thread: &Thread{Name: "spaces/S1/threads/T1"}},
			},
		},
	}))
	if rightThreadResp.HostAppDataAction.ChatDataAction.UpdateMessageAction == nil || rightThreadResp.HostAppDataAction.ChatDataAction.UpdateMessageAction.Message.Text != "ok" {
		t.Fatalf("expected success for matching threadName, got %+v", rightThreadResp)
	}
}

func TestHandlerButtonClickThreadHandlingAndDenialReasons(t *testing.T) {
	findTaskID := func(t *testing.T, msg OutgoingMessage, wantAction string) string {
		t.Helper()
		for _, c := range msg.CardsV2 {
			for _, sec := range c.Card.Sections {
				for _, w := range sec.Widgets {
					if w.ButtonList == nil {
						continue
					}
					for _, b := range w.ButtonList.Buttons {
						var action, taskID string
						for _, p := range b.OnClick.Action.Parameters {
							switch p.Key {
							case "action":
								action = p.Value
							case "task_id":
								taskID = p.Value
							}
						}
						if action == wantAction && taskID != "" {
							return taskID
						}
					}
				}
			}
		}
		t.Fatalf("missing %q button with task_id in message %+v", wantAction, msg)
		return ""
	}

	alice := &User{Name: "users/alice", DomainID: "dom1"}
	bob := &User{Name: "users/bob", DomainID: "dom1"}

	// card_refresh in both a 1:1 DM and a threaded shared space accepts button clicks
	// when Google Chat posts the synchronous reply card under a fresh thread.name.
	for _, tc := range []struct {
		name  string
		space *Space
	}{
		{
			name:  "card_refresh 1:1 DM reply gets new thread",
			space: &Space{Name: "spaces/DM_CR", SingleUserBotDm: true},
		},
		{
			name:  "card_refresh top-level threaded space reply gets new thread",
			space: &Space{Name: "spaces/ROOM_CR", SpaceType: "SPACE", SpaceThreadingState: ThreadingThreaded},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			release := make(chan struct{})
			var turn atomic.Int32
			cfg := validTestConfig()
			cfg.MultiuserSpaces = true
			cfg.AsyncMode = AsyncModeCardRefresh
			cfg.SyncBudget = 100 * time.Millisecond
			h, err := NewHandler(HandlerDeps{
				Config:   cfg,
				Verifier: stubVerifier{},
				Agent: &stubAgentClient{
					sendFn: func(_ context.Context, _ A2ASendRequest) (A2ATask, error) {
						if turn.Add(1) == 1 {
							<-release
							return A2ATask{
								ID:        "a2a-plan-1",
								ContextID: "ctx-1",
								Status: A2ATaskStatus{
									State:   TaskStateInputRequired,
									Message: &A2AMessage{Parts: []A2APart{{Text: "Approve?"}}},
								},
							}, nil
						}
						return A2ATask{
							ID:        "a2a-plan-1",
							ContextID: "ctx-1",
							Status:    A2ATaskStatus{State: TaskStateCompleted},
							Artifacts: []A2AArtifact{{Parts: []A2APart{{Text: "All done"}}}},
						}, nil
					},
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			routes := h.Routes()
			userThread := tc.space.Name + "/threads/T_user"
			botThread := tc.space.Name + "/threads/T_bot"

			workingResp := decodeSync(t, postEvent(t, routes, Event{
				Chat: &ChatEvent{
					User: alice,
					MessagePayload: &MessagePayload{
						Space:   tc.space,
						Message: &IncomingMessage{Text: "do work", Thread: &Thread{Name: userThread}},
					},
				},
			}))
			if workingResp.HostAppDataAction.ChatDataAction.CreateMessageAction == nil {
				t.Fatalf("expected createMessageAction working card, got %+v", workingResp)
			}
			taskID := findTaskID(t, workingResp.HostAppDataAction.ChatDataAction.CreateMessageAction.Message, actionRefresh)

			close(release)
			if err := h.Wait(context.Background()); err != nil {
				t.Fatalf("Wait: %v", err)
			}

			// Refresh clicked on the bot's card (T_bot != T_user) returns the plan card.
			refreshResp := decodeSync(t, postEvent(t, routes, Event{
				CommonEventObject: &CommonEventObject{Parameters: map[string]string{"action": actionRefresh, "task_id": taskID}},
				Chat: &ChatEvent{
					User: alice,
					ButtonClickedPayload: &ButtonClickedPayload{
						Space:   tc.space,
						Message: &IncomingMessage{Thread: &Thread{Name: botThread}},
					},
				},
			}))
			if refreshResp.HostAppDataAction.ChatDataAction.UpdateMessageAction == nil {
				t.Fatalf("expected updateMessageAction on refresh with T_bot, got %+v", refreshResp)
			}
			planTaskID := findTaskID(t, refreshResp.HostAppDataAction.ChatDataAction.UpdateMessageAction.Message, actionPlanApprove)

			// Approve clicked on the same updated card (T_bot != T_user) completes the turn.
			approveResp := decodeSync(t, postEvent(t, routes, Event{
				CommonEventObject: &CommonEventObject{Parameters: map[string]string{"action": actionPlanApprove, "task_id": planTaskID}},
				Chat: &ChatEvent{
					User: alice,
					ButtonClickedPayload: &ButtonClickedPayload{
						Space:   tc.space,
						Message: &IncomingMessage{Thread: &Thread{Name: botThread}},
					},
				},
			}))
			if approveResp.HostAppDataAction.ChatDataAction.UpdateMessageAction == nil ||
				!strings.Contains(approveResp.HostAppDataAction.ChatDataAction.UpdateMessageAction.Message.Text, "All done") {
				t.Fatalf("expected completed reply on plan approve with T_bot, got %+v", approveResp)
			}
			if err := h.Wait(context.Background()); err != nil {
				t.Fatalf("Wait after approve: %v", err)
			}
		})
	}

	// chat_api skips the thread check in 1:1 DMs and UNTHREADED_MESSAGES spaces.
	for _, tc := range []struct {
		name  string
		space *Space
	}{
		{
			name:  "chat_api 1:1 DM allows different thread",
			space: &Space{Name: "spaces/DM_API", SingleUserBotDm: true},
		},
		{
			name:  "chat_api unthreaded space allows different thread",
			space: &Space{Name: "spaces/GRP_API", SpaceThreadingState: " unthreaded_messages "},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := validTestConfig()
			cfg.MultiuserSpaces = true
			cfg.AsyncMode = AsyncModeChatAPI
			h, err := NewHandler(HandlerDeps{Config: cfg, Verifier: stubVerifier{}, Poster: &stubPoster{}, Agent: &stubAgentClient{}})
			if err != nil {
				t.Fatal(err)
			}
			rec, err := h.tasks.Create(alice.Name, tc.space.Name, tc.space.Name+"/threads/T_user", "hi", false)
			if err != nil {
				t.Fatal(err)
			}
			h.tasks.Complete(rec.LocalID, A2ATask{ID: "t1"}, OutgoingMessage{Text: "ok"}, "")
			resp := decodeSync(t, postEvent(t, h.Routes(), Event{
				CommonEventObject: &CommonEventObject{Parameters: map[string]string{"action": actionRefresh, "task_id": rec.LocalID}},
				Chat: &ChatEvent{
					User: alice,
					ButtonClickedPayload: &ButtonClickedPayload{
						Space:   tc.space,
						Message: &IncomingMessage{Thread: &Thread{Name: tc.space.Name + "/threads/T_bot"}},
					},
				},
			}))
			if resp.HostAppDataAction.ChatDataAction.UpdateMessageAction == nil || resp.HostAppDataAction.ChatDataAction.UpdateMessageAction.Message.Text != "ok" {
				t.Fatalf("expected updateMessageAction ok, got %+v", resp)
			}
		})
	}

	// card_refresh still enforces owner and space and logs non-PII denial reasons.
	t.Run("card_refresh rejects wrong owner, empty owner, and wrong space with non-PII reason", func(t *testing.T) {
		var logBuf bytes.Buffer
		cfg := validTestConfig()
		cfg.MultiuserSpaces = true
		cfg.AsyncMode = AsyncModeCardRefresh
		h, err := NewHandler(HandlerDeps{
			Config:   cfg,
			Verifier: stubVerifier{},
			Agent:    &stubAgentClient{},
			Logger:   slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelWarn})),
		})
		if err != nil {
			t.Fatal(err)
		}
		rec, err := h.tasks.Create(alice.Name, "spaces/S1", "spaces/S1/threads/T_user", "hi", false)
		if err != nil {
			t.Fatal(err)
		}
		emptyOwnerRec, err := h.tasks.Create("", "spaces/S1", "spaces/S1/threads/T_user", "hi", false)
		if err != nil {
			t.Fatal(err)
		}

		for _, tc := range []struct {
			name       string
			taskID     string
			caller     *User
			space      *Space
			wantReason string
		}{
			{"wrong owner", rec.LocalID, bob, &Space{Name: "spaces/S1", SingleUserBotDm: true}, "reason=owner"},
			{"empty owner", emptyOwnerRec.LocalID, alice, &Space{Name: "spaces/S1", SingleUserBotDm: true}, "reason=owner"},
			{"wrong space", rec.LocalID, alice, &Space{Name: "spaces/S2", SingleUserBotDm: true}, "reason=space"},
			{"nil space", rec.LocalID, alice, nil, "reason=space"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				logBuf.Reset()
				resp := decodeSync(t, postEvent(t, h.Routes(), Event{
					CommonEventObject: &CommonEventObject{Parameters: map[string]string{"action": actionRefresh, "task_id": tc.taskID}},
					Chat: &ChatEvent{
						User: tc.caller,
						ButtonClickedPayload: &ButtonClickedPayload{
							Space:   tc.space,
							Message: &IncomingMessage{Thread: &Thread{Name: "spaces/S1/threads/T_bot"}},
						},
					},
				}))
				if !strings.Contains(resp.HostAppDataAction.ChatDataAction.CreateMessageAction.Message.Text, "Only the user who started") {
					t.Fatalf("expected denial, got %+v", resp)
				}
				got := logBuf.String()
				if !strings.Contains(got, tc.wantReason) || strings.Contains(got, "users/alice") || strings.Contains(got, "users/bob") {
					t.Fatalf("expected non-PII %s warning, got %q", tc.wantReason, got)
				}
			})
		}
	})
}

func TestRunBackgroundAndPostSkipsStaleSpaceEpoch(t *testing.T) {
	// runBackgroundAndPost skips PatchMessage and CreateMessage after PurgeSpace increments epoch.
	space := &Space{Name: "spaces/EPOCH1", SingleUserBotDm: true}
	user := &User{Name: "users/alice"}
	started := make(chan struct{})
	release := make(chan struct{})
	poster := &stubPoster{}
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
		asyncH.runBackgroundAndPost(trace.SpanContext{}, space, user, user.Name, "", "local-1", "Bot", A2ASendRequest{Text: "hi"}, "spaces/EPOCH1/messages/ack1", epoch)
	}()
	<-started
	asyncH.sessions.PurgeSpace(space.Name)
	close(release)
	<-done
	poster.mu.Lock()
	patchCalls, createCalls := poster.patchCalls, len(poster.posted)
	poster.mu.Unlock()
	if patchCalls != 0 || createCalls != 0 {
		t.Fatalf("expected 0 post calls after space removal, got patch=%d create=%d", patchCalls, createCalls)
	}

	// Fallback CreateMessage is also skipped if space is removed during a failing PatchMessage.
	poster2 := &stubPoster{}
	epoch2 := asyncH.sessions.SpaceEpoch(space.Name)
	asyncH.agent = &stubAgentClient{}
	asyncH.poster = poster2
	poster2.patchFn = func() error {
		asyncH.sessions.PurgeSpace(space.Name)
		return errors.New("patch failed")
	}
	asyncH.runBackgroundAndPost(trace.SpanContext{}, space, user, user.Name, "", "local-2", "Bot", A2ASendRequest{Text: "hi"}, "spaces/EPOCH1/messages/ack2", epoch2)
	poster2.mu.Lock()
	patchCalls, createCalls = poster2.patchCalls, len(poster2.posted)
	poster2.mu.Unlock()
	if patchCalls != 1 || createCalls != 0 {
		t.Fatalf("expected patch=1 create=0 when removed during patch, got patch=%d create=%d", patchCalls, createCalls)
	}
}

type lockedWriter struct {
	mu *sync.Mutex
	w  *bytes.Buffer
}

func (lw *lockedWriter) Write(p []byte) (int, error) {
	lw.mu.Lock()
	defer lw.mu.Unlock()
	return lw.w.Write(p)
}

func TestHandlerRoutesSetSecurityHeaders(t *testing.T) {
	h := withSecurityHeaders(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	}))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/health", nil))
	for k, want := range map[string]string{
		"X-Content-Type-Options":  "nosniff",
		"X-Frame-Options":         "DENY",
		"Referrer-Policy":         "no-referrer",
		"Cache-Control":           "no-store",
		"Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
	} {
		if got := rec.Header().Get(k); got != want {
			t.Errorf("header %s = %q, want %q", k, got, want)
		}
	}
	if rec.Header().Get("Strict-Transport-Security") != "" {
		t.Errorf("expected no HSTS on plain HTTP")
	}
	httpsReq := httptest.NewRequest(http.MethodGet, "/v1/health", nil)
	httpsReq.Header.Set("X-Forwarded-Proto", "https")
	httpsRec := httptest.NewRecorder()
	h.ServeHTTP(httpsRec, httpsReq)
	if !strings.Contains(httpsRec.Header().Get("Strict-Transport-Security"), "max-age=") {
		t.Errorf("expected HSTS on HTTPS, got %q", httpsRec.Header().Get("Strict-Transport-Security"))
	}
}

type stubAssertionSigner struct {
	mu      sync.Mutex
	signErr error
	signed  []string
	evicted []string
	cleared int
}

func (s *stubAssertionSigner) SignUserJWT(_ context.Context, cacheKey, subject string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.signErr != nil {
		return "", s.signErr
	}
	s.signed = append(s.signed, cacheKey+":"+subject)
	return "sa-jwt-for-" + subject, nil
}

func (s *stubAssertionSigner) Evict(cacheKey string) {
	s.mu.Lock()
	s.evicted = append(s.evicted, cacheKey)
	s.mu.Unlock()
}

func (s *stubAssertionSigner) Clear() {
	s.mu.Lock()
	s.cleared++
	s.mu.Unlock()
}

func makeUnverifiedTestJWT(header, claims map[string]any) string {
	hb, _ := json.Marshal(header)
	cb, _ := json.Marshal(claims)
	return base64.RawURLEncoding.EncodeToString(hb) + "." + base64.RawURLEncoding.EncodeToString(cb) + ".sig"
}

func TestHandlerDelegatedAssertionsSAJWTAndActions(t *testing.T) {
	cfg := validTestConfig()
	cfg.OIDCVerifyMode = OIDCVerifyStrict
	cfg.UserAssertionMode = UserAssertionModeSAJWT
	cfg.AuthContinueURI = "https://brain.example.com/v1/auth/callback"
	cfg.AllowSharedSA3LO = false
	cfg.MultiuserSpaces = true

	// Missing signer fails closed.
	if _, err := NewHandler(HandlerDeps{Config: cfg, Verifier: stubVerifier{}, Agent: &stubAgentClient{}}); err == nil {
		t.Fatal("expected error when AssertionSigner is nil in sa_jwt mode")
	}
	// OIDCVerifyNone fails closed in NewHandler too.
	badCfg := cfg
	badCfg.OIDCVerifyMode = OIDCVerifyNone
	if _, err := NewHandler(HandlerDeps{Config: badCfg, Verifier: stubVerifier{}, Agent: &stubAgentClient{}, AssertionSigner: &stubAssertionSigner{}}); err == nil {
		t.Fatal("expected error when OIDCVerifyMode=none with UserAssertionMode set")
	}

	signer := &stubAssertionSigner{}
	var turnCount atomic.Int32
	agent := &stubAgentClient{
		sendFn: func(_ context.Context, req A2ASendRequest) (A2ATask, error) {
			switch turnCount.Add(1) {
			case 1:
				return A2ATask{
					ID:        "task_auth_1",
					ContextID: "ctx_1",
					Status:    A2ATaskStatus{State: TaskStateAuthRequired},
					Metadata: map[string]any{
						"auth_required": map[string]any{
							"consent_url": "https://consent.example/auth",
						},
					},
				}, nil
			case 2:
				return A2ATask{
					ID:        "task_auth_1",
					ContextID: "ctx_1",
					Status:    A2ATaskStatus{State: TaskStateCompleted},
					Artifacts: []A2AArtifact{{Name: "response", Parts: []A2APart{{Text: "Private balance $42"}}}},
				}, nil
			case 3, 5:
				return A2ATask{
					ID:        fmt.Sprintf("task_plan_%d", turnCount.Load()),
					ContextID: "ctx_plan",
					Status:    A2ATaskStatus{State: TaskStateInputRequired},
				}, nil
			default:
				return A2ATask{
					ID:        req.TaskID,
					ContextID: "ctx_plan",
					Status:    A2ATaskStatus{State: TaskStateCompleted},
					Artifacts: []A2AArtifact{{Name: "response", Parts: []A2APart{{Text: "Approved"}}}},
				}, nil
			}
		},
	}
	var logBuf bytes.Buffer
	h, err := NewHandler(HandlerDeps{
		Config:          cfg,
		Verifier:        stubVerifier{},
		Agent:           agent,
		AssertionSigner: signer,
		Logger:          slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug})),
	})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	routes := h.Routes()
	alice := &User{Name: "users/1001", DisplayName: "Alice"}
	sharedSpace := &Space{Name: "spaces/TEAM1", SpaceType: "SPACE", SingleUserBotDm: false}

	// Invalid event.chat.user.name is rejected without calling Brain.
	for _, badName := range []string{"", "users/", "users/alice", "1001", "users/123abc"} {
		rec := postEvent(t, routes, Event{Chat: &ChatEvent{
			User:           &User{Name: badName},
			MessagePayload: &MessagePayload{Space: sharedSpace, Message: &IncomingMessage{Text: "hi"}},
		}})
		if rec.Code != http.StatusOK || len(agent.sent) != 0 {
			t.Fatalf("bad user %q: code=%d sent=%d", badName, rec.Code, len(agent.sent))
		}
	}

	// 1. SendMessage in shared space receives auth_required card (allow3LO=true) with privateMessageViewer set.
	rec1 := postEvent(t, routes, Event{Chat: &ChatEvent{
		User:           alice,
		MessagePayload: &MessagePayload{Space: sharedSpace, Message: &IncomingMessage{Text: "show portfolio"}},
	}})
	msg1 := decodeSync(t, rec1).HostAppDataAction.ChatDataAction.CreateMessageAction.Message
	if msg1.PrivateMessageViewer == nil || msg1.PrivateMessageViewer.Name != "users/1001" {
		t.Fatalf("expected privateMessageViewer=users/1001 in shared space, got %+v", msg1.PrivateMessageViewer)
	}
	if len(msg1.CardsV2) != 1 || len(msg1.CardsV2[0].Card.Sections[0].Widgets) < 2 {
		t.Fatalf("expected auth_required card, got %+v", msg1)
	}
	btns := msg1.CardsV2[0].Card.Sections[0].Widgets[1].ButtonList.Buttons
	if len(btns) != 2 || btns[0].OnClick.OpenLink.URL != "https://consent.example/auth" {
		t.Fatalf("unexpected auth_required buttons: %+v", btns)
	}
	localAuthID := btns[1].OnClick.Action.Parameters[1].Value

	// 2. actionAuthResume propagates assertion + continue URI and marks final reply private.
	rec2 := postEvent(t, routes, Event{
		CommonEventObject: &CommonEventObject{Parameters: map[string]string{"action": actionAuthResume, "task_id": localAuthID}},
		Chat:              &ChatEvent{User: alice, ButtonClickedPayload: &ButtonClickedPayload{Space: sharedSpace}},
	})
	msg2 := decodeSync(t, rec2).HostAppDataAction.ChatDataAction.UpdateMessageAction.Message
	if msg2.Text != "Private balance $42" || msg2.PrivateMessageViewer == nil || msg2.PrivateMessageViewer.Name != "users/1001" {
		t.Fatalf("unexpected resume reply: %+v", msg2)
	}

	// 3. actionPlanApprove propagates assertion.
	dm := &Space{Name: "spaces/DM1", SingleUserBotDm: true}
	rec3 := postEvent(t, routes, Event{Chat: &ChatEvent{
		User:           alice,
		MessagePayload: &MessagePayload{Space: dm, Message: &IncomingMessage{Text: "plan"}},
	}})
	msg3 := decodeSync(t, rec3).HostAppDataAction.ChatDataAction.CreateMessageAction.Message
	if msg3.PrivateMessageViewer != nil {
		t.Fatalf("expected nil privateMessageViewer in 1:1 DM, got %+v", msg3.PrivateMessageViewer)
	}
	localPlanID := msg3.CardsV2[0].Card.Sections[0].Widgets[1].ButtonList.Buttons[0].OnClick.Action.Parameters[1].Value
	postEvent(t, routes, Event{
		CommonEventObject: &CommonEventObject{Parameters: map[string]string{"action": actionPlanApprove, "task_id": localPlanID}},
		Chat:              &ChatEvent{User: alice, ButtonClickedPayload: &ButtonClickedPayload{Space: dm}},
	})

	// 4. actionPlanReject propagates assertion to CancelTask.
	rec4 := postEvent(t, routes, Event{Chat: &ChatEvent{
		User:           alice,
		MessagePayload: &MessagePayload{Space: dm, Message: &IncomingMessage{Text: "plan 2"}},
	}})
	msg4 := decodeSync(t, rec4).HostAppDataAction.ChatDataAction.CreateMessageAction.Message
	localPlanID2 := msg4.CardsV2[0].Card.Sections[0].Widgets[1].ButtonList.Buttons[0].OnClick.Action.Parameters[1].Value
	postEvent(t, routes, Event{
		CommonEventObject: &CommonEventObject{Parameters: map[string]string{"action": actionPlanReject, "task_id": localPlanID2}},
		Chat:              &ChatEvent{User: alice, ButtonClickedPayload: &ButtonClickedPayload{Space: dm}},
	})

	if len(agent.sent) != 5 {
		t.Fatalf("expected 5 SendMessage calls, got %d", len(agent.sent))
	}
	for i, s := range agent.sent {
		if s.UserAssertion != "sa-jwt-for-1001" || s.AuthContinueURI != cfg.AuthContinueURI {
			t.Fatalf("sent[%d] assertion=%q continue=%q", i, s.UserAssertion, s.AuthContinueURI)
		}
	}
	if len(agent.cancelAssertions) != 1 || agent.cancelAssertions[0] != "sa-jwt-for-1001" {
		t.Fatalf("cancelAssertions = %v, want [sa-jwt-for-1001]", agent.cancelAssertions)
	}

	// 5. RemovedFromSpace evicts single user in DM and clears cache in shared space.
	postEvent(t, routes, Event{Chat: &ChatEvent{User: alice, RemovedFromSpacePayload: &RemovedFromSpacePayload{Space: dm}}})
	postEvent(t, routes, Event{Chat: &ChatEvent{User: alice, RemovedFromSpacePayload: &RemovedFromSpacePayload{Space: sharedSpace}}})
	if len(signer.evicted) != 1 || signer.evicted[0] != "users/1001" || signer.cleared != 1 {
		t.Fatalf("unexpected eviction state: evicted=%v cleared=%d", signer.evicted, signer.cleared)
	}

	// 6. Logs never contain raw assertions or user names.
	if logs := logBuf.String(); strings.Contains(logs, "sa-jwt-for-1001") || strings.Contains(logs, "users/1001") {
		t.Fatalf("logs leaked sensitive assertion/user info: %s", logs)
	}
}

func TestHandlerUserIDTokenMode(t *testing.T) {
	cfg := validTestConfig()
	cfg.OIDCVerifyMode = OIDCVerifyStrict
	cfg.UserAssertionMode = UserAssertionModeIDToken
	agent := &stubAgentClient{}
	var logBuf bytes.Buffer
	h, err := NewHandler(HandlerDeps{
		Config:   cfg,
		Verifier: stubVerifier{},
		Agent:    agent,
		Logger:   slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug})),
	})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	routes := h.Routes()
	alice := &User{Name: "users/1001"}
	dm := &Space{Name: "spaces/DM1", SingleUserBotDm: true}

	// Missing token rejected.
	postEvent(t, routes, Event{Chat: &ChatEvent{User: alice, MessagePayload: &MessagePayload{Space: dm, Message: &IncomingMessage{Text: "hi"}}}})
	// Mismatched sub rejected.
	wrongTok := makeUnverifiedTestJWT(map[string]any{"alg": "RS256"}, map[string]any{"sub": "2002"})
	postEvent(t, routes, Event{
		AuthorizationEventObject: &AuthorizationEventObject{UserIDToken: wrongTok},
		Chat:                     &ChatEvent{User: alice, MessagePayload: &MessagePayload{Space: dm, Message: &IncomingMessage{Text: "hi"}}},
	})
	// alg=none rejected.
	noneTok := makeUnverifiedTestJWT(map[string]any{"alg": "none"}, map[string]any{"sub": "1001"})
	postEvent(t, routes, Event{
		AuthorizationEventObject: &AuthorizationEventObject{UserIDToken: noneTok},
		Chat:                     &ChatEvent{User: alice, MessagePayload: &MessagePayload{Space: dm, Message: &IncomingMessage{Text: "hi"}}},
	})
	if len(agent.sent) != 0 {
		t.Fatalf("expected 0 Brain calls for invalid/missing/mismatched user_id_token, got %d", len(agent.sent))
	}

	// Matching sub forwarded intact and never logged.
	goodTok := makeUnverifiedTestJWT(map[string]any{"alg": "RS256"}, map[string]any{"sub": "1001"})
	postEvent(t, routes, Event{
		AuthorizationEventObject: &AuthorizationEventObject{UserIDToken: goodTok},
		Chat:                     &ChatEvent{User: alice, MessagePayload: &MessagePayload{Space: dm, Message: &IncomingMessage{Text: "hi"}}},
	})
	if len(agent.sent) != 1 || agent.sent[0].UserAssertion != goodTok {
		t.Fatalf("expected matching user_id_token forwarded, got %+v", agent.sent)
	}
	if logs := logBuf.String(); strings.Contains(logs, goodTok) || strings.Contains(logs, wrongTok) {
		t.Fatalf("logs leaked user_id_token: %s", logs)
	}
}

func TestHandlerSharedSpacePerUserSessionsAndLegacyDM(t *testing.T) {
	cfg := validTestConfig()
	cfg.OIDCVerifyMode = OIDCVerifyCloudRunIAM
	cfg.UserAssertionMode = UserAssertionModeSAJWT
	if _, err := NewHandler(HandlerDeps{Config: cfg, Verifier: stubVerifier{}, Agent: &stubAgentClient{}, AssertionSigner: &stubAssertionSigner{}}); err == nil {
		t.Fatal("expected NewHandler to reject sa_jwt + cloud_run_iam without opt-in")
	}

	cfg.OIDCVerifyMode = OIDCVerifyStrict
	cfg.MultiuserSpaces = false
	dmOnlyHandler, err := NewHandler(HandlerDeps{Config: cfg, Verifier: stubVerifier{}, Agent: &stubAgentClient{}, AssertionSigner: &stubAssertionSigner{}})
	if err != nil {
		t.Fatalf("NewHandler dmOnly: %v", err)
	}
	legacyGroupDM := &Space{Name: "spaces/GDM1", Type: "DM"}
	alice := &User{Name: "users/1001"}
	bob := &User{Name: "users/2002"}
	denyRec := postEvent(t, dmOnlyHandler.Routes(), Event{Chat: &ChatEvent{
		User:           alice,
		MessagePayload: &MessagePayload{Space: legacyGroupDM, Message: &IncomingMessage{Text: "hi"}},
	}})
	if got := decodeSync(t, denyRec).HostAppDataAction.ChatDataAction.CreateMessageAction.Message.Text; !strings.Contains(got, "1:1 direct messages only") {
		t.Fatalf("expected legacy DM without singleUserBotDm rejected when MultiuserSpaces=false, got %q", got)
	}

	cfg.MultiuserSpaces = true
	signer := &stubAssertionSigner{}
	agent := &stubAgentClient{
		sendFn: func(_ context.Context, req A2ASendRequest) (A2ATask, error) {
			ctxID := "ctx-alice"
			if req.UserAssertion == "sa-jwt-for-2002" {
				ctxID = "ctx-bob"
			}
			return A2ATask{
				ID:        "task-" + ctxID,
				ContextID: ctxID,
				Status:    A2ATaskStatus{State: TaskStateInputRequired},
				Metadata:  map[string]any{"plan": map[string]any{"summary": "step 1"}},
			}, nil
		},
	}
	h, err := NewHandler(HandlerDeps{Config: cfg, Verifier: stubVerifier{}, Agent: agent, AssertionSigner: signer})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	routes := h.Routes()
	shared := &Space{Name: "spaces/TEAM", SpaceType: "SPACE"}
	thread := &Thread{Name: "spaces/TEAM/threads/T1"}

	// Alice starts a session in the shared thread.
	aliceRec := postEvent(t, routes, Event{Chat: &ChatEvent{
		User:           alice,
		MessagePayload: &MessagePayload{Space: shared, Message: &IncomingMessage{Text: "hello", Thread: thread}},
	}})
	aliceMsg := decodeSync(t, aliceRec).HostAppDataAction.ChatDataAction.CreateMessageAction.Message
	if aliceMsg.PrivateMessageViewer == nil || aliceMsg.PrivateMessageViewer.Name != alice.Name {
		t.Fatalf("alice reply viewer = %+v, want %s", aliceMsg.PrivateMessageViewer, alice.Name)
	}

	// Bob's /status is private and does not disclose Alice's context ID.
	statusRec := postEvent(t, routes, Event{Chat: &ChatEvent{
		User: bob,
		AppCommandPayload: &AppCommandPayload{
			Space:              shared,
			Message:            &IncomingMessage{Thread: thread},
			AppCommandMetadata: &AppCommandMetadata{AppCommandID: CommandIDStatus},
		},
	}})
	statusMsg := decodeSync(t, statusRec).HostAppDataAction.ChatDataAction.CreateMessageAction.Message
	if statusMsg.PrivateMessageViewer == nil || statusMsg.PrivateMessageViewer.Name != bob.Name {
		t.Fatalf("bob /status viewer = %+v, want %s", statusMsg.PrivateMessageViewer, bob.Name)
	}
	if strings.Contains(statusMsg.Text, "ctx-alice") {
		t.Fatalf("bob /status leaked alice session: %q", statusMsg.Text)
	}

	// Bob's /new is private and leaves Alice's session intact; Bob's next turn starts with empty contextID.
	newRec := postEvent(t, routes, Event{Chat: &ChatEvent{
		User: bob,
		AppCommandPayload: &AppCommandPayload{
			Space:              shared,
			Message:            &IncomingMessage{Thread: thread},
			AppCommandMetadata: &AppCommandMetadata{AppCommandID: CommandIDNew},
		},
	}})
	newMsg := decodeSync(t, newRec).HostAppDataAction.ChatDataAction.CreateMessageAction.Message
	if newMsg.PrivateMessageViewer == nil || newMsg.PrivateMessageViewer.Name != bob.Name {
		t.Fatalf("bob /new viewer = %+v, want %s", newMsg.PrivateMessageViewer, bob.Name)
	}
	postEvent(t, routes, Event{Chat: &ChatEvent{
		User:           bob,
		MessagePayload: &MessagePayload{Space: shared, Message: &IncomingMessage{Text: "bob turn", Thread: thread}},
	}})
	if got := agent.sent[1].ContextID; got != "" {
		t.Fatalf("bob turn inherited contextID %q, want empty", got)
	}
	if got := h.sessions.Get(shared, alice, thread.Name); got != "ctx-alice" {
		t.Fatalf("alice session after bob /new = %q, want ctx-alice", got)
	}

	// Empty prompt and unauthorized button click in shared space are scoped privately.
	emptyRec := postEvent(t, routes, Event{Chat: &ChatEvent{
		User:           bob,
		MessagePayload: &MessagePayload{Space: shared, Message: &IncomingMessage{Text: "   ", Thread: thread}},
	}})
	if v := decodeSync(t, emptyRec).HostAppDataAction.ChatDataAction.CreateMessageAction.Message.PrivateMessageViewer; v == nil || v.Name != bob.Name {
		t.Fatalf("empty prompt viewer = %+v, want %s", v, bob.Name)
	}

	aliceTaskID := aliceMsg.CardsV2[0].Card.Sections[0].Widgets[1].ButtonList.Buttons[0].OnClick.Action.Parameters[1].Value
	btnRec := postEvent(t, routes, Event{
		CommonEventObject: &CommonEventObject{Parameters: map[string]string{"action": actionPlanApprove, "task_id": aliceTaskID}},
		Chat:              &ChatEvent{User: bob, ButtonClickedPayload: &ButtonClickedPayload{Space: shared, Message: &IncomingMessage{Thread: thread}}},
	})
	if v := decodeSync(t, btnRec).HostAppDataAction.ChatDataAction.CreateMessageAction.Message.PrivateMessageViewer; v == nil || v.Name != bob.Name {
		t.Fatalf("unauthorized button denial viewer = %+v, want %s", v, bob.Name)
	}

	// Legacy Type=DM without SingleUserBotDm is treated as shared for privacy and removal.
	gdmRec := postEvent(t, routes, Event{Chat: &ChatEvent{
		User:           alice,
		MessagePayload: &MessagePayload{Space: legacyGroupDM, Message: &IncomingMessage{Text: "hi"}},
	}})
	if v := decodeSync(t, gdmRec).HostAppDataAction.ChatDataAction.CreateMessageAction.Message.PrivateMessageViewer; v == nil || v.Name != alice.Name {
		t.Fatalf("legacy group DM viewer = %+v, want %s", v, alice.Name)
	}
	postEvent(t, routes, Event{Chat: &ChatEvent{User: alice, RemovedFromSpacePayload: &RemovedFromSpacePayload{Space: legacyGroupDM}}})
	if signer.cleared != 1 || len(signer.evicted) != 0 {
		t.Fatalf("legacy group DM removal = (cleared=%d evicted=%v), want (1, [])", signer.cleared, signer.evicted)
	}
}
