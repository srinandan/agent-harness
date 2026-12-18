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
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/oauth2"

	"github.com/srinandan/agent-harness/internal/gcpauth"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/propagation"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace"
)

type fakeIDTokenProvider struct {
	calls atomic.Int32
	token string
	exp   time.Time
}

func (f *fakeIDTokenProvider) IDToken(_ context.Context, _ string) (string, time.Time, error) {
	f.calls.Add(1)
	return f.token, f.exp, nil
}

func TestHTTPA2AClient(t *testing.T) {
	var cardHits atomic.Int32
	var lastAuth string
	var lastMethod string
	var lastAssertion string
	var lastContinueURI string
	var cardAssertion string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		lastAuth = r.Header.Get("Authorization")
		if r.URL.Path == "/.well-known/agent-card.json" {
			cardHits.Add(1)
			cardAssertion = r.Header.Get("X-User-Assertion")
			_ = json.NewEncoder(w).Encode(AgentCard{
				Name:        "Weather Bot",
				Description: "Forecast assistant",
				Version:     "0.9.0",
				Skills:      []AgentCardSkill{{ID: "weather", Name: "Weather"}},
			})
			return
		}
		if r.URL.Path == "/a2a" {
			lastAssertion = r.Header.Get("X-User-Assertion")
			lastContinueURI = r.Header.Get("X-Auth-Continue-URI")
			if r.Header.Get("A2A-Version") != "1.0" {
				t.Errorf("missing A2A-Version header")
			}
			var req struct {
				ID     string `json:"id"`
				Method string `json:"method"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			lastMethod = req.Method

			switch req.Method {
			case "SendMessage":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"jsonrpc": "2.0",
					"id":      req.ID,
					"result": map[string]any{
						"task": map[string]any{
							"id":        "task_sess1_abc",
							"contextId": "sess1",
							"status":    map[string]any{"state": TaskStateCompleted},
							"artifacts": []map[string]any{
								{"name": "response", "parts": []map[string]any{{"text": "Sunny 72F"}}},
							},
						},
					},
				})
			case "CancelTask":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"jsonrpc": "2.0",
					"id":      req.ID,
					"result": map[string]any{
						"id":        "task_sess1_abc",
						"contextId": "sess1",
						"status":    map[string]any{"state": TaskStateCanceled},
					},
				})
			}
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	now := time.Date(2026, 12, 13, 19, 0, 0, 0, time.UTC)
	tokProv := &fakeIDTokenProvider{token: "id-tok-1", exp: now.Add(30 * time.Minute)}

	client, err := NewHTTPA2AClient(A2AClientConfig{
		TargetURL:       srv.URL,
		IAPAudience:     "iap-client-id",
		IDTokenProvider: tokProv,
		CardCacheTTL:    5 * time.Minute,
		Now:             func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewHTTPA2AClient: %v", err)
	}

	// Agent Card fetch caches within TTL.
	card1, err := client.FetchAgentCard(context.Background())
	if err != nil || card1.Name != "Weather Bot" {
		t.Fatalf("FetchAgentCard #1: card=%+v err=%v", card1, err)
	}
	if _, err := client.FetchAgentCard(context.Background()); err != nil {
		t.Fatalf("FetchAgentCard #2: %v", err)
	}
	if cardHits.Load() != 1 {
		t.Fatalf("expected 1 cached Agent Card HTTP call, got %d", cardHits.Load())
	}
	if lastAuth != "Bearer id-tok-1" {
		t.Fatalf("expected IAP Bearer token, got %q", lastAuth)
	}

	// SendMessage & CancelTask reuse cached ID token and propagate assertion / continue URI.
	task, err := client.SendMessage(context.Background(), A2ASendRequest{
		Text:            "weather?",
		UserAssertion:   "user-jwt-1",
		AuthContinueURI: "https://brain.example/v1/auth/callback",
	})
	if err != nil || task.ID != "task_sess1_abc" || task.ContextID != "sess1" {
		t.Fatalf("SendMessage: task=%+v err=%v", task, err)
	}
	if lastMethod != "SendMessage" || lastAssertion != "user-jwt-1" || lastContinueURI != "https://brain.example/v1/auth/callback" {
		t.Fatalf("unexpected SendMessage headers: method=%q assertion=%q continue=%q", lastMethod, lastAssertion, lastContinueURI)
	}

	canceled, err := client.CancelTask(context.Background(), "task_sess1_abc", "user-jwt-2")
	if err != nil || canceled.Status.State != TaskStateCanceled {
		t.Fatalf("CancelTask: task=%+v err=%v", canceled, err)
	}
	if lastAssertion != "user-jwt-2" || lastContinueURI != "" {
		t.Fatalf("unexpected CancelTask headers: assertion=%q continue=%q", lastAssertion, lastContinueURI)
	}
	if cardAssertion != "" {
		t.Fatalf("expected FetchAgentCard to omit X-User-Assertion, got %q", cardAssertion)
	}
	if tokProv.calls.Load() != 1 {
		t.Fatalf("expected 1 cached IDToken call, got %d", tokProv.calls.Load())
	}
}

func TestRESTChatClient(t *testing.T) {
	var createdBody map[string]any
	var createdQuery string
	var patchedMask string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer chat-bot-token" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/spaces/AAA/messages":
			createdQuery = r.URL.RawQuery
			_ = json.NewDecoder(r.Body).Decode(&createdBody)
			_ = json.NewEncoder(w).Encode(map[string]any{"name": "spaces/AAA/messages/m1"})
		case r.Method == http.MethodPatch && r.URL.Path == "/spaces/AAA/messages/m1":
			patchedMask = r.URL.Query().Get("updateMask")
			_ = json.NewEncoder(w).Encode(map[string]any{"name": "spaces/AAA/messages/m1"})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	client := NewRESTChatClient(srv.URL, srv.Client(), gcpauth.StaticTokenProvider("chat-bot-token"))

	msgName, err := client.CreateMessage(context.Background(), "spaces/AAA", OutgoingMessage{
		Text:         "**Done**",
		MarkupSyntax: MarkupSyntaxMarkdown,
		Thread:       &Thread{Name: "spaces/AAA/threads/t1"},
	})
	if err != nil || msgName != "spaces/AAA/messages/m1" {
		t.Fatalf("CreateMessage: name=%q err=%v", msgName, err)
	}
	if createdQuery != "messageReplyOption=REPLY_MESSAGE_FALLBACK_TO_NEW_THREAD" {
		t.Fatalf("unexpected create query: %q", createdQuery)
	}
	// REST API calls must send raw Message objects (never wrapped in hostAppDataAction).
	if _, wrapped := createdBody["hostAppDataAction"]; wrapped {
		t.Fatalf("REST Chat API call must not wrap message in hostAppDataAction")
	}
	if createdBody["markupSyntax"] != MarkupSyntaxMarkdown {
		t.Fatalf("expected MARKUP_SYNTAX_MARKDOWN, got %v", createdBody["markupSyntax"])
	}

	err = client.PatchMessage(context.Background(), msgName, OutgoingMessage{
		Text:    "Updated",
		CardsV2: []CardV2{{CardID: "c1"}},
	})
	if err != nil {
		t.Fatalf("PatchMessage: %v", err)
	}
	if patchedMask != "text,cardsV2" {
		t.Fatalf("expected updateMask text,cardsV2, got %q", patchedMask)
	}
}

func TestRESTChatClientResourceValidation(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"name":"spaces/AAA/messages/t1.m1"}`))
	}))
	defer srv.Close()

	client := NewRESTChatClient(srv.URL, srv.Client(), gcpauth.StaticTokenProvider("tok"))

	badSpaces := []string{
		"",
		"invalid",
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

type ctxCheckingTokenSource struct {
	ctx   context.Context
	calls atomic.Int32
}

func (s *ctxCheckingTokenSource) Token() (*oauth2.Token, error) {
	if err := s.ctx.Err(); err != nil {
		return nil, err
	}
	n := s.calls.Add(1)
	if n == 1 {
		return &oauth2.Token{AccessToken: "tok-1"}, nil
	}
	return &oauth2.Token{AccessToken: "tok-2"}, nil
}

func TestChatBotTokenProviderSurvivesFirstRequestCtxCancel(t *testing.T) {
	var initCalls atomic.Int32
	var capturedSrcCtx context.Context

	prov := &ChatBotTokenProvider{
		sourceFn: func(ctx context.Context, scopes ...string) (oauth2.TokenSource, error) {
			initCalls.Add(1)
			capturedSrcCtx = ctx
			if len(scopes) != 1 || scopes[0] != chatBotScope {
				t.Errorf("unexpected scopes: %v", scopes)
			}
			return &ctxCheckingTokenSource{ctx: ctx}, nil
		},
	}

	// First request uses a short-lived context (like 5s ackCtx) that gets canceled immediately.
	reqCtx1, cancel1 := context.WithTimeout(context.Background(), 5*time.Second)
	tok1, err := prov.AccessToken(reqCtx1)
	cancel1()
	if err != nil || tok1 != "tok-1" {
		t.Fatalf("first AccessToken: tok=%q err=%v", tok1, err)
	}
	if capturedSrcCtx == nil {
		t.Fatalf("token source did not receive a context")
	}
	if capturedSrcCtx.Err() != nil {
		t.Fatalf("token source captured canceled request context: err=%v", capturedSrcCtx.Err())
	}

	// Subsequent refresh after first request context is canceled must still succeed.
	tok2, err := prov.AccessToken(context.Background())
	if err != nil || tok2 != "tok-2" {
		t.Fatalf("second AccessToken after first ctx cancel: tok=%q err=%v", tok2, err)
	}
	if initCalls.Load() != 1 {
		t.Fatalf("expected DefaultTokenSource to be initialized once, got %d", initCalls.Load())
	}

	// An already-canceled caller context fails fast.
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := prov.AccessToken(canceledCtx); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled for already-canceled ctx, got %v", err)
	}
}

func TestHTTPA2AClientDoesNotFollowRedirects(t *testing.T) {
	var leaked atomic.Bool
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		leaked.Store(true)
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()

	brain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusFound)
	}))
	defer brain.Close()

	base := brain.Client()
	client, err := NewHTTPA2AClient(A2AClientConfig{
		TargetURL:  brain.URL,
		HTTPClient: base,
	})
	if err != nil {
		t.Fatalf("NewHTTPA2AClient: %v", err)
	}
	if base.CheckRedirect != nil {
		t.Fatal("expected NewHTTPA2AClient not to mutate caller HTTPClient")
	}
	_, err = client.SendMessage(context.Background(), A2ASendRequest{
		Text:            "hi",
		UserAssertion:   "secret-user-assertion",
		AuthContinueURI: "https://brain.example/v1/auth/callback",
	})
	if err == nil || !strings.Contains(err.Error(), "HTTP 302") {
		t.Fatalf("SendMessage err = %v, want HTTP 302", err)
	}
	if leaked.Load() {
		t.Fatal("redirect target must not receive forwarded assertion headers")
	}
}

func TestClientsInjectTraceparentAndRecordSpans(t *testing.T) {
	prevProp := otel.GetTextMapPropagator()
	otel.SetTextMapPropagator(propagation.TraceContext{})
	t.Cleanup(func() { otel.SetTextMapPropagator(prevProp) })

	exp := tracetest.NewInMemoryExporter()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(exp))
	t.Cleanup(func() { _ = tp.Shutdown(context.Background()) })
	tracer := tp.Tracer("test-gchat")

	var gotA2ATraceparents []string
	var failNext atomic.Bool
	brain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotA2ATraceparents = append(gotA2ATraceparents, r.Header.Get("Traceparent"))
		if failNext.Load() {
			http.Error(w, "Bearer super-secret-upstream", http.StatusBadGateway)
			return
		}
		if r.URL.Path == "/.well-known/agent-card.json" {
			_ = json.NewEncoder(w).Encode(AgentCard{Name: "Brain"})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"jsonrpc": "2.0",
			"id":      "rpc_1",
			"result": map[string]any{
				"task": map[string]any{"id": "t1", "contextId": "c1", "status": map[string]any{"state": TaskStateCompleted}},
			},
		})
	}))
	defer brain.Close()

	var gotChatTraceparents []string
	chatSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotChatTraceparents = append(gotChatTraceparents, r.Header.Get("Traceparent"))
		_ = json.NewEncoder(w).Encode(map[string]any{"name": "spaces/AAA/messages/m1"})
	}))
	defer chatSrv.Close()

	rootCtx, rootSpan := tracer.Start(context.Background(), "root")
	rootTraceID := rootSpan.SpanContext().TraceID().String()

	a2aClient, err := NewHTTPA2AClient(A2AClientConfig{
		TargetURL:  brain.URL,
		HTTPClient: brain.Client(),
		Tracer:     tracer,
	})
	if err != nil {
		t.Fatalf("NewHTTPA2AClient: %v", err)
	}
	if _, err := a2aClient.FetchAgentCard(rootCtx); err != nil {
		t.Fatalf("FetchAgentCard: %v", err)
	}
	if _, err := a2aClient.SendMessage(rootCtx, A2ASendRequest{Text: "hi"}); err != nil {
		t.Fatalf("SendMessage: %v", err)
	}
	failNext.Store(true)
	if _, err := a2aClient.SendMessage(rootCtx, A2ASendRequest{Text: "boom"}); err == nil {
		t.Fatal("expected SendMessage HTTP 502 error")
	}

	chatClient := NewRESTChatClient(chatSrv.URL, chatSrv.Client(), gcpauth.StaticTokenProvider("tok"))
	chatClient.SetTracer(tracer)
	if _, err := chatClient.CreateMessage(rootCtx, "spaces/AAA", OutgoingMessage{Text: "ack"}); err != nil {
		t.Fatalf("CreateMessage: %v", err)
	}
	if err := chatClient.PatchMessage(rootCtx, "spaces/AAA/messages/m1", OutgoingMessage{Text: "done"}); err != nil {
		t.Fatalf("PatchMessage: %v", err)
	}
	rootSpan.End()

	if len(gotA2ATraceparents) != 3 {
		t.Fatalf("expected 3 A2A requests, got %d", len(gotA2ATraceparents))
	}
	for i, hdr := range gotA2ATraceparents {
		if !strings.Contains(hdr, "-"+rootTraceID+"-") {
			t.Errorf("A2A request %d traceparent = %q, want trace ID %s", i, hdr, rootTraceID)
		}
	}
	if len(gotChatTraceparents) != 2 {
		t.Fatalf("expected 2 Chat REST requests, got %d", len(gotChatTraceparents))
	}
	for i, hdr := range gotChatTraceparents {
		if !strings.Contains(hdr, "-"+rootTraceID+"-") {
			t.Errorf("Chat REST request %d traceparent = %q, want trace ID %s", i, hdr, rootTraceID)
		}
	}

	spans := exp.GetSpans()
	if len(spans) == 0 {
		t.Fatal("expected recorded spans, got 0")
	}
	var gotNames []string
	var sawErrorSpan bool
	for _, s := range spans {
		if s.Name == "root" {
			continue
		}
		gotNames = append(gotNames, s.Name)
		if s.SpanKind != trace.SpanKindClient {
			t.Errorf("span %q kind = %v, want Client", s.Name, s.SpanKind)
		}
		if s.SpanContext.TraceID().String() != rootTraceID {
			t.Errorf("span %q traceID = %s, want %s", s.Name, s.SpanContext.TraceID(), rootTraceID)
		}
		if strings.Contains(s.Status.Description, "super-secret-upstream") {
			t.Errorf("span %q leaked upstream error body: %q", s.Name, s.Status.Description)
		}
		if s.Name == "a2a.SendMessage" && s.Status.Code == codes.Error {
			sawErrorSpan = true
		}
	}
	if !sawErrorSpan {
		t.Fatalf("expected at least one error-status a2a.SendMessage span; got %v", gotNames)
	}
	for _, want := range []string{"a2a.FetchAgentCard", "a2a.SendMessage", "gchat.chat_api.create_message", "gchat.chat_api.patch_message"} {
		found := false
		for _, n := range gotNames {
			if n == want {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("missing expected span %q in %v", want, gotNames)
		}
	}
}
