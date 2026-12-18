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

package gchat_test

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/srinandan/agent-harness/internal/api"
	"github.com/srinandan/agent-harness/internal/brain"
	"github.com/srinandan/agent-harness/internal/coordinator"
	"github.com/srinandan/agent-harness/internal/gchat"
	"github.com/srinandan/agent-harness/internal/gcpauth"
	"github.com/srinandan/agent-harness/internal/hands"
	"github.com/srinandan/agent-harness/internal/state"
	"github.com/srinandan/agent-harness/internal/telemetry"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/propagation"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

func TestGChatAdapterPropagatesTraceToBrainLoopback(t *testing.T) {
	prevProp := otel.GetTextMapPropagator()
	otel.SetTextMapPropagator(propagation.TraceContext{})
	t.Cleanup(func() { otel.SetTextMapPropagator(prevProp) })

	for _, mode := range []string{gchat.AsyncModeCardRefresh, gchat.AsyncModeChatAPI} {
		t.Run(mode, func(t *testing.T) {
			adapterSpans := tracetest.NewInMemoryExporter()
			brainSpans := tracetest.NewInMemoryExporter()
			adapterLogs := &lockedBuffer{}

			adapterTel, err := telemetry.NewTestProvider(telemetry.Config{
				ServiceName: "agent-harness-gchat",
				ProjectID:   "demo-proj",
				LogLevel:    slog.LevelInfo,
				LogWriter:   adapterLogs,
			}, adapterSpans, sdkmetric.NewManualReader(), nil)
			if err != nil {
				t.Fatalf("NewTestProvider(adapter): %v", err)
			}
			t.Cleanup(func() { _ = adapterTel.Shutdown(context.Background()) })

			brainTel, err := telemetry.NewTestProvider(telemetry.Config{
				ServiceName: "agent-harness",
				ProjectID:   "demo-proj",
			}, brainSpans, sdkmetric.NewManualReader(), nil)
			if err != nil {
				t.Fatalf("NewTestProvider(brain): %v", err)
			}
			t.Cleanup(func() { _ = brainTel.Shutdown(context.Background()) })

			store := state.NewInMemoryStore()
			exec := hands.NewLocalExecutor(t.TempDir())
			coord := coordinator.New(coordinator.Dependencies{
				Logger:       brainTel.Logger,
				Telemetry:    brainTel,
				Sessions:     store,
				Memories:     store,
				Hands:        exec,
				Harness:      brain.StubHarness{},
				AgentName:    "Loopback Weather Agent",
				DefaultModel: "stub",
				HandsMode:    "local",
				StateMode:    "memory",
				OTelMode:     "otlp",
			})
			brainSrv := httptest.NewServer(api.NewServer(api.Dependencies{
				Coordinator:      coord,
				Logger:           brainTel.Logger,
				Telemetry:        brainTel,
				AgentName:        "Loopback Weather Agent",
				AgentDescription: "Answers weather forecasts over A2A v1.0",
			}).Handler())
			defer brainSrv.Close()

			var poster *gchat.RESTChatClient
			if mode == gchat.AsyncModeChatAPI {
				chatSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					_ = json.NewEncoder(w).Encode(map[string]any{"name": "spaces/DM1/messages/ack1"})
				}))
				defer chatSrv.Close()
				poster = gchat.NewRESTChatClient(chatSrv.URL, chatSrv.Client(), gcpauth.StaticTokenProvider("tok"))
				poster.SetTracer(adapterTel.Tracer)
			}

			cfg := gchat.Config{
				Port:              "8080",
				LogLevel:          "info",
				A2ATargetURL:      brainSrv.URL,
				A2ARequestTimeout: 30 * time.Second,
				OIDCVerifyMode:    gchat.OIDCVerifyNone,
				AsyncMode:         mode,
				SyncBudget:        10 * time.Second,
				ChatAPIBaseURL:    gchat.DefaultChatAPIBaseURL,
				MaxInflightTasks:  8,
				TaskTTL:           5 * time.Minute,
				MaxBodyBytes:      gchat.DefaultMaxBodyBytes,
			}
			verifier, err := gchat.NewVerifier(gchat.VerifierConfig{Mode: gchat.OIDCVerifyNone})
			if err != nil {
				t.Fatalf("NewVerifier: %v", err)
			}
			a2aClient, err := gchat.NewHTTPA2AClient(gchat.A2AClientConfig{
				TargetURL:  brainSrv.URL,
				HTTPClient: brainSrv.Client(),
				Tracer:     adapterTel.Tracer,
			})
			if err != nil {
				t.Fatalf("NewHTTPA2AClient: %v", err)
			}
			var chatPoster gchat.ChatPoster
			if poster != nil {
				chatPoster = poster
			}
			handler, err := gchat.NewHandler(gchat.HandlerDeps{
				Config:    cfg,
				Verifier:  verifier,
				Agent:     a2aClient,
				Poster:    chatPoster,
				Logger:    adapterTel.Logger,
				Telemetry: adapterTel,
			})
			if err != nil {
				t.Fatalf("NewHandler: %v", err)
			}
			defer handler.CancelBackground()

			const traceID = "0123456789abcdef0123456789abcdef"
			const inboundParent = "1111111111111111"
			// sampled=0 exercises AlwaysSample (matching Cloud Run GFE traceparent defaults).
			traceparent := "00-" + traceID + "-" + inboundParent + "-00"

			const secretPrompt = "PRIVATE-USER-PROMPT-42"
			const userDisplay = "Alice Example"
			payload := map[string]any{
				"chat": map[string]any{
					"user": map[string]any{"name": "users/1001", "displayName": userDisplay, "type": "HUMAN"},
					"messagePayload": map[string]any{
						"space":   map[string]any{"name": "spaces/DM1", "type": "DM", "singleUserBotDm": true},
						"message": map[string]any{"name": "spaces/DM1/messages/m1", "text": secretPrompt},
					},
				},
			}
			raw, _ := json.Marshal(payload)
			req := httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(raw))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Traceparent", traceparent)
			rec := httptest.NewRecorder()
			handler.Routes().ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("POST / = %d %s, want 200", rec.Code, rec.Body.String())
			}

			waitCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if err := handler.Wait(waitCtx); err != nil {
				t.Fatalf("handler.Wait: %v", err)
			}

			// Emit a correlated warning log via invalid JSON and confirm trace field matches.
			badReq := httptest.NewRequest(http.MethodPost, "/", strings.NewReader("{not-json"))
			badReq.Header.Set("Traceparent", traceparent)
			badRec := httptest.NewRecorder()
			handler.Routes().ServeHTTP(badRec, badReq)
			if badRec.Code != http.StatusBadRequest {
				t.Fatalf("invalid JSON POST / = %d, want 400", badRec.Code)
			}
			if !strings.Contains(adapterLogs.String(), "projects/demo-proj/traces/"+traceID) {
				t.Fatalf("expected trace-correlated log for trace %s, got: %s", traceID, adapterLogs.String())
			}

			aSpans := adapterSpans.GetSpans()
			bSpans := brainSpans.GetSpans()
			if len(aSpans) == 0 || len(bSpans) == 0 {
				t.Fatalf("expected non-empty spans: adapter=%d brain=%d", len(aSpans), len(bSpans))
			}

			var webhookSpanID, turnParentID, a2aClientSpanID string
			var sawTurn, sawPatch bool
			for _, s := range aSpans {
				if s.SpanContext.TraceID().String() != traceID {
					t.Errorf("adapter span %q traceID = %s, want %s", s.Name, s.SpanContext.TraceID(), traceID)
				}
				assertNoSensitiveSpanAttrs(t, s.Name, s.Attributes, secretPrompt, userDisplay)
				switch s.Name {
				case "POST /":
					if hasAttr(s.Attributes, "gchat.event_type", "message") {
						webhookSpanID = s.SpanContext.SpanID().String()
					}
				case "gchat.turn":
					sawTurn = true
					turnParentID = s.Parent.SpanID().String()
					if !hasAttr(s.Attributes, "gchat.async_mode", mode) {
						t.Errorf("gchat.turn missing gchat.async_mode=%s: %+v", mode, s.Attributes)
					}
				case "a2a.SendMessage":
					a2aClientSpanID = s.SpanContext.SpanID().String()
				case "gchat.chat_api.patch_message":
					sawPatch = true
				}
			}
			if webhookSpanID == "" || !sawTurn || a2aClientSpanID == "" {
				t.Fatalf("missing adapter spans: webhook=%q turn=%v a2a=%q", webhookSpanID, sawTurn, a2aClientSpanID)
			}
			if turnParentID != webhookSpanID {
				t.Fatalf("gchat.turn parent = %s, want webhook span %s", turnParentID, webhookSpanID)
			}
			if mode == gchat.AsyncModeChatAPI && !sawPatch {
				t.Fatalf("expected gchat.chat_api.patch_message span in chat_api mode")
			}

			var sawLinkedBrain bool
			for _, s := range bSpans {
				if s.Name == "POST /a2a" && s.SpanContext.TraceID().String() == traceID && s.Parent.SpanID().String() == a2aClientSpanID {
					sawLinkedBrain = true
				}
			}
			if !sawLinkedBrain {
				t.Fatalf("expected Brain POST /a2a span linked to trace %s parent %s", traceID, a2aClientSpanID)
			}
		})
	}
}

func hasAttr(attrs []attribute.KeyValue, key, want string) bool {
	for _, a := range attrs {
		if string(a.Key) == key && a.Value.AsString() == want {
			return true
		}
	}
	return false
}

func assertNoSensitiveSpanAttrs(t *testing.T, spanName string, attrs []attribute.KeyValue, forbidden ...string) {
	t.Helper()
	for _, a := range attrs {
		if a.Key == "url.path" {
			t.Errorf("span %q must not record url.path", spanName)
		}
		v := a.Value.String()
		for _, needle := range forbidden {
			if strings.Contains(v, needle) {
				t.Errorf("span %q attr %s leaked %q", spanName, a.Key, needle)
			}
		}
	}
}

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}
