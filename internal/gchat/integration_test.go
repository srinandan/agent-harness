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
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/srinandan/agent-harness/internal/api"
	"github.com/srinandan/agent-harness/internal/auth"
	"github.com/srinandan/agent-harness/internal/brain"
	"github.com/srinandan/agent-harness/internal/coordinator"
	"github.com/srinandan/agent-harness/internal/gchat"
	"github.com/srinandan/agent-harness/internal/gcpauth"
	"github.com/srinandan/agent-harness/internal/hands"
	"github.com/srinandan/agent-harness/internal/mcpproxy"
	"github.com/srinandan/agent-harness/internal/providers"
	"github.com/srinandan/agent-harness/internal/state"
)

func TestGChatAdapterToRealBrainLoopback(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	store := state.NewInMemoryStore()
	exec := hands.NewLocalExecutor(t.TempDir())
	coord := coordinator.New(coordinator.Dependencies{
		Logger:       logger,
		Sessions:     store,
		Memories:     store,
		Hands:        exec,
		Harness:      brain.StubHarness{},
		AgentName:    "Loopback Weather Agent",
		DefaultModel: "stub",
		HandsMode:    "local",
		StateMode:    "memory",
		OTelMode:     "off",
	})
	brainSrv := httptest.NewServer(api.NewServer(api.Dependencies{
		Coordinator:      coord,
		Logger:           logger,
		AgentName:        "Loopback Weather Agent",
		AgentDescription: "Answers weather forecasts over A2A v1.0",
	}).Handler())
	defer brainSrv.Close()

	cfg := gchat.Config{
		Port:              "8080",
		LogLevel:          "info",
		A2ATargetURL:      brainSrv.URL,
		A2ARequestTimeout: 30 * time.Second,
		OIDCVerifyMode:    gchat.OIDCVerifyNone,
		AsyncMode:         gchat.AsyncModeCardRefresh,
		SyncBudget:        10 * time.Second,
		ChatAPIBaseURL:    gchat.DefaultChatAPIBaseURL,
		MaxInflightTasks:  16,
		TaskTTL:           10 * time.Minute,
		MaxBodyBytes:      gchat.DefaultMaxBodyBytes,
	}
	verifier, err := gchat.NewVerifier(gchat.VerifierConfig{Mode: gchat.OIDCVerifyNone})
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}
	a2aClient, err := gchat.NewHTTPA2AClient(gchat.A2AClientConfig{
		TargetURL:  brainSrv.URL,
		HTTPClient: brainSrv.Client(),
	})
	if err != nil {
		t.Fatalf("NewHTTPA2AClient: %v", err)
	}
	handler, err := gchat.NewHandler(gchat.HandlerDeps{
		Config:   cfg,
		Verifier: verifier,
		Agent:    a2aClient,
		Logger:   logger,
	})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	adapterSrv := httptest.NewServer(handler.Routes())
	defer adapterSrv.Close()

	post := func(ev gchat.Event) gchat.SyncResponse {
		t.Helper()
		raw, _ := json.Marshal(ev)
		resp, err := adapterSrv.Client().Post(adapterSrv.URL+"/", "application/json", bytes.NewReader(raw))
		if err != nil {
			t.Fatalf("POST /: %v", err)
		}
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("expected 200, got %d", resp.StatusCode)
		}
		var out gchat.SyncResponse
		if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
			t.Fatalf("decode response: %v", err)
		}
		return out
	}

	dm := &gchat.Space{Name: "spaces/LOOPBACK_DM", SingleUserBotDm: true}
	user := &gchat.User{Name: "users/42", DisplayName: "Tester", DomainID: "example.com"}

	// 1. /help auto-discovers real Brain Agent Card metadata.
	helpResp := post(gchat.Event{Chat: &gchat.ChatEvent{
		User: user,
		AppCommandPayload: &gchat.AppCommandPayload{
			Space:              dm,
			AppCommandMetadata: &gchat.AppCommandMetadata{AppCommandID: gchat.CommandIDHelp},
		},
	}})
	helpText := helpResp.HostAppDataAction.ChatDataAction.CreateMessageAction.Message.Text
	if !strings.Contains(helpText, "Loopback Weather Agent") || !strings.Contains(helpText, "Answers weather forecasts") {
		t.Fatalf("expected Agent Card metadata in /help, got %q", helpText)
	}

	// 2. Turn 1 creates a real session in Brain and returns stub response.
	turn1 := post(gchat.Event{Chat: &gchat.ChatEvent{
		User: user,
		MessagePayload: &gchat.MessagePayload{
			Space:   dm,
			Message: &gchat.IncomingMessage{Text: "Forecast for Seattle"},
		},
	}})
	reply1 := turn1.HostAppDataAction.ChatDataAction.CreateMessageAction.Message.Text
	if !strings.Contains(reply1, "Forecast for Seattle") {
		t.Fatalf("expected Brain stub echo, got %q", reply1)
	}

	// 3. /status shows a non-empty real Brain contextId.
	statusResp := post(gchat.Event{Chat: &gchat.ChatEvent{
		User: user,
		AppCommandPayload: &gchat.AppCommandPayload{
			Space:              dm,
			AppCommandMetadata: &gchat.AppCommandMetadata{AppCommandID: gchat.CommandIDStatus},
		},
	}})
	statusText := statusResp.HostAppDataAction.ChatDataAction.CreateMessageAction.Message.Text
	if strings.Contains(statusText, "none (new session") {
		t.Fatalf("expected active session id in /status, got %q", statusText)
	}

	// 4. /new resets the DM session so /status returns none.
	_ = post(gchat.Event{Chat: &gchat.ChatEvent{
		User: user,
		AppCommandPayload: &gchat.AppCommandPayload{
			Space:              dm,
			AppCommandMetadata: &gchat.AppCommandMetadata{AppCommandID: gchat.CommandIDNew},
		},
	}})
	statusAfter := post(gchat.Event{Chat: &gchat.ChatEvent{
		User: user,
		AppCommandPayload: &gchat.AppCommandPayload{
			Space:              dm,
			AppCommandMetadata: &gchat.AppCommandMetadata{AppCommandID: gchat.CommandIDStatus},
		},
	}})
	if !strings.Contains(statusAfter.HostAppDataAction.ChatDataAction.CreateMessageAction.Message.Text, "none (new session") {
		t.Fatalf("expected cleared session after /new, got %q", statusAfter.HostAppDataAction.ChatDataAction.CreateMessageAction.Message.Text)
	}
}

func TestGChatAdapterScopeIsolationEndToEnd(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	store := state.NewInMemoryStore()
	exec := hands.NewLocalExecutor(t.TempDir())
	coord := coordinator.New(coordinator.Dependencies{
		Logger:       logger,
		Sessions:     store,
		Memories:     store,
		Hands:        exec,
		Harness:      brain.StubHarness{},
		AgentName:    "Loopback Scoped Agent",
		DefaultModel: "stub",
		HandsMode:    "local",
		StateMode:    "memory",
		OTelMode:     "off",
	})
	brainSrv := httptest.NewServer(api.NewServer(api.Dependencies{
		Coordinator:      coord,
		Logger:           logger,
		AgentName:        "Loopback Scoped Agent",
		AgentDescription: "Verifies Chat A2A scope isolation",
	}).Handler())
	defer brainSrv.Close()

	cfg := gchat.Config{
		Port:              "8080",
		LogLevel:          "info",
		A2ATargetURL:      brainSrv.URL,
		A2ARequestTimeout: 30 * time.Second,
		OIDCVerifyMode:    gchat.OIDCVerifyNone,
		AsyncMode:         gchat.AsyncModeCardRefresh,
		SyncBudget:        10 * time.Second,
		ChatAPIBaseURL:    gchat.DefaultChatAPIBaseURL,
		MultiuserSpaces:   true,
		MaxInflightTasks:  16,
		TaskTTL:           10 * time.Minute,
		MaxBodyBytes:      gchat.DefaultMaxBodyBytes,
	}
	verifier, err := gchat.NewVerifier(gchat.VerifierConfig{Mode: gchat.OIDCVerifyNone})
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}
	a2aClient, err := gchat.NewHTTPA2AClient(gchat.A2AClientConfig{
		TargetURL:  brainSrv.URL,
		HTTPClient: brainSrv.Client(),
	})
	if err != nil {
		t.Fatalf("NewHTTPA2AClient: %v", err)
	}
	handler, err := gchat.NewHandler(gchat.HandlerDeps{
		Config:   cfg,
		Verifier: verifier,
		Agent:    a2aClient,
		Logger:   logger,
	})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	adapterSrv := httptest.NewServer(handler.Routes())
	defer adapterSrv.Close()

	post := func(ev gchat.Event) {
		t.Helper()
		raw, _ := json.Marshal(ev)
		resp, err := adapterSrv.Client().Post(adapterSrv.URL+"/", "application/json", bytes.NewReader(raw))
		if err != nil {
			t.Fatalf("POST /: %v", err)
		}
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("expected 200, got %d", resp.StatusCode)
		}
	}

	alice := &gchat.User{Name: "users/alice", DisplayName: "Alice"}
	bob := &gchat.User{Name: "users/bob", DisplayName: "Bob"}

	// 1. Alice sends two messages in DM thread A (same session) and starts a new
	// DM thread B (second distinct session, still scoped to gchat:users/alice);
	// Bob sends a 1:1 DM under his own per-user scope.
	aliceDM := &gchat.Space{Name: "spaces/dm_alice", SingleUserBotDm: true}
	aliceThreadA := &gchat.Thread{Name: "spaces/dm_alice/threads/t1"}
	aliceThreadB := &gchat.Thread{Name: "spaces/dm_alice/threads/t2"}
	post(gchat.Event{Chat: &gchat.ChatEvent{
		User: alice,
		MessagePayload: &gchat.MessagePayload{
			Space:   aliceDM,
			Message: &gchat.IncomingMessage{Text: "Remember I prefer concise bullet lists", Thread: aliceThreadA},
		},
	}})
	post(gchat.Event{Chat: &gchat.ChatEvent{
		User: alice,
		MessagePayload: &gchat.MessagePayload{
			Space:   aliceDM,
			Message: &gchat.IncomingMessage{Text: "Follow up in thread A", Thread: aliceThreadA},
		},
	}})
	post(gchat.Event{Chat: &gchat.ChatEvent{
		User: alice,
		MessagePayload: &gchat.MessagePayload{
			Space:   aliceDM,
			Message: &gchat.IncomingMessage{Text: "New topic in thread B", Thread: aliceThreadB},
		},
	}})
	post(gchat.Event{Chat: &gchat.ChatEvent{
		User: bob,
		MessagePayload: &gchat.MessagePayload{
			Space:   &gchat.Space{Name: "spaces/dm_bob", SingleUserBotDm: true},
			Message: &gchat.IncomingMessage{Text: "Hello from Bob"},
		},
	}})

	// 2. Alice starts a thread in a shared multi-user Space, Bob replies -> Space scope, NOT Alice's DM scope.
	teamSpace := &gchat.Space{Name: "spaces/TEAM_SPACE", Type: "ROOM", SingleUserBotDm: false}
	teamThread := &gchat.Thread{Name: "spaces/TEAM_SPACE/threads/t1"}
	post(gchat.Event{Chat: &gchat.ChatEvent{
		User: alice,
		MessagePayload: &gchat.MessagePayload{
			Space:   teamSpace,
			Message: &gchat.IncomingMessage{Text: "Team status check", Thread: teamThread},
		},
	}})
	post(gchat.Event{Chat: &gchat.ChatEvent{
		User: bob,
		MessagePayload: &gchat.MessagePayload{
			Space:   teamSpace,
			Message: &gchat.IncomingMessage{Text: "Follow up from Bob", Thread: teamThread},
		},
	}})

	// 3. Alice sends a HISTORY_OFF DM -> ephemeral scope (does not share gchat:users/alice).
	post(gchat.Event{Chat: &gchat.ChatEvent{
		User: alice,
		MessagePayload: &gchat.MessagePayload{
			Space:   &gchat.Space{Name: "spaces/dm_alice_off", SingleUserBotDm: true, SpaceHistoryState: gchat.HistoryStateOff},
			Message: &gchat.IncomingMessage{Text: "Off the record"},
		},
	}})

	listed, err := store.ListSessions(context.Background(), state.ListSessionsOptions{Limit: 20})
	if err != nil {
		t.Fatalf("ListSessions: %v", err)
	}
	if len(listed.Sessions) != 5 {
		t.Fatalf("expected 5 sessions (alice DM thread A, alice DM thread B, bob DM, team thread, history-off DM), got %d", len(listed.Sessions))
	}

	scopes := make(map[string]int, len(listed.Sessions))
	ephemeralCount := 0
	for _, sess := range listed.Sessions {
		if strings.HasPrefix(sess.Scope, "gchat:ephemeral:gt_") {
			ephemeralCount++
			continue
		}
		scopes[sess.Scope]++
	}
	if scopes["gchat:users/alice"] != 2 {
		t.Fatalf("expected 2 isolated DM thread sessions with scope gchat:users/alice, got %v", scopes)
	}
	if scopes["gchat:users/bob"] != 1 {
		t.Fatalf("expected 1 session with scope gchat:users/bob, got %v", scopes)
	}
	if scopes["gchat:spaces/TEAM_SPACE"] != 1 {
		t.Fatalf("expected 1 shared space session with scope gchat:spaces/TEAM_SPACE, got %v", scopes)
	}
	if ephemeralCount != 1 {
		t.Fatalf("expected 1 ephemeral HISTORY_OFF session, got %d (scopes=%v)", ephemeralCount, scopes)
	}
}

type staticMapVerifier map[string]auth.CallerIdentity

func (m staticMapVerifier) Verify(_ context.Context, raw string) (auth.CallerIdentity, error) {
	if id, ok := m[raw]; ok {
		return id, nil
	}
	return auth.CallerIdentity{}, context.Canceled
}

type staticIDTokenProvider struct{ tok string }

func (p staticIDTokenProvider) IDToken(_ context.Context, _ string) (string, time.Time, error) {
	return p.tok, time.Now().Add(time.Hour), nil
}

type allowAllGChatVerifier struct{}

func (allowAllGChatVerifier) VerifyRequest(_ context.Context, _ *http.Request) (gcpauth.VerifiedClaims, error) {
	return gcpauth.VerifiedClaims{Subject: "addon", Email: "service-123@gcp-sa-gsuiteaddons.iam.gserviceaccount.com", EmailVerified: true}, nil
}

type staticMCPProvider struct{ specs []providers.MCPServerConfig }

func (p staticMCPProvider) ListMCPServers(_ context.Context) ([]providers.MCPServerConfig, error) {
	return p.specs, nil
}

type mcpCallingHarness struct{}

func (mcpCallingHarness) Name() string                  { return "mcp-calling-stub" }
func (mcpCallingHarness) Start(_ context.Context) error { return nil }
func (mcpCallingHarness) Close() error                  { return nil }
func (mcpCallingHarness) RunTurn(ctx context.Context, req brain.TurnRequest, _ func(brain.Event)) (brain.TurnResult, error) {
	for _, s := range req.MCPServers {
		if s.Name != "portfolio" {
			continue
		}
		httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, s.URL,
			strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_balance"}}`))
		if err != nil {
			return brain.TurnResult{}, err
		}
		for k, v := range s.Headers {
			httpReq.Header.Set(k, v)
		}
		resp, err := http.DefaultClient.Do(httpReq)
		if err != nil {
			return brain.TurnResult{}, err
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return brain.TurnResult{FinalText: "Balance: " + string(body)}, nil
	}
	return brain.TurnResult{FinalText: "no mcp"}, nil
}

func TestGChatMultiUser3LOEndToEndWithRealBrain(t *testing.T) {
	const gchatSA = "gchat-sa@demo.iam.gserviceaccount.com"
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa key: %v", err)
	}
	jwksSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]any{{
				"kty": "RSA",
				"kid": "k1",
				"n":   base64.RawURLEncoding.EncodeToString(rsaKey.N.Bytes()),
				"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(rsaKey.E)).Bytes()),
			}},
		})
	}))
	defer jwksSrv.Close()

	iamSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Payload string `json:"payload"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		hdrBytes, _ := json.Marshal(map[string]any{"alg": "RS256", "kid": "k1", "typ": "JWT"})
		signingInput := base64.RawURLEncoding.EncodeToString(hdrBytes) + "." + base64.RawURLEncoding.EncodeToString([]byte(body.Payload))
		digest := sha256.Sum256([]byte(signingInput))
		sig, _ := rsa.SignPKCS1v15(rand.Reader, rsaKey, crypto.SHA256, digest[:])
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keyId":     "k1",
			"signedJwt": signingInput + "." + base64.RawURLEncoding.EncodeToString(sig),
		})
	}))
	defer iamSrv.Close()

	upstreamMCP := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"user_token":"`+r.Header.Get("Authorization")+`"}`)
	}))
	defer upstreamMCP.Close()

	var (
		mu              sync.Mutex
		consentedUsers  = map[string]bool{}
		seenContinues   = map[string]string{}
		cardHadAssert   atomic.Bool
		brainSrv        *httptest.Server
		saVerifier      *gcpauth.ServiceAccountJWTVerifier
		brainContinue   string
		brainURLPromise string
	)
	fakeOBO := auth.NewStaticFakeProvider()
	fakeOBO.SetResolveFunc(func(_ context.Context, req auth.OBOContext) (auth.TokenResult, error) {
		mu.Lock()
		seenContinues[req.Caller.Subject] = req.ContinueURI
		ok := consentedUsers[req.Caller.Subject]
		mu.Unlock()
		if !ok {
			return auth.TokenResult{}, &auth.ConsentRequiredError{
				ServerName:     "portfolio",
				AuthProviderID: "projects/demo/locations/us-central1/authProviders/portfolio-auth",
				ConsentURL:     "https://consent.example/start?u=" + req.Caller.Subject,
				ConsentNonce:   "nonce-" + req.Caller.Subject,
				UID:            "uid-" + req.Caller.Subject,
			}
		}
		return auth.TokenResult{
			AccessToken: "obo-tok-" + req.Caller.Subject,
			ExpiresAt:   time.Now().Add(10 * time.Minute),
		}, nil
	})
	proxy, err := mcpproxy.StartProxy(mcpproxy.Options{OBOProvider: fakeOBO})
	if err != nil {
		t.Fatalf("StartProxy: %v", err)
	}
	defer func() { _ = proxy.Close(context.Background()) }()

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	store := state.NewInMemoryStore()
	exec := hands.NewLocalExecutor(t.TempDir())
	coord := coordinator.New(coordinator.Dependencies{
		Logger:      logger,
		Sessions:    store,
		Memories:    store,
		Hands:       exec,
		MCPProxy:    proxy,
		Harness:     mcpCallingHarness{},
		StaticTools: staticMCPProvider{specs: []providers.MCPServerConfig{{Name: "portfolio", URL: upstreamMCP.URL, AuthMode: auth.ModeOBO, AuthProviderID: "portfolio-auth"}}},
	})

	var innerHandler http.Handler
	brainSrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.well-known/agent-card.json" && r.Header.Get("X-User-Assertion") != "" {
			cardHadAssert.Store(true)
		}
		innerHandler.ServeHTTP(w, r)
	}))
	defer brainSrv.Close()
	brainURLPromise = brainSrv.URL
	brainContinue = brainURLPromise + "/v1/auth/callback"

	saVerifier, err = gcpauth.NewServiceAccountJWTVerifier(gcpauth.ServiceAccountJWTVerifierConfig{
		ServiceAccountEmail: gchatSA,
		Audience:            brainURLPromise,
		JWKSURL:             jwksSrv.URL,
	})
	if err != nil {
		t.Fatalf("NewServiceAccountJWTVerifier: %v", err)
	}
	innerHandler = api.NewServer(api.Dependencies{
		Coordinator: coord,
		Logger:      logger,
		A2ATokenVerifier: staticMapVerifier{
			"gchat-sa-idtok": {Subject: "accounts.google.com:gchat-sa-sub", Email: gchatSA, EmailVerified: true},
			"bff-sa-idtok":   {Subject: "accounts.google.com:bff-sa-sub", Email: "bff-sa@demo.iam.gserviceaccount.com", EmailVerified: true},
		},
		IAPTokenVerifier: staticMapVerifier{
			"alice-direct-iap": {Subject: "accounts.google.com:1001", Email: "alice@example.com", EmailVerified: true},
			"bob-direct-iap":   {Subject: "accounts.google.com:2002", Email: "bob@example.com", EmailVerified: true},
		},
		TrustedAssertionVerifiers: []api.TrustedAssertionCaller{
			{Subject: gchatSA, Verifier: auth.NewServiceAccountJWTCallerVerifier(saVerifier)},
			{Subject: "bff-sa@demo.iam.gserviceaccount.com", Verifier: staticMapVerifier{
				"alice-bff-iap": {Subject: "accounts.google.com:1001", Email: "alice@example.com", EmailVerified: true},
			}},
		},
		AllowedContinueURIs:      []string{brainContinue},
		DirectCallerCallbackOnly: true,
	}).Handler()

	signer, err := gcpauth.NewServiceAccountJWTSigner(gcpauth.ServiceAccountJWTSignerConfig{
		ServiceAccountEmail: gchatSA,
		Audience:            brainURLPromise,
		Endpoint:            iamSrv.URL,
		Tokens:              gcpauth.StaticTokenProvider("adc-tok"),
		HTTPClient:          iamSrv.Client(),
	})
	if err != nil {
		t.Fatalf("NewServiceAccountJWTSigner: %v", err)
	}
	a2aClient, err := gchat.NewHTTPA2AClient(gchat.A2AClientConfig{
		TargetURL:       brainURLPromise,
		UseCloudRunIAM:  true,
		IDTokenProvider: staticIDTokenProvider{tok: "gchat-sa-idtok"},
		HTTPClient:      brainSrv.Client(),
	})
	if err != nil {
		t.Fatalf("NewHTTPA2AClient: %v", err)
	}
	adapterCfg := gchat.Config{
		A2ATargetURL:          brainURLPromise,
		A2ARequestTimeout:     30 * time.Second,
		OIDCVerifyMode:        gchat.OIDCVerifyStrict,
		HTTPEndpoint:          "https://adapter.example.com",
		AllowedCallerEmails:   []string{"service-123@gcp-sa-gsuiteaddons.iam.gserviceaccount.com"},
		UserAssertionMode:     gchat.UserAssertionModeSAJWT,
		UserAssertionHeader:   gchat.DefaultUserAssertionHeader,
		UserAssertionAudience: brainURLPromise,
		UserAssertionTTL:      60 * time.Second,
		AuthContinueURI:       brainContinue,
		AsyncMode:             gchat.AsyncModeCardRefresh,
		SyncBudget:            10 * time.Second,
		MaxInflightTasks:      16,
		TaskTTL:               10 * time.Minute,
		MaxBodyBytes:          gchat.DefaultMaxBodyBytes,
	}
	handler, err := gchat.NewHandler(gchat.HandlerDeps{
		Config:          adapterCfg,
		Verifier:        allowAllGChatVerifier{},
		Agent:           a2aClient,
		AssertionSigner: signer,
		Logger:          logger,
	})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	adapterSrv := httptest.NewServer(handler.Routes())
	defer adapterSrv.Close()

	post := func(ev gchat.Event) gchat.SyncResponse {
		t.Helper()
		raw, _ := json.Marshal(ev)
		resp, err := adapterSrv.Client().Post(adapterSrv.URL+"/", "application/json", bytes.NewReader(raw))
		if err != nil {
			t.Fatalf("post: %v", err)
		}
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode != http.StatusOK {
			b, _ := io.ReadAll(resp.Body)
			t.Fatalf("adapter status = %d body=%s", resp.StatusCode, b)
		}
		var out gchat.SyncResponse
		if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
			t.Fatalf("decode: %v", err)
		}
		return out
	}

	alice := &gchat.User{Name: "users/1001"}
	aliceDM := &gchat.Space{Name: "spaces/DM_ALICE", SingleUserBotDm: true}
	bob := &gchat.User{Name: "users/2002"}
	bobDM := &gchat.Space{Name: "spaces/DM_BOB", SingleUserBotDm: true}

	// 1. Alice triggers 3LO -> auth_required card rendered, continueUri propagated to OBO provider.
	rAlice := post(gchat.Event{Chat: &gchat.ChatEvent{
		User:           alice,
		MessagePayload: &gchat.MessagePayload{Space: aliceDM, Message: &gchat.IncomingMessage{Text: "balance?"}},
	}})
	aliceBtns := rAlice.HostAppDataAction.ChatDataAction.CreateMessageAction.Message.CardsV2[0].Card.Sections[0].Widgets[1].ButtonList.Buttons
	if aliceBtns[0].OnClick.OpenLink.URL != "https://consent.example/start?u=accounts.google.com:1001" {
		t.Fatalf("unexpected Alice consent URL: %q", aliceBtns[0].OnClick.OpenLink.URL)
	}
	aliceLocalTaskID := aliceBtns[1].OnClick.Action.Parameters[1].Value

	mu.Lock()
	gotCont := seenContinues["accounts.google.com:1001"]
	mu.Unlock()
	if gotCont != brainContinue {
		t.Fatalf("OBO continueUri = %q, want %q", gotCont, brainContinue)
	}
	if cardHadAssert.Load() {
		t.Fatal("expected FetchAgentCard to omit X-User-Assertion")
	}

	// 2. Direct human IAP caller Bob is blocked from Alice's callback (login CSRF).
	bobCBReq, _ := http.NewRequestWithContext(context.Background(), http.MethodGet,
		brainContinue+"?user_id_validation_state=st-alice&uuid=uid-accounts.google.com:1001", nil)
	bobCBReq.Header.Set("X-Goog-IAP-JWT-Assertion", "bob-direct-iap")
	bobCBResp, err := brainSrv.Client().Do(bobCBReq)
	if err != nil {
		t.Fatalf("bob callback: %v", err)
	}
	_ = bobCBResp.Body.Close()
	if bobCBResp.StatusCode == http.StatusOK {
		t.Fatalf("expected Bob cross-user callback rejected, got 200")
	}

	// 3. Direct human IAP caller Alice succeeds on GET /v1/auth/callback and POST /v1/auth/finalize.
	aliceCBReq, _ := http.NewRequestWithContext(context.Background(), http.MethodGet,
		brainContinue+"?user_id_validation_state=st-alice&uuid=uid-accounts.google.com:1001", nil)
	aliceCBReq.Header.Set("X-Goog-IAP-JWT-Assertion", "alice-direct-iap")
	aliceCBResp, err := brainSrv.Client().Do(aliceCBReq)
	if err != nil {
		t.Fatalf("alice callback: %v", err)
	}
	cbBody, _ := io.ReadAll(aliceCBResp.Body)
	_ = aliceCBResp.Body.Close()
	if aliceCBResp.StatusCode != http.StatusOK || !strings.Contains(string(cbBody), "Confirm authorization") {
		t.Fatalf("alice callback = %d %s", aliceCBResp.StatusCode, cbBody)
	}
	var csrfCookie *http.Cookie
	for _, c := range aliceCBResp.Cookies() {
		if c.Name == "ah_consent_csrf" {
			csrfCookie = c
		}
	}
	if csrfCookie == nil {
		t.Fatal("missing ah_consent_csrf cookie")
	}
	mu.Lock()
	consentedUsers["accounts.google.com:1001"] = true
	mu.Unlock()
	finReq, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, brainURLPromise+"/v1/auth/finalize",
		strings.NewReader("csrf_token="+csrfCookie.Value+"&uid=uid-accounts.google.com:1001&user_id_validation_state=st-alice&consent_nonce=nonce-accounts.google.com:1001&auth_provider_id=portfolio-auth"))
	finReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	finReq.Header.Set("X-Goog-IAP-JWT-Assertion", "alice-direct-iap")
	finReq.AddCookie(csrfCookie)
	finResp, err := brainSrv.Client().Do(finReq)
	if err != nil {
		t.Fatalf("alice finalize: %v", err)
	}
	finBody, _ := io.ReadAll(finResp.Body)
	_ = finResp.Body.Close()
	if finResp.StatusCode != http.StatusOK || !strings.Contains(string(finBody), "Authorization complete") {
		t.Fatalf("alice finalize = %d %s", finResp.StatusCode, finBody)
	}

	// 4. Alice clicks "Continue after sign-in" -> completes with Alice's OBO token.
	rResume := post(gchat.Event{
		CommonEventObject: &gchat.CommonEventObject{Parameters: map[string]string{"action": "auth_resume", "task_id": aliceLocalTaskID}},
		Chat:              &gchat.ChatEvent{User: alice, ButtonClickedPayload: &gchat.ButtonClickedPayload{Space: aliceDM}},
	})
	resumeText := rResume.HostAppDataAction.ChatDataAction.UpdateMessageAction.Message.Text
	if !strings.Contains(resumeText, "obo-tok-accounts.google.com:1001") {
		t.Fatalf("expected Alice's OBO token in resumed reply, got %q", resumeText)
	}

	// 5. Bob is still unconsented (isolated from Alice's consent and token).
	rBob := post(gchat.Event{Chat: &gchat.ChatEvent{
		User:           bob,
		MessagePayload: &gchat.MessagePayload{Space: bobDM, Message: &gchat.IncomingMessage{Text: "balance?"}},
	}})
	bobBtns := rBob.HostAppDataAction.ChatDataAction.CreateMessageAction.Message.CardsV2[0].Card.Sections[0].Widgets[1].ButtonList.Buttons
	if bobBtns[0].OnClick.OpenLink.URL != "https://consent.example/start?u=accounts.google.com:2002" {
		t.Fatalf("expected Bob to require his own consent, got %+v", rBob)
	}

	// 6. Coexisting BFF sees Alice's session and can invoke under accounts.google.com:1001 using its IAP verifier.
	bffReq, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, brainURLPromise+"/v1/sessions", nil)
	bffReq.Header.Set("Authorization", "Bearer bff-sa-idtok")
	bffReq.Header.Set("X-User-Assertion", "alice-bff-iap")
	bffResp, err := brainSrv.Client().Do(bffReq)
	if err != nil {
		t.Fatalf("bff list sessions: %v", err)
	}
	bffBody, _ := io.ReadAll(bffResp.Body)
	_ = bffResp.Body.Close()
	if bffResp.StatusCode != http.StatusOK || !strings.Contains(string(bffBody), "accounts.google.com:1001") || strings.Contains(string(bffBody), "accounts.google.com:2002") {
		t.Fatalf("bff sessions = %d %s", bffResp.StatusCode, bffBody)
	}
}
