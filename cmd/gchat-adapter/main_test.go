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

package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/srinandan/agent-harness/internal/gchat"
)

func baseTestConfig() gchat.Config {
	return gchat.Config{
		Port:              "0",
		LogLevel:          "error",
		A2ATargetURL:      "http://localhost:8080",
		A2ARequestTimeout: 60 * time.Second,
		OIDCVerifyMode:    gchat.OIDCVerifyNone,
		AsyncMode:         gchat.AsyncModeCardRefresh,
		SyncBudget:        5 * time.Second,
		ChatAPIBaseURL:    gchat.DefaultChatAPIBaseURL,
		MaxInflightTasks:  8,
		TaskTTL:           5 * time.Minute,
		MaxBodyBytes:      gchat.DefaultMaxBodyBytes,
	}
}

func TestNewLoggerLevels(t *testing.T) {
	cases := []struct {
		input string
		level slog.Level
	}{
		{"debug", slog.LevelDebug},
		{"warn", slog.LevelWarn},
		{"warning", slog.LevelWarn},
		{"error", slog.LevelError},
		{"info", slog.LevelInfo},
		{"", slog.LevelInfo},
		{"unknown", slog.LevelInfo},
	}
	for _, tc := range cases {
		name := tc.input
		if name == "" {
			name = "empty"
		}
		t.Run(name, func(t *testing.T) {
			logger := newLogger(tc.input)
			if !logger.Enabled(context.Background(), tc.level) {
				t.Fatalf("expected level %v to be enabled for %q", tc.level, tc.input)
			}
			if logger.Enabled(context.Background(), tc.level-1) {
				t.Fatalf("expected level below %v to be disabled for %q", tc.level, tc.input)
			}
		})
	}
}

func TestRunConfigValidationAndCloudRunIAMGuard(t *testing.T) {
	t.Run("missing A2A_TARGET_URL fails config load", func(t *testing.T) {
		t.Setenv("A2A_TARGET_URL", "")
		if err := run(context.Background()); err == nil || !strings.Contains(err.Error(), "load config") {
			t.Fatalf("expected load config error, got %v", err)
		}
	})

	t.Run("cloud_run_iam rejected when K_SERVICE is unset", func(t *testing.T) {
		t.Setenv("K_SERVICE", "")
		t.Setenv("A2A_TARGET_URL", "https://brain.example.com")
		t.Setenv("GCHAT_OIDC_VERIFY", gchat.OIDCVerifyCloudRunIAM)
		t.Setenv("GCHAT_HTTP_ENDPOINT", "https://adapter.example.com")
		t.Setenv("GCHAT_ALLOWED_CALLER_EMAILS", "sa@example.iam.gserviceaccount.com")

		err := run(context.Background())
		if err == nil || !strings.Contains(err.Error(), "K_SERVICE") {
			t.Fatalf("expected K_SERVICE guard error, got %v", err)
		}
	})

	t.Run("cloud_run_iam and chat_api wire cleanly when K_SERVICE is set", func(t *testing.T) {
		t.Setenv("K_SERVICE", "gchat-adapter")
		cfg := baseTestConfig()
		cfg.LogLevel = "debug"
		cfg.A2ATargetURL = "https://brain.example.com"
		cfg.A2ARequestTimeout = 30 * time.Second
		cfg.OIDCVerifyMode = gchat.OIDCVerifyCloudRunIAM
		cfg.HTTPEndpoint = "https://adapter.example.com"
		cfg.AllowedCallerEmails = []string{"sa@example.iam.gserviceaccount.com"}
		cfg.AsyncMode = gchat.AsyncModeChatAPI
		cfg.SyncBudget = 10 * time.Second
		cfg.MaxInflightTasks = 16
		cfg.TaskTTL = 10 * time.Minute
		srv, handler, logger, err := buildApp(context.Background(), cfg)
		if err != nil {
			t.Fatalf("buildApp failed: %v", err)
		}
		defer handler.CancelBackground()
		if srv == nil || handler == nil || logger == nil {
			t.Fatalf("expected non-nil server, handler, and logger")
		}
	})
}

func TestRunWithConfigHealthAndGracefulShutdown(t *testing.T) {
	brainSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.well-known/agent-card.json" {
			_ = json.NewEncoder(w).Encode(gchat.AgentCard{Name: "Test Brain"})
			return
		}
		http.NotFound(w, r)
	}))
	defer brainSrv.Close()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}

	cfg := baseTestConfig()
	cfg.LogLevel = "info"
	cfg.A2ATargetURL = brainSrv.URL
	cfg.A2ARequestTimeout = 30 * time.Second
	cfg.MaxInflightTasks = 16
	cfg.TaskTTL = 10 * time.Minute

	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		errCh <- runWithConfig(ctx, cfg, ln, defaultShutdownBudget, defaultHTTPShutdownBudget)
	}()

	resp, err := http.Get("http://" + ln.Addr().String() + "/v1/health")
	if err != nil {
		cancel()
		t.Fatalf("GET /v1/health: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"status":"ok"`) {
		cancel()
		t.Fatalf("unexpected /v1/health response: %d %s", resp.StatusCode, string(body))
	}

	cancel()
	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("expected clean shutdown, got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("server did not shut down cleanly within 2s")
	}
}

func TestRunBoundedShutdownCancelsInflightBackgroundTurns(t *testing.T) {
	turnStarted := make(chan struct{})
	turnCanceled := make(chan struct{})
	testDone := make(chan struct{})
	defer close(testDone)

	brainSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/agent-card.json":
			_ = json.NewEncoder(w).Encode(gchat.AgentCard{Name: "Slow Brain"})
		case "/a2a":
			_, _ = io.Copy(io.Discard, r.Body)
			close(turnStarted)
			select {
			case <-r.Context().Done():
				close(turnCanceled)
			case <-testDone:
			}
			http.Error(w, "canceled", http.StatusRequestTimeout)
		default:
			http.NotFound(w, r)
		}
	}))
	defer brainSrv.Close()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}

	cfg := baseTestConfig()
	cfg.LogLevel = "warn"
	cfg.A2ATargetURL = brainSrv.URL
	cfg.SyncBudget = 40 * time.Millisecond
	cfg.MaxInflightTasks = 16
	cfg.TaskTTL = 10 * time.Minute

	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		errCh <- runWithConfig(ctx, cfg, ln, 2*time.Second, 500*time.Millisecond)
	}()

	payload, _ := json.Marshal(gchat.Event{Chat: &gchat.ChatEvent{
		User: &gchat.User{Name: "users/1", DomainID: "dom1"},
		MessagePayload: &gchat.MessagePayload{
			Space:   &gchat.Space{Name: "spaces/DM1", SingleUserBotDm: true},
			Message: &gchat.IncomingMessage{Text: "slow request"},
		},
	}})
	resp, err := http.Post("http://"+ln.Addr().String()+"/", "application/json", bytes.NewReader(payload))
	if err != nil {
		cancel()
		t.Fatalf("POST /: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		cancel()
		t.Fatalf("expected 200 working card, got %d", resp.StatusCode)
	}

	<-turnStarted
	startShut := time.Now()
	cancel()

	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("expected clean bounded shutdown, got %v", err)
		}
		if elapsed := time.Since(startShut); elapsed > 1500*time.Millisecond {
			t.Fatalf("shutdown took %v, expected prompt cancellation", elapsed)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("shutdown hung past budget")
	}

	select {
	case <-turnCanceled:
	case <-time.After(time.Second):
		t.Fatalf("expected in-flight A2A request to be canceled on SIGTERM")
	}
}

type stuckAgent struct {
	started chan struct{}
	release chan struct{}
}

func (s *stuckAgent) FetchAgentCard(_ context.Context) (gchat.AgentCard, error) {
	return gchat.AgentCard{Name: "Stuck"}, nil
}

func (s *stuckAgent) SendMessage(_ context.Context, _ gchat.A2ASendRequest) (gchat.A2ATask, error) {
	close(s.started)
	<-s.release
	return gchat.A2ATask{}, errors.New("stuck")
}

func (s *stuckAgent) CancelTask(_ context.Context, _, _ string) (gchat.A2ATask, error) {
	return gchat.A2ATask{}, nil
}

func TestServeRespectsShutdownBudgetWhenBackgroundTurnStuck(t *testing.T) {
	cfg := baseTestConfig()
	cfg.SyncBudget = 20 * time.Millisecond
	verifier, err := gchat.NewVerifier(gchat.VerifierConfig{Mode: gchat.OIDCVerifyNone})
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}
	agent := &stuckAgent{started: make(chan struct{}), release: make(chan struct{})}
	defer close(agent.release)

	ctx, cancel := context.WithCancel(context.Background())
	handler, err := gchat.NewHandler(gchat.HandlerDeps{
		Config:      cfg,
		Verifier:    verifier,
		Agent:       agent,
		Logger:      slog.New(slog.NewTextHandler(io.Discard, nil)),
		BaseContext: ctx,
	})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	srv := &http.Server{
		Handler:           handler.Routes(),
		ReadHeaderTimeout: 5 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		errCh <- serve(ctx, srv, handler, slog.New(slog.NewTextHandler(io.Discard, nil)), cfg, ln, 150*time.Millisecond, 50*time.Millisecond)
	}()

	payload, _ := json.Marshal(gchat.Event{Chat: &gchat.ChatEvent{
		User: &gchat.User{Name: "users/1", DomainID: "dom1"},
		MessagePayload: &gchat.MessagePayload{
			Space:   &gchat.Space{Name: "spaces/DM1", SingleUserBotDm: true},
			Message: &gchat.IncomingMessage{Text: "hang"},
		},
	}})
	resp, err := http.Post("http://"+ln.Addr().String()+"/", "application/json", bytes.NewReader(payload))
	if err != nil {
		cancel()
		t.Fatalf("POST /: %v", err)
	}
	_ = resp.Body.Close()

	<-agent.started
	startShut := time.Now()
	cancel()

	select {
	case err := <-errCh:
		if err == nil || !strings.Contains(err.Error(), "drain background turns") {
			t.Fatalf("expected drain background turns timeout error, got %v", err)
		}
		if elapsed := time.Since(startShut); elapsed > time.Second {
			t.Fatalf("bounded shutdown took %v, expected ~150ms", elapsed)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("serve() hung past shutdown budget")
	}
}

func TestRunEndToEndWithDefaultListenerAndHTTPShutdownTimeout(t *testing.T) {
	t.Run("run binds PORT=0 and shuts down on context cancel", func(t *testing.T) {
		t.Setenv("PORT", "0")
		t.Setenv("LOG_LEVEL", "info")
		t.Setenv("A2A_TARGET_URL", "http://127.0.0.1:18080")
		t.Setenv("GCHAT_OIDC_VERIFY", gchat.OIDCVerifyNone)
		t.Setenv("GCHAT_ASYNC_MODE", gchat.AsyncModeCardRefresh)

		pr, pw, err := os.Pipe()
		if err != nil {
			t.Fatalf("pipe stdout: %v", err)
		}
		origStdout := os.Stdout
		origLogger := slog.Default()
		os.Stdout = pw
		scanDone := make(chan struct{})
		listening := make(chan struct{})
		go func() {
			defer close(scanDone)
			var once sync.Once
			scanner := bufio.NewScanner(pr)
			for scanner.Scan() {
				if strings.Contains(scanner.Text(), "gchat-adapter listening") {
					once.Do(func() { close(listening) })
				}
			}
		}()
		t.Cleanup(func() {
			slog.SetDefault(origLogger)
			os.Stdout = origStdout
			_ = pw.Close()
			<-scanDone
			_ = pr.Close()
		})

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		errCh := make(chan error, 1)
		go func() {
			errCh <- run(ctx)
		}()
		select {
		case <-listening:
		case err := <-errCh:
			t.Fatalf("run exited before listening: %v", err)
		case <-time.After(2 * time.Second):
			t.Fatalf("timed out waiting for gchat-adapter to listen")
		}
		cancel()
		select {
		case err := <-errCh:
			if err != nil {
				t.Fatalf("run returned unexpected error: %v", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("run did not shut down within 2s")
		}
	})

	t.Run("serve enforces http shutdown timeout and closes stuck connection", func(t *testing.T) {
		cfg := baseTestConfig()
		verifier, err := gchat.NewVerifier(gchat.VerifierConfig{Mode: gchat.OIDCVerifyNone})
		if err != nil {
			t.Fatalf("NewVerifier: %v", err)
		}
		agent := &stuckAgent{started: make(chan struct{}), release: make(chan struct{})}
		defer close(agent.release)

		ctx, cancel := context.WithCancel(context.Background())
		handler, err := gchat.NewHandler(gchat.HandlerDeps{
			Config:      cfg,
			Verifier:    verifier,
			Agent:       agent,
			Logger:      slog.New(slog.NewTextHandler(io.Discard, nil)),
			BaseContext: ctx,
		})
		if err != nil {
			t.Fatalf("NewHandler: %v", err)
		}

		reqStarted := make(chan struct{})
		releaseHTTP := make(chan struct{})
		defer close(releaseHTTP)

		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		srv := &http.Server{
			Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				close(reqStarted)
				<-releaseHTTP
				w.WriteHeader(http.StatusOK)
			}),
			ReadHeaderTimeout: 5 * time.Second,
		}

		errCh := make(chan error, 1)
		go func() {
			errCh <- serve(ctx, srv, handler, slog.New(slog.NewTextHandler(io.Discard, nil)), cfg, ln, 120*time.Millisecond, 40*time.Millisecond)
		}()

		go func() {
			resp, reqErr := http.Get("http://" + ln.Addr().String() + "/slow")
			if reqErr == nil {
				_ = resp.Body.Close()
			}
		}()

		<-reqStarted
		cancel()

		select {
		case err := <-errCh:
			if err == nil || !strings.Contains(err.Error(), "http shutdown") {
				t.Fatalf("expected http shutdown timeout error, got %v", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("serve() hung past http shutdown timeout")
		}
	})

	t.Run("serve rejects invalid listen address with zero budgets", func(t *testing.T) {
		cfg := baseTestConfig()
		verifier, err := gchat.NewVerifier(gchat.VerifierConfig{Mode: gchat.OIDCVerifyNone})
		if err != nil {
			t.Fatalf("NewVerifier: %v", err)
		}
		agent := &stuckAgent{started: make(chan struct{}), release: make(chan struct{})}
		handler, err := gchat.NewHandler(gchat.HandlerDeps{Config: cfg, Verifier: verifier, Agent: agent})
		if err != nil {
			t.Fatalf("NewHandler: %v", err)
		}
		srv := &http.Server{Addr: ":-1", Handler: handler.Routes(), ReadHeaderTimeout: 5 * time.Second}
		err = serve(context.Background(), srv, handler, slog.New(slog.NewTextHandler(io.Discard, nil)), cfg, nil, 0, 0)
		if err == nil || !strings.Contains(err.Error(), "listen") {
			t.Fatalf("expected listen error, got %v", err)
		}
	})
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestServeCloudRunIAMStartupWarning(t *testing.T) {
	cases := []struct {
		mode     string
		wantWarn bool
	}{
		{mode: gchat.OIDCVerifyCloudRunIAM, wantWarn: true},
		{mode: gchat.OIDCVerifyStrict, wantWarn: false},
		{mode: gchat.OIDCVerifyNone, wantWarn: false},
	}
	for _, tc := range cases {
		t.Run(tc.mode, func(t *testing.T) {
			cfg := baseTestConfig()
			cfg.LogLevel = "warn"
			cfg.A2ARequestTimeout = 30 * time.Second
			cfg.OIDCVerifyMode = tc.mode
			verifier, err := gchat.NewVerifier(gchat.VerifierConfig{Mode: gchat.OIDCVerifyNone})
			if err != nil {
				t.Fatalf("NewVerifier: %v", err)
			}
			handler, err := gchat.NewHandler(gchat.HandlerDeps{
				Config:   cfg,
				Verifier: verifier,
				Agent:    &stuckAgent{started: make(chan struct{}), release: make(chan struct{})},
			})
			if err != nil {
				t.Fatalf("NewHandler: %v", err)
			}
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatalf("listen: %v", err)
			}
			defer func() { _ = ln.Close() }()

			var logs syncBuffer
			logger := slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelWarn}))
			ctx, cancel := context.WithCancel(context.Background())
			cancel()

			srv := &http.Server{Handler: handler.Routes(), ReadHeaderTimeout: 5 * time.Second}
			if err := serve(ctx, srv, handler, logger, cfg, ln, time.Second, 500*time.Millisecond); err != nil {
				t.Fatalf("serve returned error: %v", err)
			}

			out := logs.String()
			gotWarn := strings.Contains(out, "run.routes.invoke")
			if gotWarn != tc.wantWarn {
				t.Fatalf("mode %q: got warning=%v, want %v; logs=%q", tc.mode, gotWarn, tc.wantWarn, out)
			}
			if tc.wantWarn {
				if !strings.Contains(out, `"level":"WARN"`) || !strings.Contains(out, "GCHAT_OIDC_VERIFY=strict_oidc") {
					t.Fatalf("mode %q: warning missing expected fields: %q", tc.mode, out)
				}
			}
		})
	}
}

func TestBuildAppSAJWTAndCloudRunIAMWarning(t *testing.T) {
	t.Setenv("K_SERVICE", "agent-harness-gchat")
	origMeta := metadataServiceAccountEmailFn
	metadataServiceAccountEmailFn = func(context.Context) (string, error) {
		return "gchat-sa@demo.iam.gserviceaccount.com", nil
	}
	t.Cleanup(func() { metadataServiceAccountEmailFn = origMeta })

	cfg := baseTestConfig()
	cfg.OIDCVerifyMode = gchat.OIDCVerifyCloudRunIAM
	cfg.HTTPEndpoint = "https://adapter.example.com"
	cfg.AllowedCallerEmails = []string{"service-123@gcp-sa-gsuiteaddons.iam.gserviceaccount.com"}
	cfg.UserAssertionMode = gchat.UserAssertionModeSAJWT
	cfg.UserAssertionAudience = cfg.A2ATargetURL
	cfg.UserAssertionTTL = 60 * time.Second

	if _, _, _, err := buildApp(context.Background(), cfg); err == nil {
		t.Fatal("expected buildApp to reject sa_jwt + cloud_run_iam without AllowSAJWTWithCloudRunIAM")
	}
	cfg.AllowSAJWTWithCloudRunIAM = true

	srv, handler, _, err := buildApp(context.Background(), cfg)
	if err != nil {
		t.Fatalf("buildApp(sa_jwt): %v", err)
	}
	defer handler.CancelBackground()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer func() { _ = ln.Close() }()
	var logs syncBuffer
	logger := slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelWarn}))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := serve(ctx, srv, handler, logger, cfg, ln, time.Second, 500*time.Millisecond); err != nil {
		t.Fatalf("serve: %v", err)
	}
	if out := logs.String(); !strings.Contains(out, "GCHAT_SIMULATOR_SA") {
		t.Fatalf("expected cloud_run_iam delegated assertion warning mentioning GCHAT_SIMULATOR_SA, got %q", out)
	}
}

func TestRunWithConfigTelemetrySetupAndValidation(t *testing.T) {
	t.Run("invalid otel mode rejected", func(t *testing.T) {
		cfg := baseTestConfig()
		cfg.OTelMode = "invalid"
		err := runWithConfig(context.Background(), cfg, nil, 200*time.Millisecond, 100*time.Millisecond)
		if err == nil || !strings.Contains(err.Error(), "init opentelemetry") {
			t.Fatalf("runWithConfig(invalid otel) = %v, want init opentelemetry error", err)
		}
	})

	t.Run("loopback otlp initializes and shuts down cleanly", func(t *testing.T) {
		var gotTraceExport atomic.Bool
		collector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/v1/traces" {
				gotTraceExport.Store(true)
			}
			w.WriteHeader(http.StatusOK)
		}))
		defer collector.Close()

		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		addr := ln.Addr().String()
		cfg := baseTestConfig()
		cfg.OTelMode = "otlp"
		cfg.OTelEndpoint = collector.URL
		cfg.OTelServiceName = "agent-harness-gchat-test"
		cfg.GoogleCloudProject = "demo-proj"
		cfg.GoogleCloudLocation = "us-central1"

		ctx, cancel := context.WithCancel(context.Background())
		errCh := make(chan error, 1)
		go func() {
			errCh <- runWithConfig(ctx, cfg, ln, time.Second, 500*time.Millisecond)
		}()

		resp, err := http.Post("http://"+addr+"/", "application/json", strings.NewReader(`{}`))
		if err != nil {
			cancel()
			t.Fatalf("POST /: %v", err)
		}
		_ = resp.Body.Close()

		cancel()
		if err := <-errCh; err != nil {
			t.Fatalf("runWithConfig(otlp): %v", err)
		}
		if !gotTraceExport.Load() {
			t.Fatal("expected loopback OTLP collector to receive /v1/traces export")
		}
	})
}
