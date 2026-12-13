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
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/srinandan/agent-harness/internal/gchat"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "gchat-adapter exited with error: %v\n", err)
		os.Exit(1)
	}
}

func run() error {
	cfg, err := gchat.LoadConfig()
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}

	logger := newLogger(cfg.LogLevel)
	slog.SetDefault(logger)

	verifier, err := gchat.NewVerifier(gchat.VerifierConfig{
		Mode:          cfg.OIDCVerifyMode,
		Audience:      cfg.HTTPEndpoint,
		AllowedEmails: cfg.AllowedCallerEmails,
		JWKSURL:       cfg.OIDCJWKSURL,
	})
	if err != nil {
		return fmt.Errorf("init verifier: %w", err)
	}

	a2aClient, err := gchat.NewHTTPA2AClient(gchat.A2AClientConfig{
		TargetURL:      cfg.A2ATargetURL,
		IAPAudience:    cfg.A2AIAPAudience,
		UseCloudRunIAM: cfg.A2AUseCloudRunIAM,
		HTTPClient:     &http.Client{Timeout: cfg.A2ARequestTimeout},
	})
	if err != nil {
		return fmt.Errorf("init a2a client: %w", err)
	}

	var poster gchat.ChatPoster
	if cfg.AsyncMode == gchat.AsyncModeChatAPI {
		poster = gchat.NewRESTChatClient(cfg.ChatAPIBaseURL, nil, nil)
	}

	handler, err := gchat.NewHandler(gchat.HandlerDeps{
		Config:   cfg,
		Verifier: verifier,
		Agent:    a2aClient,
		Poster:   poster,
		Logger:   logger,
	})
	if err != nil {
		return fmt.Errorf("init handler: %w", err)
	}

	srv := &http.Server{
		Addr:              ":" + cfg.Port,
		Handler:           handler.Routes(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      35 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	sigCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	errCh := make(chan error, 1)
	go func() {
		logger.Info("gchat-adapter listening",
			"addr", srv.Addr,
			"async_mode", cfg.AsyncMode,
			"oidc_verify_mode", cfg.OIDCVerifyMode,
			"multiuser_spaces", cfg.MultiuserSpaces,
		)
		if serveErr := srv.ListenAndServe(); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			errCh <- serveErr
		}
		close(errCh)
	}()

	select {
	case serveErr := <-errCh:
		return serveErr
	case <-sigCtx.Done():
		logger.Info("shutting down gchat-adapter")
		shutCtx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutCtx); err != nil {
			return fmt.Errorf("http shutdown: %w", err)
		}
		handler.Wait()
		return nil
	}
}

func newLogger(level string) *slog.Logger {
	var slogLevel slog.Level
	switch level {
	case "debug":
		slogLevel = slog.LevelDebug
	case "warn", "warning":
		slogLevel = slog.LevelWarn
	case "error":
		slogLevel = slog.LevelError
	default:
		slogLevel = slog.LevelInfo
	}
	return slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slogLevel}))
}
