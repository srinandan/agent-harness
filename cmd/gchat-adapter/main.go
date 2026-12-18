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
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/srinandan/agent-harness/internal/gchat"
	"github.com/srinandan/agent-harness/internal/gcpauth"
	"github.com/srinandan/agent-harness/internal/telemetry"
	"go.opentelemetry.io/otel/trace"
)

const (
	// Cloud Run enforces a 10s SIGTERM -> SIGKILL grace period; keep the entire
	// HTTP drain + background turn drain inside a single 9s budget.
	defaultShutdownBudget     = 9 * time.Second
	defaultHTTPShutdownBudget = 4 * time.Second
	defaultTelemetryShutdown  = 2 * time.Second
	metadataSAEmailTimeout    = 5 * time.Second
)

var metadataServiceAccountEmailFn = gcpauth.MetadataServiceAccountEmail

func main() {
	sigCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := run(sigCtx); err != nil {
		fmt.Fprintf(os.Stderr, "gchat-adapter exited with error: %v\n", err)
		os.Exit(1)
	}
}

func run(ctx context.Context) error {
	cfg, err := gchat.LoadConfig()
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}
	return runWithConfig(ctx, cfg, nil, defaultShutdownBudget, defaultHTTPShutdownBudget)
}

func buildApp(ctx context.Context, cfg gchat.Config) (*http.Server, *gchat.Handler, *slog.Logger, error) {
	return buildAppWithTelemetry(ctx, cfg, nil)
}

func buildAppWithTelemetry(ctx context.Context, cfg gchat.Config, tel *telemetry.Provider) (*http.Server, *gchat.Handler, *slog.Logger, error) {
	var (
		logger *slog.Logger
		tracer trace.Tracer
	)
	if tel != nil {
		logger = tel.Logger
		tracer = tel.Tracer
	}
	if logger == nil {
		logger = newLogger(cfg.LogLevel)
	}
	slog.SetDefault(logger)

	verifier, err := gchat.NewVerifier(gchat.VerifierConfig{
		Mode:          cfg.OIDCVerifyMode,
		Audience:      cfg.HTTPEndpoint,
		AllowedEmails: cfg.AllowedCallerEmails,
		JWKSURL:       cfg.OIDCJWKSURL,
	})
	if err != nil {
		return nil, nil, nil, fmt.Errorf("init verifier: %w", err)
	}

	a2aClient, err := gchat.NewHTTPA2AClient(gchat.A2AClientConfig{
		TargetURL:           cfg.A2ATargetURL,
		IAPAudience:         cfg.A2AIAPAudience,
		UseCloudRunIAM:      cfg.A2AUseCloudRunIAM,
		UserAssertionHeader: cfg.UserAssertionHeader,
		HTTPClient:          gcpauth.NoRedirectClient(nil, cfg.A2ARequestTimeout),
		Tracer:              tracer,
	})
	if err != nil {
		return nil, nil, nil, fmt.Errorf("init a2a client: %w", err)
	}

	var assertionSigner gchat.UserAssertionSigner
	if cfg.UserAssertionMode == gchat.UserAssertionModeSAJWT {
		saEmail := strings.TrimSpace(cfg.UserAssertionSAEmail)
		if saEmail == "" && strings.TrimSpace(os.Getenv("K_SERVICE")) != "" {
			metaCtx, cancel := context.WithTimeout(ctx, metadataSAEmailTimeout)
			resolved, metaErr := metadataServiceAccountEmailFn(metaCtx)
			cancel()
			if metaErr != nil {
				return nil, nil, nil, fmt.Errorf("resolve runtime service account email: %w", metaErr)
			}
			saEmail = resolved
		}
		aud := strings.TrimSpace(cfg.UserAssertionAudience)
		if aud == "" {
			aud = cfg.A2ATargetURL
		}
		signer, signErr := gcpauth.NewServiceAccountJWTSigner(gcpauth.ServiceAccountJWTSignerConfig{
			ServiceAccountEmail: saEmail,
			Audience:            aud,
			TTL:                 cfg.UserAssertionTTL,
		})
		if signErr != nil {
			return nil, nil, nil, fmt.Errorf("init service account jwt signer: %w", signErr)
		}
		assertionSigner = signer
	}

	var poster gchat.ChatPoster
	if cfg.AsyncMode == gchat.AsyncModeChatAPI {
		restPoster := gchat.NewRESTChatClient(cfg.ChatAPIBaseURL, nil, nil)
		restPoster.SetTracer(tracer)
		poster = restPoster
	}

	handler, err := gchat.NewHandler(gchat.HandlerDeps{
		Config:          cfg,
		Verifier:        verifier,
		Agent:           a2aClient,
		Poster:          poster,
		AssertionSigner: assertionSigner,
		Logger:          logger,
		Telemetry:       tel,
		BaseContext:     ctx,
	})
	if err != nil {
		return nil, nil, nil, fmt.Errorf("init handler: %w", err)
	}

	srv := &http.Server{
		Addr:              ":" + cfg.Port,
		Handler:           handler.Routes(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      35 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	return srv, handler, logger, nil
}

func setupTelemetry(ctx context.Context, cfg gchat.Config) (*telemetry.Provider, error) {
	serviceName := strings.TrimSpace(cfg.OTelServiceName)
	if serviceName == "" {
		serviceName = gchat.DefaultOTelServiceName
	}
	return telemetry.Setup(ctx, telemetry.Config{
		Mode:         effectiveOTelMode(cfg.OTelMode),
		ServiceName:  serviceName,
		ProjectID:    cfg.GoogleCloudProject,
		Region:       cfg.GoogleCloudLocation,
		OTLPEndpoint: cfg.OTelEndpoint,
		LogLevel:     parseLogLevel(cfg.LogLevel),
	})
}

func effectiveOTelMode(raw string) string {
	mode := strings.ToLower(strings.TrimSpace(raw))
	if mode == "" {
		return "noop"
	}
	return mode
}

func runWithConfig(ctx context.Context, cfg gchat.Config, ln net.Listener, shutdownBudget, httpShutdownBudget time.Duration) error {
	tel, err := setupTelemetry(ctx, cfg)
	if err != nil {
		return fmt.Errorf("init opentelemetry: %w", err)
	}
	defer func() {
		telTimeout := defaultTelemetryShutdown
		if shutdownBudget > 0 && shutdownBudget < telTimeout {
			telTimeout = shutdownBudget
		}
		shutCtx, cancel := context.WithTimeout(context.Background(), telTimeout)
		defer cancel()
		_ = tel.Shutdown(shutCtx)
	}()

	srv, handler, logger, err := buildAppWithTelemetry(ctx, cfg, tel)
	if err != nil {
		return err
	}
	defer handler.CancelBackground()

	return serve(ctx, srv, handler, logger, cfg, ln, shutdownBudget, httpShutdownBudget)
}

func serve(
	ctx context.Context,
	srv *http.Server,
	handler *gchat.Handler,
	logger *slog.Logger,
	cfg gchat.Config,
	ln net.Listener,
	shutdownBudget time.Duration,
	httpShutdownBudget time.Duration,
) error {
	if shutdownBudget <= 0 {
		shutdownBudget = defaultShutdownBudget
	}
	if httpShutdownBudget <= 0 || httpShutdownBudget > shutdownBudget {
		httpShutdownBudget = shutdownBudget / 2
	}

	if ln == nil {
		var lc net.ListenConfig
		var err error
		ln, err = lc.Listen(ctx, "tcp", srv.Addr)
		if err != nil {
			return fmt.Errorf("listen %s: %w", srv.Addr, err)
		}
	}

	if cfg.OIDCVerifyMode == gchat.OIDCVerifyCloudRunIAM {
		logger.Warn("cloud_run_iam trusts any principal with run.routes.invoke on this service; avoid granting project-level roles/run.invoker to untrusted principals and use GCHAT_OIDC_VERIFY=strict_oidc if cryptographic per-caller enforcement is required",
			"oidc_verify_mode", cfg.OIDCVerifyMode,
		)
		if cfg.UserAssertionMode != "" {
			logger.Warn("delegated user assertions enabled with cloud_run_iam; keep roles/run.invoker strictly scoped to trusted callers, remove any lingering GCHAT_SIMULATOR_SA in production, or use GCHAT_OIDC_VERIFY=strict_oidc",
				"user_assertion_mode", cfg.UserAssertionMode,
			)
		}
	}

	errCh := make(chan error, 1)
	go func() {
		logger.Info("gchat-adapter listening",
			"addr", ln.Addr().String(),
			"async_mode", cfg.AsyncMode,
			"oidc_verify_mode", cfg.OIDCVerifyMode,
			"multiuser_spaces", cfg.MultiuserSpaces,
			"allow_shared_sa_3lo", cfg.AllowSharedSA3LO,
			"user_assertion_mode", cfg.UserAssertionMode,
			"otel_mode", effectiveOTelMode(cfg.OTelMode),
		)
		if serveErr := srv.Serve(ln); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			errCh <- serveErr
		}
		close(errCh)
	}()

	select {
	case serveErr := <-errCh:
		return serveErr
	case <-ctx.Done():
		logger.Info("shutting down gchat-adapter", "budget", shutdownBudget)
		// Cancel in-flight background turns immediately so they drain within the
		// Cloud Run 10s SIGTERM grace window.
		handler.CancelBackground()

		shutCtx, cancelShut := context.WithTimeout(context.Background(), shutdownBudget)
		defer cancelShut()

		httpCtx, cancelHTTP := context.WithTimeout(shutCtx, httpShutdownBudget)
		defer cancelHTTP()

		var shutErr error
		if err := srv.Shutdown(httpCtx); err != nil {
			logger.Warn("http shutdown did not complete cleanly", "error", err)
			_ = srv.Close()
			shutErr = fmt.Errorf("http shutdown: %w", err)
		}
		if err := handler.Wait(shutCtx); err != nil {
			logger.Warn("background turn drain exceeded shutdown budget", "error", err)
			if shutErr == nil {
				shutErr = fmt.Errorf("drain background turns: %w", err)
			}
		}
		return shutErr
	}
}

func parseLogLevel(level string) slog.Level {
	switch strings.ToLower(strings.TrimSpace(level)) {
	case "debug":
		return slog.LevelDebug
	case "warn", "warning":
		return slog.LevelWarn
	case "error":
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}

func newLogger(level string) *slog.Logger {
	return telemetry.NewLogger(os.Stdout, parseLogLevel(level), "", nil)
}
