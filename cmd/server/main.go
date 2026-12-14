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
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/srinandan/agent-harness/internal/config"
)

const (
	// Cloud Run sends SIGKILL 10 seconds after SIGTERM. Keep all graceful
	// shutdown phases strictly within a single 9-second parent budget so OTel
	// flush and ACP subprocess teardown are never starved.
	shutdownTotalBudget   = 9 * time.Second
	shutdownHTTPBudget    = 4 * time.Second
	shutdownWorkerBudget  = 3 * time.Second
	shutdownCleanupBudget = 2 * time.Second
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "server exited with error: %v\n", err)
		os.Exit(1)
	}
}

func newHTTPServer(cfg config.Config, handler http.Handler, baseCtx context.Context) *http.Server {
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	return &http.Server{
		Addr:              fmt.Sprintf("%s:%d", cfg.ListenAddr, cfg.Port),
		Handler:           handler,
		BaseContext:       func(net.Listener) context.Context { return baseCtx },
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
}

func shutdownServer(parentCtx context.Context, httpServer *http.Server, srv *builtServer, cancelBase context.CancelFunc) error {
	// Cancel active turn contexts first so in-flight handlers unwind cleanly.
	if cancelBase != nil {
		cancelBase()
	}

	totalCtx, cancelTotal := context.WithTimeout(parentCtx, shutdownTotalBudget)
	defer cancelTotal()

	httpCtx, cancelHTTP := context.WithTimeout(totalCtx, shutdownHTTPBudget)
	httpErr := httpServer.Shutdown(httpCtx)
	cancelHTTP()

	workerCtx, cancelWorkers := context.WithTimeout(totalCtx, shutdownWorkerBudget)
	if closeErr := srv.apiServer.Close(workerCtx); closeErr != nil {
		srv.logger.Warn("async memory/eval worker drain timed out", "error", closeErr)
	}
	cancelWorkers()

	cleanupCtx, cancelCleanup := context.WithTimeout(totalCtx, shutdownCleanupBudget)
	srv.Close(cleanupCtx)
	cancelCleanup()

	return httpErr
}

func run() error {
	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}

	srv, err := buildServer(context.Background(), cfg)
	if err != nil {
		return err
	}
	defer func() {
		closeCtx, cancel := context.WithTimeout(context.Background(), shutdownCleanupBudget)
		defer cancel()
		srv.Close(closeCtx)
	}()

	baseCtx, cancelBase := context.WithCancel(context.Background())
	defer cancelBase()

	httpServer := newHTTPServer(cfg, srv.apiServer.Handler(), baseCtx)
	listenAddress := httpServer.Addr

	errCh := make(chan error, 1)
	go func() {
		srv.logger.Info("server listening", "addr", listenAddress, "port", cfg.Port, "hands_mode", cfg.HandsMode, "state_mode", cfg.StateStoreMode, "workspace_persistence_enabled", srv.workspacePersistenceEnabled, "harness", srv.harnessName, "agent", srv.agentName, "model", cfg.HarnessModel, "otel_mode", cfg.OTelMode, "model_armor_enabled", srv.modelArmorEnabled, "eval_enabled", srv.evalEnabled, "eval_sample_rate", cfg.EvalSampleRate)
		if err := httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(sigCh)

	select {
	case sig := <-sigCh:
		srv.logger.Info("shutdown signal received; canceling active turns", "signal", sig.String())
		return shutdownServer(context.Background(), httpServer, srv, cancelBase)
	case err := <-errCh:
		return fmt.Errorf("http server: %w", err)
	}
}
