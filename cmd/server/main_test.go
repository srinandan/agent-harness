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
	"log/slog"
	"net/http"
	"testing"
	"time"

	"github.com/srinandan/agent-harness/internal/config"
)

func baseStubConfig(t *testing.T) config.Config {
	t.Helper()
	return config.Config{
		ListenAddr:      "127.0.0.1",
		Port:            8080,
		LogLevel:        slog.LevelError,
		HandsMode:       "local",
		StateStoreMode:  "memory",
		OTelMode:        "noop",
		OTelServiceName: "agent-harness-test",
		WorkspaceRoot:   t.TempDir(),
		HarnessBin:      "stub",
		HarnessModel:    "auto",
		OBOProvider:     "disabled",
		TurnTimeout:     30 * time.Second,
	}
}

func TestNewHTTPServerListenAddrAndBaseContext(t *testing.T) {
	cfg := baseStubConfig(t)
	cfg.ListenAddr = "127.0.0.1"
	cfg.Port = 9091
	baseCtx, cancelBase := context.WithCancel(context.Background())
	srv := newHTTPServer(cfg, http.NewServeMux(), baseCtx)
	if srv.Addr != "127.0.0.1:9091" {
		t.Fatalf("httpServer.Addr = %q, want 127.0.0.1:9091", srv.Addr)
	}
	if srv.BaseContext == nil {
		t.Fatal("httpServer.BaseContext is nil, want cancellable shutdown context")
	}
	reqBase := srv.BaseContext(nil)
	if reqBase.Err() != nil {
		t.Fatalf("BaseContext already canceled: %v", reqBase.Err())
	}
	cancelBase()
	if reqBase.Err() == nil {
		t.Fatal("canceling baseCtx did not cancel httpServer.BaseContext")
	}
}

func TestShutdownServerCancelsBaseContextAndIsIdempotent(t *testing.T) {
	ctx := context.Background()
	cfg := baseStubConfig(t)
	built, err := buildServer(ctx, cfg)
	if err != nil {
		t.Fatalf("buildServer failed: %v", err)
	}
	defer built.Close(ctx)

	baseCtx, cancelBase := context.WithCancel(ctx)
	httpSrv := newHTTPServer(cfg, built.apiServer.Handler(), baseCtx)
	if err := shutdownServer(ctx, httpSrv, built, cancelBase); err != nil {
		t.Fatalf("shutdownServer() error = %v", err)
	}
	if baseCtx.Err() == nil {
		t.Fatal("expected shutdownServer to cancel baseCtx")
	}
	// Calling Close a second time is an idempotent no-op via sync.Once.
	built.Close(ctx)
}
