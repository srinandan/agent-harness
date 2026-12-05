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

	"github.com/srinandan/antigravity/internal/api"
	"github.com/srinandan/antigravity/internal/brain"
	"github.com/srinandan/antigravity/internal/brain/agy"
	"github.com/srinandan/antigravity/internal/config"
	"github.com/srinandan/antigravity/internal/hands"
	"github.com/srinandan/antigravity/internal/providers"
	"github.com/srinandan/antigravity/internal/state"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "server exited with error: %v\n", err)
		os.Exit(1)
	}
}

func run() error {
	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}

	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: cfg.LogLevel}))

	store := state.NewInMemoryStore()

	var handsExec hands.Executor
	switch cfg.HandsMode {
	case "cloudrun":
		handsExec = hands.NewCloudRunSandboxExecutor(cfg.WorkspaceRoot, cfg.SandboxBin, cfg.SandboxTemplate)
	default:
		handsExec = hands.NewLocalExecutor(cfg.WorkspaceRoot)
	}

	staticSkills := providers.NewStaticSkillProvider(cfg.StaticSkillsDir)
	staticTools := providers.NewStaticToolProvider(cfg.StaticMCPConfig)
	var dynamicSkills providers.SkillProvider
	var dynamicTools providers.ToolProvider
	var registryMCP api.RegistryMCPProvider
	if cfg.AgentRegistryEnabled {
		arProvider, err := providers.NewAgentRegistryProvider(providers.AgentRegistryConfig{
			ProjectID: cfg.GoogleCloudProject,
			Location:  cfg.AgentRegistryLocation,
			BaseURL:   cfg.AgentRegistryBaseURL,
			MCPURL:    cfg.AgentRegistryMCPURL,
		})
		if err != nil {
			return fmt.Errorf("init agent registry provider: %w", err)
		}
		dynamicSkills = arProvider
		dynamicTools = arProvider
		registryMCP = arProvider
	}

	compositeSkills := providers.NewCompositeSkillProvider(logger, staticSkills, dynamicSkills)
	skillStager := func(ctx context.Context, sessionID, skillID string) (hands.StagedSkillResult, error) {
		sk, err := compositeSkills.GetSkill(ctx, skillID)
		if err != nil {
			return hands.StagedSkillResult{}, err
		}
		return providers.StageSkill(ctx, handsExec, sessionID, sk)
	}

	mcpServer, err := hands.StartMCPServer(handsExec, hands.WithSkillStager(skillStager))
	if err != nil {
		return fmt.Errorf("start hands MCP server: %w", err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = mcpServer.Close(ctx)
	}()

	var harness brain.Harness
	if cfg.HarnessBin == "stub" {
		harness = brain.StubHarness{}
	} else {
		harness = agy.NewAdapter(agy.Options{
			Binary:     cfg.HarnessBin,
			Args:       cfg.HarnessArgs,
			AuthMethod: cfg.HarnessAuthMethod,
			Logger:     logger,
		})
	}
	if err := harness.Start(context.Background()); err != nil {
		return fmt.Errorf("start harness: %w", err)
	}
	defer func() { _ = harness.Close() }()

	apiServer := api.NewServer(api.Dependencies{
		Logger:        logger,
		Sessions:      store,
		Memories:      store,
		Hands:         handsExec,
		HandsMCP:      mcpServer,
		Harness:       harness,
		StaticSkills:  staticSkills,
		DynamicSkills: dynamicSkills,
		StaticTools:   staticTools,
		DynamicTools:  dynamicTools,
		RegistryMCP:   registryMCP,
		HandsMode:     cfg.HandsMode,
		StateMode:     cfg.StateStoreMode,
	})

	httpServer := &http.Server{
		Addr:              fmt.Sprintf(":%d", cfg.Port),
		Handler:           apiServer.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		logger.Info("server listening", "port", cfg.Port, "hands_mode", cfg.HandsMode, "state_mode", cfg.StateStoreMode, "harness", harness.Name())
		if err := httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	select {
	case sig := <-sigCh:
		logger.Info("shutdown signal received", "signal", sig.String())
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return httpServer.Shutdown(ctx)
	case err := <-errCh:
		return fmt.Errorf("http server: %w", err)
	}
}
