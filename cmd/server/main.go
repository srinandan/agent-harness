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
	"path/filepath"
	"syscall"
	"time"

	"github.com/srinandan/agent-harness/internal/api"
	"github.com/srinandan/agent-harness/internal/auth"
	"github.com/srinandan/agent-harness/internal/brain"
	"github.com/srinandan/agent-harness/internal/brain/acp"
	"github.com/srinandan/agent-harness/internal/brain/agy"
	"github.com/srinandan/agent-harness/internal/config"
	"github.com/srinandan/agent-harness/internal/coordinator"
	"github.com/srinandan/agent-harness/internal/eval"
	evalvertex "github.com/srinandan/agent-harness/internal/eval/vertex"
	"github.com/srinandan/agent-harness/internal/gcpauth"
	"github.com/srinandan/agent-harness/internal/guardrails"
	"github.com/srinandan/agent-harness/internal/guardrails/modelarmor"
	"github.com/srinandan/agent-harness/internal/hands"
	"github.com/srinandan/agent-harness/internal/mcpproxy"
	"github.com/srinandan/agent-harness/internal/outputschema"
	"github.com/srinandan/agent-harness/internal/providers"
	"github.com/srinandan/agent-harness/internal/state"
	"github.com/srinandan/agent-harness/internal/state/geap"
	"github.com/srinandan/agent-harness/internal/telemetry"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "server exited with error: %v\n", err)
		os.Exit(1)
	}
}

type builtServer struct {
	apiServer                   *api.Server
	logger                      *slog.Logger
	harnessName                 string
	agentName                   string
	modelArmorEnabled           bool
	evalEnabled                 bool
	workspacePersistenceEnabled bool
	cleanups                    []func(context.Context)
}

func (b *builtServer) Close(ctx context.Context) {
	for i := len(b.cleanups) - 1; i >= 0; i-- {
		b.cleanups[i](ctx)
	}
}

func buildServer(ctx context.Context, cfg config.Config) (*builtServer, error) {
	var cleanups []func(context.Context)
	rollback := func() {
		closeCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		for i := len(cleanups) - 1; i >= 0; i-- {
			cleanups[i](closeCtx)
		}
	}

	tel, err := telemetry.Setup(ctx, telemetry.Config{
		Mode:           cfg.OTelMode,
		ServiceName:    cfg.OTelServiceName,
		ProjectID:      cfg.GoogleCloudProject,
		Region:         cfg.GEAPLocation,
		OTLPEndpoint:   cfg.OTelEndpoint,
		CaptureContent: cfg.OTelCaptureContent,
		LogLevel:       cfg.LogLevel,
	})
	if err != nil {
		return nil, fmt.Errorf("init opentelemetry: %w", err)
	}
	cleanups = append(cleanups, func(c context.Context) { _ = tel.Shutdown(c) })

	logger := tel.Logger

	var agentProfile *brain.AgentProfile
	agentName := "default"
	agentDescription := "Headless Cloud Run agent harness with isolated sandboxed Hands."
	if cfg.HarnessAgentFile != "" && cfg.HarnessBin != "stub" {
		p, err := brain.LoadAgentProfile(cfg.HarnessAgentFile)
		if err != nil {
			rollback()
			return nil, fmt.Errorf("load agent profile: %w", err)
		}
		agentProfile = &p
		agentName = p.Name
		if p.Description != "" {
			agentDescription = p.Description
		}
	}

	effectiveSessionTTL, effectiveMemoryBankTTL, memoryBankTTLOverride := resolveStateTTLs(cfg, agentProfile)

	var sessionStore state.SessionStore
	var memoryStore state.MemoryStore
	if cfg.StateStoreMode == "geap" {
		geapStore, err := geap.NewClient(geap.Config{
			ProjectID:             cfg.GoogleCloudProject,
			Location:              cfg.GEAPLocation,
			AgentEngineID:         cfg.GEAPAgentEngineID,
			BaseURL:               cfg.GEAPBaseURL,
			SessionTTL:            effectiveSessionTTL,
			MemoryBankTTL:         cfg.MemoryBankTTL,
			MemoryBankTTLOverride: memoryBankTTLOverride,
		})
		if err != nil {
			rollback()
			return nil, fmt.Errorf("init geap state store: %w", err)
		}
		if cfg.GEAPSyncMemoryBankTTL && cfg.MemoryBankTTL > 0 {
			syncCtx, syncCancel := context.WithTimeout(ctx, 10*time.Second)
			if syncErr := geapStore.SyncMemoryBankTTL(syncCtx, cfg.MemoryBankTTL); syncErr != nil {
				logger.WarnContext(ctx, "geap memory bank default TTL sync failed; continuing startup", "memory_bank_ttl", cfg.MemoryBankTTL.String(), "error", syncErr)
			} else {
				logger.InfoContext(ctx, "synced geap memory bank default TTL", "memory_bank_ttl", cfg.MemoryBankTTL.String())
			}
			syncCancel()
		}
		sessionStore = geapStore
		memoryStore = geapStore
	} else {
		memStore := state.NewInMemoryStoreWithOptions(state.InMemoryStoreOptions{
			SessionTTL:    effectiveSessionTTL,
			MemoryBankTTL: effectiveMemoryBankTTL,
		})
		sessionStore = memStore
		memoryStore = memStore
	}

	var handsExec hands.Executor
	switch cfg.HandsMode {
	case "cloudrun":
		handsExec = hands.NewCloudRunSandboxExecutor(cfg.WorkspaceRoot, cfg.SandboxBin, cfg.SandboxTemplate, cfg.SandboxAllowEgress)
	default:
		handsExec = hands.NewLocalExecutor(cfg.WorkspaceRoot)
	}

	var workspaceStore hands.WorkspaceStore = hands.NoopWorkspaceStore{}
	if cfg.WorkspacePersistenceActive() {
		fsStore, err := hands.NewFirestoreWorkspaceStore(hands.FirestoreStoreConfig{
			ProjectID:    cfg.GoogleCloudProject,
			Database:     cfg.WorkspaceFirestoreDatabase,
			Collection:   cfg.WorkspaceFirestoreCollection,
			BaseURL:      cfg.WorkspaceFirestoreBaseURL,
			TTL:          cfg.WorkspaceFirestoreTTL,
			MaxFileBytes: cfg.WorkspacePersistMaxFileBytes,
			MaxFiles:     cfg.WorkspacePersistMaxFiles,
			Logger:       logger,
		})
		if err != nil {
			rollback()
			return nil, fmt.Errorf("init firestore workspace store: %w", err)
		}
		workspaceStore = fsStore
	}

	// A-3: Validate explicitly configured STATIC_SKILLS_DIR and STATIC_MCP_CONFIG
	// at startup so missing/broken paths fail fast instead of starting silently empty.
	if cfg.StaticSkillsDirExplicit {
		info, err := os.Stat(cfg.StaticSkillsDir)
		if err != nil {
			rollback()
			return nil, fmt.Errorf("validate STATIC_SKILLS_DIR %q: %w", cfg.StaticSkillsDir, err)
		}
		if !info.IsDir() {
			rollback()
			return nil, fmt.Errorf("validate STATIC_SKILLS_DIR %q: not a directory", cfg.StaticSkillsDir)
		}
	}
	staticSkills := providers.NewStaticSkillProvider(cfg.StaticSkillsDir)
	staticTools := providers.NewStaticToolProvider(cfg.StaticMCPConfig)
	if cfg.StaticMCPConfig != "" {
		if _, err := staticTools.ListMCPServers(ctx); err != nil {
			rollback()
			return nil, fmt.Errorf("validate STATIC_MCP_CONFIG %q: %w", cfg.StaticMCPConfig, err)
		}
	}
	var dynamicSkills providers.SkillProvider
	var boundTools providers.ToolProvider
	var registryMCP coordinator.RegistryMCPProvider
	if cfg.AgentRegistryEnabled {
		arProvider, err := providers.NewAgentRegistryProvider(providers.AgentRegistryConfig{
			ProjectID:                   cfg.GoogleCloudProject,
			Location:                    cfg.AgentRegistryLocation,
			BaseURL:                     cfg.AgentRegistryBaseURL,
			BindingsBaseURL:             cfg.AgentRegistryBindingsBaseURL,
			BindingsLocation:            cfg.AgentRegistryBindingsLocation,
			SourceAgentURN:              cfg.AgentRegistrySourceAgentURN,
			SourceServiceName:           cfg.OTelServiceName,
			MCPURL:                      cfg.AgentRegistryMCPURL,
			DisableServiceToolSpecFetch: !cfg.AgentRegistryFetchServiceSpecs,
			Logger:                      logger,
		})
		if err != nil {
			rollback()
			return nil, fmt.Errorf("init agent registry provider: %w", err)
		}
		dynamicSkills = arProvider
		boundTools = arProvider.BoundToolProvider()
		registryMCP = arProvider
	}

	compositeSkills := providers.NewCompositeSkillProvider(logger, staticSkills, dynamicSkills)
	skillStager := func(stageCtx context.Context, sessionID, skillID string) (hands.StagedSkillResult, error) {
		sk, err := compositeSkills.GetSkill(stageCtx, skillID)
		if err != nil {
			return hands.StagedSkillResult{}, err
		}
		return providers.StageSkill(stageCtx, handsExec, sessionID, sk)
	}

	var guardrail guardrails.Guardrail = guardrails.Noop{}
	if cfg.ModelArmorEnabled {
		if cfg.ModelArmorTemplate == "" {
			rollback()
			return nil, fmt.Errorf("MODEL_ARMOR_ENABLED=true requires MODEL_ARMOR_TEMPLATE or MODEL_ARMOR_TEMPLATE_ID")
		}
		maClient, err := modelarmor.NewClient(modelarmor.Config{
			PromptTemplate:   cfg.ModelArmorTemplate,
			ResponseTemplate: cfg.ModelArmorResponseTemplate,
			ToolTemplate:     cfg.ModelArmorToolTemplate,
			BaseURL:          cfg.ModelArmorBaseURL,
			QuotaProject:     cfg.GoogleCloudProject,
		})
		if err != nil {
			rollback()
			return nil, fmt.Errorf("init model armor guardrail: %w", err)
		}
		guardrail = maClient
	}

	var toolGuardrail guardrails.Guardrail = guardrails.Noop{}
	if cfg.ModelArmorScreenToolOutput {
		toolGuardrail = guardrail
	}

	sandboxTemplateLabel := "local"
	if cfg.HandsMode == "cloudrun" && cfg.SandboxTemplate != "" {
		sandboxTemplateLabel = cfg.SandboxTemplate
	}

	var outputSchema *outputschema.Spec
	if cfg.HarnessOutputSchemaFile != "" {
		spec, err := outputschema.Load(outputschema.LoadOptions{
			Path:         cfg.HarnessOutputSchemaFile,
			Mode:         outputschema.Mode(cfg.HarnessOutputSchemaMode),
			ArtifactName: cfg.HarnessOutputArtifactName,
			ToolName:     cfg.HarnessOutputToolName,
			MaxBytes:     cfg.HarnessOutputMaxBytes,
			MaxRetries:   cfg.HarnessOutputMaxRetries,
		})
		if err != nil {
			rollback()
			return nil, fmt.Errorf("load output schema %q: %w", cfg.HarnessOutputSchemaFile, err)
		}
		outputSchema = spec
	}

	mcpServer, err := hands.StartMCPServer(
		handsExec,
		hands.WithSkillStager(skillStager),
		hands.WithOutputSchema(outputSchema),
		hands.WithGenAITelemetry(tel.GenAI),
		hands.WithGuardrail(toolGuardrail, !cfg.ModelArmorFailClosed, logger),
		hands.WithSandboxTemplate(sandboxTemplateLabel),
	)
	if err != nil {
		rollback()
		return nil, fmt.Errorf("start hands MCP server: %w", err)
	}
	cleanups = append(cleanups, func(c context.Context) { _ = mcpServer.Close(c) })

	permCfg := acp.DefaultPermissionPolicyConfig()
	if outputSchema != nil {
		permCfg.HandsAllowedTools = append(permCfg.HandsAllowedTools, outputSchema.ToolName)
	}

	var harness brain.Harness
	switch {
	case cfg.HarnessBin == "stub":
		harness = brain.StubHarness{}
	case filepath.Base(cfg.HarnessBin) == "agy":
		harness = agy.NewAdapter(agy.Options{
			Binary:            cfg.HarnessBin,
			Args:              cfg.HarnessArgs,
			AuthMethod:        cfg.HarnessAuthMethod,
			DefaultModel:      cfg.HarnessModel,
			AgentProfile:      agentProfile,
			MaxActiveSessions: cfg.HarnessMaxActiveSessions,
			SessionMaxAge:     cfg.HarnessSessionMaxAge,
			PermissionConfig:  permCfg,
			Env:               acp.SanitizedHarnessEnv(os.Environ()),
			Logger:            logger,
		})
	default:
		var systemPrompt string
		if agentProfile != nil {
			systemPrompt = agentProfile.Body
		}
		harness = acp.NewAdapter(acp.AdapterOptions{
			Binary:            cfg.HarnessBin,
			Args:              cfg.HarnessArgs,
			AuthMethod:        cfg.HarnessAuthMethod,
			DefaultModel:      cfg.HarnessModel,
			SystemPrompt:      systemPrompt,
			MaxActiveSessions: cfg.HarnessMaxActiveSessions,
			SessionMaxAge:     cfg.HarnessSessionMaxAge,
			PermissionConfig:  permCfg,
			Env:               acp.SanitizedHarnessEnv(os.Environ()),
			Logger:            logger,
		})
	}
	if err := harness.Start(ctx); err != nil {
		rollback()
		return nil, fmt.Errorf("start harness: %w", err)
	}
	cleanups = append(cleanups, func(_ context.Context) { _ = harness.Close() })

	var contextHints []string
	if registryMCP != nil {
		contextHints = append(contextHints,
			fmt.Sprintf("When using the agentregistry MCP server to search skills, pass parent=%q.", fmt.Sprintf("projects/%s/locations/%s", cfg.GoogleCloudProject, cfg.AgentRegistryLocation)),
			"Never run host shell commands. Use `stage_skill` and `sandbox_exec` on the `hands` MCP server.",
		)
	}
	if outputSchema != nil {
		contextHints = append(contextHints, outputSchema.ContextHint())
	}

	var oboProvider auth.OBOTokenProvider = auth.DisabledProvider{}
	switch cfg.OBOProvider {
	case "auth_manager":
		var apiKeyHeaders auth.APIKeyHeaderMap
		if cfg.MCPAPIKeyHeadersConfig != "" {
			loaded, err := auth.LoadAPIKeyHeaderMap(cfg.MCPAPIKeyHeadersConfig)
			if err != nil {
				rollback()
				return nil, fmt.Errorf("init auth manager api-key headers: %w", err)
			}
			apiKeyHeaders = loaded
		}
		am, err := auth.NewAuthManagerProvider(auth.AuthManagerConfig{
			ProjectID:             cfg.GoogleCloudProject,
			Location:              cfg.OBOAuthManagerLocation,
			BaseURL:               cfg.OBOAuthManagerBaseURL,
			DefaultAuthProviderID: cfg.OBOAuthManagerDefaultProvider,
			ContinueURI:           cfg.OBOAuthManagerContinueURI,
			APIKeyHeaders:         apiKeyHeaders,
		})
		if err != nil {
			rollback()
			return nil, fmt.Errorf("init auth manager obo provider: %w", err)
		}
		oboProvider = am
	case "sts":
		sts, err := auth.NewSTSProvider(auth.STSConfig{
			TokenEndpoint:    cfg.OBOSTSTokenEndpoint,
			Audience:         cfg.OBOSTSAudience,
			ClientID:         cfg.OBOSTSClientID,
			ClientSecret:     cfg.OBOSTSClientSecret,
			SubjectTokenType: cfg.OBOSTSSubjectTokenType,
		})
		if err != nil {
			rollback()
			return nil, fmt.Errorf("init sts obo provider: %w", err)
		}
		oboProvider = sts
	}

	mcpProxy, err := mcpproxy.StartProxy(mcpproxy.Options{
		OBOProvider:       oboProvider,
		Guardrail:         toolGuardrail,
		GuardrailFailOpen: !cfg.ModelArmorFailClosed,
		QuotaProject:      cfg.GoogleCloudProject,
		EmptySpecPolicy:   cfg.MCPSchemaEmptySpecPolicy,
		AuditDrift:        cfg.MCPSchemaAuditDrift,
		GenAI:             tel.GenAI,
		Logger:            logger,
	})
	if err != nil {
		rollback()
		return nil, fmt.Errorf("start loopback mcp auth proxy: %w", err)
	}
	cleanups = append(cleanups, func(c context.Context) { _ = mcpProxy.Close(c) })

	var a2aTokenVerifier api.TokenVerifier
	if cfg.CallerVerifyJWTAudience != "" {
		verifier, err := gcpauth.NewGoogleOIDCVerifier(gcpauth.OIDCVerifierConfig{
			Audience: cfg.CallerVerifyJWTAudience,
			JWKSURL:  cfg.A2AJWKSURL,
		})
		if err != nil {
			rollback()
			return nil, fmt.Errorf("init caller oidc verifier: %w", err)
		}
		a2aTokenVerifier = auth.NewGoogleOIDCCallerVerifier(verifier)
	}

	var iapTokenVerifier api.TokenVerifier
	if cfg.IAPVerifyJWTAudience != "" {
		verifier, err := gcpauth.NewIAPVerifier(gcpauth.IAPVerifierConfig{
			Audience: cfg.IAPVerifyJWTAudience,
			JWKSURL:  cfg.IAPJWKSURL,
		})
		if err != nil {
			rollback()
			return nil, fmt.Errorf("init iap caller verifier: %w", err)
		}
		iapTokenVerifier = auth.NewIAPCallerVerifier(verifier)
	}

	var userAssertionVerifier api.TokenVerifier
	if cfg.OBOUserAssertionJWTAudience != "" {
		verifier, err := gcpauth.NewGoogleOIDCVerifier(gcpauth.OIDCVerifierConfig{
			Audience: cfg.OBOUserAssertionJWTAudience,
			JWKSURL:  cfg.OBOUserAssertionJWKSURL,
		})
		if err != nil {
			rollback()
			return nil, fmt.Errorf("init user assertion oidc verifier: %w", err)
		}
		userAssertionVerifier = auth.NewGoogleOIDCCallerVerifier(verifier)
	}

	var vertexJudge *evalvertex.Judge
	if cfg.GoogleCloudProject != "" || cfg.EvalJudgeBaseURL != "" {
		j, err := evalvertex.NewJudge(evalvertex.Config{
			ProjectID:     cfg.GoogleCloudProject,
			Location:      cfg.EvalJudgeLocation,
			Model:         cfg.EvalJudgeModel,
			ThinkingLevel: cfg.EvalJudgeThinkingLevel,
			BaseURL:       cfg.EvalJudgeBaseURL,
		})
		if err != nil {
			rollback()
			return nil, fmt.Errorf("init vertex eval judge: %w", err)
		}
		vertexJudge = j
	}

	var evaluator eval.Evaluator = eval.Noop{}
	if cfg.EvalEnabled {
		det := eval.NewDeterministicEvaluator(eval.DeterministicConfig{})
		var judge eval.Evaluator
		if (cfg.EvalSampleRate > 0 || cfg.EvalSampleOnAnomaly) && vertexJudge != nil {
			judge = vertexJudge
		}
		evaluator = eval.NewSampledEvaluator(eval.SampledConfig{
			Deterministic:   det,
			Judge:           judge,
			SampleRate:      cfg.EvalSampleRate,
			SampleOnAnomaly: cfg.EvalSampleOnAnomaly,
		})
	}

	var reviewer eval.Reviewer = eval.NewHeuristicReviewer(nil)
	if vertexJudge != nil {
		reviewer = vertexJudge
	}

	coord := coordinator.New(coordinator.Dependencies{
		Logger:                      logger,
		Sessions:                    sessionStore,
		Memories:                    memoryStore,
		Hands:                       handsExec,
		WorkspaceStore:              workspaceStore,
		HandsMCP:                    mcpServer,
		MCPProxy:                    mcpProxy,
		Harness:                     harness,
		StaticSkills:                staticSkills,
		DynamicSkills:               dynamicSkills,
		StaticTools:                 staticTools,
		BoundTools:                  boundTools,
		RegistryMCP:                 registryMCP,
		Guardrail:                   guardrail,
		GuardrailFailOpen:           !cfg.ModelArmorFailClosed,
		Evaluator:                   evaluator,
		Reviewer:                    reviewer,
		AsyncMemoryGeneration:       cfg.AsyncMemoryGeneration,
		Telemetry:                   tel,
		ContextHints:                contextHints,
		OutputSchema:                outputSchema,
		AgentName:                   agentName,
		DefaultModel:                cfg.HarnessModel,
		HandsMode:                   cfg.HandsMode,
		StateMode:                   cfg.StateStoreMode,
		OTelMode:                    cfg.OTelMode,
		TurnTimeout:                 cfg.TurnTimeout,
		MaxToolCallsPerTurn:         cfg.MaxToolCallsPerTurn,
		MaxTokensPerTurn:            cfg.MaxTokensPerTurn,
		MaxWorkspaceBytesPerSession: cfg.MaxWorkspaceBytesPerSession,
		MaxSessionsPerOwner:         cfg.MaxSessionsPerOwner,
	})

	apiServer := api.NewServer(api.Dependencies{
		Coordinator:             coord,
		Logger:                  logger,
		Telemetry:               tel,
		StaticSkills:            staticSkills,
		A2ATokenVerifier:        a2aTokenVerifier,
		IAPTokenVerifier:        iapTokenVerifier,
		UserAssertionVerifier:   userAssertionVerifier,
		UserAssertionHeader:     cfg.OBOUserAssertionHeader,
		TrustedAssertionCallers: cfg.OBOTrustedAssertionSubjects,
		AgentName:               agentName,
		AgentDescription:        agentDescription,
		PublicBaseURL:           cfg.PublicBaseURL,
		AllowedOrigins:          cfg.AllowedOrigins,
	})

	return &builtServer{
		apiServer:                   apiServer,
		logger:                      logger,
		harnessName:                 harness.Name(),
		agentName:                   agentName,
		modelArmorEnabled:           guardrail.Enabled(),
		evalEnabled:                 evaluator.Enabled(),
		workspacePersistenceEnabled: workspaceStore.Enabled(),
		cleanups:                    cleanups,
	}, nil
}

func resolveStateTTLs(cfg config.Config, profile *brain.AgentProfile) (sessionTTL, memoryBankTTL time.Duration, memoryBankOverride *time.Duration) {
	sessionTTL = cfg.SessionTTL
	memoryBankTTL = cfg.MemoryBankTTL
	if profile == nil {
		return sessionTTL, memoryBankTTL, nil
	}
	if profile.SessionTTL != nil {
		sessionTTL = *profile.SessionTTL
	}
	if profile.MemoryBankTTL != nil {
		v := *profile.MemoryBankTTL
		memoryBankTTL = v
		memoryBankOverride = &v
	}
	return sessionTTL, memoryBankTTL, memoryBankOverride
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
		closeCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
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

	select {
	case sig := <-sigCh:
		srv.logger.Info("shutdown signal received; canceling active turns", "signal", sig.String())
		// P-4: Cancel the HTTP server's base context first so active turns
		// unwind cleanly and record interrupted/canceled state before shutdown.
		cancelBase()
		httpCtx, httpCancel := context.WithTimeout(context.Background(), 10*time.Second)
		httpErr := httpServer.Shutdown(httpCtx)
		httpCancel()

		closeCtx, closeCancel := context.WithTimeout(context.Background(), 10*time.Second)
		if closeErr := srv.apiServer.Close(closeCtx); closeErr != nil {
			srv.logger.Warn("async memory/eval worker drain timed out", "error", closeErr)
		}
		closeCancel()
		return httpErr
	case err := <-errCh:
		return fmt.Errorf("http server: %w", err)
	}
}
