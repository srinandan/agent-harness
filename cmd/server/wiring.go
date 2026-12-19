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
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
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

type builtServer struct {
	apiServer                   *api.Server
	logger                      *slog.Logger
	harnessName                 string
	agentName                   string
	modelArmorEnabled           bool
	evalEnabled                 bool
	workspacePersistenceEnabled bool
	cleanups                    []func(context.Context)
	closeOnce                   sync.Once
}

func (b *builtServer) Close(ctx context.Context) {
	b.closeOnce.Do(func() {
		for i := len(b.cleanups) - 1; i >= 0; i-- {
			b.cleanups[i](ctx)
		}
	})
}

type providerBundle struct {
	staticSkills   providers.SkillProvider
	staticTools    providers.ToolProvider
	dynamicSkills  providers.SkillProvider
	boundTools     providers.ToolProvider
	registryMCP    coordinator.RegistryMCPProvider
	forwardHeaders []string
}

type callerVerifiers struct {
	a2a              api.TokenVerifier
	iap              api.TokenVerifier
	trustedAssertion []api.TrustedAssertionCaller
}

func newSharedGCPTransport() *http.Transport {
	var tr *http.Transport
	if base, ok := http.DefaultTransport.(*http.Transport); ok && base != nil {
		tr = base.Clone()
	} else {
		tr = &http.Transport{}
	}
	tr.MaxIdleConns = 100
	tr.MaxIdleConnsPerHost = 32
	tr.IdleConnTimeout = 90 * time.Second
	return tr
}

func newSharedHTTPClient(tr *http.Transport, timeout time.Duration) *http.Client {
	return &http.Client{
		Transport: tr,
		Timeout:   timeout,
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

	// Share a single ADC TokenProvider and HTTP connection pool across all GCP
	// REST clients (GEAP, Firestore, Agent Registry, Model Armor, Auth Manager,
	// Vertex Eval Judge, JWKS verifiers, and loopback MCP proxy).
	sharedTokens := gcpauth.NewADCTokenProvider()
	sharedTransport := newSharedGCPTransport()
	cleanups = append(cleanups, func(_ context.Context) { sharedTransport.CloseIdleConnections() })

	agentProfile, agentName, agentDescription, err := loadAgentProfile(cfg)
	if err != nil {
		rollback()
		return nil, err
	}

	sessionStore, memoryStore, err := buildStateStores(ctx, cfg, agentProfile, sharedTokens, sharedTransport, logger)
	if err != nil {
		rollback()
		return nil, err
	}

	handsExec, workspaceStore, err := buildHandsAndWorkspace(cfg, sharedTokens, sharedTransport, logger)
	if err != nil {
		rollback()
		return nil, err
	}

	provs, err := buildSkillAndToolProviders(ctx, cfg, sharedTokens, sharedTransport, logger)
	if err != nil {
		rollback()
		return nil, err
	}

	guardrail, toolGuardrail, outputSchema, err := buildGuardrailAndOutputSchema(cfg, sharedTokens, sharedTransport)
	if err != nil {
		rollback()
		return nil, err
	}

	agentCard, extendedAgentCard, err := buildAgentCardTemplates(cfg, outputSchema)
	if err != nil {
		rollback()
		return nil, err
	}

	staticSkills := providers.NewCompositeSkillProvider(logger, provs.staticSkills)
	compositeSkills := providers.NewCompositeSkillProvider(logger, provs.staticSkills, provs.dynamicSkills)
	makeSkillStager := func(sp providers.SkillProvider) hands.SkillStager {
		return func(stageCtx context.Context, sessionID, skillID string) (hands.StagedSkillResult, error) {
			sk, getErr := sp.GetSkill(stageCtx, skillID)
			if getErr != nil {
				return hands.StagedSkillResult{}, getErr
			}
			return providers.StageSkill(stageCtx, handsExec, sessionID, sk)
		}
	}
	skillStager := makeSkillStager(compositeSkills)
	staticSkillStager := makeSkillStager(staticSkills)

	permCfg := acp.DefaultPermissionPolicyConfig()
	if outputSchema != nil {
		permCfg.HandsAllowedTools = append(permCfg.HandsAllowedTools, outputSchema.ToolName)
	}

	mcpProxy, err := buildAndStartMCPProxy(cfg, permCfg.ReadOnlyServers, toolGuardrail, sharedTokens, sharedTransport, tel.GenAI, logger)
	if err != nil {
		rollback()
		return nil, err
	}
	cleanups = append(cleanups, func(c context.Context) { _ = mcpProxy.Close(c) })

	sandboxTemplateLabel := "local"
	if cfg.HandsMode == "cloudrun" && cfg.SandboxTemplate != "" {
		sandboxTemplateLabel = cfg.SandboxTemplate
	}
	mcpServer, err := hands.StartMCPServer(
		handsExec,
		hands.WithSkillStager(skillStager),
		hands.WithStaticSkillStager(staticSkillStager),
		hands.WithToolSchemaLookup(mcpProxy.LookupToolSchema),
		hands.WithOutputSchema(outputSchema),
		hands.WithGenAITelemetry(tel.GenAI),
		hands.WithGuardrail(toolGuardrail, !cfg.ModelArmorFailClosed, logger),
		hands.WithSandboxTemplate(sandboxTemplateLabel),
		hands.WithWorkspaceQuota(cfg.WorkspaceRoot, cfg.MaxWorkspaceBytesPerSession),
	)
	if err != nil {
		rollback()
		return nil, fmt.Errorf("start hands MCP server: %w", err)
	}
	cleanups = append(cleanups, func(c context.Context) { _ = mcpServer.Close(c) })

	harness, err := buildAndStartHarness(ctx, cfg, agentProfile, permCfg, logger)
	if err != nil {
		rollback()
		return nil, err
	}
	cleanups = append(cleanups, func(_ context.Context) { _ = harness.Close() })

	verifiers, err := buildCallerVerifiers(cfg, sharedTransport)
	if err != nil {
		rollback()
		return nil, err
	}

	evaluator, reviewer, err := buildEvaluators(cfg, sharedTokens, sharedTransport)
	if err != nil {
		rollback()
		return nil, err
	}

	contextHints := buildContextHints(cfg, provs.registryMCP != nil, outputSchema)

	coord := coordinator.New(coordinator.Dependencies{
		Logger:                      logger,
		Sessions:                    sessionStore,
		Memories:                    memoryStore,
		Hands:                       handsExec,
		WorkspaceStore:              workspaceStore,
		HandsMCP:                    mcpServer,
		MCPProxy:                    mcpProxy,
		Harness:                     harness,
		StaticSkills:                provs.staticSkills,
		DynamicSkills:               provs.dynamicSkills,
		StaticTools:                 provs.staticTools,
		BoundTools:                  provs.boundTools,
		RegistryMCP:                 provs.registryMCP,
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
		Coordinator:               coord,
		Logger:                    logger,
		Telemetry:                 tel,
		A2ATokenVerifier:          verifiers.a2a,
		IAPTokenVerifier:          verifiers.iap,
		TrustedAssertionVerifiers: verifiers.trustedAssertion,
		UserAssertionHeader:       cfg.OBOUserAssertionHeader,
		AllowedContinueURIs:       cfg.OBOAllowedContinueURIs,
		DirectCallerCallbackOnly:  cfg.OBODirectCallerCallbackOnly,
		ForwardedHeaderAllowlist:  provs.forwardHeaders,
		AgentName:                 agentName,
		AgentDescription:          agentDescription,
		AgentCard:                 agentCard,
		ExtendedAgentCard:         extendedAgentCard,
		PublicBaseURL:             cfg.PublicBaseURL,
		AllowedOrigins:            cfg.AllowedOrigins,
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

func loadAgentProfile(cfg config.Config) (*brain.AgentProfile, string, string, error) {
	agentName := "default"
	agentDescription := "Headless Cloud Run agent harness with isolated sandboxed Hands."
	if cfg.HarnessAgentFile == "" || cfg.HarnessBin == "stub" {
		return nil, agentName, agentDescription, nil
	}
	p, err := brain.LoadAgentProfile(cfg.HarnessAgentFile)
	if err != nil {
		return nil, "", "", fmt.Errorf("load agent profile: %w", err)
	}
	agentName = p.Name
	if p.Description != "" {
		agentDescription = p.Description
	}
	return &p, agentName, agentDescription, nil
}

func buildStateStores(
	ctx context.Context,
	cfg config.Config,
	agentProfile *brain.AgentProfile,
	sharedTokens gcpauth.TokenProvider,
	sharedTransport *http.Transport,
	logger *slog.Logger,
) (state.SessionStore, state.MemoryStore, error) {
	effectiveSessionTTL, effectiveMemoryBankTTL, memoryBankTTLOverride := resolveStateTTLs(cfg, agentProfile)
	if cfg.StateStoreMode != "geap" {
		memStore := state.NewInMemoryStoreWithOptions(state.InMemoryStoreOptions{
			SessionTTL:    effectiveSessionTTL,
			MemoryBankTTL: effectiveMemoryBankTTL,
		})
		return memStore, memStore, nil
	}

	geapStore, err := geap.NewClient(geap.Config{
		ProjectID:             cfg.GoogleCloudProject,
		Location:              cfg.GEAPLocation,
		AgentEngineID:         cfg.GEAPAgentEngineID,
		BaseURL:               cfg.GEAPBaseURL,
		HTTPClient:            newSharedHTTPClient(sharedTransport, 30*time.Second),
		Tokens:                sharedTokens,
		SessionTTL:            effectiveSessionTTL,
		MemoryBankTTL:         cfg.MemoryBankTTL,
		MemoryBankTTLOverride: memoryBankTTLOverride,
	})
	if err != nil {
		return nil, nil, fmt.Errorf("init geap state store: %w", err)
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
	return geapStore, geapStore, nil
}

func buildHandsAndWorkspace(
	cfg config.Config,
	sharedTokens gcpauth.TokenProvider,
	sharedTransport *http.Transport,
	logger *slog.Logger,
) (hands.Executor, hands.WorkspaceStore, error) {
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
			HTTPClient:   newSharedHTTPClient(sharedTransport, 30*time.Second),
			Tokens:       sharedTokens,
			Logger:       logger,
		})
		if err != nil {
			return nil, nil, fmt.Errorf("init firestore workspace store: %w", err)
		}
		workspaceStore = fsStore
	}
	return handsExec, workspaceStore, nil
}

const metadataProjectNumberTimeout = 2 * time.Second

var metadataProjectNumberFn = gcpauth.MetadataProjectNumber

func resolveAgentRegistryProjectNumber(ctx context.Context, cfg config.Config, logger *slog.Logger) string {
	if cfg.GoogleCloudProjectNumber != "" || strings.TrimSpace(os.Getenv("K_SERVICE")) == "" || gcpauth.IsProjectNumber(cfg.GoogleCloudProject) {
		return cfg.GoogleCloudProjectNumber
	}
	metaCtx, cancel := context.WithTimeout(ctx, metadataProjectNumberTimeout)
	defer cancel()
	num, err := metadataProjectNumberFn(metaCtx, cfg.GoogleCloudProject)
	if err != nil {
		logger.WarnContext(ctx, "failed to resolve numeric project number from metadata server; set GOOGLE_CLOUD_PROJECT_NUMBER if Agent Registry RuntimeReference URIs use project numbers",
			"project_id", cfg.GoogleCloudProject,
			"error", err,
		)
		return ""
	}
	return num
}

func buildSkillAndToolProviders(
	ctx context.Context,
	cfg config.Config,
	sharedTokens gcpauth.TokenProvider,
	sharedTransport *http.Transport,
	logger *slog.Logger,
) (providerBundle, error) {
	// A-3: Validate explicitly configured STATIC_SKILLS_DIR and STATIC_MCP_CONFIG
	// at startup so missing/broken paths fail fast instead of starting silently empty.
	if cfg.StaticSkillsDirExplicit {
		info, err := os.Stat(cfg.StaticSkillsDir)
		if err != nil {
			return providerBundle{}, fmt.Errorf("validate STATIC_SKILLS_DIR %q: %w", cfg.StaticSkillsDir, err)
		}
		if !info.IsDir() {
			return providerBundle{}, fmt.Errorf("validate STATIC_SKILLS_DIR %q: not a directory", cfg.StaticSkillsDir)
		}
	}
	staticSkills := providers.NewStaticSkillProvider(cfg.StaticSkillsDir)
	staticTools := providers.NewStaticToolProvider(cfg.StaticMCPConfig)
	staticTools.SetReservedForwardHeaders(reservedControlPlaneForwardHeaders(cfg)...)
	if cfg.StaticMCPConfig != "" {
		if _, err := staticTools.ListMCPServers(ctx); err != nil {
			return providerBundle{}, fmt.Errorf("validate STATIC_MCP_CONFIG %q: %w", cfg.StaticMCPConfig, err)
		}
	}

	out := providerBundle{
		staticSkills:   staticSkills,
		staticTools:    staticTools,
		forwardHeaders: staticTools.ForwardHeaderNames(),
	}
	if cfg.AgentRegistryEnabled {
		arProvider, err := providers.NewAgentRegistryProvider(providers.AgentRegistryConfig{
			ProjectID:                   cfg.GoogleCloudProject,
			ProjectNumber:               resolveAgentRegistryProjectNumber(ctx, cfg, logger),
			Location:                    cfg.AgentRegistryLocation,
			BaseURL:                     cfg.AgentRegistryBaseURL,
			BindingsBaseURL:             cfg.AgentRegistryBindingsBaseURL,
			BindingsLocation:            cfg.AgentRegistryBindingsLocation,
			SourceAgentURN:              cfg.AgentRegistrySourceAgentURN,
			SourceServiceName:           cfg.OTelServiceName,
			MCPURL:                      cfg.AgentRegistryMCPURL,
			DisableServiceToolSpecFetch: !cfg.AgentRegistryFetchServiceSpecs,
			HTTPClient:                  newSharedHTTPClient(sharedTransport, 20*time.Second),
			Tokens:                      sharedTokens,
			Logger:                      logger,
		})
		if err != nil {
			return providerBundle{}, fmt.Errorf("init agent registry provider: %w", err)
		}
		out.dynamicSkills = arProvider
		out.boundTools = arProvider.BoundToolProvider()
		out.registryMCP = arProvider
	}
	return out, nil
}

func buildGuardrailAndOutputSchema(
	cfg config.Config,
	sharedTokens gcpauth.TokenProvider,
	sharedTransport *http.Transport,
) (guardrails.Guardrail, guardrails.Guardrail, *outputschema.Spec, error) {
	var guardrail guardrails.Guardrail = guardrails.Noop{}
	if cfg.ModelArmorEnabled {
		if cfg.ModelArmorTemplate == "" {
			return nil, nil, nil, fmt.Errorf("MODEL_ARMOR_ENABLED=true requires MODEL_ARMOR_TEMPLATE or MODEL_ARMOR_TEMPLATE_ID")
		}
		maClient, err := modelarmor.NewClient(modelarmor.Config{
			PromptTemplate:   cfg.ModelArmorTemplate,
			ResponseTemplate: cfg.ModelArmorResponseTemplate,
			ToolTemplate:     cfg.ModelArmorToolTemplate,
			BaseURL:          cfg.ModelArmorBaseURL,
			QuotaProject:     cfg.GoogleCloudProject,
			HTTPClient:       newSharedHTTPClient(sharedTransport, 15*time.Second),
			Tokens:           sharedTokens,
		})
		if err != nil {
			return nil, nil, nil, fmt.Errorf("init model armor guardrail: %w", err)
		}
		guardrail = maClient
	}

	var toolGuardrail guardrails.Guardrail = guardrails.Noop{}
	if cfg.ModelArmorScreenToolOutput {
		toolGuardrail = guardrail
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
			return nil, nil, nil, fmt.Errorf("load output schema %q: %w", cfg.HarnessOutputSchemaFile, err)
		}
		outputSchema = spec
	}
	return guardrail, toolGuardrail, outputSchema, nil
}

func buildAgentCardTemplates(cfg config.Config, outputSchema *outputschema.Spec) (*api.AgentCardTemplate, *api.AgentCardTemplate, error) {
	var publicCard, extendedCard *api.AgentCardTemplate
	if cfg.HarnessAgentCardFile != "" {
		loaded, err := api.LoadAgentCardTemplate(cfg.HarnessAgentCardFile)
		if err != nil {
			return nil, nil, fmt.Errorf("load HARNESS_AGENT_CARD_FILE: %w", err)
		}
		publicCard = loaded
	}
	if cfg.HarnessExtendedAgentCardFile != "" {
		loaded, err := api.LoadAgentCardTemplate(cfg.HarnessExtendedAgentCardFile)
		if err != nil {
			return nil, nil, fmt.Errorf("load HARNESS_EXTENDED_AGENT_CARD_FILE: %w", err)
		}
		extendedCard = loaded
	}
	if err := api.ValidateAgentCardTemplates(publicCard, extendedCard, outputSchema != nil); err != nil {
		return nil, nil, fmt.Errorf("validate agent card templates: %w", err)
	}
	return publicCard, extendedCard, nil
}

func buildAndStartHarness(
	ctx context.Context,
	cfg config.Config,
	agentProfile *brain.AgentProfile,
	permCfg acp.PermissionPolicyConfig,
	logger *slog.Logger,
) (brain.Harness, error) {
	var harness brain.Harness
	switch {
	case cfg.HarnessBin == "stub":
		harness = brain.StubHarness{}
	case filepath.Base(cfg.HarnessBin) == "agy":
		harness = agy.NewAdapter(agy.Options{
			Binary:            cfg.HarnessBin,
			Args:              cfg.HarnessArgs,
			AllowUnsandboxed:  cfg.HarnessAllowUnsandboxed,
			AuthMethod:        cfg.HarnessAuthMethod,
			DefaultModel:      cfg.HarnessModel,
			AgentProfile:      agentProfile,
			MaxActiveSessions: cfg.HarnessMaxActiveSessions,
			SessionMaxAge:     cfg.HarnessSessionMaxAge,
			PermissionConfig:  permCfg,
			EagerMCPServers:   cfg.MCPEagerServers,
			CaptureContent:    cfg.OTelCaptureContent,
			Env:               acp.SanitizedHarnessEnv(os.Environ()),
			Logger:            logger,
		})
	default:
		var systemPrompt string
		if agentProfile != nil {
			systemPrompt = agentProfile.Body
		}
		harness = acp.NewAdapter(acp.AdapterOptions{
			Binary:             cfg.HarnessBin,
			Args:               cfg.HarnessArgs,
			AuthMethod:         cfg.HarnessAuthMethod,
			DefaultModel:       cfg.HarnessModel,
			SystemPrompt:       systemPrompt,
			IsolateSessionHome: true,
			MaxActiveSessions:  cfg.HarnessMaxActiveSessions,
			SessionMaxAge:      cfg.HarnessSessionMaxAge,
			PermissionConfig:   permCfg,
			CaptureContent:     cfg.OTelCaptureContent,
			Env:                acp.SanitizedHarnessEnv(os.Environ()),
			Logger:             logger,
		})
	}
	if err := harness.Start(ctx); err != nil {
		return nil, fmt.Errorf("start harness: %w", err)
	}
	return harness, nil
}

func buildAndStartMCPProxy(
	cfg config.Config,
	allowedToolPrefixes map[string][]string,
	toolGuardrail guardrails.Guardrail,
	sharedTokens gcpauth.TokenProvider,
	sharedTransport *http.Transport,
	genAI *telemetry.GenAI,
	logger *slog.Logger,
) (*mcpproxy.Proxy, error) {
	var oboProvider auth.OBOTokenProvider = auth.DisabledProvider{}
	switch cfg.OBOProvider {
	case "auth_manager":
		var apiKeyHeaders auth.APIKeyHeaderMap
		if cfg.MCPAPIKeyHeadersConfig != "" {
			loaded, err := auth.LoadAPIKeyHeaderMap(cfg.MCPAPIKeyHeadersConfig)
			if err != nil {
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
			HTTPClient:            newSharedHTTPClient(sharedTransport, 20*time.Second),
			Tokens:                sharedTokens,
			APIKeyHeaders:         apiKeyHeaders,
		})
		if err != nil {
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
			HTTPClient:       newSharedHTTPClient(sharedTransport, 15*time.Second),
		})
		if err != nil {
			return nil, fmt.Errorf("init sts obo provider: %w", err)
		}
		oboProvider = sts
	}

	mcpProxy, err := mcpproxy.StartProxy(mcpproxy.Options{
		PlatformTokens:         sharedTokens,
		OBOProvider:            oboProvider,
		Guardrail:              toolGuardrail,
		GuardrailFailOpen:      !cfg.ModelArmorFailClosed,
		QuotaProject:           cfg.GoogleCloudProject,
		EmptySpecPolicy:        cfg.MCPSchemaEmptySpecPolicy,
		AuditDrift:             cfg.MCPSchemaAuditDrift,
		ReservedForwardHeaders: reservedControlPlaneForwardHeaders(cfg),
		AllowedToolPrefixes:    allowedToolPrefixes,
		GenAI:                  genAI,
		Logger:                 logger,
	})
	if err != nil {
		return nil, fmt.Errorf("start loopback mcp auth proxy: %w", err)
	}
	return mcpProxy, nil
}

func reservedControlPlaneForwardHeaders(cfg config.Config) []string {
	out := []string{auth.AuthContinueURIHeader}
	if cfg.OBOUserAssertionHeader != "" {
		out = append(out, cfg.OBOUserAssertionHeader)
	}
	return out
}

func buildCallerVerifiers(cfg config.Config, sharedTransport *http.Transport) (callerVerifiers, error) {
	jwksClient := gcpauth.NoRedirectClient(newSharedHTTPClient(sharedTransport, 10*time.Second), 10*time.Second)
	var out callerVerifiers
	if cfg.CallerVerifyJWTAudience != "" {
		verifier, err := gcpauth.NewGoogleOIDCVerifier(gcpauth.OIDCVerifierConfig{
			Audience:   cfg.CallerVerifyJWTAudience,
			JWKSURL:    cfg.A2AJWKSURL,
			HTTPClient: jwksClient,
		})
		if err != nil {
			return callerVerifiers{}, fmt.Errorf("init caller oidc verifier: %w", err)
		}
		out.a2a = auth.NewGoogleOIDCCallerVerifier(verifier)
	}
	if cfg.IAPVerifyJWTAudience != "" {
		verifier, err := gcpauth.NewIAPVerifier(gcpauth.IAPVerifierConfig{
			Audience:   cfg.IAPVerifyJWTAudience,
			JWKSURL:    cfg.IAPJWKSURL,
			HTTPClient: jwksClient,
		})
		if err != nil {
			return callerVerifiers{}, fmt.Errorf("init iap caller verifier: %w", err)
		}
		out.iap = auth.NewIAPCallerVerifier(verifier)
	}
	if len(cfg.OBOTrustedAssertionCallers) > 0 {
		out.trustedAssertion = make([]api.TrustedAssertionCaller, 0, len(cfg.OBOTrustedAssertionCallers))
		for _, entry := range cfg.OBOTrustedAssertionCallers {
			v, err := buildUserAssertionVerifier(entry.Mode, entry.Subject, entry.Audience, entry.JWKSURL, entry.MaxTTL, jwksClient)
			if err != nil {
				return callerVerifiers{}, err
			}
			out.trustedAssertion = append(out.trustedAssertion, api.TrustedAssertionCaller{
				Subject:  entry.Subject,
				Verifier: v,
			})
		}
	} else if cfg.OBOUserAssertionJWTAudience != "" {
		v, err := buildUserAssertionVerifier(cfg.OBOUserAssertionMode, "", cfg.OBOUserAssertionJWTAudience, cfg.OBOUserAssertionJWKSURL, 0, jwksClient)
		if err != nil {
			return callerVerifiers{}, err
		}
		if len(cfg.OBOTrustedAssertionSubjects) > 0 {
			out.trustedAssertion = make([]api.TrustedAssertionCaller, 0, len(cfg.OBOTrustedAssertionSubjects))
			for _, subj := range cfg.OBOTrustedAssertionSubjects {
				out.trustedAssertion = append(out.trustedAssertion, api.TrustedAssertionCaller{
					Subject:  subj,
					Verifier: v,
				})
			}
		}
	}
	return out, nil
}

func buildUserAssertionVerifier(mode, subject, audience, jwksURL string, maxTTL time.Duration, jwksClient *http.Client) (api.TokenVerifier, error) {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "iap":
		verifier, err := gcpauth.NewIAPVerifier(gcpauth.IAPVerifierConfig{
			Audience:   audience,
			JWKSURL:    jwksURL,
			HTTPClient: jwksClient,
		})
		if err != nil {
			return nil, fmt.Errorf("init user assertion iap verifier: %w", err)
		}
		return auth.NewIAPCallerVerifier(verifier), nil
	case "", "oidc":
		verifier, err := gcpauth.NewGoogleOIDCVerifier(gcpauth.OIDCVerifierConfig{
			Audience:   audience,
			JWKSURL:    jwksURL,
			HTTPClient: jwksClient,
		})
		if err != nil {
			return nil, fmt.Errorf("init user assertion oidc verifier: %w", err)
		}
		return auth.NewGoogleOIDCCallerVerifier(verifier), nil
	case "sa_jwt":
		verifier, err := gcpauth.NewServiceAccountJWTVerifier(gcpauth.ServiceAccountJWTVerifierConfig{
			ServiceAccountEmail: subject,
			Audience:            audience,
			JWKSURL:             jwksURL,
			MaxTTL:              maxTTL,
			HTTPClient:          jwksClient,
		})
		if err != nil {
			return nil, fmt.Errorf("init user assertion sa_jwt verifier: %w", err)
		}
		return auth.NewServiceAccountJWTCallerVerifier(verifier), nil
	default:
		return nil, fmt.Errorf("invalid OBO user assertion mode %q: must be \"oidc\", \"iap\", or \"sa_jwt\"", mode)
	}
}

func buildEvaluators(
	cfg config.Config,
	sharedTokens gcpauth.TokenProvider,
	sharedTransport *http.Transport,
) (eval.Evaluator, eval.Reviewer, error) {
	var vertexJudge *evalvertex.Judge
	if cfg.GoogleCloudProject != "" || cfg.EvalJudgeBaseURL != "" {
		j, err := evalvertex.NewJudge(evalvertex.Config{
			ProjectID:     cfg.GoogleCloudProject,
			Location:      cfg.EvalJudgeLocation,
			Model:         cfg.EvalJudgeModel,
			ThinkingLevel: cfg.EvalJudgeThinkingLevel,
			BaseURL:       cfg.EvalJudgeBaseURL,
			HTTPClient:    newSharedHTTPClient(sharedTransport, 20*time.Second),
			Tokens:        sharedTokens,
		})
		if err != nil {
			return nil, nil, fmt.Errorf("init vertex eval judge: %w", err)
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
	return evaluator, reviewer, nil
}

func buildContextHints(cfg config.Config, hasRegistryMCP bool, outputSchema *outputschema.Spec) []string {
	var hints []string
	if hasRegistryMCP {
		parent := fmt.Sprintf("projects/%s/locations/%s", cfg.GoogleCloudProject, cfg.AgentRegistryLocation)
		hints = append(hints,
			fmt.Sprintf("On `agentregistry` MCP calls that take `parent`, pass `parent=%q`. Only read-only tools (`list_*`, `get_*`, `search_*`, `fetch_*`) are allowed.", parent),
			"To find skills, call `search_skills` on `agentregistry` with `filter=\"state=ACTIVE\"`, `searchString`, and `searchType=\"SEMANTIC\"` (or `\"KEYWORD\"`). Do not call `list_skills`; `search_skills` enforces per-skill IAM ACLs.",
			"`search_skills` returns metadata only. To load a skill, call `stage_skill` on `hands` with the skill `name` or short ID (not a `urn:skill:` URI or `/revisions/` path).",
			"`stage_skill` returns `SKILL.md` and extracts files under `.agents/skills/`. If `search_skills` does not return a required skill, report it unavailable instead of simulating it.",
			"For catalog MCP server lookups, call `search_mcp_servers` instead of `list_mcp_servers` with a keyword `searchString` (`mcpServerId`, `name`, or `displayName`). It is keyword-only, does not enforce per-resource IAM ACLs, and does not attach servers to this session.",
			"Skip other `agentregistry` catalog tools (agents, services, endpoints, bindings, AI applications, and skill drafts) unless the user asks to inspect the catalog.",
			"Never run host shell commands. Use `stage_skill`, `sandbox_read_file`, and `sandbox_exec` on `hands`.",
		)
	}
	if hint := outputSchema.ContextHint(); hint != "" {
		hints = append(hints, hint)
	}
	return hints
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
