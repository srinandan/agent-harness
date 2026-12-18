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

package providers

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/srinandan/agent-harness/internal/gcpauth"
)

const (
	defaultAgentRegistryBaseURL         = "https://agentregistry.googleapis.com/v1alpha"
	defaultAgentRegistryBindingsBaseURL = "https://agentregistry.googleapis.com/v1"
	defaultAgentRegistryMCPURL          = "https://agentregistry.googleapis.com/mcp"
	runtimeReferenceAttrKey             = "agentregistry.googleapis.com/system/RuntimeReference"
	maxArchiveBytes                     = 16 << 20   // 16 MiB archive cap
	maxExtractedFileBytes               = 4 << 20    // 4 MiB per file cap
	maxExtractedTotalBytes              = 16 << 20   // 16 MiB total uncompressed cap
	maxExtractedFiles                   = 256        // max regular file entries per skill archive
	maxZipEntries                       = 1024       // max total ZIP entries (including directories)
	maxToolSpecBytes                    = 150 * 1024 // 150 KiB Agent Registry TOOL_SPEC cap (ADR-0022)
	defaultMaxCachedRevisions           = 64
	defaultBindingsCacheTTL             = 60 * time.Second
	maxRegistryFetchWorkers             = 6
)

type singleflightCall[T any] struct {
	done chan struct{}
	val  T
	err  error
}

type singleflightGroup[T any] struct {
	mu    sync.Mutex
	calls map[string]*singleflightCall[T]
}

func (g *singleflightGroup[T]) Do(ctx context.Context, key string, fn func(context.Context) (T, error)) (T, error) {
	var zero T
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	g.mu.Lock()
	if g.calls == nil {
		g.calls = make(map[string]*singleflightCall[T])
	}
	if c, ok := g.calls[key]; ok {
		g.mu.Unlock()
		select {
		case <-c.done:
			return c.val, c.err
		case <-ctx.Done():
			return zero, ctx.Err()
		}
	}
	c := &singleflightCall[T]{done: make(chan struct{})}
	g.calls[key] = c
	g.mu.Unlock()

	go func() {
		defer func() {
			g.mu.Lock()
			delete(g.calls, key)
			g.mu.Unlock()
			close(c.done)
		}()
		c.val, c.err = fn(context.WithoutCancel(ctx))
	}()

	select {
	case <-c.done:
		return c.val, c.err
	case <-ctx.Done():
		return zero, ctx.Err()
	}
}

type serviceToolSpecResult struct {
	tools         []RegistryToolSpec
	authoritative bool
}

var (
	skillShortIDPattern    = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$`)
	skillFullPattern       = regexp.MustCompile(`^projects/([a-zA-Z0-9._-]+)/locations/([a-zA-Z0-9._-]+)/skills/([a-zA-Z0-9][a-zA-Z0-9._-]{0,127})$`)
	revisionNamePattern    = regexp.MustCompile(`^projects/([a-zA-Z0-9._-]+)/locations/([a-zA-Z0-9._-]+)/skills/([a-zA-Z0-9][a-zA-Z0-9._-]{0,127})/revisions/([a-zA-Z0-9][a-zA-Z0-9._-]{0,127})$`)
	serviceResourcePattern = regexp.MustCompile(`^projects/([a-zA-Z0-9-]+)/locations/([a-zA-Z0-9-]+)/services/([a-zA-Z0-9][a-zA-Z0-9._-]{0,127})$`)
)

// AgentRegistryConfig configures the Agent Registry REST and MCP provider.
type AgentRegistryConfig struct {
	ProjectID                   string
	ProjectNumber               string // optional numeric GCP project number for matching RuntimeReference URIs
	Location                    string
	BaseURL                     string
	BindingsBaseURL             string // defaults to v1 GA endpoint for bindings/agents/mcpServers
	BindingsLocation            string // regional location holding Cloud Run agents & bindings (e.g. us-central1)
	SourceAgentURN              string // optional explicit source urn:agent:... for bindings:fetchAvailable
	SourceServiceName           string // optional Cloud Run service name for auto-discovering source urn:agent:...
	MCPURL                      string
	DisableServiceToolSpecFetch bool          // opt-out of fetching Service.mcpServerSpec TOOL_SPEC via RuntimeReference
	MaxCachedRevisions          int           // defaults to 64
	BindingsCacheTTL            time.Duration // defaults to 60s; negative disables caching
	Now                         func() time.Time
	HTTPClient                  *http.Client
	Tokens                      gcpauth.TokenProvider
	Logger                      *slog.Logger
}

// AgentRegistryProvider dynamically discovers skills and bound MCP servers from
// Google Cloud Agent Registry over REST and exposes the hosted Agent Registry
// MCP server spec for lazy Brain-driven catalog search.
type AgentRegistryProvider struct {
	projectID                   string
	projectNumber               string
	location                    string
	baseURL                     string
	bindingsBaseURL             string
	bindingsLocation            string
	sourceServiceName           string
	mcpURL                      string
	disableServiceToolSpecFetch bool
	maxCachedRevisions          int
	bindingsCacheTTL            time.Duration
	nowFn                       func() time.Time
	httpClient                  *http.Client
	tokens                      gcpauth.TokenProvider
	logger                      *slog.Logger

	sourceURNMu     sync.RWMutex
	staticSourceURN string
	sourceURN       string

	bindingsMu       sync.Mutex
	cachedBindings   []MCPServerConfig
	bindingsCachedAt time.Time
	hasBindingsCache bool

	cacheMu    sync.Mutex
	cache      map[string]map[string][]byte // immutable revision name -> extracted files
	cacheOrder []string                     // LRU order (oldest first)

	revisionSF singleflightGroup[map[string][]byte]
	toolSpecSF singleflightGroup[serviceToolSpecResult]
}

// NewAgentRegistryProvider constructs an Agent Registry dynamic provider.
func NewAgentRegistryProvider(cfg AgentRegistryConfig) (*AgentRegistryProvider, error) {
	projectID := strings.TrimSpace(cfg.ProjectID)
	if projectID == "" {
		return nil, fmt.Errorf("agent registry provider: project_id is required")
	}
	projectNumber := strings.TrimSpace(cfg.ProjectNumber)
	if projectNumber != "" && !gcpauth.IsProjectNumber(projectNumber) {
		return nil, fmt.Errorf("agent registry provider: project_number must be numeric")
	}
	loc := strings.TrimSpace(cfg.Location)
	if loc == "" {
		loc = "global"
	}
	baseURL := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	if baseURL == "" {
		baseURL = defaultAgentRegistryBaseURL
	}
	bindingsBaseURL := strings.TrimRight(strings.TrimSpace(cfg.BindingsBaseURL), "/")
	if bindingsBaseURL == "" {
		if strings.TrimSpace(cfg.BaseURL) != "" {
			bindingsBaseURL = baseURL
		} else {
			bindingsBaseURL = defaultAgentRegistryBindingsBaseURL
		}
	}
	bindingsLoc := strings.TrimSpace(cfg.BindingsLocation)
	if bindingsLoc == "" {
		bindingsLoc = loc
	}
	mcpURL := strings.TrimSpace(cfg.MCPURL)
	if mcpURL == "" {
		mcpURL = defaultAgentRegistryMCPURL
	}
	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	tokens := cfg.Tokens
	if tokens == nil {
		tokens = gcpauth.NewADCTokenProvider()
	}
	maxCached := cfg.MaxCachedRevisions
	if maxCached <= 0 {
		maxCached = defaultMaxCachedRevisions
	}
	bindingsTTL := cfg.BindingsCacheTTL
	if bindingsTTL == 0 {
		bindingsTTL = defaultBindingsCacheTTL
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	staticSourceURN := strings.TrimSpace(cfg.SourceAgentURN)
	return &AgentRegistryProvider{
		projectID:                   projectID,
		projectNumber:               projectNumber,
		location:                    loc,
		baseURL:                     baseURL,
		bindingsBaseURL:             bindingsBaseURL,
		bindingsLocation:            bindingsLoc,
		staticSourceURN:             staticSourceURN,
		sourceURN:                   staticSourceURN,
		sourceServiceName:           strings.TrimSpace(cfg.SourceServiceName),
		mcpURL:                      mcpURL,
		disableServiceToolSpecFetch: cfg.DisableServiceToolSpecFetch,
		maxCachedRevisions:          maxCached,
		bindingsCacheTTL:            bindingsTTL,
		nowFn:                       nowFn,
		httpClient:                  client,
		tokens:                      tokens,
		logger:                      logger,
		cache:                       make(map[string]map[string][]byte),
	}, nil
}

// MCPServerSpec returns the hosted Agent Registry MCP server configuration
// using platform_adc authentication so the loopback MCP Auth Proxy injects a
// fresh Agent Identity bearer token per request instead of freezing static
// Authorization headers inside ACP session/new (ADR-0014).
func (p *AgentRegistryProvider) MCPServerSpec(_ context.Context) (MCPServerConfig, error) {
	return MCPServerConfig{
		Name:         "agentregistry",
		URL:          p.mcpURL,
		AuthMode:     "platform_adc",
		QuotaProject: p.projectID,
	}, nil
}

type arListSkillsResponse struct {
	Skills        []arSkill `json:"skills"`
	NextPageToken string    `json:"nextPageToken"`
}

type arSkill struct {
	Name            string `json:"name"`
	UID             string `json:"uid"`
	SkillID         string `json:"skillId"`
	DisplayName     string `json:"displayName"`
	Description     string `json:"description"`
	TargetState     string `json:"targetState"`
	DefaultRevision string `json:"defaultRevision"`
}

// ListSkills fetches all enabled skills and downloads their immutable revision
// ZIP archives from Agent Registry using a bounded worker pool.
func (p *AgentRegistryProvider) ListSkills(ctx context.Context) ([]Skill, error) {
	endpoint := fmt.Sprintf("%s/projects/%s/locations/%s/skills", p.baseURL, p.projectID, p.location)
	var enabled []arSkill
	pageToken := ""

	for {
		var page arListSkillsResponse
		if err := p.getJSON(ctx, endpoint, pageToken, &page); err != nil {
			return nil, fmt.Errorf("agent registry list skills: %w", err)
		}
		for _, item := range page.Skills {
			if item.TargetState == "TARGET_STATE_DISABLED" || item.DefaultRevision == "" {
				continue
			}
			enabled = append(enabled, item)
		}
		if page.NextPageToken == "" {
			break
		}
		pageToken = page.NextPageToken
	}
	if len(enabled) == 0 {
		return nil, nil
	}

	out := make([]Skill, len(enabled))
	workCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	workers := min(maxRegistryFetchWorkers, len(enabled))
	jobs := make(chan int, len(enabled))
	for i := range enabled {
		jobs <- i
	}
	close(jobs)

	var (
		wg       sync.WaitGroup
		errOnce  sync.Once
		firstErr error
	)
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for idx := range jobs {
				if workCtx.Err() != nil {
					return
				}
				item := enabled[idx]
				files, err := p.fetchRevisionFiles(workCtx, item.DefaultRevision)
				if err != nil {
					errOnce.Do(func() {
						firstErr = fmt.Errorf("fetch skill revision %q: %w", item.DefaultRevision, err)
						cancel()
					})
					return
				}
				out[idx] = Skill{
					Name:        normalizeSkillName(shortResourceID(item.Name)),
					UID:         item.UID,
					SkillID:     item.SkillID,
					DisplayName: item.DisplayName,
					Description: item.Description,
					Revision:    item.DefaultRevision,
					RevisionID:  ShortRevisionID(item.DefaultRevision),
					Source:      "agent-registry",
					Files:       files,
				}
			}
		}()
	}
	wg.Wait()
	if firstErr != nil {
		return nil, firstErr
	}
	return out, nil
}

// GetSkill resolves a single skill by short ID, private-<id>, or full resource
// name, verifies it is not disabled, and downloads/caches its revision ZIP.
func (p *AgentRegistryProvider) GetSkill(ctx context.Context, skillID string) (Skill, error) {
	id := strings.TrimSpace(skillID)
	if id == "" {
		return Skill{}, fmt.Errorf("agent registry skill %q: %w", skillID, ErrSkillNotFound)
	}

	candidates, err := p.skillResourceCandidates(id)
	if err != nil {
		return Skill{}, fmt.Errorf("agent registry skill %q: %w", skillID, err)
	}
	var item arSkill
	var found bool
	var lastForbiddenErr error
	for i, resName := range candidates {
		endpoint := fmt.Sprintf("%s/%s", p.baseURL, strings.TrimLeft(resName, "/"))
		err := p.getJSON(ctx, endpoint, "", &item)
		if err == nil {
			found = true
			break
		}
		var httpErr *httpStatusError
		if errors.As(err, &httpErr) && httpErr.status == http.StatusNotFound {
			continue
		}
		if errors.As(err, &httpErr) && httpErr.status == http.StatusForbidden && i < len(candidates)-1 {
			lastForbiddenErr = err
			continue
		}
		return Skill{}, fmt.Errorf("agent registry get skill %q: %w", skillID, err)
	}
	if !found {
		if lastForbiddenErr != nil {
			return Skill{}, fmt.Errorf("agent registry get skill %q: %w", skillID, lastForbiddenErr)
		}
		return Skill{}, fmt.Errorf("agent registry skill %q: %w", skillID, ErrSkillNotFound)
	}
	if item.TargetState == "TARGET_STATE_DISABLED" || item.DefaultRevision == "" {
		return Skill{}, fmt.Errorf("agent registry skill %q: %w", skillID, ErrSkillNotFound)
	}

	files, err := p.fetchRevisionFiles(ctx, item.DefaultRevision)
	if err != nil {
		return Skill{}, fmt.Errorf("fetch skill revision %q: %w", item.DefaultRevision, err)
	}
	return Skill{
		Name:        normalizeSkillName(shortResourceID(item.Name)),
		UID:         item.UID,
		SkillID:     item.SkillID,
		DisplayName: item.DisplayName,
		Description: item.Description,
		Revision:    item.DefaultRevision,
		RevisionID:  ShortRevisionID(item.DefaultRevision),
		Source:      "agent-registry",
		Files:       files,
	}, nil
}

func (p *AgentRegistryProvider) skillResourceCandidates(id string) ([]string, error) {
	if strings.HasPrefix(id, "projects/") {
		m := skillFullPattern.FindStringSubmatch(id)
		if m == nil || m[1] != p.projectID || m[2] != p.location {
			return nil, fmt.Errorf("invalid skill resource name (must belong to projects/%s/locations/%s): %w", p.projectID, p.location, ErrSkillNotFound)
		}
		return []string{id}, nil
	}
	if !skillShortIDPattern.MatchString(id) || id == "." || id == ".." || strings.Contains(id, "..") {
		return nil, fmt.Errorf("invalid skill_id format: %w", ErrSkillNotFound)
	}
	prefix := fmt.Sprintf("projects/%s/locations/%s/skills/", p.projectID, p.location)
	if strings.HasPrefix(id, "private-") {
		return []string{prefix + id}, nil
	}
	return []string{prefix + id, prefix + "private-" + id}, nil
}

type httpStatusError struct {
	status int
	url    string
	body   string
}

const maxHTTPErrorBodyBytes = 1024

func (e *httpStatusError) Error() string {
	body := e.body
	if len(body) > maxHTTPErrorBodyBytes {
		body = body[:maxHTTPErrorBodyBytes] + "...(truncated)"
	}
	return fmt.Sprintf("GET %s returned HTTP %d: %s", e.url, e.status, body)
}

type arListMCPServersResponse struct {
	MCPServers    []arMCPServer `json:"mcpServers"`
	NextPageToken string        `json:"nextPageToken"`
}

type arMCPServer struct {
	Name        string                     `json:"name"`
	MCPServerID string                     `json:"mcpServerId"`
	DisplayName string                     `json:"displayName"`
	Interfaces  []arInterface              `json:"interfaces"`
	Tools       []arMCPTool                `json:"tools"`
	Attributes  map[string]json.RawMessage `json:"attributes"`
}

type arMCPTool struct {
	Name         string         `json:"name"`
	Description  string         `json:"description,omitempty"`
	InputSchema  map[string]any `json:"inputSchema,omitempty"`
	OutputSchema map[string]any `json:"outputSchema,omitempty"`
	Annotations  map[string]any `json:"annotations,omitempty"`
	Meta         map[string]any `json:"_meta,omitempty"`
}

type arService struct {
	Name          string           `json:"name"`
	MCPServerSpec *arMCPServerSpec `json:"mcpServerSpec,omitempty"`
}

type arMCPServerSpec struct {
	Type    string          `json:"type"`
	Content json.RawMessage `json:"content,omitempty"`
}

type arInterface struct {
	URL             string `json:"url"`
	ProtocolBinding string `json:"protocolBinding"`
}

type arListAgentsResponse struct {
	Agents        []arAgent `json:"agents"`
	NextPageToken string    `json:"nextPageToken"`
}

type arAgent struct {
	Name        string                     `json:"name"`
	AgentID     string                     `json:"agentId"`
	DisplayName string                     `json:"displayName"`
	Attributes  map[string]json.RawMessage `json:"attributes"`
}

type arFetchAvailableBindingsResponse struct {
	Bindings      []arBinding `json:"bindings"`
	NextPageToken string      `json:"nextPageToken"`
}

type arBinding struct {
	Name                string                 `json:"name"`
	DisplayName         string                 `json:"displayName"`
	Source              *arBindingEndpoint     `json:"source"`
	Target              *arBindingEndpoint     `json:"target"`
	AuthProviderBinding *arAuthProviderBinding `json:"authProviderBinding"`
}

type arBindingEndpoint struct {
	Identifier string `json:"identifier"`
}

type arAuthProviderBinding struct {
	AuthProvider string   `json:"authProvider"`
	Scopes       []string `json:"scopes"`
	ContinueURI  string   `json:"continueUri"`
}

// BoundToolProvider returns a ToolProvider backed by Agent Registry Bindings
// (`bindings:fetchAvailable`) for this agent's source URN, joining each bound
// `urn:mcp:...` target with its MCP server URL and `authProviderBinding`.
func (p *AgentRegistryProvider) BoundToolProvider() ToolProvider {
	return boundMCPToolProvider{p: p}
}

type boundMCPToolProvider struct {
	p *AgentRegistryProvider
}

func (b boundMCPToolProvider) ListMCPServers(ctx context.Context) ([]MCPServerConfig, error) {
	return b.p.ListBoundMCPServers(ctx)
}

// InvalidateBindingsCache clears the cached ListBoundMCPServers result so the
// next discovery call fetches fresh bindings from Agent Registry.
func (p *AgentRegistryProvider) InvalidateBindingsCache() {
	if p == nil {
		return
	}
	p.bindingsMu.Lock()
	p.cachedBindings = nil
	p.bindingsCachedAt = time.Time{}
	p.hasBindingsCache = false
	p.bindingsMu.Unlock()

	p.sourceURNMu.Lock()
	p.sourceURN = p.staticSourceURN
	p.sourceURNMu.Unlock()
}

// ListBoundMCPServers queries Agent Registry `bindings:fetchAvailable` for this
// agent's source URN and resolves bound `urn:mcp:...` targets into
// MCPServerConfigs populated with AuthProviderID, Scopes, ContinueURI, and
// AuthMode ("obo" for scoped/3LO bindings, "auth_manager" for API-key/2LO
// bindings, "none" when no authProviderBinding is attached). Results are cached
// for BindingsCacheTTL (default 60s) to avoid repeated paginated REST fan-out
// on every warm turn.
func (p *AgentRegistryProvider) ListBoundMCPServers(ctx context.Context) ([]MCPServerConfig, error) {
	if p.bindingsCacheTTL > 0 {
		now := p.nowFn()
		p.bindingsMu.Lock()
		if p.hasBindingsCache && now.Sub(p.bindingsCachedAt) < p.bindingsCacheTTL {
			cloned := cloneMCPConfigs(p.cachedBindings)
			p.bindingsMu.Unlock()
			return cloned, nil
		}
		p.bindingsMu.Unlock()
	}

	sourceURN, err := p.resolveSourceAgentURN(ctx)
	if err != nil {
		return nil, err
	}
	if sourceURN == "" {
		return []MCPServerConfig{}, nil
	}

	bindings, err := p.fetchAvailableBindings(ctx, sourceURN)
	if err != nil {
		return nil, err
	}
	var mcpBindings []arBinding
	for _, b := range bindings {
		if b.Target != nil && strings.HasPrefix(strings.TrimSpace(b.Target.Identifier), "urn:mcp:") {
			mcpBindings = append(mcpBindings, b)
		}
	}
	if len(mcpBindings) == 0 {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		p.storeBindingsCache([]MCPServerConfig{})
		return []MCPServerConfig{}, nil
	}

	targetURNs := make([]string, 0, len(mcpBindings))
	seenURNs := make(map[string]struct{}, len(mcpBindings))
	for _, b := range mcpBindings {
		if id := strings.TrimSpace(b.Target.Identifier); id != "" {
			if _, dup := seenURNs[id]; !dup {
				seenURNs[id] = struct{}{}
				targetURNs = append(targetURNs, id)
			}
		}
	}
	serversByURN, err := p.indexMCPServersByURN(ctx, targetURNs)
	if err != nil {
		return nil, err
	}

	type resolvedBinding struct {
		binding arBinding
		srv     arMCPServer
		httpURL string
	}
	candidates := make([]resolvedBinding, 0, len(mcpBindings))
	for _, b := range mcpBindings {
		targetURN := strings.TrimSpace(b.Target.Identifier)
		srv, ok := serversByURN[targetURN]
		if !ok {
			continue
		}
		httpURL := firstHTTPURL(srv.Interfaces)
		if httpURL == "" {
			continue
		}
		candidates = append(candidates, resolvedBinding{
			binding: b,
			srv:     srv,
			httpURL: httpURL,
		})
	}

	out := make([]MCPServerConfig, len(candidates))
	var hadTransientErr atomic.Bool
	if len(candidates) > 0 {
		workers := min(maxRegistryFetchWorkers, len(candidates))
		jobs := make(chan int, len(candidates))
		for i := range candidates {
			jobs <- i
		}
		close(jobs)

		var wg sync.WaitGroup
		for range workers {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for idx := range jobs {
					if ctx.Err() != nil {
						return
					}
					c := candidates[idx]
					tools, specSource, authoritative, transient := p.resolveMCPServerTools(ctx, c.srv)
					if transient {
						hadTransientErr.Store(true)
					}
					spec := MCPServerConfig{
						Name:                    boundMCPServerName(c.srv),
						URL:                     c.httpURL,
						CloudRunIAM:             isCloudRunHost(c.httpURL),
						RegistryManaged:         true,
						RegistrySpecSource:      specSource,
						HasAuthoritativeSchemas: authoritative,
						RegistryTools:           tools,
					}
					if c.binding.AuthProviderBinding != nil && strings.TrimSpace(c.binding.AuthProviderBinding.AuthProvider) != "" {
						spec.AuthProviderID = strings.TrimSpace(c.binding.AuthProviderBinding.AuthProvider)
						spec.Scopes = append([]string(nil), c.binding.AuthProviderBinding.Scopes...)
						spec.ContinueURI = strings.TrimSpace(c.binding.AuthProviderBinding.ContinueURI)
						if len(spec.Scopes) > 0 || spec.ContinueURI != "" {
							spec.AuthMode = "obo"
						} else {
							spec.AuthMode = "auth_manager"
							p.logger.WarnContext(ctx, "agent registry binding has no scopes or continue_uri; classified as agent-scoped auth_manager (pass --auth-provider-binding-scopes for per-user 3LO OBO)",
								"server_name", spec.Name,
								"auth_provider_id", spec.AuthProviderID,
							)
						}
					}
					out[idx] = spec
				}
			}()
		}
		wg.Wait()
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if !hadTransientErr.Load() {
		p.storeBindingsCache(out)
	}
	return out, nil
}

func (p *AgentRegistryProvider) storeBindingsCache(items []MCPServerConfig) {
	if p.bindingsCacheTTL <= 0 {
		return
	}
	p.bindingsMu.Lock()
	p.cachedBindings = cloneMCPConfigs(items)
	p.bindingsCachedAt = p.nowFn()
	p.hasBindingsCache = true
	p.bindingsMu.Unlock()
}

func cloneMCPConfigs(src []MCPServerConfig) []MCPServerConfig {
	out := make([]MCPServerConfig, len(src))
	for i, c := range src {
		cp := c
		if len(c.Headers) > 0 {
			cp.Headers = make(map[string]string, len(c.Headers))
			for k, v := range c.Headers {
				cp.Headers[k] = v
			}
		}
		if len(c.ForwardHeaders) > 0 {
			cp.ForwardHeaders = append([]string(nil), c.ForwardHeaders...)
		}
		if len(c.Scopes) > 0 {
			cp.Scopes = append([]string(nil), c.Scopes...)
		}
		if len(c.RegistryTools) > 0 {
			cp.RegistryTools = cloneRegistryTools(c.RegistryTools)
		}
		out[i] = cp
	}
	return out
}

func cloneRegistryTools(src []RegistryToolSpec) []RegistryToolSpec {
	out := make([]RegistryToolSpec, len(src))
	for i, t := range src {
		out[i] = RegistryToolSpec{
			Name:         t.Name,
			Description:  t.Description,
			InputSchema:  deepCloneMap(t.InputSchema),
			OutputSchema: deepCloneMap(t.OutputSchema),
			Annotations:  deepCloneMap(t.Annotations),
			Meta:         deepCloneMap(t.Meta),
		}
	}
	return out
}

func deepCloneMap(src map[string]any) map[string]any {
	if src == nil {
		return nil
	}
	out := make(map[string]any, len(src))
	for k, v := range src {
		out[k] = deepCloneValue(v)
	}
	return out
}

func deepCloneValue(v any) any {
	switch x := v.(type) {
	case map[string]any:
		return deepCloneMap(x)
	case []any:
		cp := make([]any, len(x))
		for i, elem := range x {
			cp[i] = deepCloneValue(elem)
		}
		return cp
	default:
		return v
	}
}

func (p *AgentRegistryProvider) resolveMCPServerTools(ctx context.Context, srv arMCPServer) ([]RegistryToolSpec, string, bool, bool) {
	hadTransientErr := false
	if !p.disableServiceToolSpecFetch {
		svcResource, uri, reason, ok := p.parseServiceResourceName(srv.Attributes)
		switch {
		case ok:
			tools, authoritative, err := p.fetchServiceToolSpec(ctx, svcResource)
			if err != nil {
				if ctx.Err() != nil || isTransientToolSpecError(err) {
					hadTransientErr = true
				}
				p.logger.WarnContext(ctx, "agent registry service TOOL_SPEC lookup failed; falling back to McpServer.tools",
					"server_name", boundMCPServerName(srv),
					"service_resource", svcResource,
					"error", err,
				)
			} else if len(tools) > 0 {
				return tools, "service_tool_spec", authoritative, false
			}
		case reason == "non_service_runtime_reference":
			p.logger.DebugContext(ctx, "agent registry McpServer RuntimeReference does not point to an Agent Registry Service; skipping TOOL_SPEC lookup",
				"server_name", boundMCPServerName(srv),
				"runtime_reference_uri", uri,
				"reason", reason,
			)
		case reason == "project_mismatch" && p.projectNumber == "":
			p.logger.WarnContext(ctx, "agent registry McpServer RuntimeReference rejected; falling back to McpServer.tools",
				"server_name", boundMCPServerName(srv),
				"runtime_reference_uri", uri,
				"reason", reason,
				"project_id", p.projectID,
				"project_number_configured", false,
				"hint", "set GOOGLE_CLOUD_PROJECT_NUMBER if Agent Registry emits numeric project numbers",
			)
		case reason != "":
			p.logger.WarnContext(ctx, "agent registry McpServer RuntimeReference rejected; falling back to McpServer.tools",
				"server_name", boundMCPServerName(srv),
				"runtime_reference_uri", uri,
				"reason", reason,
				"project_id", p.projectID,
				"project_number_configured", p.projectNumber != "",
			)
		}
	}
	if tools := normalizeRegistryTools(srv.Tools); len(tools) > 0 {
		return tools, "mcp_server_tools", allToolsHaveInputSchema(tools), hadTransientErr
	}
	return nil, "none", false, hadTransientErr
}

func isTransientToolSpecError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) ||
		errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}
	var httpErr *httpStatusError
	if errors.As(err, &httpErr) {
		return httpErr.status == http.StatusTooManyRequests ||
			httpErr.status == http.StatusRequestTimeout ||
			httpErr.status >= http.StatusInternalServerError
	}
	var netErr net.Error
	return errors.As(err, &netErr)
}

func (p *AgentRegistryProvider) matchesProject(project string) bool {
	if project == "" {
		return false
	}
	if project == p.projectID {
		return true
	}
	return p.projectNumber != "" && project == p.projectNumber
}

func extractRuntimeReferenceURI(attrs map[string]json.RawMessage) (string, bool, error) {
	if len(attrs) == 0 {
		return "", false, nil
	}
	rawRef, ok := attrs[runtimeReferenceAttrKey]
	if !ok {
		return "", false, nil
	}
	var ref struct {
		URI string `json:"uri"`
	}
	if err := json.Unmarshal(rawRef, &ref); err != nil {
		return "", true, err
	}
	return strings.TrimSpace(ref.URI), true, nil
}

func (p *AgentRegistryProvider) extractServiceResourceName(attrs map[string]json.RawMessage) (string, bool) {
	rel, _, _, ok := p.parseServiceResourceName(attrs)
	return rel, ok
}

func (p *AgentRegistryProvider) parseServiceResourceName(attrs map[string]json.RawMessage) (resource, uri, reason string, ok bool) {
	uri, present, err := extractRuntimeReferenceURI(attrs)
	if !present {
		return "", "", "", false
	}
	if err != nil {
		return "", "", "malformed_runtime_reference", false
	}
	if uri == "" {
		return "", "", "empty_runtime_reference_uri", false
	}
	const prefix = "//agentregistry.googleapis.com/"
	rel, hasPrefix := strings.CutPrefix(uri, prefix)
	if !hasPrefix {
		return "", uri, "non_service_runtime_reference", false
	}
	rel = strings.TrimLeft(rel, "/")
	m := serviceResourcePattern.FindStringSubmatch(rel)
	if m == nil || strings.Contains(m[3], "..") {
		return "", uri, "invalid_service_resource", false
	}
	if !p.matchesProject(m[1]) {
		return "", uri, "project_mismatch", false
	}
	loc := m[2]
	if loc != p.bindingsLocation && loc != p.location && loc != "global" {
		return "", uri, "location_mismatch", false
	}
	return rel, uri, "", true
}

func (p *AgentRegistryProvider) fetchServiceToolSpec(ctx context.Context, serviceResource string) ([]RegistryToolSpec, bool, error) {
	res, err := p.toolSpecSF.Do(ctx, serviceResource, func(sfCtx context.Context) (serviceToolSpecResult, error) {
		endpoint := fmt.Sprintf("%s/%s", p.bindingsBaseURL, serviceResource)
		body, err := p.doGet(sfCtx, endpoint)
		if err != nil {
			return serviceToolSpecResult{}, err
		}
		var svc arService
		if err := json.Unmarshal(body, &svc); err != nil {
			return serviceToolSpecResult{}, fmt.Errorf("decode service %s: %w", serviceResource, err)
		}
		if svc.MCPServerSpec == nil || !strings.EqualFold(strings.TrimSpace(svc.MCPServerSpec.Type), "TOOL_SPEC") {
			return serviceToolSpecResult{}, nil
		}
		rawSpec := bytes.TrimSpace(svc.MCPServerSpec.Content)
		if len(rawSpec) == 0 || bytes.Equal(rawSpec, []byte("null")) {
			return serviceToolSpecResult{}, nil
		}
		if len(rawSpec) > maxToolSpecBytes {
			return serviceToolSpecResult{}, fmt.Errorf("service %s TOOL_SPEC exceeds %d-byte cap (%d bytes)", serviceResource, maxToolSpecBytes, len(rawSpec))
		}
		tools, err := parseToolSpecContent(rawSpec)
		if err != nil {
			return serviceToolSpecResult{}, fmt.Errorf("parse service %s TOOL_SPEC: %w", serviceResource, err)
		}
		return serviceToolSpecResult{
			tools:         tools,
			authoritative: allToolsHaveInputSchema(tools),
		}, nil
	})
	if err != nil {
		return nil, false, err
	}
	if len(res.tools) == 0 {
		return nil, false, nil
	}
	return cloneRegistryTools(res.tools), res.authoritative, nil
}

func parseToolSpecContent(raw []byte) ([]RegistryToolSpec, error) {
	var direct struct {
		Tools  []arMCPTool `json:"tools"`
		Result *struct {
			Tools []arMCPTool `json:"tools"`
		} `json:"result,omitempty"`
	}
	if err := json.Unmarshal(raw, &direct); err != nil {
		return nil, err
	}
	items := direct.Tools
	if len(items) == 0 && direct.Result != nil {
		items = direct.Result.Tools
	}
	return normalizeRegistryTools(items), nil
}

func normalizeRegistryTools(items []arMCPTool) []RegistryToolSpec {
	if len(items) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(items))
	out := make([]RegistryToolSpec, 0, len(items))
	for _, item := range items {
		name := strings.TrimSpace(item.Name)
		if name == "" {
			continue
		}
		if _, dup := seen[name]; dup {
			continue
		}
		seen[name] = struct{}{}
		out = append(out, RegistryToolSpec{
			Name:         name,
			Description:  item.Description,
			InputSchema:  deepCloneMap(item.InputSchema),
			OutputSchema: deepCloneMap(item.OutputSchema),
			Annotations:  deepCloneMap(item.Annotations),
			Meta:         deepCloneMap(item.Meta),
		})
	}
	return out
}

func allToolsHaveInputSchema(tools []RegistryToolSpec) bool {
	if len(tools) == 0 {
		return false
	}
	for _, t := range tools {
		if len(t.InputSchema) == 0 {
			return false
		}
	}
	return true
}

func (p *AgentRegistryProvider) resolveSourceAgentURN(ctx context.Context) (string, error) {
	p.sourceURNMu.RLock()
	cached := p.sourceURN
	p.sourceURNMu.RUnlock()
	if cached != "" {
		return cached, nil
	}
	if p.sourceServiceName == "" {
		return "", nil
	}

	endpoint := fmt.Sprintf("%s/projects/%s/locations/%s/agents", p.bindingsBaseURL, p.projectID, p.bindingsLocation)
	pageToken := ""
	svcSuffix := "/services/" + p.sourceServiceName
	var fallbackURN string
	for {
		var page arListAgentsResponse
		if err := p.getJSON(ctx, endpoint, pageToken, &page); err != nil {
			return "", fmt.Errorf("agent registry list agents for source URN: %w", err)
		}
		for _, ag := range page.Agents {
			agentID := strings.TrimSpace(ag.AgentID)
			if agentID == "" {
				continue
			}
			// Pass 1: prefer an exact Cloud Run RuntimeReference pinned to this
			// project and configured location(s).
			if p.matchesExactServiceAgent(ag, p.sourceServiceName, p.bindingsLocation, p.location) {
				p.sourceURNMu.Lock()
				p.sourceURN = agentID
				p.sourceURNMu.Unlock()
				return agentID, nil
			}
			// Pass 2 candidate: retain the first fallback suffix/displayName/ID match.
			if fallbackURN == "" && matchesServiceAgent(ag, p.sourceServiceName, svcSuffix) {
				fallbackURN = agentID
			}
		}
		if page.NextPageToken == "" {
			break
		}
		pageToken = page.NextPageToken
	}
	if fallbackURN != "" {
		p.sourceURNMu.Lock()
		p.sourceURN = fallbackURN
		p.sourceURNMu.Unlock()
		return fallbackURN, nil
	}
	return "", nil
}

func (p *AgentRegistryProvider) matchesExactServiceAgent(ag arAgent, serviceName string, locations ...string) bool {
	if serviceName == "" {
		return false
	}
	uri, present, err := extractRuntimeReferenceURI(ag.Attributes)
	if !present || err != nil {
		return false
	}
	rel, ok := strings.CutPrefix(strings.TrimRight(uri, "/"), "//run.googleapis.com/")
	if !ok {
		return false
	}
	m := serviceResourcePattern.FindStringSubmatch(rel)
	if m == nil || !p.matchesProject(m[1]) || m[3] != serviceName || strings.Contains(m[3], "..") {
		return false
	}
	return slices.Contains(locations, m[2])
}

func matchesServiceAgent(ag arAgent, serviceName, svcSuffix string) bool {
	if uri, present, err := extractRuntimeReferenceURI(ag.Attributes); present && err == nil && strings.HasSuffix(strings.TrimRight(uri, "/"), svcSuffix) {
		return true
	}
	return strings.EqualFold(strings.TrimSpace(ag.DisplayName), serviceName) ||
		strings.EqualFold(shortResourceID(ag.Name), serviceName)
}

func (p *AgentRegistryProvider) fetchAvailableBindings(ctx context.Context, sourceURN string) ([]arBinding, error) {
	base := fmt.Sprintf("%s/projects/%s/locations/%s/bindings:fetchAvailable", p.bindingsBaseURL, p.projectID, p.bindingsLocation)
	var out []arBinding
	pageToken := ""
	for {
		q := url.Values{}
		q.Set("sourceIdentifier", sourceURN)
		if pageToken != "" {
			q.Set("pageToken", pageToken)
		}
		var page arFetchAvailableBindingsResponse
		body, err := p.doGet(ctx, base+"?"+q.Encode())
		if err != nil {
			return nil, fmt.Errorf("agent registry fetchAvailableBindings: %w", err)
		}
		if err := json.Unmarshal(body, &page); err != nil {
			return nil, fmt.Errorf("decode agent registry bindings: %w", err)
		}
		out = append(out, page.Bindings...)
		if page.NextPageToken == "" {
			break
		}
		pageToken = page.NextPageToken
	}
	return out, nil
}

const maxSearchURNsPerBatch = 10

type arSearchMCPServersRequest struct {
	SearchString string `json:"searchString,omitempty"`
	PageSize     int    `json:"pageSize,omitempty"`
	PageToken    string `json:"pageToken,omitempty"`
}

func isSafeSearchURN(urn string) bool {
	if urn == "" {
		return false
	}
	for _, r := range urn {
		if r <= 0x20 || r == 0x7f || r == '"' || r == '\\' {
			return false
		}
	}
	return true
}

func isSearchUnsupported(err error) bool {
	var statusErr *httpStatusError
	if !errors.As(err, &statusErr) {
		return false
	}
	return statusErr.status == http.StatusNotFound ||
		statusErr.status == http.StatusMethodNotAllowed ||
		statusErr.status == http.StatusNotImplemented
}

func (p *AgentRegistryProvider) indexMCPServersByURN(ctx context.Context, targetURNs []string) (map[string]arMCPServer, error) {
	index := make(map[string]arMCPServer, len(targetURNs))
	remaining := make(map[string]struct{}, len(targetURNs))
	allSafe := true
	for _, raw := range targetURNs {
		id := strings.TrimSpace(raw)
		if id == "" {
			continue
		}
		if !isSafeSearchURN(id) {
			allSafe = false
		}
		remaining[id] = struct{}{}
	}
	if len(remaining) == 0 {
		return index, nil
	}

	locations := []string{p.bindingsLocation}
	if p.location != "" && p.location != p.bindingsLocation {
		locations = append(locations, p.location)
	}
	for _, loc := range locations {
		if len(remaining) == 0 {
			break
		}
		if !allSafe {
			if err := p.listMCPServersInLocation(ctx, loc, index, remaining); err != nil {
				return nil, err
			}
			continue
		}
		if err := p.searchMCPServersByURNInLocation(ctx, loc, index, remaining); err != nil {
			if isSearchUnsupported(err) {
				if listErr := p.listMCPServersInLocation(ctx, loc, index, remaining); listErr != nil {
					return nil, listErr
				}
				continue
			}
			return nil, err
		}
	}
	return index, nil
}

func (p *AgentRegistryProvider) searchMCPServersByURNInLocation(ctx context.Context, loc string, index map[string]arMCPServer, remaining map[string]struct{}) error {
	urns := make([]string, 0, len(remaining))
	for id := range remaining {
		urns = append(urns, id)
	}
	sort.Strings(urns)

	endpoint := fmt.Sprintf("%s/projects/%s/locations/%s/mcpServers:search", p.bindingsBaseURL, p.projectID, loc)
	for start := 0; start < len(urns); start += maxSearchURNsPerBatch {
		end := min(start+maxSearchURNsPerBatch, len(urns))
		batch := urns[start:end]
		clauses := make([]string, 0, len(batch))
		for _, id := range batch {
			clauses = append(clauses, fmt.Sprintf(`mcpServerId="%s"`, id))
		}
		searchString := strings.Join(clauses, " OR ")
		pageToken := ""
		for {
			var page arListMCPServersResponse
			reqBody := arSearchMCPServersRequest{
				SearchString: searchString,
				PageSize:     100,
				PageToken:    pageToken,
			}
			if err := p.postJSON(ctx, endpoint, reqBody, &page); err != nil {
				return fmt.Errorf("agent registry search mcpServers (%s): %w", loc, err)
			}
			for _, srv := range page.MCPServers {
				if id := strings.TrimSpace(srv.MCPServerID); id != "" {
					index[id] = srv
					delete(remaining, id)
				}
			}
			if page.NextPageToken == "" {
				break
			}
			pageToken = page.NextPageToken
		}
	}
	return nil
}

func (p *AgentRegistryProvider) listMCPServersInLocation(ctx context.Context, loc string, index map[string]arMCPServer, remaining map[string]struct{}) error {
	endpoint := fmt.Sprintf("%s/projects/%s/locations/%s/mcpServers", p.bindingsBaseURL, p.projectID, loc)
	pageToken := ""
	for {
		var page arListMCPServersResponse
		if err := p.getJSON(ctx, endpoint, pageToken, &page); err != nil {
			return fmt.Errorf("agent registry list mcpServers (%s): %w", loc, err)
		}
		for _, srv := range page.MCPServers {
			if id := strings.TrimSpace(srv.MCPServerID); id != "" {
				index[id] = srv
				delete(remaining, id)
			}
		}
		if page.NextPageToken == "" {
			break
		}
		pageToken = page.NextPageToken
	}
	return nil
}

func normalizeMCPName(id string) string {
	return strings.ReplaceAll(strings.TrimSpace(id), "-", "_")
}

// boundMCPServerName derives a clean, model-friendly MCP server identifier from
// an Agent Registry McpServer resource. Agent Registry projects registered
// Services onto UUID resource names (e.g. "agentregistry-00000000-..."), while
// preserving the service slug as the final segment of mcpServerId
// ("urn:mcp:...:services:google-maps" -> "google_maps").
func boundMCPServerName(srv arMCPServer) string {
	if urn := strings.TrimSpace(srv.MCPServerID); urn != "" {
		if idx := strings.LastIndex(urn, ":"); idx >= 0 && idx+1 < len(urn) {
			if candidate := sanitizeMCPName(urn[idx+1:]); candidate != "" {
				return candidate
			}
		}
	}
	if candidate := sanitizeMCPName(srv.DisplayName); candidate != "" {
		return candidate
	}
	return normalizeMCPName(shortResourceID(srv.Name))
}

func sanitizeMCPName(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return ""
	}
	var b strings.Builder
	lastUnderscore := false
	for _, r := range s {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9'):
			b.WriteRune(r)
			lastUnderscore = false
		case r == '_' || r == '-' || r == ' ' || r == '.':
			if b.Len() > 0 && !lastUnderscore {
				b.WriteByte('_')
				lastUnderscore = true
			}
		}
		if b.Len() >= 64 {
			break
		}
	}
	return strings.Trim(b.String(), "_")
}

func (p *AgentRegistryProvider) fetchRevisionFiles(ctx context.Context, revision string) (map[string][]byte, error) {
	rev := strings.TrimLeft(strings.TrimSpace(revision), "/")
	if m := revisionNamePattern.FindStringSubmatch(rev); m == nil || m[1] != p.projectID || m[2] != p.location {
		return nil, fmt.Errorf("invalid skill revision resource name %q", revision)
	}
	p.cacheMu.Lock()
	if cached, ok := p.cache[rev]; ok {
		p.touchCacheOrderLocked(rev)
		cloned := cloneFileMap(cached)
		p.cacheMu.Unlock()
		return cloned, nil
	}
	p.cacheMu.Unlock()

	files, err := p.revisionSF.Do(ctx, rev, func(sfCtx context.Context) (map[string][]byte, error) {
		p.cacheMu.Lock()
		if cached, ok := p.cache[rev]; ok {
			p.touchCacheOrderLocked(rev)
			cloned := cloneFileMap(cached)
			p.cacheMu.Unlock()
			return cloned, nil
		}
		p.cacheMu.Unlock()

		mediaURL := fmt.Sprintf("%s/%s?alt=media", p.baseURL, rev)
		body, err := p.doGet(sfCtx, mediaURL)
		if err != nil {
			return nil, err
		}
		extracted, err := extractZipSafely(body)
		if err != nil {
			return nil, err
		}

		p.cacheMu.Lock()
		if _, exists := p.cache[rev]; !exists && len(p.cacheOrder) >= p.maxCachedRevisions {
			evict := p.cacheOrder[0]
			p.cacheOrder = p.cacheOrder[1:]
			delete(p.cache, evict)
		}
		p.cache[rev] = cloneFileMap(extracted)
		p.touchCacheOrderLocked(rev)
		p.cacheMu.Unlock()
		return extracted, nil
	})
	if err != nil {
		return nil, err
	}
	return cloneFileMap(files), nil
}

func (p *AgentRegistryProvider) touchCacheOrderLocked(revision string) {
	for i, k := range p.cacheOrder {
		if k == revision {
			p.cacheOrder = append(p.cacheOrder[:i], p.cacheOrder[i+1:]...)
			break
		}
	}
	p.cacheOrder = append(p.cacheOrder, revision)
}

func (p *AgentRegistryProvider) getJSON(ctx context.Context, endpoint, pageToken string, out any) error {
	reqURL := endpoint
	if pageToken != "" {
		reqURL += "?pageToken=" + url.QueryEscape(pageToken)
	}
	body, err := p.doGet(ctx, reqURL)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(body, out); err != nil {
		return fmt.Errorf("decode response from %s: %w", endpoint, err)
	}
	return nil
}

func (p *AgentRegistryProvider) postJSON(ctx context.Context, endpoint string, payload, out any) error {
	raw, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("encode request for %s: %w", endpoint, err)
	}
	body, err := p.doRequest(ctx, http.MethodPost, endpoint, raw, "application/json")
	if err != nil {
		return err
	}
	if err := json.Unmarshal(body, out); err != nil {
		return fmt.Errorf("decode response from %s: %w", endpoint, err)
	}
	return nil
}

func (p *AgentRegistryProvider) doGet(ctx context.Context, reqURL string) ([]byte, error) {
	return p.doRequest(ctx, http.MethodGet, reqURL, nil, "")
}

func (p *AgentRegistryProvider) doRequest(ctx context.Context, method, reqURL string, reqBody []byte, contentType string) ([]byte, error) {
	var bodyReader io.Reader
	if reqBody != nil {
		bodyReader = bytes.NewReader(reqBody)
	}
	req, err := http.NewRequestWithContext(ctx, method, reqURL, bodyReader)
	if err != nil {
		return nil, fmt.Errorf("build request %s: %w", reqURL, err)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	tok, err := p.tokens.AccessToken(ctx)
	if err != nil {
		return nil, err
	}
	gcpauth.ApplyAuthHeaders(req, tok, p.projectID)

	resp, err := p.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%s %s: %w", method, reqURL, err)
	}
	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxArchiveBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read response %s: %w", reqURL, err)
	}
	if len(body) > maxArchiveBytes {
		return nil, fmt.Errorf("response from %s exceeds %d bytes", reqURL, maxArchiveBytes)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, &httpStatusError{
			status: resp.StatusCode,
			url:    reqURL,
			body:   strings.TrimSpace(string(body)),
		}
	}
	return body, nil
}

// extractZipSafely unpacks a skill revision ZIP archive in memory, rejecting
// Zip Slip traversals, absolute paths, symlinks, oversized entries, and zip bombs.
func extractZipSafely(zipBytes []byte) (map[string][]byte, error) {
	zr, err := zip.NewReader(bytes.NewReader(zipBytes), int64(len(zipBytes)))
	if err != nil {
		return nil, fmt.Errorf("open skill zip archive: %w", err)
	}
	if len(zr.File) > maxZipEntries {
		return nil, fmt.Errorf("zip archive exceeds maximum entry count (%d)", maxZipEntries)
	}
	rawFiles := make(map[string][]byte)
	var totalBytes int64
	for _, f := range zr.File {
		if strings.ContainsAny(f.Name, "\\\x00") {
			return nil, fmt.Errorf("zip archive contains unsafe path %q", f.Name)
		}
		mode := f.Mode()
		if mode&fs.ModeSymlink != 0 {
			return nil, fmt.Errorf("zip archive contains disallowed symlink %q", f.Name)
		}
		if f.FileInfo().IsDir() {
			continue
		}
		if len(rawFiles) >= maxExtractedFiles {
			return nil, fmt.Errorf("zip archive exceeds maximum file count (%d)", maxExtractedFiles)
		}
		if !mode.IsRegular() {
			return nil, fmt.Errorf("zip archive contains disallowed non-regular entry %q", f.Name)
		}
		clean := filepath.ToSlash(filepath.Clean(f.Name))
		if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") || strings.HasPrefix(clean, "/") {
			return nil, fmt.Errorf("zip archive contains unsafe path %q", f.Name)
		}
		if _, dup := rawFiles[clean]; dup {
			return nil, fmt.Errorf("zip archive contains duplicate path %q", clean)
		}
		rc, err := f.Open()
		if err != nil {
			return nil, fmt.Errorf("open zip entry %q: %w", f.Name, err)
		}
		remBudget := maxExtractedTotalBytes - totalBytes
		readCap := int64(maxExtractedFileBytes)
		if remBudget < readCap {
			readCap = remBudget
		}
		data, readErr := io.ReadAll(io.LimitReader(rc, readCap+1))
		_ = rc.Close()
		if readErr != nil {
			return nil, fmt.Errorf("read zip entry %q: %w", f.Name, readErr)
		}
		if len(data) > maxExtractedFileBytes {
			return nil, fmt.Errorf("zip entry %q exceeds %d bytes", f.Name, maxExtractedFileBytes)
		}
		totalBytes += int64(len(data))
		if totalBytes > maxExtractedTotalBytes {
			return nil, fmt.Errorf("zip archive total uncompressed size exceeds %d bytes", maxExtractedTotalBytes)
		}
		rawFiles[clean] = data
	}
	return stripSingleWrapperDir(rawFiles), nil
}

// stripSingleWrapperDir strips a single shared top-level directory when ZIP
// bundles wrap files as `<skill>/SKILL.md`, normalizing to `SKILL.md`.
func stripSingleWrapperDir(files map[string][]byte) map[string][]byte {
	if len(files) == 0 {
		return files
	}
	var prefix string
	for name := range files {
		parts := strings.SplitN(name, "/", 2)
		if len(parts) < 2 {
			return files
		}
		if prefix == "" {
			prefix = parts[0] + "/"
		} else if !strings.HasPrefix(name, prefix) {
			return files
		}
	}
	out := make(map[string][]byte, len(files))
	for name, data := range files {
		out[strings.TrimPrefix(name, prefix)] = data
	}
	return out
}

func shortResourceID(fullName string) string {
	return path.Base(strings.TrimRight(fullName, "/"))
}

func normalizeSkillName(id string) string {
	return strings.TrimPrefix(id, "private-")
}

func firstHTTPURL(ifaces []arInterface) string {
	for _, iface := range ifaces {
		u := strings.TrimSpace(iface.URL)
		if strings.HasPrefix(u, "https://") || strings.HasPrefix(u, "http://") {
			return u
		}
	}
	return ""
}

func isCloudRunHost(rawURL string) bool {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return false
	}
	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	return strings.HasSuffix(host, ".run.app") && len(host) > len(".run.app")
}

func cloneFileMap(src map[string][]byte) map[string][]byte {
	dst := make(map[string][]byte, len(src))
	for k, v := range src {
		dst[k] = append([]byte(nil), v...)
	}
	return dst
}
