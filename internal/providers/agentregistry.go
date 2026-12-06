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
	"net/http"
	"net/url"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/srinandan/agent-harness/internal/brain"
	"github.com/srinandan/agent-harness/internal/gcpauth"
)

const (
	defaultAgentRegistryBaseURL = "https://agentregistry.googleapis.com/v1alpha"
	defaultAgentRegistryMCPURL  = "https://agentregistry.googleapis.com/mcp"
	maxArchiveBytes             = 16 << 20 // 16 MiB archive cap
	maxExtractedFileBytes       = 4 << 20  // 4 MiB per file cap
	defaultMaxCachedRevisions   = 64
)

// AgentRegistryConfig configures the Agent Registry REST and MCP provider.
type AgentRegistryConfig struct {
	ProjectID          string
	Location           string
	BaseURL            string
	MCPURL             string
	MaxCachedRevisions int // defaults to 64
	HTTPClient         *http.Client
	Tokens             gcpauth.TokenProvider
}

// AgentRegistryProvider dynamically discovers skills and MCP servers from
// Google Cloud Agent Registry over REST and exposes the hosted Agent Registry
// MCP server spec for lazy Brain-driven catalog search.
type AgentRegistryProvider struct {
	projectID          string
	location           string
	baseURL            string
	mcpURL             string
	maxCachedRevisions int
	httpClient         *http.Client
	tokens             gcpauth.TokenProvider

	cacheMu    sync.Mutex
	cache      map[string]map[string][]byte // immutable revision name -> extracted files
	cacheOrder []string                     // LRU order (oldest first)
}

// NewAgentRegistryProvider constructs an Agent Registry dynamic provider.
func NewAgentRegistryProvider(cfg AgentRegistryConfig) (*AgentRegistryProvider, error) {
	if strings.TrimSpace(cfg.ProjectID) == "" {
		return nil, fmt.Errorf("agent registry provider: project_id is required")
	}
	loc := strings.TrimSpace(cfg.Location)
	if loc == "" {
		loc = "global"
	}
	baseURL := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	if baseURL == "" {
		baseURL = defaultAgentRegistryBaseURL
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
	return &AgentRegistryProvider{
		projectID:          cfg.ProjectID,
		location:           loc,
		baseURL:            baseURL,
		mcpURL:             mcpURL,
		maxCachedRevisions: maxCached,
		httpClient:         client,
		tokens:             tokens,
		cache:              make(map[string]map[string][]byte),
	}, nil
}

// MCPServerSpec returns an ADC-authenticated MCPServerSpec for the hosted
// Agent Registry MCP server so the Brain can search skills and MCP servers
// lazily on demand.
func (p *AgentRegistryProvider) MCPServerSpec(ctx context.Context) (brain.MCPServerSpec, error) {
	tok, err := p.tokens.AccessToken(ctx)
	if err != nil {
		return brain.MCPServerSpec{}, fmt.Errorf("agent registry mcp auth token: %w", err)
	}
	headers := map[string]string{
		"Authorization":       "Bearer " + tok,
		"x-goog-user-project": p.projectID,
	}
	return brain.MCPServerSpec{
		Name:    "agentregistry",
		URL:     p.mcpURL,
		Headers: headers,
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
// ZIP archives from Agent Registry.
func (p *AgentRegistryProvider) ListSkills(ctx context.Context) ([]Skill, error) {
	endpoint := fmt.Sprintf("%s/projects/%s/locations/%s/skills", p.baseURL, p.projectID, p.location)
	var out []Skill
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
			files, err := p.fetchRevisionFiles(ctx, item.DefaultRevision)
			if err != nil {
				return nil, fmt.Errorf("fetch skill revision %q: %w", item.DefaultRevision, err)
			}
			out = append(out, Skill{
				Name:        normalizeSkillName(shortResourceID(item.Name)),
				UID:         item.UID,
				SkillID:     item.SkillID,
				DisplayName: item.DisplayName,
				Description: item.Description,
				Revision:    item.DefaultRevision,
				RevisionID:  ShortRevisionID(item.DefaultRevision),
				Source:      "agent-registry",
				Files:       files,
			})
		}
		if page.NextPageToken == "" {
			break
		}
		pageToken = page.NextPageToken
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

	candidates := p.skillResourceCandidates(id)
	var item arSkill
	var found bool
	for _, resName := range candidates {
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
		return Skill{}, fmt.Errorf("agent registry get skill %q: %w", skillID, err)
	}
	if !found || item.TargetState == "TARGET_STATE_DISABLED" || item.DefaultRevision == "" {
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

func (p *AgentRegistryProvider) skillResourceCandidates(id string) []string {
	if strings.HasPrefix(id, "projects/") {
		return []string{id}
	}
	prefix := fmt.Sprintf("projects/%s/locations/%s/skills/", p.projectID, p.location)
	if strings.HasPrefix(id, "private-") {
		return []string{prefix + id}
	}
	return []string{prefix + id, prefix + "private-" + id}
}

type httpStatusError struct {
	status int
	url    string
	body   string
}

func (e *httpStatusError) Error() string {
	return fmt.Sprintf("GET %s returned HTTP %d: %s", e.url, e.status, e.body)
}

type arListMCPServersResponse struct {
	MCPServers    []arMCPServer `json:"mcpServers"`
	NextPageToken string        `json:"nextPageToken"`
}

type arMCPServer struct {
	Name        string        `json:"name"`
	DisplayName string        `json:"displayName"`
	Interfaces  []arInterface `json:"interfaces"`
}

type arInterface struct {
	URL             string `json:"url"`
	ProtocolBinding string `json:"protocolBinding"`
}

// ListMCPServers fetches registered MCP server endpoints from Agent Registry.
func (p *AgentRegistryProvider) ListMCPServers(ctx context.Context) ([]brain.MCPServerSpec, error) {
	endpoint := fmt.Sprintf("%s/projects/%s/locations/%s/mcpServers", p.baseURL, p.projectID, p.location)
	var out []brain.MCPServerSpec
	pageToken := ""

	for {
		var page arListMCPServersResponse
		if err := p.getJSON(ctx, endpoint, pageToken, &page); err != nil {
			return nil, fmt.Errorf("agent registry list mcpServers: %w", err)
		}
		for _, srv := range page.MCPServers {
			httpURL := firstHTTPURL(srv.Interfaces)
			if httpURL == "" {
				continue
			}
			out = append(out, brain.MCPServerSpec{
				Name: shortResourceID(srv.Name),
				URL:  httpURL,
			})
		}
		if page.NextPageToken == "" {
			break
		}
		pageToken = page.NextPageToken
	}
	return out, nil
}

func (p *AgentRegistryProvider) fetchRevisionFiles(ctx context.Context, revision string) (map[string][]byte, error) {
	p.cacheMu.Lock()
	if cached, ok := p.cache[revision]; ok {
		p.touchCacheOrderLocked(revision)
		cloned := cloneFileMap(cached)
		p.cacheMu.Unlock()
		return cloned, nil
	}
	p.cacheMu.Unlock()

	mediaURL := fmt.Sprintf("%s/%s?alt=media", p.baseURL, strings.TrimLeft(revision, "/"))
	body, err := p.doGet(ctx, mediaURL)
	if err != nil {
		return nil, err
	}
	files, err := extractZipSafely(body)
	if err != nil {
		return nil, err
	}

	p.cacheMu.Lock()
	if _, exists := p.cache[revision]; !exists && len(p.cacheOrder) >= p.maxCachedRevisions {
		evict := p.cacheOrder[0]
		p.cacheOrder = p.cacheOrder[1:]
		delete(p.cache, evict)
	}
	p.cache[revision] = cloneFileMap(files)
	p.touchCacheOrderLocked(revision)
	p.cacheMu.Unlock()
	return files, nil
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

func (p *AgentRegistryProvider) doGet(ctx context.Context, reqURL string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
	if err != nil {
		return nil, fmt.Errorf("build request %s: %w", reqURL, err)
	}
	tok, err := p.tokens.AccessToken(ctx)
	if err != nil {
		return nil, err
	}
	gcpauth.ApplyAuthHeaders(req, tok, p.projectID)

	resp, err := p.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("GET %s: %w", reqURL, err)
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
// Zip Slip traversals, absolute paths, symlinks, and oversized entries.
func extractZipSafely(zipBytes []byte) (map[string][]byte, error) {
	zr, err := zip.NewReader(bytes.NewReader(zipBytes), int64(len(zipBytes)))
	if err != nil {
		return nil, fmt.Errorf("open skill zip archive: %w", err)
	}
	rawFiles := make(map[string][]byte)
	for _, f := range zr.File {
		if f.FileInfo().IsDir() {
			continue
		}
		if f.Mode()&0o170000 == 0o120000 { // symlink
			return nil, fmt.Errorf("zip archive contains disallowed symlink %q", f.Name)
		}
		clean := filepath.ToSlash(filepath.Clean(f.Name))
		if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") || strings.HasPrefix(clean, "/") {
			return nil, fmt.Errorf("zip archive contains unsafe path %q", f.Name)
		}
		rc, err := f.Open()
		if err != nil {
			return nil, fmt.Errorf("open zip entry %q: %w", f.Name, err)
		}
		data, readErr := io.ReadAll(io.LimitReader(rc, maxExtractedFileBytes+1))
		_ = rc.Close()
		if readErr != nil {
			return nil, fmt.Errorf("read zip entry %q: %w", f.Name, readErr)
		}
		if len(data) > maxExtractedFileBytes {
			return nil, fmt.Errorf("zip entry %q exceeds %d bytes", f.Name, maxExtractedFileBytes)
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

func cloneFileMap(src map[string][]byte) map[string][]byte {
	dst := make(map[string][]byte, len(src))
	for k, v := range src {
		dst[k] = append([]byte(nil), v...)
	}
	return dst
}
