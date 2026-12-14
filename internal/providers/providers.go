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
	"context"
	"errors"
	"fmt"
	"log/slog"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/srinandan/agent-harness/internal/brain"
	"github.com/srinandan/agent-harness/internal/hands"
)

// RegistryToolSpec captures vetted MCP tool metadata from Agent Registry
// (either full Service.mcpServerSpec TOOL_SPEC including inputSchema or
// McpServer.tools[] name/description/annotations/_meta, ADR-0022).
type RegistryToolSpec struct {
	Name         string         `json:"name"`
	Description  string         `json:"description,omitempty"`
	InputSchema  map[string]any `json:"inputSchema,omitempty"`
	OutputSchema map[string]any `json:"outputSchema,omitempty"`
	Annotations  map[string]any `json:"annotations,omitempty"`
	Meta         map[string]any `json:"_meta,omitempty"`
}

// MCPServerConfig describes a discovered or statically configured upstream MCP
// server, including proxy-side OBO/Auth Manager auth parameters (ADR-0014) and
// optional Agent Registry vetted tool metadata (ADR-0022). Only Name, URL, and
// Headers are forwarded to Brain ACP harnesses via ToBrainSpec().
type MCPServerConfig struct {
	Name                    string             `json:"name"`
	URL                     string             `json:"url"`
	Headers                 map[string]string  `json:"headers,omitempty"`
	AuthMode                string             `json:"auth_mode,omitempty"`
	AuthProviderID          string             `json:"auth_provider_id,omitempty"`
	HeaderName              string             `json:"header_name,omitempty"`
	Audience                string             `json:"audience,omitempty"`
	Scopes                  []string           `json:"scopes,omitempty"`
	ContinueURI             string             `json:"continue_uri,omitempty"`
	QuotaProject            string             `json:"quota_project,omitempty"`
	CloudRunIAM             bool               `json:"cloud_run_iam,omitempty"`
	CloudRunAudience        string             `json:"cloud_run_audience,omitempty"`
	RegistryManaged         bool               `json:"registry_managed,omitempty"`
	RegistrySpecSource      string             `json:"registry_spec_source,omitempty"`
	HasAuthoritativeSchemas bool               `json:"has_authoritative_schemas,omitempty"`
	RegistryTools           []RegistryToolSpec `json:"registry_tools,omitempty"`
}

// ToBrainSpec projects MCPServerConfig down to the minimal transport-only
// brain.MCPServerSpec expected by ACP harnesses.
func (c MCPServerConfig) ToBrainSpec() brain.MCPServerSpec {
	var hdrs map[string]string
	if len(c.Headers) > 0 {
		hdrs = make(map[string]string, len(c.Headers))
		for k, v := range c.Headers {
			hdrs[k] = v
		}
	}
	return brain.MCPServerSpec{
		Name:    c.Name,
		URL:     c.URL,
		Headers: hdrs,
	}
}

// ErrSkillNotFound indicates a requested skill ID could not be resolved.
var ErrSkillNotFound = errors.New("skill not found")

var skillNamePattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)

// Skill represents one discoverable agent skill bundle (SKILL.md + optional
// scripts or references).
type Skill struct {
	Name        string            `json:"name"`
	UID         string            `json:"uid,omitempty"`
	SkillID     string            `json:"skill_id,omitempty"`
	DisplayName string            `json:"display_name,omitempty"`
	Description string            `json:"description,omitempty"`
	Revision    string            `json:"revision,omitempty"`
	RevisionID  string            `json:"revision_id,omitempty"`
	Source      string            `json:"source,omitempty"`
	Files       map[string][]byte `json:"-"`
}

// ShortRevisionID extracts a compact revision identifier from an Agent Registry
// revision resource name (e.g. ".../revisions/rev-abc" -> "rev-abc") or a
// "sha256:<hex>" static content digest (truncated to 12 hex characters).
func ShortRevisionID(revision string) string {
	rev := strings.TrimSpace(revision)
	if rev == "" {
		return ""
	}
	if strings.Contains(rev, "/revisions/") {
		return path.Base(strings.TrimRight(rev, "/"))
	}
	const shaPrefix = "sha256:"
	if strings.HasPrefix(rev, shaPrefix) && len(rev) > len(shaPrefix)+12 {
		return rev[:len(shaPrefix)+12]
	}
	return rev
}

// SkillProvider lists and resolves available skills from a backing source
// (local disk, Agent Registry, etc.).
type SkillProvider interface {
	ListSkills(ctx context.Context) ([]Skill, error)
	GetSkill(ctx context.Context, skillID string) (Skill, error)
}

// ToolProvider lists available external MCP servers from a backing source.
type ToolProvider interface {
	ListMCPServers(ctx context.Context) ([]MCPServerConfig, error)
}

// CompositeSkillProvider merges multiple SkillProviders in order; later
// providers override earlier ones on name collision (e.g., Agent Registry
// overrides static defaults).
type CompositeSkillProvider struct {
	providers []SkillProvider
	logger    *slog.Logger
}

// NewCompositeSkillProvider creates a merged SkillProvider.
func NewCompositeSkillProvider(logger *slog.Logger, providers ...SkillProvider) *CompositeSkillProvider {
	if logger == nil {
		logger = slog.Default()
	}
	return &CompositeSkillProvider{providers: providers, logger: logger}
}

// ListSkills returns deterministically sorted merged skills across providers.
func (c *CompositeSkillProvider) ListSkills(ctx context.Context) ([]Skill, error) {
	byName := make(map[string]Skill)
	for _, p := range c.providers {
		if p == nil {
			continue
		}
		items, err := p.ListSkills(ctx)
		if err != nil {
			return nil, err
		}
		for _, sk := range items {
			if prev, exists := byName[sk.Name]; exists {
				c.logger.Info("skill_override", "skill", sk.Name, "previous_source", prev.Source, "new_source", sk.Source)
			}
			byName[sk.Name] = sk
		}
	}
	names := make([]string, 0, len(byName))
	for name := range byName {
		names = append(names, name)
	}
	sort.Strings(names)
	out := make([]Skill, 0, len(names))
	for _, name := range names {
		out = append(out, byName[name])
	}
	return out, nil
}

// GetSkill resolves skillID checking providers in reverse order so dynamic
// providers take precedence over static ones.
func (c *CompositeSkillProvider) GetSkill(ctx context.Context, skillID string) (Skill, error) {
	for i := len(c.providers) - 1; i >= 0; i-- {
		p := c.providers[i]
		if p == nil {
			continue
		}
		sk, err := p.GetSkill(ctx, skillID)
		if err == nil {
			return sk, nil
		}
		if !errors.Is(err, ErrSkillNotFound) {
			return Skill{}, err
		}
	}
	return Skill{}, fmt.Errorf("skill %q: %w", skillID, ErrSkillNotFound)
}

// CompositeToolProvider merges multiple ToolProviders in order; later
// providers override earlier ones on name collision.
type CompositeToolProvider struct {
	providers []ToolProvider
	logger    *slog.Logger
}

// NewCompositeToolProvider creates a merged ToolProvider.
func NewCompositeToolProvider(logger *slog.Logger, providers ...ToolProvider) *CompositeToolProvider {
	if logger == nil {
		logger = slog.Default()
	}
	return &CompositeToolProvider{providers: providers, logger: logger}
}

// ListMCPServers returns deterministically sorted merged MCP server configs.
func (c *CompositeToolProvider) ListMCPServers(ctx context.Context) ([]MCPServerConfig, error) {
	byName := make(map[string]MCPServerConfig)
	for _, p := range c.providers {
		if p == nil {
			continue
		}
		items, err := p.ListMCPServers(ctx)
		if err != nil {
			return nil, err
		}
		for _, srv := range items {
			if _, exists := byName[srv.Name]; exists {
				c.logger.Info("mcp_server_override", "server", srv.Name, "url", srv.URL)
			}
			byName[srv.Name] = srv
		}
	}
	names := make([]string, 0, len(byName))
	for name := range byName {
		names = append(names, name)
	}
	sort.Strings(names)
	out := make([]MCPServerConfig, 0, len(names))
	for _, name := range names {
		out = append(out, byName[name])
	}
	return out, nil
}

// StageSkill writes a single skill bundle into `.agents/skills/<skill_name>/`
// inside the session's confined workspace and returns its staged metadata and
// SKILL.md content for the Brain.
func StageSkill(ctx context.Context, exec hands.Executor, sessionID string, sk Skill) (hands.StagedSkillResult, error) {
	if !skillNamePattern.MatchString(sk.Name) {
		return hands.StagedSkillResult{}, fmt.Errorf("invalid skill name %q", sk.Name)
	}
	paths := make([]string, 0, len(sk.Files))
	for rel := range sk.Files {
		paths = append(paths, rel)
	}
	sort.Strings(paths)

	stagedFiles := make([]string, 0, len(paths))
	var skillMD string
	for _, rel := range paths {
		cleanRel := filepath.ToSlash(filepath.Clean(rel))
		if cleanRel == "." || cleanRel == ".." || strings.HasPrefix(cleanRel, "../") || strings.HasPrefix(cleanRel, "/") {
			return hands.StagedSkillResult{}, fmt.Errorf("skill %q contains invalid file path %q", sk.Name, rel)
		}
		dest := filepath.ToSlash(filepath.Join(".agents", "skills", sk.Name, cleanRel))
		if err := exec.WriteFile(ctx, sessionID, dest, sk.Files[rel]); err != nil {
			return hands.StagedSkillResult{}, fmt.Errorf("stage skill %q file %q: %w", sk.Name, rel, err)
		}
		stagedFiles = append(stagedFiles, dest)
		if cleanRel == "SKILL.md" {
			skillMD = string(sk.Files[rel])
		}
	}
	revID := sk.RevisionID
	if revID == "" {
		revID = ShortRevisionID(sk.Revision)
	}
	return hands.StagedSkillResult{
		Name:       sk.Name,
		UID:        sk.UID,
		SkillID:    sk.SkillID,
		Revision:   sk.Revision,
		RevisionID: revID,
		Source:     sk.Source,
		Files:      stagedFiles,
		SkillMD:    skillMD,
	}, nil
}

// StageSkillsDetailed writes multiple skill bundles into
// `.agents/skills/<skill_name>/` and returns full staged provenance metadata.
func StageSkillsDetailed(ctx context.Context, exec hands.Executor, sessionID string, skills []Skill) ([]hands.StagedSkillResult, error) {
	staged := make([]hands.StagedSkillResult, 0, len(skills))
	for _, sk := range skills {
		res, err := StageSkill(ctx, exec, sessionID, sk)
		if err != nil {
			return nil, err
		}
		staged = append(staged, res)
	}
	return staged, nil
}
