package providers

import (
	"context"
	"fmt"
	"log/slog"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/srinandan/antigravity/internal/brain"
	"github.com/srinandan/antigravity/internal/hands"
)

var skillNamePattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)

// Skill represents one discoverable agent skill bundle (SKILL.md + optional
// scripts or references).
type Skill struct {
	Name        string            `json:"name"`
	DisplayName string            `json:"display_name,omitempty"`
	Revision    string            `json:"revision,omitempty"`
	Source      string            `json:"source,omitempty"`
	Files       map[string][]byte `json:"-"`
}

// SkillProvider lists available skills from a backing source (local disk,
// Agent Registry, etc.).
type SkillProvider interface {
	ListSkills(ctx context.Context) ([]Skill, error)
}

// ToolProvider lists available external MCP servers from a backing source.
type ToolProvider interface {
	ListMCPServers(ctx context.Context) ([]brain.MCPServerSpec, error)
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

// ListMCPServers returns deterministically sorted merged MCP server specs.
func (c *CompositeToolProvider) ListMCPServers(ctx context.Context) ([]brain.MCPServerSpec, error) {
	byName := make(map[string]brain.MCPServerSpec)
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
	out := make([]brain.MCPServerSpec, 0, len(names))
	for _, name := range names {
		out = append(out, byName[name])
	}
	return out, nil
}

// StageSkills writes skill bundles into `.agents/skills/<skill_name>/` inside
// the session's confined workspace via hands.Executor.
func StageSkills(ctx context.Context, exec hands.Executor, sessionID string, skills []Skill) ([]string, error) {
	staged := make([]string, 0, len(skills))
	for _, sk := range skills {
		if !skillNamePattern.MatchString(sk.Name) {
			return nil, fmt.Errorf("invalid skill name %q", sk.Name)
		}
		paths := make([]string, 0, len(sk.Files))
		for rel := range sk.Files {
			paths = append(paths, rel)
		}
		sort.Strings(paths)

		for _, rel := range paths {
			cleanRel := filepath.ToSlash(filepath.Clean(rel))
			if cleanRel == "." || cleanRel == ".." || strings.HasPrefix(cleanRel, "../") || strings.HasPrefix(cleanRel, "/") {
				return nil, fmt.Errorf("skill %q contains invalid file path %q", sk.Name, rel)
			}
			dest := filepath.ToSlash(filepath.Join(".agents", "skills", sk.Name, cleanRel))
			if err := exec.WriteFile(ctx, sessionID, dest, sk.Files[rel]); err != nil {
				return nil, fmt.Errorf("stage skill %q file %q: %w", sk.Name, rel, err)
			}
		}
		staged = append(staged, sk.Name)
	}
	return staged, nil
}
