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
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/srinandan/agent-harness/internal/brain"
)

// StaticSkillProvider loads predetermined skills from a local directory where
// each immediate subdirectory contains a SKILL.md file.
type StaticSkillProvider struct {
	rootDir string
}

// NewStaticSkillProvider creates a local directory skill provider.
func NewStaticSkillProvider(rootDir string) *StaticSkillProvider {
	return &StaticSkillProvider{rootDir: rootDir}
}

// ListSkills reads all skill subdirectories under rootDir. If rootDir does not
// exist, it returns an empty slice cleanly.
func (p *StaticSkillProvider) ListSkills(_ context.Context) ([]Skill, error) {
	if strings.TrimSpace(p.rootDir) == "" {
		return []Skill{}, nil
	}
	entries, err := os.ReadDir(p.rootDir)
	if err != nil {
		if os.IsNotExist(err) {
			return []Skill{}, nil
		}
		return nil, fmt.Errorf("read static skills dir %q: %w", p.rootDir, err)
	}

	var skills []Skill
	for _, entry := range entries {
		if !entry.IsDir() || strings.HasPrefix(entry.Name(), ".") {
			continue
		}
		skillDir := filepath.Join(p.rootDir, entry.Name())
		if _, err := os.Stat(filepath.Join(skillDir, "SKILL.md")); err != nil {
			continue
		}
		files, err := loadSkillDirFiles(skillDir)
		if err != nil {
			return nil, fmt.Errorf("load static skill %q: %w", entry.Name(), err)
		}
		digest := computeBundleDigest(files)
		skills = append(skills, Skill{
			Name:       entry.Name(),
			Revision:   digest,
			RevisionID: ShortRevisionID(digest),
			Source:     "static",
			Files:      files,
		})
	}
	sort.Slice(skills, func(i, j int) bool { return skills[i].Name < skills[j].Name })
	return skills, nil
}

// GetSkill loads a single predetermined skill directory by name.
func (p *StaticSkillProvider) GetSkill(_ context.Context, skillID string) (Skill, error) {
	id := strings.TrimSpace(skillID)
	if !skillNamePattern.MatchString(id) || strings.TrimSpace(p.rootDir) == "" {
		return Skill{}, fmt.Errorf("static skill %q: %w", skillID, ErrSkillNotFound)
	}
	skillDir := filepath.Join(p.rootDir, id)
	if _, err := os.Stat(filepath.Join(skillDir, "SKILL.md")); err != nil {
		if os.IsNotExist(err) {
			return Skill{}, fmt.Errorf("static skill %q: %w", skillID, ErrSkillNotFound)
		}
		return Skill{}, fmt.Errorf("stat static skill %q: %w", skillID, err)
	}
	files, err := loadSkillDirFiles(skillDir)
	if err != nil {
		return Skill{}, fmt.Errorf("load static skill %q: %w", id, err)
	}
	digest := computeBundleDigest(files)
	return Skill{
		Name:       id,
		Revision:   digest,
		RevisionID: ShortRevisionID(digest),
		Source:     "static",
		Files:      files,
	}, nil
}

func computeBundleDigest(files map[string][]byte) string {
	paths := make([]string, 0, len(files))
	for p := range files {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	h := sha256.New()
	for _, p := range paths {
		_, _ = h.Write([]byte(p))
		_, _ = h.Write([]byte{0})
		_, _ = h.Write(files[p])
		_, _ = h.Write([]byte{0})
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil))
}

func loadSkillDirFiles(dir string) (map[string][]byte, error) {
	files := make(map[string][]byte)
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			if path != dir && strings.HasPrefix(d.Name(), ".") {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 || strings.HasPrefix(d.Name(), ".") {
			return nil
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		files[filepath.ToSlash(rel)] = data
		return nil
	})
	return files, err
}

// StaticToolProvider loads predetermined MCP server specs from a JSON file.
type StaticToolProvider struct {
	configPath string
}

// NewStaticToolProvider creates a JSON-file backed MCP ToolProvider.
func NewStaticToolProvider(configPath string) *StaticToolProvider {
	return &StaticToolProvider{configPath: configPath}
}

// ListMCPServers reads static MCP server entries from configPath.
func (p *StaticToolProvider) ListMCPServers(_ context.Context) ([]brain.MCPServerSpec, error) {
	if strings.TrimSpace(p.configPath) == "" {
		return []brain.MCPServerSpec{}, nil
	}
	data, err := os.ReadFile(p.configPath)
	if err != nil {
		return nil, fmt.Errorf("read static MCP config %q: %w", p.configPath, err)
	}
	var specs []brain.MCPServerSpec
	if err := json.Unmarshal(data, &specs); err != nil {
		return nil, fmt.Errorf("parse static MCP config %q: %w", p.configPath, err)
	}
	for i, s := range specs {
		if strings.TrimSpace(s.Name) == "" || strings.TrimSpace(s.URL) == "" {
			return nil, fmt.Errorf("static MCP config %q has entry missing name or url", p.configPath)
		}
		mode := strings.ToLower(strings.TrimSpace(s.AuthMode))
		switch mode {
		case "", "none", "platform_adc", "auth_manager", "obo":
			specs[i].AuthMode = mode
		default:
			return nil, fmt.Errorf("static MCP config %q entry %q has invalid auth_mode %q", p.configPath, s.Name, s.AuthMode)
		}
	}
	return specs, nil
}
