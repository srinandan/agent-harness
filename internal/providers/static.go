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
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/srinandan/agent-harness/internal/auth"
)

// mtimeSafetyWindow guards against same-tick coarse filesystem mtime collisions
// ("racy git" hazard) when a file is rewritten with the same byte length within
// milliseconds of being cached.
const mtimeSafetyWindow = 50 * time.Millisecond

type staticFileStat struct {
	rel     string
	modUnix int64
	size    int64
}

type cachedStaticSkill struct {
	stats    []staticFileStat
	newest   time.Time
	cachedAt time.Time
	skill    Skill
}

// StaticSkillProvider loads predetermined skills from a local directory where
// each immediate subdirectory contains a SKILL.md file, caching loaded bundles
// by per-file mtime and size to avoid repeated disk reads and SHA-256 hashing.
type StaticSkillProvider struct {
	rootDir string

	mu    sync.Mutex
	cache map[string]cachedStaticSkill
	loads atomic.Int64
}

// NewStaticSkillProvider creates a local directory skill provider.
func NewStaticSkillProvider(rootDir string) *StaticSkillProvider {
	return &StaticSkillProvider{
		rootDir: rootDir,
		cache:   make(map[string]cachedStaticSkill),
	}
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
	seen := make(map[string]struct{}, len(entries))
	for _, entry := range entries {
		if !entry.IsDir() || strings.HasPrefix(entry.Name(), ".") {
			continue
		}
		skillDir := filepath.Join(p.rootDir, entry.Name())
		if _, err := os.Stat(filepath.Join(skillDir, "SKILL.md")); err != nil {
			continue
		}
		sk, err := p.loadCachedSkill(entry.Name(), skillDir)
		if err != nil {
			return nil, fmt.Errorf("load static skill %q: %w", entry.Name(), err)
		}
		seen[entry.Name()] = struct{}{}
		skills = append(skills, sk)
	}

	// Prune cache entries for directories that were removed.
	p.mu.Lock()
	for name := range p.cache {
		if _, ok := seen[name]; !ok {
			delete(p.cache, name)
		}
	}
	p.mu.Unlock()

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
			p.mu.Lock()
			delete(p.cache, id)
			p.mu.Unlock()
			return Skill{}, fmt.Errorf("static skill %q: %w", skillID, ErrSkillNotFound)
		}
		return Skill{}, fmt.Errorf("stat static skill %q: %w", skillID, err)
	}
	sk, err := p.loadCachedSkill(id, skillDir)
	if err != nil {
		return Skill{}, fmt.Errorf("load static skill %q: %w", id, err)
	}
	return sk, nil
}

func (p *StaticSkillProvider) loadCachedSkill(name, skillDir string) (Skill, error) {
	stats, newest, err := statSkillDirFiles(skillDir)
	if err != nil {
		return Skill{}, err
	}

	p.mu.Lock()
	if cached, ok := p.cache[name]; ok &&
		cached.cachedAt.Sub(cached.newest) >= mtimeSafetyWindow &&
		slices.Equal(cached.stats, stats) {
		sk := cloneSkill(cached.skill)
		p.mu.Unlock()
		return sk, nil
	}
	p.mu.Unlock()

	files, err := loadSkillDirFiles(skillDir)
	if err != nil {
		return Skill{}, err
	}
	p.loads.Add(1)
	digest := computeBundleDigest(files)
	sk := Skill{
		Name:       name,
		Revision:   digest,
		RevisionID: ShortRevisionID(digest),
		Source:     "static",
		Files:      files,
	}

	p.mu.Lock()
	p.cache[name] = cachedStaticSkill{
		stats:    stats,
		newest:   newest,
		cachedAt: time.Now(),
		skill:    cloneSkill(sk),
	}
	p.mu.Unlock()
	return sk, nil
}

func cloneSkill(sk Skill) Skill {
	cp := sk
	if sk.Files != nil {
		cp.Files = cloneFileMap(sk.Files)
	}
	return cp
}

func statSkillDirFiles(dir string) ([]staticFileStat, time.Time, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, time.Time{}, err
	}
	defer func() { _ = root.Close() }()

	var stats []staticFileStat
	var newest time.Time
	err = fs.WalkDir(root.FS(), ".", func(rel string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			if rel != "." && strings.HasPrefix(d.Name(), ".") {
				return fs.SkipDir
			}
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 || strings.HasPrefix(d.Name(), ".") {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		mt := info.ModTime()
		if mt.After(newest) {
			newest = mt
		}
		stats = append(stats, staticFileStat{
			rel:     rel,
			modUnix: mt.UnixNano(),
			size:    info.Size(),
		})
		return nil
	})
	if err != nil {
		return nil, time.Time{}, err
	}
	sort.Slice(stats, func(i, j int) bool { return stats[i].rel < stats[j].rel })
	return stats, newest, nil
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
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()

	files := make(map[string][]byte)
	err = fs.WalkDir(root.FS(), ".", func(rel string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			if rel != "." && strings.HasPrefix(d.Name(), ".") {
				return fs.SkipDir
			}
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 || strings.HasPrefix(d.Name(), ".") {
			return nil
		}
		data, err := root.ReadFile(rel)
		if err != nil {
			return err
		}
		files[rel] = data
		return nil
	})
	return files, err
}

// StaticToolProvider loads predetermined MCP server specs from a JSON file,
// caching parsed specs by file path, modification time, and size.
type StaticToolProvider struct {
	configPath string

	mu                     sync.Mutex
	reservedForwardHeaders []string
	reservedVersion        uint64
	cachedPath             string
	cachedModTime          time.Time
	cachedSize             int64
	cachedAt               time.Time
	cachedSpecs            []MCPServerConfig
	hasCache               bool
	loads                  atomic.Int64
}

// NewStaticToolProvider creates a JSON-file backed MCP ToolProvider.
func NewStaticToolProvider(configPath string) *StaticToolProvider {
	return &StaticToolProvider{configPath: configPath}
}

// SetReservedForwardHeaders configures additional header names (for example a
// custom OBO_USER_ASSERTION_HEADER) that entries in configPath may not list in
// forward_headers, invalidating any cached parsed config.
func (p *StaticToolProvider) SetReservedForwardHeaders(headers ...string) {
	if p == nil {
		return
	}
	cleaned := make([]string, 0, len(headers))
	for _, h := range headers {
		if trimmed := strings.TrimSpace(h); trimmed != "" {
			cleaned = append(cleaned, trimmed)
		}
	}
	p.mu.Lock()
	p.reservedForwardHeaders = cleaned
	p.reservedVersion++
	p.hasCache = false
	p.cachedSpecs = nil
	p.mu.Unlock()
}

// ForwardHeaderNames returns the sorted, deduplicated union of canonical
// forward_headers across all statically configured MCP servers. If the config
// has not been loaded yet, it triggers ListMCPServers once and returns nil on
// error or when no forward_headers are configured.
func (p *StaticToolProvider) ForwardHeaderNames() []string {
	if p == nil || strings.TrimSpace(p.configPath) == "" {
		return nil
	}
	p.mu.Lock()
	if p.hasCache {
		names := collectForwardHeaderNames(p.cachedSpecs)
		p.mu.Unlock()
		return names
	}
	p.mu.Unlock()

	specs, err := p.ListMCPServers(context.Background())
	if err != nil {
		return nil
	}
	return collectForwardHeaderNames(specs)
}

func collectForwardHeaderNames(specs []MCPServerConfig) []string {
	seen := make(map[string]struct{})
	var out []string
	for _, s := range specs {
		for _, h := range s.ForwardHeaders {
			if _, dup := seen[h]; dup {
				continue
			}
			seen[h] = struct{}{}
			out = append(out, h)
		}
	}
	if len(out) == 0 {
		return nil
	}
	slices.Sort(out)
	return out
}

// ListMCPServers reads static MCP server entries from configPath.
func (p *StaticToolProvider) ListMCPServers(_ context.Context) ([]MCPServerConfig, error) {
	if strings.TrimSpace(p.configPath) == "" {
		return []MCPServerConfig{}, nil
	}
	info, err := os.Stat(p.configPath)
	if err != nil {
		return nil, fmt.Errorf("read static MCP config %q: %w", p.configPath, err)
	}
	modTime := info.ModTime()
	size := info.Size()

	p.mu.Lock()
	reserved := slices.Clone(p.reservedForwardHeaders)
	reservedVer := p.reservedVersion
	if p.hasCache &&
		p.cachedPath == p.configPath &&
		p.cachedModTime.Equal(modTime) &&
		p.cachedSize == size &&
		p.cachedAt.Sub(p.cachedModTime) >= mtimeSafetyWindow {
		cloned := cloneMCPConfigs(p.cachedSpecs)
		p.mu.Unlock()
		return cloned, nil
	}
	p.mu.Unlock()

	data, err := os.ReadFile(p.configPath)
	if err != nil {
		return nil, fmt.Errorf("read static MCP config %q: %w", p.configPath, err)
	}
	var specs []MCPServerConfig
	if err := json.Unmarshal(data, &specs); err != nil {
		return nil, fmt.Errorf("parse static MCP config %q: %w", p.configPath, err)
	}
	for i, s := range specs {
		if strings.TrimSpace(s.Name) == "" || strings.TrimSpace(s.URL) == "" {
			return nil, fmt.Errorf("static MCP config %q has entry missing name or url", p.configPath)
		}
		if strings.TrimSpace(s.AuthMode) == "" {
			specs[i].AuthMode = ""
		} else {
			norm, err := auth.NormalizeMode(s.AuthMode)
			if err != nil {
				return nil, fmt.Errorf("static MCP config %q entry %q: %w", p.configPath, s.Name, err)
			}
			specs[i].AuthMode = norm
		}
		normForward, err := auth.NormalizeForwardHeaders(s.ForwardHeaders, reserved...)
		if err != nil {
			return nil, fmt.Errorf("static MCP config %q entry %q forward_headers: %w", p.configPath, s.Name, err)
		}
		specs[i].ForwardHeaders = normForward
	}
	p.loads.Add(1)

	p.mu.Lock()
	if p.reservedVersion == reservedVer {
		p.cachedPath = p.configPath
		p.cachedModTime = modTime
		p.cachedSize = size
		p.cachedAt = time.Now()
		p.cachedSpecs = cloneMCPConfigs(specs)
		p.hasCache = true
	}
	p.mu.Unlock()

	return specs, nil
}
