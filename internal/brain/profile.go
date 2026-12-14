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

package brain

import (
	"fmt"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/srinandan/agent-harness/internal/state"
)

var agentNamePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

// AgentProfile holds a parsed declarative Markdown agent profile (YAML
// frontmatter plus system prompt Markdown body).
type AgentProfile struct {
	Name          string
	Description   string
	SessionTTL    *time.Duration
	MemoryBankTTL *time.Duration
	Body          string
	Raw           []byte
	Path          string
}

// LoadAgentProfile reads and validates a declarative Markdown agent profile
// from disk (ADR-0009).
func LoadAgentProfile(path string) (AgentProfile, error) {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return AgentProfile{}, fmt.Errorf("agent profile path is empty")
	}
	raw, err := os.ReadFile(trimmed)
	if err != nil {
		return AgentProfile{}, fmt.Errorf("read agent profile %q: %w", trimmed, err)
	}
	return ParseAgentProfile(raw, trimmed)
}

// ParseAgentProfile parses a Markdown agent profile containing YAML
// frontmatter delimited by `---` lines and a Markdown system prompt body.
func ParseAgentProfile(raw []byte, sourcePath string) (AgentProfile, error) {
	normalized := strings.ReplaceAll(string(raw), "\r\n", "\n")
	lines := strings.Split(normalized, "\n")
	if len(lines) < 3 || strings.TrimSpace(lines[0]) != "---" {
		return AgentProfile{}, fmt.Errorf("agent profile %q: missing opening YAML frontmatter delimiter '---'", sourcePath)
	}

	closingIdx := -1
	for i := 1; i < len(lines); i++ {
		if strings.TrimSpace(lines[i]) == "---" {
			closingIdx = i
			break
		}
	}
	if closingIdx == -1 {
		return AgentProfile{}, fmt.Errorf("agent profile %q: missing closing YAML frontmatter delimiter '---'", sourcePath)
	}

	var name, desc string
	var sessionTTL, memoryBankTTL *time.Duration
	for _, line := range lines[1:closingIdx] {
		if strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t") || strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		key, val, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		switch strings.TrimSpace(key) {
		case "name":
			name = unquoteYAML(val)
		case "description":
			desc = unquoteYAML(val)
		case "session_ttl":
			rawTTL := unquoteYAML(val)
			d, err := time.ParseDuration(rawTTL)
			if err != nil {
				return AgentProfile{}, fmt.Errorf("agent profile %q: invalid session_ttl %q: %w", sourcePath, rawTTL, err)
			}
			if err := state.ValidateSessionTTL(d); err != nil {
				return AgentProfile{}, fmt.Errorf("agent profile %q: invalid session_ttl %q: %w", sourcePath, rawTTL, err)
			}
			sessionTTL = &d
		case "memory_bank_ttl":
			rawTTL := unquoteYAML(val)
			d, err := time.ParseDuration(rawTTL)
			if err != nil {
				return AgentProfile{}, fmt.Errorf("agent profile %q: invalid memory_bank_ttl %q: %w", sourcePath, rawTTL, err)
			}
			if err := state.ValidateMemoryBankTTL(d); err != nil {
				return AgentProfile{}, fmt.Errorf("agent profile %q: invalid memory_bank_ttl %q: %w", sourcePath, rawTTL, err)
			}
			memoryBankTTL = &d
		}
	}

	if !agentNamePattern.MatchString(name) {
		return AgentProfile{}, fmt.Errorf("agent profile %q: invalid or missing name %q (must match %s)", sourcePath, name, agentNamePattern.String())
	}

	body := strings.TrimSpace(strings.Join(lines[closingIdx+1:], "\n"))
	if body == "" {
		return AgentProfile{}, fmt.Errorf("agent profile %q: system prompt body must not be empty", sourcePath)
	}

	rawCopy := make([]byte, len(raw))
	copy(rawCopy, raw)

	return AgentProfile{
		Name:          name,
		Description:   desc,
		SessionTTL:    sessionTTL,
		MemoryBankTTL: memoryBankTTL,
		Body:          body,
		Raw:           rawCopy,
		Path:          sourcePath,
	}, nil
}

// StagedRaw returns the profile bytes suitable for staging into an external
// harness runtime (such as agy). Control-plane-only frontmatter keys
// (session_ttl, memory_bank_ttl) are stripped while all other lines stay intact.
func (p AgentProfile) StagedRaw() []byte {
	if p.SessionTTL == nil && p.MemoryBankTTL == nil {
		return p.Raw
	}
	sep := "\n"
	if strings.Contains(string(p.Raw), "\r\n") {
		sep = "\r\n"
	}
	normalized := strings.ReplaceAll(string(p.Raw), "\r\n", "\n")
	lines := strings.Split(normalized, "\n")
	if len(lines) < 3 || strings.TrimSpace(lines[0]) != "---" {
		return p.Raw
	}
	closingIdx := -1
	for i := 1; i < len(lines); i++ {
		if strings.TrimSpace(lines[i]) == "---" {
			closingIdx = i
			break
		}
	}
	if closingIdx == -1 {
		return p.Raw
	}
	filtered := make([]string, 0, len(lines))
	filtered = append(filtered, lines[0])
	for _, line := range lines[1:closingIdx] {
		if !strings.HasPrefix(line, " ") && !strings.HasPrefix(line, "\t") {
			if key, _, ok := strings.Cut(line, ":"); ok {
				switch strings.TrimSpace(key) {
				case "session_ttl", "memory_bank_ttl":
					continue
				}
			}
		}
		filtered = append(filtered, line)
	}
	filtered = append(filtered, lines[closingIdx:]...)
	return []byte(strings.Join(filtered, sep))
}

func unquoteYAML(raw string) string {
	s := strings.TrimSpace(raw)
	if len(s) >= 2 {
		if (s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'') {
			return s[1 : len(s)-1]
		}
	}
	return s
}
