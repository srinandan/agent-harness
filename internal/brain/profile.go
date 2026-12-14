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
	if len(lines) < 3 || !isFrontmatterDelimiter(lines[0]) {
		return AgentProfile{}, fmt.Errorf("agent profile %q: missing opening YAML frontmatter delimiter '---'", sourcePath)
	}

	closingIdx := -1
	for i := 1; i < len(lines); i++ {
		if isFrontmatterDelimiter(lines[i]) {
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
		key, val, ok := parseFrontmatterKeyValue(line)
		if !ok {
			continue
		}
		switch key {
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
	if len(lines) < 3 || !isFrontmatterDelimiter(lines[0]) {
		return p.Raw
	}
	closingIdx := -1
	for i := 1; i < len(lines); i++ {
		if isFrontmatterDelimiter(lines[i]) {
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
		if key, _, ok := parseFrontmatterKeyValue(line); ok {
			switch key {
			case "session_ttl", "memory_bank_ttl":
				continue
			}
		}
		filtered = append(filtered, line)
	}
	filtered = append(filtered, lines[closingIdx:]...)
	return []byte(strings.Join(filtered, sep))
}

// isFrontmatterDelimiter requires column-0 `---` (optionally followed only by
// horizontal whitespace) so indented YAML block scalar lines do not prematurely
// terminate frontmatter.
func isFrontmatterDelimiter(line string) bool {
	return strings.HasPrefix(line, "---") && strings.TrimRight(line, " \t") == "---"
}

func parseFrontmatterKeyValue(line string) (string, string, bool) {
	if strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t") || strings.HasPrefix(strings.TrimSpace(line), "#") {
		return "", "", false
	}
	rawKey, val, ok := strings.Cut(line, ":")
	if !ok {
		return "", "", false
	}
	key := unquoteYAML(rawKey)
	if key == "" {
		return "", "", false
	}
	return key, val, true
}

func unquoteYAML(raw string) string {
	s := strings.TrimSpace(raw)
	if len(s) >= 2 && (s[0] == '"' || s[0] == '\'') {
		quote := s[0]
		for i := 1; i < len(s); i++ {
			if quote == '"' && s[i] == '\\' && i+1 < len(s) {
				i++
				continue
			}
			if s[i] == quote {
				rest := strings.TrimSpace(s[i+1:])
				if rest == "" || strings.HasPrefix(rest, "#") {
					return s[1:i]
				}
				break
			}
		}
	}
	// Strip unquoted trailing YAML comment (# preceded by whitespace, or leading #).
	if strings.HasPrefix(s, "#") {
		return ""
	}
	for i := 1; i < len(s); i++ {
		if s[i] == '#' && (s[i-1] == ' ' || s[i-1] == '\t') {
			return strings.TrimSpace(s[:i])
		}
	}
	return s
}
