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
)

var agentNamePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

// AgentProfile holds a parsed declarative Markdown agent profile (YAML
// frontmatter plus system prompt Markdown body).
type AgentProfile struct {
	Name        string
	Description string
	Body        string
	Raw         []byte
	Path        string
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
		Name:        name,
		Description: desc,
		Body:        body,
		Raw:         rawCopy,
		Path:        sourcePath,
	}, nil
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
