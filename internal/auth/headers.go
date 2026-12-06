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

package auth

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"strings"
)

// APIKeyHeaderMap maps MCP server names and target host patterns (exact hosts
// or "*.example.com" wildcards) to custom API-key HTTP header names. It is
// consulted only for API-key credentials (e.g., when Agent Identity Auth
// Manager's API-key connector returns its default "X-API-Key" header); OAuth
// credentials always remain in the "Authorization" header.
type APIKeyHeaderMap struct {
	Hosts   map[string]string `json:"hosts"`
	Servers map[string]string `json:"servers"`
}

// LoadAPIKeyHeaderMap loads and validates a declarative JSON API-key header
// mapping file.
func LoadAPIKeyHeaderMap(path string) (APIKeyHeaderMap, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return APIKeyHeaderMap{}, fmt.Errorf("read api-key header config %q: %w", path, err)
	}
	var parsed APIKeyHeaderMap
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return APIKeyHeaderMap{}, fmt.Errorf("parse api-key header config %q: %w", path, err)
	}
	return normalizeAPIKeyHeaderMap(parsed)
}

func normalizeAPIKeyHeaderMap(in APIKeyHeaderMap) (APIKeyHeaderMap, error) {
	out := APIKeyHeaderMap{
		Hosts:   make(map[string]string, len(in.Hosts)),
		Servers: make(map[string]string, len(in.Servers)),
	}
	for k, v := range in.Hosts {
		pat := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(k), "."))
		hdr := strings.TrimSpace(v)
		if pat == "" || hdr == "" {
			return APIKeyHeaderMap{}, fmt.Errorf("invalid api-key header host mapping %q -> %q", k, v)
		}
		out.Hosts[pat] = hdr
	}
	for k, v := range in.Servers {
		name := strings.ToLower(strings.TrimSpace(k))
		hdr := strings.TrimSpace(v)
		if name == "" || hdr == "" {
			return APIKeyHeaderMap{}, fmt.Errorf("invalid api-key header server mapping %q -> %q", k, v)
		}
		out.Servers[name] = hdr
	}
	return out, nil
}

// Resolve returns the configured API-key header name for (serverName, targetURL),
// or empty string if no rule matches. Precedence:
//  1. Exact server name match (case-insensitive)
//  2. Exact target host match (case-insensitive)
//  3. Longest matching "*.suffix" host wildcard (case-insensitive)
func (m APIKeyHeaderMap) Resolve(serverName, targetURL string) string {
	if len(m.Servers) > 0 {
		if h, ok := m.Servers[strings.ToLower(strings.TrimSpace(serverName))]; ok && h != "" {
			return h
		}
	}
	if len(m.Hosts) == 0 {
		return ""
	}
	u, err := url.Parse(strings.TrimSpace(targetURL))
	if err != nil {
		return ""
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if host == "" {
		return ""
	}
	if h, ok := m.Hosts[host]; ok && h != "" {
		return h
	}

	bestLen := -1
	bestHeader := ""
	for pat, hdr := range m.Hosts {
		suffix, ok := strings.CutPrefix(pat, "*.")
		if !ok || suffix == "" || hdr == "" {
			continue
		}
		if host == suffix || strings.HasSuffix(host, "."+suffix) {
			if len(suffix) > bestLen {
				bestLen = len(suffix)
				bestHeader = hdr
			}
		}
	}
	return bestHeader
}
