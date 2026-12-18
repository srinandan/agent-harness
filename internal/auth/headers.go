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
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
)

const (
	// MaxForwardedHeaderValueBytes bounds the length of any per-turn forwarded
	// inbound HTTP header value accepted by the API server and MCP proxy.
	MaxForwardedHeaderValueBytes = 4096

	// AuthContinueURIHeader carries an optional per-turn allowlisted OAuth 3LO
	// continue URI supplied by a trusted delegated assertion caller.
	AuthContinueURIHeader = "X-Auth-Continue-URI"
)

// ValidateForwardHeader verifies that name is a syntactically valid RFC 9110
// HTTP header token and is not in the reserved control-plane, hop-by-hop,
// identity, or trace header denylist. It returns the canonical MIME header key.
func ValidateForwardHeader(name string) (string, error) {
	if strings.ContainsAny(name, "\r\n\x00") {
		return "", fmt.Errorf("invalid HTTP header name %q", name)
	}
	h := strings.TrimSpace(name)
	if err := ValidateCredentialHeaderName(h); err != nil {
		return "", err
	}
	lower := strings.ToLower(h)
	if strings.HasPrefix(lower, "x-forwarded-") {
		return "", fmt.Errorf("protected HTTP header %q is not allowed", h)
	}
	switch lower {
	case "authorization",
		"proxy-authorization",
		"x-serverless-authorization",
		"x-user-assertion",
		"x-auth-continue-uri",
		"x-goog-iap-jwt-assertion",
		"x-goog-authenticated-user-email",
		"x-goog-authenticated-user-id",
		"x-goog-api-key",
		"metadata-flavor",
		"cookie",
		"set-cookie",
		"host",
		"content-length",
		"transfer-encoding",
		"connection",
		"upgrade",
		"accept-encoding",
		"x-agent-harness-proxy-token",
		"x-harness-proxy-token",
		"mcp-session-id",
		"traceparent",
		"tracestate",
		"forwarded":
		return "", fmt.Errorf("protected HTTP header %q is not allowed", h)
	}
	return http.CanonicalHeaderKey(h), nil
}

// ValidateForwardHeaderValue verifies that value contains no CR, LF, or NUL
// bytes and fits within MaxForwardedHeaderValueBytes. Returned errors
// intentionally omit the header value.
func ValidateForwardHeaderValue(value string) error {
	if len(value) > MaxForwardedHeaderValueBytes {
		return fmt.Errorf("forwarded header value exceeds maximum length of %d bytes", MaxForwardedHeaderValueBytes)
	}
	if strings.ContainsAny(value, "\r\n\x00") {
		return fmt.Errorf("forwarded header value contains invalid control characters")
	}
	return nil
}

// NormalizeForwardHeaders validates, canonicalizes, deduplicates, and sorts a
// slice of opt-in forwarded header names, rejecting any entry matching
// extraReserved (case-insensitive).
func NormalizeForwardHeaders(names []string, extraReserved ...string) ([]string, error) {
	if len(names) == 0 {
		return nil, nil
	}
	var extra map[string]struct{}
	for _, r := range extraReserved {
		if trimmed := strings.ToLower(strings.TrimSpace(r)); trimmed != "" {
			if extra == nil {
				extra = make(map[string]struct{}, len(extraReserved))
			}
			extra[trimmed] = struct{}{}
		}
	}
	seen := make(map[string]struct{}, len(names))
	out := make([]string, 0, len(names))
	for _, raw := range names {
		canon, err := ValidateForwardHeader(raw)
		if err != nil {
			return nil, err
		}
		if _, blocked := extra[strings.ToLower(canon)]; blocked {
			return nil, fmt.Errorf("protected HTTP header %q is not allowed", canon)
		}
		if _, dup := seen[canon]; dup {
			continue
		}
		seen[canon] = struct{}{}
		out = append(out, canon)
	}
	slices.Sort(out)
	return out, nil
}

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
