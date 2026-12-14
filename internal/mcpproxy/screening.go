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

package mcpproxy

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"

	"github.com/srinandan/agent-harness/internal/guardrails"
	"github.com/srinandan/agent-harness/internal/telemetry"
)

// normalizeContentEncoding inspects every Content-Encoding header value
// (including comma-separated tokens across multiple header lines) and returns
// "", "gzip", or ("", false) when an unsupported or stacked encoding is present.
func normalizeContentEncoding(values []string) (string, bool) {
	var encodings []string
	for _, raw := range values {
		for _, part := range strings.Split(raw, ",") {
			tok := strings.ToLower(strings.TrimSpace(part))
			if tok == "" || tok == "identity" {
				continue
			}
			encodings = append(encodings, tok)
		}
	}
	if len(encodings) == 0 {
		return "", true
	}
	if len(encodings) == 1 && encodings[0] == "gzip" {
		return "gzip", true
	}
	return strings.Join(encodings, ","), false
}

func readDecompressedResponseBody(resp *http.Response) ([]byte, error) {
	var reader io.Reader = resp.Body
	enc, encOK := normalizeContentEncoding(resp.Header.Values("Content-Encoding"))
	switch {
	case encOK && enc == "":
	case encOK && enc == "gzip":
		gr, err := gzip.NewReader(io.LimitReader(resp.Body, maxProxyBodyBytes+1))
		if err != nil {
			return nil, fmt.Errorf("invalid gzip payload: %w", err)
		}
		defer func() { _ = gr.Close() }()
		reader = gr
	default:
		return nil, fmt.Errorf("unsupported Content-Encoding %q", enc)
	}
	raw, err := io.ReadAll(io.LimitReader(reader, maxProxyBodyBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxProxyBodyBytes {
		return nil, fmt.Errorf("response exceeded %d-byte limit", maxProxyBodyBytes)
	}
	return raw, nil
}

func (p *Proxy) readAndScreenToolCallResponse(ctx context.Context, sessionID, serverName string, resp *http.Response) ([]byte, bool, string) {
	var bodyReader io.Reader = resp.Body
	enc, encOK := normalizeContentEncoding(resp.Header.Values("Content-Encoding"))
	switch {
	case encOK && enc == "":
	case encOK && enc == "gzip":
		gr, err := gzip.NewReader(io.LimitReader(resp.Body, maxProxyBodyBytes+1))
		if err != nil {
			return nil, false, fmt.Sprintf("Response from MCP server %q blocked: invalid gzip payload.", serverName)
		}
		defer func() { _ = gr.Close() }()
		bodyReader = gr
	default:
		if p.guardrailFailOpen {
			raw, _ := io.ReadAll(io.LimitReader(resp.Body, maxProxyBodyBytes))
			return raw, true, ""
		}
		return nil, false, fmt.Sprintf("Response from MCP server %q blocked: unsupported Content-Encoding %q cannot be screened (fail-closed).", serverName, enc)
	}

	rawResp, readErr := io.ReadAll(io.LimitReader(bodyReader, maxProxyBodyBytes+1))
	if readErr != nil {
		if p.guardrailFailOpen {
			return rawResp, true, ""
		}
		return nil, false, fmt.Sprintf("Response from MCP server %q blocked: failed to read response body for screening (fail-closed).", serverName)
	}
	if len(rawResp) > maxProxyBodyBytes {
		if p.guardrailFailOpen {
			return rawResp[:maxProxyBodyBytes], true, ""
		}
		return nil, false, fmt.Sprintf("Response from MCP server %q blocked: response exceeded %d-byte screening limit (fail-closed).", serverName, maxProxyBodyBytes)
	}

	ct := strings.ToLower(strings.TrimSpace(resp.Header.Get("Content-Type")))
	if strings.HasPrefix(ct, "text/event-stream") {
		payloads := extractSSEPayloads(rawResp)
		var combined []string
		for _, payload := range payloads {
			decoded := extractScreenableText(payload)
			if decoded != "" {
				combined = append(combined, decoded)
			}
			if ok, blockMsg := p.screenToolResponse(ctx, sessionID, serverName, decoded); !ok {
				return nil, false, blockMsg
			}
		}
		// Screen joined decoded text across events (and normalized full body if
		// SSE parsing yielded nothing) so split-event or malformed-SSE payloads
		// cannot bypass screening (G-1).
		if len(combined) > 1 {
			if ok, blockMsg := p.screenToolResponse(ctx, sessionID, serverName, strings.Join(combined, "\n")); !ok {
				return nil, false, blockMsg
			}
		} else if len(combined) == 0 && len(bytes.TrimSpace(rawResp)) > 0 {
			if ok, blockMsg := p.screenToolResponse(ctx, sessionID, serverName, normalizeSSEText(rawResp)); !ok {
				return nil, false, blockMsg
			}
		}
		return rawResp, true, ""
	}

	screenText := extractScreenableText(string(rawResp))
	if ok, blockMsg := p.screenToolResponse(ctx, sessionID, serverName, screenText); !ok {
		return nil, false, blockMsg
	}
	return rawResp, true, ""
}

func normalizeSSEText(raw []byte) string {
	cleaned := bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF})
	s := strings.ReplaceAll(string(cleaned), "\r\n", "\n")
	return strings.ReplaceAll(s, "\r", "\n")
}

func extractSSEPayloads(raw []byte) []string {
	normalized := normalizeSSEText(raw)
	var (
		payloads []string
		cur      []string
	)
	flush := func() {
		if len(cur) == 0 {
			return
		}
		joined := strings.TrimSpace(strings.Join(cur, "\n"))
		if joined != "" {
			payloads = append(payloads, joined)
		}
		cur = cur[:0]
	}
	for _, line := range strings.Split(normalized, "\n") {
		if line == "" {
			flush()
			continue
		}
		if strings.HasPrefix(line, "data:") {
			cur = append(cur, strings.TrimPrefix(strings.TrimPrefix(line, "data:"), " "))
		}
	}
	flush()
	return payloads
}

// extractScreenableText decodes JSON-RPC payloads so JSON \uXXXX escapes and
// text split across multiple content items are surfaced as plain text for
// Model Armor screening (G-1).
func extractScreenableText(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	var doc any
	if err := json.Unmarshal([]byte(trimmed), &doc); err != nil {
		return trimmed
	}
	var parts []string
	collectJSONStrings(doc, &parts)
	if len(parts) == 0 {
		return trimmed
	}
	return strings.Join(parts, "\n")
}

func collectJSONStrings(v any, out *[]string) {
	switch val := v.(type) {
	case string:
		if val != "" {
			*out = append(*out, val)
		}
	case []any:
		// If items are MCP content objects with "text" fields, also emit their
		// concatenated text without separators so injections split across two
		// content items are screened intact.
		var concatText strings.Builder
		textItems := 0
		for _, item := range val {
			if m, ok := item.(map[string]any); ok {
				if t, ok := m["text"].(string); ok {
					concatText.WriteString(t)
					textItems++
				}
			}
			collectJSONStrings(item, out)
		}
		if textItems > 1 && concatText.Len() > 0 {
			*out = append(*out, concatText.String())
		}
	case map[string]any:
		keys := make([]string, 0, len(val))
		for k := range val {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			if strings.TrimSpace(k) != "" {
				*out = append(*out, k)
			}
			collectJSONStrings(val[k], out)
		}
	}
}

func (p *Proxy) screenToolResponse(ctx context.Context, sessionID, serverName, output string) (bool, string) {
	if p.guardrail == nil || !p.guardrail.Enabled() || strings.TrimSpace(output) == "" {
		return true, ""
	}
	checkCtx, endCheck := p.genAI.StartGuardrailCheck(ctx, telemetry.GuardrailCheckParams{
		SessionID: sessionID,
		Stage:     string(guardrails.StageToolOutput),
	})
	decision, err := p.guardrail.ScreenToolOutput(checkCtx, "mcp:"+serverName, output)
	if err != nil {
		if p.guardrailFailOpen {
			endCheck("fail_open", nil, err)
			p.logger.WarnContext(ctx, "mcp tool response guardrail failed; allowing (fail-open)",
				"session_id", sessionID, "server_name", serverName, "error", err)
			return true, ""
		}
		endCheck("error", nil, err)
		p.logger.ErrorContext(ctx, "mcp tool response guardrail failed; blocking (fail-closed)",
			"session_id", sessionID, "server_name", serverName, "error", err)
		return false, fmt.Sprintf("Response from MCP server %q blocked because Model Armor screening failed (fail-closed).", serverName)
	}
	if !decision.Allowed {
		matched := decision.MatchedFilters
		if matched == nil {
			matched = []string{}
		}
		endCheck("blocked", matched, nil)
		p.logger.WarnContext(ctx, "guardrail blocked mcp tool response",
			"session_id", sessionID,
			"server_name", serverName,
			"stage", string(guardrails.StageToolOutput),
			"template", decision.Template,
			"matched_filters", matched,
			"reason", decision.Reason,
		)
		return false, fmt.Sprintf("Response from MCP server %q was blocked by Model Armor guardrail (%s).", serverName, decision.Reason)
	}
	endCheck("allowed", nil, nil)
	return true, ""
}
