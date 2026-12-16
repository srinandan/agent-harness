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
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/srinandan/agent-harness/internal/guardrails"
	"github.com/srinandan/agent-harness/internal/telemetry"
)

const (
	// Small SSE streams (up to maxSmallSSEEvents non-empty events) retain
	// per-event plus combined screening; larger streams are coalesced into at
	// most maxSSEScreenCalls bounded chunks to prevent Model Armor RPC
	// amplification while screening 100% of extracted text.
	maxSmallSSEEvents      = 8
	maxSSEScreenCalls      = 32
	maxSSEScreenChunkBytes = 16 * 1024
	sseScreenOverlapBytes  = 256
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
			decoded, strictErr := extractScreenableTextStrict(payload)
			if strictErr != nil {
				if !p.guardrailFailOpen {
					return nil, false, fmt.Sprintf("Response from MCP server %q blocked: %s (fail-closed).", serverName, strictJSONBlockReason(strictErr))
				}
				decoded = extractScreenableText(payload)
			}
			if decoded != "" {
				combined = append(combined, decoded)
			}
		}
		switch {
		case len(combined) == 0:
			if len(bytes.TrimSpace(rawResp)) > 0 {
				if ok, blockMsg := p.screenToolResponse(ctx, sessionID, serverName, normalizeSSEText(rawResp)); !ok {
					return nil, false, blockMsg
				}
			}
		case len(combined) <= maxSmallSSEEvents:
			for _, decoded := range combined {
				if ok, blockMsg := p.screenToolResponse(ctx, sessionID, serverName, decoded); !ok {
					return nil, false, blockMsg
				}
			}
			// Screen joined decoded text across events so split-event payloads
			// cannot bypass screening (G-1).
			if len(combined) > 1 {
				if ok, blockMsg := p.screenToolResponse(ctx, sessionID, serverName, strings.Join(combined, "\n")); !ok {
					return nil, false, blockMsg
				}
			}
		default:
			for _, chunk := range coalesceSSEScreenChunks(combined, maxSSEScreenChunkBytes, maxSSEScreenCalls) {
				if ok, blockMsg := p.screenToolResponse(ctx, sessionID, serverName, chunk); !ok {
					return nil, false, blockMsg
				}
			}
		}
		return rawResp, true, ""
	}

	var screenText string
	if strings.HasPrefix(ct, "application/json") {
		var strictErr error
		screenText, strictErr = extractScreenableTextStrict(string(rawResp))
		if strictErr != nil {
			if !p.guardrailFailOpen {
				return nil, false, fmt.Sprintf("Response from MCP server %q blocked: %s (fail-closed).", serverName, strictJSONBlockReason(strictErr))
			}
			screenText = extractScreenableText(string(rawResp))
		}
	} else {
		screenText = extractScreenableText(string(rawResp))
	}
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

func stripLeadingUTF8BOM(s string) string {
	trimmed := strings.TrimSpace(s)
	trimmed = strings.TrimPrefix(trimmed, "\xef\xbb\xbf")
	return strings.TrimSpace(trimmed)
}

func strictJSONBlockReason(err error) string {
	if errors.Is(err, errStrictJSONDepth) {
		return "JSON response exceeded maximum nesting depth"
	}
	return "duplicate JSON key in response payload"
}

func extractScreenableTextStrict(raw string) (string, error) {
	trimmed := stripLeadingUTF8BOM(raw)
	if trimmed == "" {
		return "", nil
	}
	var doc any
	if trimmed[0] == '{' || trimmed[0] == '[' {
		parsed, err := parseJSONNoDuplicateKeys([]byte(trimmed))
		if err != nil {
			if errors.Is(err, errStrictJSONKey) || errors.Is(err, errStrictJSONDepth) {
				return "", err
			}
			return trimmed, nil
		}
		doc = parsed
	} else if err := json.Unmarshal([]byte(trimmed), &doc); err != nil {
		return trimmed, nil
	}
	var parts []string
	collectJSONStrings(doc, &parts)
	if len(parts) == 0 {
		return trimmed, nil
	}
	return strings.Join(parts, "\n"), nil
}

// extractScreenableText decodes JSON-RPC payloads so JSON \uXXXX escapes and
// text split across multiple content items are surfaced as plain text for
// Model Armor screening (G-1). Any leading UTF-8 BOM is stripped first so it
// cannot prevent JSON decoding.
func extractScreenableText(raw string) string {
	trimmed := stripLeadingUTF8BOM(raw)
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

func coalesceSSEScreenChunks(parts []string, maxChunkBytes, maxChunks int) []string {
	if len(parts) == 0 {
		return nil
	}
	total := len(parts) - 1 // newline separators
	for _, p := range parts {
		total += len(p)
	}
	if total <= maxChunkBytes || maxChunks <= 1 {
		return []string{strings.Join(parts, "\n")}
	}

	var (
		chunks []string
		cur    strings.Builder
	)
	flush := func() {
		if cur.Len() == 0 {
			return
		}
		chunks = append(chunks, cur.String())
		cur.Reset()
	}
	for _, part := range parts {
		if cur.Len() > 0 && cur.Len()+1+len(part) > maxChunkBytes {
			prev := cur.String()
			flush()
			if len(chunks) > maxChunks {
				break
			}
			if tail := utf8Tail(prev, sseScreenOverlapBytes); tail != "" {
				cur.WriteString(tail)
			}
		}
		if cur.Len() > 0 {
			cur.WriteByte('\n')
		}
		cur.WriteString(part)
	}
	flush()
	if len(chunks) <= maxChunks {
		return chunks
	}

	// Fall back to evenly slicing the joined text into at most maxChunks on
	// UTF-8 rune boundaries so caller RPC count is strictly bounded.
	joined := strings.Join(parts, "\n")
	step := (len(joined) + maxChunks - 1) / maxChunks
	out := make([]string, 0, maxChunks)
	start := 0
	for start < len(joined) {
		end := start + step
		if end >= len(joined) || len(out) == maxChunks-1 {
			end = len(joined)
		} else {
			for end < len(joined) && !utf8.RuneStart(joined[end]) {
				end++
			}
		}
		sliceStart := start
		if sliceStart > 0 && sseScreenOverlapBytes > 0 {
			sliceStart = max(0, start-sseScreenOverlapBytes)
			for sliceStart < start && !utf8.RuneStart(joined[sliceStart]) {
				sliceStart++
			}
		}
		out = append(out, joined[sliceStart:end])
		start = end
	}
	return out
}

func utf8Tail(s string, maxBytes int) string {
	if maxBytes <= 0 || len(s) == 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	idx := len(s) - maxBytes
	for idx < len(s) && !utf8.RuneStart(s[idx]) {
		idx++
	}
	return s[idx:]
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
