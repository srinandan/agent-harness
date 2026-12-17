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

package modelarmor

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/srinandan/agent-harness/internal/gcpauth"
	"github.com/srinandan/agent-harness/internal/guardrails"
)

const (
	maxResponseBytes = 4 << 20 // 4 MiB
	matchFound       = "MATCH_FOUND"
	noMatchFound     = "NO_MATCH_FOUND"
)

// Config configures the Google Cloud Model Armor REST client.
type Config struct {
	// PromptTemplate is the full Model Armor template resource name:
	// projects/{project}/locations/{location}/templates/{template_id}.
	PromptTemplate string
	// ResponseTemplate optionally overrides the template used for model responses.
	// Defaults to PromptTemplate when empty.
	ResponseTemplate string
	// ToolTemplate optionally overrides the template used to screen untrusted
	// tool outputs for indirect prompt injection. Defaults to PromptTemplate.
	ToolTemplate string
	// BaseURL optionally overrides the regional Model Armor endpoint (for tests).
	BaseURL string
	// QuotaProject optionally overrides x-goog-user-project. Defaults to the
	// project parsed from PromptTemplate.
	QuotaProject string
	HTTPClient   *http.Client
	Tokens       gcpauth.TokenProvider
}

// Client implements guardrails.Guardrail against Google Cloud Model Armor REST v1.
type Client struct {
	promptTemplate   string
	promptLocation   string
	responseTemplate string
	responseLocation string
	toolTemplate     string
	toolLocation     string
	baseURL          string
	quotaProject     string
	httpClient       *http.Client
	tokens           gcpauth.TokenProvider
}

// NewClient validates cfg and returns a ready-to-use Model Armor REST client.
func NewClient(cfg Config) (*Client, error) {
	promptTmpl := strings.TrimSpace(cfg.PromptTemplate)
	project, promptLoc, _, err := ParseTemplateName(promptTmpl)
	if err != nil {
		return nil, fmt.Errorf("modelarmor prompt template: %w", err)
	}

	respTmpl := strings.TrimSpace(cfg.ResponseTemplate)
	respLoc := promptLoc
	if respTmpl == "" {
		respTmpl = promptTmpl
	} else {
		_, respLoc, _, err = ParseTemplateName(respTmpl)
		if err != nil {
			return nil, fmt.Errorf("modelarmor response template: %w", err)
		}
	}

	toolTmpl := strings.TrimSpace(cfg.ToolTemplate)
	toolLoc := promptLoc
	if toolTmpl == "" {
		toolTmpl = promptTmpl
	} else {
		_, toolLoc, _, err = ParseTemplateName(toolTmpl)
		if err != nil {
			return nil, fmt.Errorf("modelarmor tool template: %w", err)
		}
	}

	quotaProject := strings.TrimSpace(cfg.QuotaProject)
	if quotaProject == "" {
		quotaProject = project
	}

	httpClient := cfg.HTTPClient
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 15 * time.Second}
	}
	tokens := cfg.Tokens
	if tokens == nil {
		tokens = gcpauth.NewADCTokenProvider()
	}

	return &Client{
		promptTemplate:   promptTmpl,
		promptLocation:   promptLoc,
		responseTemplate: respTmpl,
		responseLocation: respLoc,
		toolTemplate:     toolTmpl,
		toolLocation:     toolLoc,
		baseURL:          strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/"),
		quotaProject:     quotaProject,
		httpClient:       httpClient,
		tokens:           tokens,
	}, nil
}

// ParseTemplateName parses and validates a Model Armor template resource name of
// the form projects/{project}/locations/{location}/templates/{template_id}.
func ParseTemplateName(name string) (project, location, templateID string, err error) {
	trimmed := strings.TrimSpace(name)
	parts := strings.Split(trimmed, "/")
	if len(parts) != 6 || parts[0] != "projects" || parts[2] != "locations" || parts[4] != "templates" {
		return "", "", "", fmt.Errorf("invalid template resource name %q: want projects/{project}/locations/{location}/templates/{template_id}", name)
	}
	for _, seg := range []string{parts[1], parts[3], parts[5]} {
		if seg == "" || seg == "." || seg == ".." || strings.ContainsAny(seg, " \t\r\n?#") {
			return "", "", "", fmt.Errorf("invalid template resource name %q: contains invalid path segment", name)
		}
	}
	return parts[1], parts[3], parts[5], nil
}

// Enabled reports true because this client actively screens traffic.
func (*Client) Enabled() bool { return true }

// ScreenUserPrompt calls :sanitizeUserPrompt against the configured prompt template.
func (c *Client) ScreenUserPrompt(ctx context.Context, prompt string) (guardrails.Decision, error) {
	if strings.TrimSpace(prompt) == "" {
		return guardrails.Decision{
			Allowed:  true,
			Stage:    guardrails.StageUserPrompt,
			Template: c.promptTemplate,
		}, nil
	}
	body := sanitizeUserPromptRequest{
		UserPromptData: dataItem{Text: prompt},
	}
	return c.sanitize(ctx, guardrails.StageUserPrompt, c.promptTemplate, c.promptLocation, "sanitizeUserPrompt", body)
}

// ScreenModelResponse calls :sanitizeModelResponse against the configured response template.
func (c *Client) ScreenModelResponse(ctx context.Context, prompt, response string) (guardrails.Decision, error) {
	if strings.TrimSpace(response) == "" {
		return guardrails.Decision{
			Allowed:  true,
			Stage:    guardrails.StageModelResponse,
			Template: c.responseTemplate,
		}, nil
	}
	body := sanitizeModelResponseRequest{
		ModelResponseData: dataItem{Text: response},
		UserPrompt:        prompt,
	}
	return c.sanitize(ctx, guardrails.StageModelResponse, c.responseTemplate, c.responseLocation, "sanitizeModelResponse", body)
}

// ScreenToolOutput screens untrusted sandbox or tool outputs for indirect
// prompt injection, malicious URIs, RAI, and SDP via :sanitizeUserPrompt
// before returning them to the Brain's model context.
func (c *Client) ScreenToolOutput(ctx context.Context, _ string, output string) (guardrails.Decision, error) {
	if strings.TrimSpace(output) == "" {
		return guardrails.Decision{
			Allowed:  true,
			Stage:    guardrails.StageToolOutput,
			Template: c.toolTemplate,
		}, nil
	}
	body := sanitizeUserPromptRequest{
		UserPromptData: dataItem{Text: output},
	}
	return c.sanitize(ctx, guardrails.StageToolOutput, c.toolTemplate, c.toolLocation, "sanitizeUserPrompt", body)
}

func (c *Client) endpointBase(location string) string {
	if c.baseURL != "" {
		return c.baseURL
	}
	if location == "global" {
		return "https://modelarmor.googleapis.com/v1"
	}
	return fmt.Sprintf("https://modelarmor.%s.rep.googleapis.com/v1", location)
}

func (c *Client) sanitize(
	ctx context.Context,
	stage guardrails.Stage,
	template string,
	location string,
	method string,
	payload any,
) (guardrails.Decision, error) {
	reqBytes, err := json.Marshal(payload)
	if err != nil {
		return guardrails.Decision{}, fmt.Errorf("marshal modelarmor %s request: %w", method, err)
	}

	endpoint := fmt.Sprintf("%s/%s:%s", c.endpointBase(location), template, method)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(reqBytes))
	if err != nil {
		return guardrails.Decision{}, fmt.Errorf("build modelarmor %s request: %w", method, err)
	}
	req.Header.Set("Content-Type", "application/json")

	tok, err := c.tokens.AccessToken(ctx)
	if err != nil {
		return guardrails.Decision{}, fmt.Errorf("modelarmor %s auth: %w", method, err)
	}
	gcpauth.ApplyAuthHeaders(req, tok, c.quotaProject)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return guardrails.Decision{}, fmt.Errorf("modelarmor %s request failed: %w", method, err)
	}
	defer func() { _ = resp.Body.Close() }()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return guardrails.Decision{}, fmt.Errorf("read modelarmor %s response: %w", method, err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body := strings.TrimSpace(string(raw))
		if len(body) > 1024 {
			body = body[:1024] + "...(truncated)"
		}
		return guardrails.Decision{}, fmt.Errorf("modelarmor %s returned HTTP %d: %s", method, resp.StatusCode, body)
	}

	var parsed sanitizeResponse
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return guardrails.Decision{}, fmt.Errorf("decode modelarmor %s response: %w", method, err)
	}
	return evaluateResult(stage, template, parsed.SanitizationResult)
}

func evaluateResult(stage guardrails.Stage, template string, sr *sanitizationResult) (guardrails.Decision, error) {
	if sr == nil {
		return guardrails.Decision{}, fmt.Errorf("modelarmor response missing sanitizationResult")
	}

	matched := collectMatchedFilters(sr.FilterResults)
	if sr.FilterMatchState == matchFound || len(matched) > 0 {
		reason := ""
		if sr.SanitizationMetadata != nil {
			reason = strings.TrimSpace(sr.SanitizationMetadata.ErrorMessage)
		}
		if reason == "" {
			if len(matched) > 0 {
				reason = "matched filters: " + strings.Join(matched, ", ")
			} else {
				reason = "policy violation detected"
			}
		}
		return guardrails.Decision{
			Allowed:        false,
			Stage:          stage,
			Template:       template,
			Reason:         reason,
			MatchedFilters: matched,
		}, nil
	}

	switch sr.InvocationResult {
	case "FAILURE":
		return guardrails.Decision{}, fmt.Errorf("modelarmor invocation failed%s", formatMetaError(sr.SanitizationMetadata))
	case "PARTIAL":
		if sr.SanitizationMetadata == nil || !sr.SanitizationMetadata.IgnorePartialInvocationFailures {
			return guardrails.Decision{}, fmt.Errorf("modelarmor partial invocation failure%s", formatMetaError(sr.SanitizationMetadata))
		}
	case "SUCCESS":
	default:
		return guardrails.Decision{}, fmt.Errorf("modelarmor unexpected invocationResult %q%s", sr.InvocationResult, formatMetaError(sr.SanitizationMetadata))
	}

	if sr.FilterMatchState != noMatchFound {
		return guardrails.Decision{}, fmt.Errorf("modelarmor unexpected filterMatchState %q%s", sr.FilterMatchState, formatMetaError(sr.SanitizationMetadata))
	}

	return guardrails.Decision{
		Allowed:  true,
		Stage:    stage,
		Template: template,
	}, nil
}

func formatMetaError(meta *sanitizationMetadata) string {
	if meta == nil || strings.TrimSpace(meta.ErrorMessage) == "" {
		return ""
	}
	return ": " + strings.TrimSpace(meta.ErrorMessage)
}

func collectMatchedFilters(results map[string]filterResult) []string {
	if len(results) == 0 {
		return nil
	}
	seen := make(map[string]struct{})
	add := func(label string) {
		if label != "" {
			seen[label] = struct{}{}
		}
	}

	for _, fr := range results {
		collectRAIMatches(fr.RAIFilterResult, add)
		collectSDPMatches(fr.SDPFilterResult, add)
		if fr.PIAndJailbreakFilterResult != nil && fr.PIAndJailbreakFilterResult.MatchState == matchFound {
			add("pi_and_jailbreak")
		}
		if fr.MaliciousURIFilterResult != nil && fr.MaliciousURIFilterResult.MatchState == matchFound {
			add("malicious_uris")
		}
		if fr.CSAMFilterResult != nil && fr.CSAMFilterResult.MatchState == matchFound {
			add("csam")
		}
		if fr.VirusScanFilterResult != nil && fr.VirusScanFilterResult.MatchState == matchFound {
			add("virus_scan")
		}
	}

	if len(seen) == 0 {
		return nil
	}
	out := make([]string, 0, len(seen))
	for k := range seen {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func collectRAIMatches(rai *raiFilterResult, add func(string)) {
	if rai == nil || rai.MatchState != matchFound {
		return
	}
	foundDetail := false
	for cat, res := range rai.RAIFilterTypeResults {
		if res.MatchState == matchFound {
			add("rai:" + cat)
			foundDetail = true
		}
	}
	if !foundDetail {
		add("rai")
	}
}

func collectSDPMatches(sdp *sdpFilterResult, add func(string)) {
	if sdp == nil {
		return
	}
	if sdp.InspectResult != nil && sdp.InspectResult.MatchState == matchFound {
		foundDetail := false
		for _, f := range sdp.InspectResult.Findings {
			if info := strings.TrimSpace(f.InfoType); info != "" {
				add("sdp:" + info)
				foundDetail = true
			}
		}
		if !foundDetail {
			add("sdp")
		}
	}
	if sdp.DeidentifyResult != nil && sdp.DeidentifyResult.MatchState == matchFound {
		foundDetail := false
		for _, info := range sdp.DeidentifyResult.InfoTypes {
			if trimmed := strings.TrimSpace(info); trimmed != "" {
				add("sdp:" + trimmed)
				foundDetail = true
			}
		}
		if !foundDetail {
			add("sdp")
		}
	}
	if sdp.RedactResult != nil && sdp.RedactResult.MatchState == matchFound {
		add("sdp:redact")
	}
}

// Model Armor REST v1 wire types.

type dataItem struct {
	Text string `json:"text"`
}

type sanitizeUserPromptRequest struct {
	UserPromptData dataItem `json:"userPromptData"`
}

type sanitizeModelResponseRequest struct {
	ModelResponseData dataItem `json:"modelResponseData"`
	UserPrompt        string   `json:"userPrompt,omitempty"`
}

type sanitizeResponse struct {
	SanitizationResult *sanitizationResult `json:"sanitizationResult"`
}

type sanitizationResult struct {
	FilterMatchState     string                  `json:"filterMatchState"`
	InvocationResult     string                  `json:"invocationResult"`
	FilterResults        map[string]filterResult `json:"filterResults"`
	SanitizationMetadata *sanitizationMetadata   `json:"sanitizationMetadata"`
}

type sanitizationMetadata struct {
	ErrorMessage                    string `json:"errorMessage"`
	IgnorePartialInvocationFailures bool   `json:"ignorePartialInvocationFailures"`
}

type filterResult struct {
	RAIFilterResult            *raiFilterResult    `json:"raiFilterResult"`
	SDPFilterResult            *sdpFilterResult    `json:"sdpFilterResult"`
	PIAndJailbreakFilterResult *simpleFilterResult `json:"piAndJailbreakFilterResult"`
	MaliciousURIFilterResult   *simpleFilterResult `json:"maliciousUriFilterResult"`
	CSAMFilterResult           *simpleFilterResult `json:"csamFilterFilterResult"`
	VirusScanFilterResult      *simpleFilterResult `json:"virusScanFilterResult"`
}

type simpleFilterResult struct {
	ExecutionState string `json:"executionState"`
	MatchState     string `json:"matchState"`
}

type raiFilterResult struct {
	ExecutionState       string                       `json:"executionState"`
	MatchState           string                       `json:"matchState"`
	RAIFilterTypeResults map[string]raiFilterCategory `json:"raiFilterTypeResults"`
}

type raiFilterCategory struct {
	MatchState      string `json:"matchState"`
	ConfidenceLevel string `json:"confidenceLevel"`
}

type sdpFilterResult struct {
	InspectResult    *sdpInspectResult    `json:"inspectResult"`
	DeidentifyResult *sdpDeidentifyResult `json:"deidentifyResult"`
	RedactResult     *simpleFilterResult  `json:"redactResult"`
}

type sdpInspectResult struct {
	ExecutionState string       `json:"executionState"`
	MatchState     string       `json:"matchState"`
	Findings       []sdpFinding `json:"findings"`
}

type sdpFinding struct {
	InfoType   string `json:"infoType"`
	Likelihood string `json:"likelihood"`
}

type sdpDeidentifyResult struct {
	ExecutionState string   `json:"executionState"`
	MatchState     string   `json:"matchState"`
	InfoTypes      []string `json:"infoTypes"`
}
