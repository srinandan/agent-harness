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

package gchat

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/srinandan/agent-harness/internal/auth"
	"github.com/srinandan/agent-harness/internal/gcpauth"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/trace"
)

const (
	a2aProtocolVersion      = "1.0"
	maxA2AResponseBodyBytes = 8 << 20 // 8 MiB response cap
	idTokenRefreshMargin    = 2 * time.Minute

	TaskStateCompleted     = "TASK_STATE_COMPLETED"
	TaskStateFailed        = "TASK_STATE_FAILED"
	TaskStateCanceled      = "TASK_STATE_CANCELED"
	TaskStateInputRequired = "TASK_STATE_INPUT_REQUIRED"
	TaskStateRejected      = "TASK_STATE_REJECTED"
	TaskStateAuthRequired  = "TASK_STATE_AUTH_REQUIRED"
)

// AgentCard holds public metadata discovered from Brain's /.well-known/agent-card.json.
type AgentCard struct {
	Name        string           `json:"name"`
	Description string           `json:"description"`
	Version     string           `json:"version"`
	Skills      []AgentCardSkill `json:"skills"`
}

// AgentCardSkill describes a single advertised skill on the Agent Card.
type AgentCardSkill struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
}

// A2ASendRequest describes a single turn or task resume sent to Brain over A2A v1.0.
type A2ASendRequest struct {
	ContextID       string
	TaskID          string
	Text            string
	Metadata        map[string]any
	UserAssertion   string
	AuthContinueURI string
}

// A2ATask mirrors the A2A v1.0 Task returned by Brain's POST /a2a endpoint.
type A2ATask struct {
	ID        string         `json:"id"`
	ContextID string         `json:"contextId"`
	Status    A2ATaskStatus  `json:"status"`
	Artifacts []A2AArtifact  `json:"artifacts,omitempty"`
	Metadata  map[string]any `json:"metadata,omitempty"`
}

// A2ATaskStatus holds the current A2A task state and optional status message.
type A2ATaskStatus struct {
	State   string      `json:"state"`
	Message *A2AMessage `json:"message,omitempty"`
}

// A2AMessage carries message parts on A2A requests and status updates.
type A2AMessage struct {
	MessageID string    `json:"messageId,omitempty"`
	ContextID string    `json:"contextId,omitempty"`
	TaskID    string    `json:"taskId,omitempty"`
	Role      string    `json:"role,omitempty"`
	Parts     []A2APart `json:"parts,omitempty"`
}

// A2AArtifact holds a named output artifact produced by a completed task.
type A2AArtifact struct {
	ArtifactID string         `json:"artifactId,omitempty"`
	Name       string         `json:"name,omitempty"`
	Parts      []A2APart      `json:"parts,omitempty"`
	Metadata   map[string]any `json:"metadata,omitempty"`
}

// A2APart represents a unified A2A v1.0 Part (text, data, raw file, or url).
type A2APart struct {
	Text      string `json:"text,omitempty"`
	Raw       string `json:"raw,omitempty"`
	URL       string `json:"url,omitempty"`
	Data      any    `json:"data,omitempty"`
	Filename  string `json:"filename,omitempty"`
	MediaType string `json:"mediaType,omitempty"`
}

// AgentClient abstracts A2A v1.0 communication with the Brain service.
type AgentClient interface {
	FetchAgentCard(ctx context.Context) (AgentCard, error)
	SendMessage(ctx context.Context, req A2ASendRequest) (A2ATask, error)
	CancelTask(ctx context.Context, taskID, userAssertion string) (A2ATask, error)
}

// A2AClientConfig configures HTTPA2AClient.
type A2AClientConfig struct {
	TargetURL           string
	IAPAudience         string
	UseCloudRunIAM      bool
	UserAssertionHeader string
	HTTPClient          *http.Client
	IDTokenProvider     gcpauth.IDTokenProvider
	Tracer              trace.Tracer
	CardCacheTTL        time.Duration
	Now                 func() time.Time
}

// HTTPA2AClient calls an agent-harness Brain over A2A v1.0 JSON-RPC.
type HTTPA2AClient struct {
	targetURL           string
	tokenAudience       string
	userAssertionHeader string
	httpClient          *http.Client
	idTokenProvider     gcpauth.IDTokenProvider
	tracer              trace.Tracer
	cardCacheTTL        time.Duration
	nowFn               func() time.Time

	tokenMu     sync.Mutex
	cachedToken string
	tokenExpiry time.Time

	cardMu     sync.RWMutex
	cachedCard AgentCard
	cardExpiry time.Time
}

// NewHTTPA2AClient creates an A2A v1.0 HTTP client targeting Brain.
func NewHTTPA2AClient(cfg A2AClientConfig) (*HTTPA2AClient, error) {
	target := strings.TrimRight(strings.TrimSpace(cfg.TargetURL), "/")
	if target == "" {
		return nil, fmt.Errorf("a2a client: target URL is required")
	}
	client := gcpauth.NoRedirectClient(cfg.HTTPClient, DefaultRequestTimeout)
	ttl := cfg.CardCacheTTL
	if ttl <= 0 {
		ttl = DefaultAgentCardMaxAge
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	aud := strings.TrimSpace(cfg.IAPAudience)
	if aud == "" && cfg.UseCloudRunIAM {
		u, err := url.Parse(target)
		if err != nil {
			return nil, fmt.Errorf("a2a client: parse target URL: %w", err)
		}
		aud = u.Scheme + "://" + u.Host
	}

	idProvider := cfg.IDTokenProvider
	if aud != "" && idProvider == nil {
		idProvider = gcpauth.NewMetadataIDTokenProvider()
	}

	assertionHeader := strings.TrimSpace(cfg.UserAssertionHeader)
	if assertionHeader == "" {
		assertionHeader = DefaultUserAssertionHeader
	}

	return &HTTPA2AClient{
		targetURL:           target,
		tokenAudience:       aud,
		userAssertionHeader: assertionHeader,
		httpClient:          client,
		idTokenProvider:     idProvider,
		tracer:              cfg.Tracer,
		cardCacheTTL:        ttl,
		nowFn:               nowFn,
	}, nil
}

// FetchAgentCard fetches and caches Brain's /.well-known/agent-card.json.
func (c *HTTPA2AClient) FetchAgentCard(ctx context.Context) (AgentCard, error) {
	now := c.nowFn()
	c.cardMu.RLock()
	if !c.cardExpiry.IsZero() && now.Before(c.cardExpiry) {
		card := c.cachedCard
		c.cardMu.RUnlock()
		return card, nil
	}
	c.cardMu.RUnlock()

	ctx, span := startHTTPClientSpan(ctx, c.tracer, "a2a.FetchAgentCard", http.MethodGet)
	var spanStatus int
	var spanErr error
	defer func() { finishHTTPClientSpan(span, spanStatus, spanErr) }()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.targetURL+"/.well-known/agent-card.json", nil)
	if err != nil {
		spanErr = err
		return AgentCard{}, fmt.Errorf("a2a agent card: build request: %w", err)
	}
	if err := c.applyAuth(ctx, req); err != nil {
		spanErr = err
		return AgentCard{}, err
	}
	otel.GetTextMapPropagator().Inject(ctx, propagation.HeaderCarrier(req.Header))

	resp, err := c.httpClient.Do(req)
	if err != nil {
		spanErr = err
		return AgentCard{}, fmt.Errorf("a2a agent card: request failed: %w", err)
	}
	spanStatus = resp.StatusCode
	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 512<<10))
	if err != nil {
		return AgentCard{}, fmt.Errorf("a2a agent card: read response: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return AgentCard{}, fmt.Errorf("a2a agent card: HTTP %d", resp.StatusCode)
	}

	var card AgentCard
	if err := json.Unmarshal(body, &card); err != nil {
		return AgentCard{}, fmt.Errorf("a2a agent card: decode json: %w", err)
	}

	c.cardMu.Lock()
	c.cachedCard = card
	c.cardExpiry = c.nowFn().Add(c.cardCacheTTL)
	c.cardMu.Unlock()
	return card, nil
}

type a2aRPCRequest struct {
	JSONRPC string `json:"jsonrpc"`
	ID      string `json:"id"`
	Method  string `json:"method"`
	Params  any    `json:"params"`
}

type a2aRPCResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      any             `json:"id"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *a2aRPCError    `json:"error,omitempty"`
}

type a2aRPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// SendMessage invokes Brain's A2A v1.0 SendMessage JSON-RPC method.
func (c *HTTPA2AClient) SendMessage(ctx context.Context, req A2ASendRequest) (A2ATask, error) {
	msg := A2AMessage{
		MessageID: randomID("msg"),
		ContextID: req.ContextID,
		TaskID:    req.TaskID,
		Role:      "ROLE_USER",
		Parts:     []A2APart{{Text: req.Text}},
	}
	params := map[string]any{
		"message": msg,
	}
	if len(req.Metadata) > 0 {
		params["metadata"] = req.Metadata
	}

	rawResult, err := c.callRPC(ctx, "SendMessage", params, req.UserAssertion, req.AuthContinueURI)
	if err != nil {
		return A2ATask{}, err
	}

	var resp struct {
		Task *A2ATask `json:"task,omitempty"`
	}
	if err := json.Unmarshal(rawResult, &resp); err != nil {
		return A2ATask{}, fmt.Errorf("a2a SendMessage: decode result: %w", err)
	}
	if resp.Task == nil {
		return A2ATask{}, fmt.Errorf("a2a SendMessage: missing task in response")
	}
	return *resp.Task, nil
}

// CancelTask invokes Brain's A2A v1.0 CancelTask JSON-RPC method.
func (c *HTTPA2AClient) CancelTask(ctx context.Context, taskID, userAssertion string) (A2ATask, error) {
	rawResult, err := c.callRPC(ctx, "CancelTask", map[string]any{"id": taskID}, userAssertion, "")
	if err != nil {
		return A2ATask{}, err
	}
	var task A2ATask
	if err := json.Unmarshal(rawResult, &task); err != nil {
		return A2ATask{}, fmt.Errorf("a2a CancelTask: decode result: %w", err)
	}
	return task, nil
}

func (c *HTTPA2AClient) callRPC(ctx context.Context, method string, params any, userAssertion, authContinueURI string) (json.RawMessage, error) {
	ctx, span := startHTTPClientSpan(ctx, c.tracer, "a2a."+method, http.MethodPost,
		attribute.String("rpc.system", "jsonrpc"),
		attribute.String("rpc.method", method),
	)
	var spanStatus int
	var spanErr error
	defer func() { finishHTTPClientSpan(span, spanStatus, spanErr) }()

	payload, err := json.Marshal(a2aRPCRequest{
		JSONRPC: "2.0",
		ID:      randomID("rpc"),
		Method:  method,
		Params:  params,
	})
	if err != nil {
		spanErr = err
		return nil, fmt.Errorf("a2a %s: encode request: %w", method, err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.targetURL+"/a2a", bytes.NewReader(payload))
	if err != nil {
		spanErr = err
		return nil, fmt.Errorf("a2a %s: build request: %w", method, err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("A2A-Version", a2aProtocolVersion)
	if err := c.applyAuth(ctx, req); err != nil {
		spanErr = err
		return nil, err
	}
	if assertion := strings.TrimSpace(userAssertion); assertion != "" {
		req.Header.Set(c.userAssertionHeader, assertion)
	}
	if contURI := strings.TrimSpace(authContinueURI); contURI != "" {
		req.Header.Set(auth.AuthContinueURIHeader, contURI)
	}
	otel.GetTextMapPropagator().Inject(ctx, propagation.HeaderCarrier(req.Header))

	resp, err := c.httpClient.Do(req)
	if err != nil {
		spanErr = err
		return nil, fmt.Errorf("a2a %s: request failed: %w", method, err)
	}
	spanStatus = resp.StatusCode
	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxA2AResponseBodyBytes+1))
	if err != nil {
		return nil, fmt.Errorf("a2a %s: read response: %w", method, err)
	}
	if len(body) > maxA2AResponseBodyBytes {
		return nil, fmt.Errorf("a2a %s: response exceeds %d bytes", method, maxA2AResponseBodyBytes)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("a2a %s: HTTP %d", method, resp.StatusCode)
	}

	var rpcResp a2aRPCResponse
	if err := json.Unmarshal(body, &rpcResp); err != nil {
		return nil, fmt.Errorf("a2a %s: decode json-rpc: %w", method, err)
	}
	if rpcResp.Error != nil {
		spanErr = fmt.Errorf("json-rpc error %d", rpcResp.Error.Code)
		return nil, fmt.Errorf("a2a %s: json-rpc error %d: %s", method, rpcResp.Error.Code, rpcResp.Error.Message)
	}
	return rpcResp.Result, nil
}

func startHTTPClientSpan(ctx context.Context, tracer trace.Tracer, name, method string, extra ...attribute.KeyValue) (context.Context, trace.Span) {
	if tracer == nil {
		return ctx, nil
	}
	attrs := make([]attribute.KeyValue, 0, 1+len(extra))
	attrs = append(attrs, attribute.String("http.request.method", method))
	attrs = append(attrs, extra...)
	return tracer.Start(ctx, name,
		trace.WithSpanKind(trace.SpanKindClient),
		trace.WithAttributes(attrs...),
	)
}

func finishHTTPClientSpan(span trace.Span, statusCode int, err error) {
	if span == nil {
		return
	}
	if statusCode > 0 {
		span.SetAttributes(attribute.Int("http.response.status_code", statusCode))
	}
	switch {
	case err != nil:
		span.SetStatus(codes.Error, "error")
	case statusCode >= 400:
		span.SetStatus(codes.Error, http.StatusText(statusCode))
	default:
		span.SetStatus(codes.Ok, "")
	}
	span.End()
}

func (c *HTTPA2AClient) applyAuth(ctx context.Context, req *http.Request) error {
	if c.tokenAudience == "" || c.idTokenProvider == nil {
		return nil
	}
	tok, err := c.getIDToken(ctx)
	if err != nil {
		return fmt.Errorf("a2a auth: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	return nil
}

func (c *HTTPA2AClient) getIDToken(ctx context.Context) (string, error) {
	now := c.nowFn()
	c.tokenMu.Lock()
	if c.cachedToken != "" && now.Add(idTokenRefreshMargin).Before(c.tokenExpiry) {
		tok := c.cachedToken
		c.tokenMu.Unlock()
		return tok, nil
	}
	c.tokenMu.Unlock()

	tok, exp, err := c.idTokenProvider.IDToken(ctx, c.tokenAudience)
	if err != nil {
		return "", err
	}

	c.tokenMu.Lock()
	c.cachedToken = tok
	c.tokenExpiry = exp
	c.tokenMu.Unlock()
	return tok, nil
}

func randomID(prefix string) string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(fmt.Errorf("gchat: crypto/rand read failed: %w", err))
	}
	return prefix + "_" + hex.EncodeToString(b[:])
}
