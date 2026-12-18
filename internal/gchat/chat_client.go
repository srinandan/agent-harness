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
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"

	"github.com/srinandan/agent-harness/internal/gcpauth"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/trace"
)

const (
	chatBotScope         = "https://www.googleapis.com/auth/chat.bot"
	maxChatRESTBodyBytes = 1 << 20 // 1 MiB
)

var (
	chatSpaceNameRe   = regexp.MustCompile(`^spaces/[A-Za-z0-9_-]+$`)
	chatMessageNameRe = regexp.MustCompile(`^spaces/[A-Za-z0-9_-]+/messages/[A-Za-z0-9_.-]+$`)
)

func isValidChatMessageName(name string) bool {
	if !chatMessageNameRe.MatchString(name) {
		return false
	}
	msgID := name[strings.LastIndexByte(name, '/')+1:]
	return msgID != "." && msgID != ".."
}

// ChatPoster delivers asynchronous messages via the Google Chat REST API.
type ChatPoster interface {
	CreateMessage(ctx context.Context, spaceName string, msg OutgoingMessage) (string, error)
	PatchMessage(ctx context.Context, messageName string, msg OutgoingMessage) error
}

// ChatBotTokenProvider supplies ADC OAuth2 tokens scoped strictly to chat.bot.
type ChatBotTokenProvider struct {
	mu       sync.Mutex
	src      oauth2.TokenSource
	sourceFn func(ctx context.Context, scopes ...string) (oauth2.TokenSource, error)
}

// NewChatBotTokenProvider creates a lazily initialized chat.bot token provider.
func NewChatBotTokenProvider() *ChatBotTokenProvider {
	return &ChatBotTokenProvider{}
}

// AccessToken returns an OAuth2 access token with the chat.bot scope.
func (p *ChatBotTokenProvider) AccessToken(ctx context.Context) (string, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return "", fmt.Errorf("fetch chat.bot access token: %w", err)
		}
	}

	p.mu.Lock()
	src := p.src
	if src == nil {
		sourceFn := p.sourceFn
		if sourceFn == nil {
			sourceFn = google.DefaultTokenSource
		}
		var err error
		// Use context.Background() so the cached TokenSource does not capture
		// the first caller's short-lived request context (e.g. a 5s ackCtx),
		// which would permanently break token refreshes after ~1h.
		src, err = sourceFn(context.Background(), chatBotScope)
		if err != nil {
			p.mu.Unlock()
			return "", fmt.Errorf("resolve chat.bot ADC token source: %w", err)
		}
		p.src = src
	}
	p.mu.Unlock()

	tok, err := src.Token()
	if err != nil {
		return "", fmt.Errorf("fetch chat.bot access token: %w", err)
	}
	return tok.AccessToken, nil
}

// RESTChatClient calls Google Chat's spaces.messages REST endpoints using raw
// Message resources (never wrapped in hostAppDataAction).
type RESTChatClient struct {
	baseURL       string
	httpClient    *http.Client
	tokenProvider gcpauth.TokenProvider
	tracer        trace.Tracer
}

// SetTracer configures an optional OpenTelemetry tracer for outbound Chat REST calls.
func (c *RESTChatClient) SetTracer(tracer trace.Tracer) {
	c.tracer = tracer
}

// NewRESTChatClient constructs a Google Chat REST client.
func NewRESTChatClient(baseURL string, httpClient *http.Client, tokenProvider gcpauth.TokenProvider) *RESTChatClient {
	base := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if base == "" {
		base = DefaultChatAPIBaseURL
	}
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 15 * time.Second}
	}
	if tokenProvider == nil {
		tokenProvider = NewChatBotTokenProvider()
	}
	return &RESTChatClient{
		baseURL:       base,
		httpClient:    httpClient,
		tokenProvider: tokenProvider,
	}
}

// CreateMessage posts a new message to spaceName via spaces.messages.create.
// Returns the created message resource name (spaces/.../messages/...).
func (c *RESTChatClient) CreateMessage(ctx context.Context, spaceName string, msg OutgoingMessage) (string, error) {
	space := strings.TrimPrefix(strings.TrimSpace(spaceName), "/")
	if !chatSpaceNameRe.MatchString(space) {
		return "", fmt.Errorf("chat rest create: invalid space name")
	}
	endpoint := c.baseURL + "/" + space + "/messages"
	if msg.Thread != nil && strings.TrimSpace(msg.Thread.Name) != "" {
		endpoint += "?messageReplyOption=REPLY_MESSAGE_FALLBACK_TO_NEW_THREAD"
	}

	body, err := c.doJSON(ctx, "gchat.chat_api.create_message", http.MethodPost, endpoint, msg)
	if err != nil {
		return "", fmt.Errorf("chat rest create: %w", err)
	}
	var created struct {
		Name string `json:"name"`
	}
	if err := json.Unmarshal(body, &created); err != nil {
		return "", fmt.Errorf("chat rest create: decode response: %w", err)
	}
	return created.Name, nil
}

// PatchMessage updates an existing message via spaces.messages.patch.
func (c *RESTChatClient) PatchMessage(ctx context.Context, messageName string, msg OutgoingMessage) error {
	name := strings.TrimPrefix(strings.TrimSpace(messageName), "/")
	if !isValidChatMessageName(name) {
		return fmt.Errorf("chat rest patch: invalid message name")
	}
	updateMask := "text"
	if len(msg.CardsV2) > 0 {
		updateMask = "text,cardsV2"
	}
	endpoint := c.baseURL + "/" + name + "?updateMask=" + url.QueryEscape(updateMask)
	if _, err := c.doJSON(ctx, "gchat.chat_api.patch_message", http.MethodPatch, endpoint, msg); err != nil {
		return fmt.Errorf("chat rest patch: %w", err)
	}
	return nil
}

func (c *RESTChatClient) doJSON(ctx context.Context, spanName, method, endpoint string, payload OutgoingMessage) ([]byte, error) {
	ctx, span := startHTTPClientSpan(ctx, c.tracer, spanName, method)
	var spanStatus int
	var spanErr error
	defer func() { finishHTTPClientSpan(span, spanStatus, spanErr) }()

	raw, err := json.Marshal(payload)
	if err != nil {
		spanErr = err
		return nil, fmt.Errorf("encode message: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, bytes.NewReader(raw))
	if err != nil {
		spanErr = err
		return nil, fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	tok, err := c.tokenProvider.AccessToken(ctx)
	if err != nil {
		spanErr = err
		return nil, err
	}
	gcpauth.ApplyAuthHeaders(req, tok, "")
	otel.GetTextMapPropagator().Inject(ctx, propagation.HeaderCarrier(req.Header))

	resp, err := c.httpClient.Do(req)
	if err != nil {
		spanErr = err
		return nil, fmt.Errorf("request failed: %w", err)
	}
	spanStatus = resp.StatusCode
	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxChatRESTBodyBytes))
	if err != nil {
		return nil, fmt.Errorf("read response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return body, nil
}
