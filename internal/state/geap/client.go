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

package geap

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/srinandan/agent-harness/internal/gcpauth"
	"github.com/srinandan/agent-harness/internal/state"
)

const (
	maxResponseBytes       = 8 << 20  // 8 MiB default response cap
	maxSingleSessionBytes  = 16 << 20 // 16 MiB cap for single GetSession so oversized legacy sessions remain readable/deletable (D-1)
	maxGEAPListPageSize    = 20       // keep ListSessions pages safely under 8 MiB (D-1)
	maxGEAPEventsPageSize  = 10       // keep /events pages bounded even with large :appendEvent stateDelta snapshots
	lroInitialPollInterval = 200 * time.Millisecond
	lroMaxPollInterval     = 2 * time.Second
	lroDefaultTimeout      = 30 * time.Second
	maxMemoryPatchWorkers  = 6
)

var (
	geapMemoryNamePattern = regexp.MustCompile(`^projects/[a-zA-Z0-9._-]+/locations/[a-zA-Z0-9._-]+/reasoningEngines/[a-zA-Z0-9._-]+/memories/[a-zA-Z0-9._-]+$`)
	geapOpNamePattern     = regexp.MustCompile(`^projects/[a-zA-Z0-9._-]+/locations/[a-zA-Z0-9._-]+(?:/[a-zA-Z0-9._-]+/[a-zA-Z0-9._-]+)*/operations/[a-zA-Z0-9._-]+$`)
)

type sessionLockEntry struct {
	mu   sync.Mutex
	refs int
}

// Config configures the GEAP Sessions and Memory Bank REST client.
type Config struct {
	ProjectID             string
	Location              string
	AgentEngineID         string
	BaseURL               string
	HTTPClient            *http.Client
	Tokens                gcpauth.TokenProvider
	Logger                *slog.Logger
	SessionTTL            time.Duration
	MemoryBankTTL         time.Duration
	MemoryBankTTLOverride *time.Duration
}

// Client implements state.SessionStore and state.MemoryStore over the GEAP
// (aiplatform.googleapis.com/v1beta1) REST API against a passive ReasoningEngine
// resource (ADR-0004).
type Client struct {
	projectID               string
	location                string
	agentEngineID           string
	baseURL                 string
	httpClient              *http.Client
	tokens                  gcpauth.TokenProvider
	logger                  *slog.Logger
	pollInterval            time.Duration
	lroMaxPollInterval      time.Duration
	lroDefaultTimeout       time.Duration
	sessionTTL              time.Duration
	memoryBankTTL           time.Duration
	patchGeneratedMemoryTTL bool

	stateLockMu sync.Mutex
	stateLocks  map[string]*sessionLockEntry
}

// NewClient constructs a validated GEAP Sessions & Memory Bank REST client.
func NewClient(cfg Config) (*Client, error) {
	if strings.TrimSpace(cfg.ProjectID) == "" {
		return nil, fmt.Errorf("geap state client: project_id is required")
	}
	if strings.TrimSpace(cfg.AgentEngineID) == "" {
		return nil, fmt.Errorf("geap state client: agent_engine_id is required")
	}
	if err := state.ValidateSessionTTL(cfg.SessionTTL); err != nil {
		return nil, fmt.Errorf("geap state client: %w", err)
	}
	if err := state.ValidateMemoryBankTTL(cfg.MemoryBankTTL); err != nil {
		return nil, fmt.Errorf("geap state client: %w", err)
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	effectiveMemoryTTL := cfg.MemoryBankTTL
	patchGeneratedMemoryTTL := false
	if cfg.MemoryBankTTLOverride != nil {
		override := *cfg.MemoryBankTTLOverride
		if err := state.ValidateMemoryBankTTL(override); err != nil {
			return nil, fmt.Errorf("geap state client: memory_bank_ttl override: %w", err)
		}
		effectiveMemoryTTL = override
		patchGeneratedMemoryTTL = effectiveMemoryTTL > 0 && effectiveMemoryTTL != cfg.MemoryBankTTL
		if effectiveMemoryTTL == 0 && cfg.MemoryBankTTL > 0 {
			logger.Warn("geap profile configures memory_bank_ttl=0s while engine default TTL is positive; GEAP engine default TTL will still apply to generated memories",
				"engine_default_ttl", cfg.MemoryBankTTL.String(),
			)
		}
	}
	loc := strings.TrimSpace(cfg.Location)
	if loc == "" {
		loc = "us-central1"
	}
	baseURL := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	if baseURL == "" {
		baseURL = fmt.Sprintf("https://%s-aiplatform.googleapis.com/v1beta1", loc)
	}
	httpClient := cfg.HTTPClient
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 30 * time.Second}
	}
	tokens := cfg.Tokens
	if tokens == nil {
		tokens = gcpauth.NewADCTokenProvider()
	}
	return &Client{
		projectID:               cfg.ProjectID,
		location:                loc,
		agentEngineID:           cfg.AgentEngineID,
		baseURL:                 baseURL,
		httpClient:              httpClient,
		tokens:                  tokens,
		logger:                  logger,
		pollInterval:            lroInitialPollInterval,
		lroMaxPollInterval:      lroMaxPollInterval,
		lroDefaultTimeout:       lroDefaultTimeout,
		sessionTTL:              cfg.SessionTTL,
		memoryBankTTL:           effectiveMemoryTTL,
		patchGeneratedMemoryTTL: patchGeneratedMemoryTTL,
		stateLocks:              make(map[string]*sessionLockEntry),
	}, nil
}

// lockSessionState serializes read-modify-write state patches per session and
// evicts the map entry once no goroutine holds or waits on it (D-10).
func (c *Client) lockSessionState(sessionID string) func() {
	c.stateLockMu.Lock()
	if c.stateLocks == nil {
		c.stateLocks = make(map[string]*sessionLockEntry)
	}
	entry, ok := c.stateLocks[sessionID]
	if !ok {
		entry = &sessionLockEntry{}
		c.stateLocks[sessionID] = entry
	}
	entry.refs++
	c.stateLockMu.Unlock()

	entry.mu.Lock()
	return func() {
		entry.mu.Unlock()
		c.stateLockMu.Lock()
		entry.refs--
		if entry.refs == 0 && c.stateLocks[sessionID] == entry {
			delete(c.stateLocks, sessionID)
		}
		c.stateLockMu.Unlock()
	}
}

const listCursorPrefix = "v1:"

type geapListCursor struct {
	Token string `json:"t,omitempty"`
	Skip  int    `json:"s,omitempty"`
}

func encodeListCursor(upstreamToken string, skip int) string {
	raw, _ := json.Marshal(geapListCursor{Token: upstreamToken, Skip: skip})
	return listCursorPrefix + base64.RawURLEncoding.EncodeToString(raw)
}

func decodeListCursor(rawToken string) (string, int, error) {
	if !strings.HasPrefix(rawToken, listCursorPrefix) {
		return rawToken, 0, nil
	}
	decoded, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(rawToken, listCursorPrefix))
	if err != nil {
		return "", 0, fmt.Errorf("%w: malformed cursor", state.ErrInvalidPageToken)
	}
	var cur geapListCursor
	if err := json.Unmarshal(decoded, &cur); err != nil || cur.Skip < 0 || (cur.Token == "" && cur.Skip == 0) {
		return "", 0, fmt.Errorf("%w: invalid cursor payload", state.ErrInvalidPageToken)
	}
	return cur.Token, cur.Skip, nil
}

func (c *Client) engineParent() string {
	return fmt.Sprintf("projects/%s/locations/%s/reasoningEngines/%s", c.projectID, c.location, c.agentEngineID)
}

type apiError struct {
	status int
	url    string
	body   string
}

const maxAPIErrorBodyBytes = 1024

func (e *apiError) Error() string {
	body := e.body
	if len(body) > maxAPIErrorBodyBytes {
		body = body[:maxAPIErrorBodyBytes] + "...(truncated)"
	}
	return fmt.Sprintf("GEAP API %s returned HTTP %d: %s", e.url, e.status, body)
}

type lroResponse struct {
	Name     string          `json:"name"`
	Done     bool            `json:"done"`
	Error    map[string]any  `json:"error,omitempty"`
	Response json.RawMessage `json:"response,omitempty"`
}

func formatProtoDuration(d time.Duration) string {
	if d%time.Second == 0 {
		return fmt.Sprintf("%ds", int64(d/time.Second))
	}
	secs := int64(d / time.Second)
	nanos := int64(d % time.Second)
	frac := strings.TrimRight(fmt.Sprintf("%09d", nanos), "0")
	return fmt.Sprintf("%d.%ss", secs, frac)
}

// CreateSession creates a new GEAP Session with caller-chosen sessionId and
// initial sessionState metadata.
func (c *Client) CreateSession(ctx context.Context, sess state.Session) error {
	if strings.TrimSpace(sess.SessionID) == "" {
		return fmt.Errorf("geap create session: session_id is required")
	}
	scope := sess.Scope
	if scope == "" {
		scope = "default"
	}
	endpoint := fmt.Sprintf("%s/%s/sessions?sessionId=%s", c.baseURL, c.engineParent(), url.QueryEscape(sess.SessionID))
	sessionState := map[string]any{}
	for k, v := range sess.State {
		if v != nil && !state.IsReservedStateKey(k) {
			sessionState[k] = v
		}
	}
	sessionState["scope"] = scope
	sessionState["use_registry"] = sess.UseRegistry
	sessionState["loaded_skills"] = sess.LoadedSkills
	sessionState["loaded_mcp_servers"] = sess.LoadedMCPServers
	if model := strings.TrimSpace(sess.Model); model != "" {
		sessionState["model"] = model
	}
	if mode := strings.TrimSpace(sess.ExecutionMode); mode != "" {
		sessionState["execution_mode"] = mode
	}
	if sess.RequirePlanApproval {
		sessionState["require_plan_approval"] = true
	}
	userID := scope
	if owner := strings.TrimSpace(sess.OwnerSubject); owner != "" {
		sessionState["owner_subject"] = owner
		userID = owner
	}
	effectiveTTL := c.sessionTTL
	if sess.TTL != 0 {
		if err := state.ValidateSessionTTL(sess.TTL); err != nil {
			return fmt.Errorf("geap create session %q: %w", sess.SessionID, err)
		}
		effectiveTTL = sess.TTL
	}
	body := map[string]any{
		"userId":       userID,
		"sessionState": sessionState,
	}
	if effectiveTTL > 0 {
		body["ttl"] = formatProtoDuration(effectiveTTL)
	}

	raw, err := c.doJSON(ctx, http.MethodPost, endpoint, body)
	if err != nil {
		return fmt.Errorf("geap create session %q: %w", sess.SessionID, err)
	}
	var op lroResponse
	if json.Unmarshal(raw, &op) == nil && strings.Contains(op.Name, "/operations/") {
		if err := c.waitLRO(ctx, op); err != nil {
			return fmt.Errorf("geap create session %q operation: %w", sess.SessionID, err)
		}
	}
	return nil
}

type geapSessionDTO struct {
	Name         string         `json:"name"`
	UserID       string         `json:"userId"`
	CreateTime   string         `json:"createTime"`
	ExpireTime   string         `json:"expireTime"`
	SessionState map[string]any `json:"sessionState"`
}

type geapListSessionsResponse struct {
	Sessions      []geapSessionDTO `json:"sessions"`
	NextPageToken string           `json:"nextPageToken"`
}

type geapListEventsResponse struct {
	SessionEvents []geapSessionEvent `json:"sessionEvents"`
	NextPageToken string             `json:"nextPageToken"`
}

type geapEventActions struct {
	StateDelta map[string]any `json:"stateDelta,omitempty"`
}

const stateDeltaEventAuthor = "system"

type geapSessionEvent struct {
	Author       string            `json:"author"`
	InvocationID string            `json:"invocationId,omitempty"`
	Timestamp    string            `json:"timestamp,omitempty"`
	Content      *geapContentDTO   `json:"content,omitempty"`
	Actions      *geapEventActions `json:"actions,omitempty"`
}

type geapContentDTO struct {
	Role  string        `json:"role"`
	Parts []geapPartDTO `json:"parts"`
}

type geapPartDTO struct {
	Text string `json:"text,omitempty"`
}

// GetSessionMetadata retrieves session metadata and durable sessionState from
// GEAP without fetching the session's /events log.
func (c *Client) GetSessionMetadata(ctx context.Context, sessionID string) (state.Session, error) {
	sessURL := fmt.Sprintf("%s/%s/sessions/%s", c.baseURL, c.engineParent(), url.PathEscape(sessionID))
	raw, err := c.doJSONWithLimit(ctx, http.MethodGet, sessURL, nil, maxSingleSessionBytes)
	if err != nil {
		if isNotFound(err) {
			return state.Session{}, fmt.Errorf("geap get session %q: %w", sessionID, state.ErrNotFound)
		}
		return state.Session{}, fmt.Errorf("geap get session %q: %w", sessionID, err)
	}

	var dto geapSessionDTO
	if err := json.Unmarshal(raw, &dto); err != nil {
		return state.Session{}, fmt.Errorf("decode geap session %q: %w", sessionID, err)
	}

	return sessionFromDTO(sessionID, dto), nil
}

// GetSession retrieves session metadata and all chronological events from GEAP.
func (c *Client) GetSession(ctx context.Context, sessionID string) (state.Session, error) {
	sess, err := c.GetSessionMetadata(ctx, sessionID)
	if err != nil {
		return state.Session{}, err
	}

	events, err := c.listEvents(ctx, sessionID)
	if err != nil {
		return state.Session{}, err
	}

	sess.Events = events
	return sess, nil
}

// ListSessions returns paginated session metadata summaries from GEAP Sessions
// without fetching per-session event logs.
func (c *Client) ListSessions(ctx context.Context, opts state.ListSessionsOptions) (state.ListSessionsResult, error) {
	limit := opts.Limit
	if limit <= 0 {
		limit = 20
	}
	if limit > 100 {
		limit = 100
	}
	pageToken, skip, err := decodeListCursor(strings.TrimSpace(opts.PageToken))
	if err != nil {
		return state.ListSessionsResult{}, fmt.Errorf("geap list sessions: %w", err)
	}
	base := fmt.Sprintf("%s/%s/sessions", c.baseURL, c.engineParent())
	out := make([]state.Session, 0, limit)
	seen := make(map[string]struct{}, limit)
	ownerFilter := strings.TrimSpace(opts.OwnerSubject)
	const maxPages = 10

	for range maxPages {
		curPageToken := pageToken
		q := url.Values{}
		pageSize := limit
		if pageSize > maxGEAPListPageSize {
			pageSize = maxGEAPListPageSize
		}
		q.Set("pageSize", strconv.Itoa(pageSize))
		if ownerFilter != "" {
			q.Set("filter", fmt.Sprintf("user_id=%q", ownerFilter))
		}
		if curPageToken != "" {
			q.Set("pageToken", curPageToken)
		}
		endpoint := base + "?" + q.Encode()
		raw, err := c.doJSON(ctx, http.MethodGet, endpoint, nil)
		if err != nil {
			var ae *apiError
			if errors.As(err, &ae) && ae.status == http.StatusBadRequest && curPageToken != "" {
				return state.ListSessionsResult{}, fmt.Errorf("geap list sessions: %w", state.ErrInvalidPageToken)
			}
			return state.ListSessionsResult{}, fmt.Errorf("geap list sessions: %w", err)
		}
		var page geapListSessionsResponse
		if err := json.Unmarshal(raw, &page); err != nil {
			return state.ListSessionsResult{}, fmt.Errorf("decode geap sessions list: %w", err)
		}
		for i, dto := range page.Sessions {
			if i < skip {
				continue
			}
			sid := path.Base(strings.TrimRight(dto.Name, "/"))
			if sid == "" || sid == "." || sid == "/" {
				continue
			}
			if _, dup := seen[sid]; dup {
				continue
			}
			sess := sessionFromDTO(sid, dto)
			if opts.OwnerSubject != "" && sess.OwnerSubject != opts.OwnerSubject {
				continue
			}
			if opts.Scope != "" && sess.Scope != opts.Scope {
				continue
			}
			seen[sid] = struct{}{}
			out = append(out, sess)
			if len(out) >= limit {
				// If more items remain on this GEAP page, encode a composite
				// cursor pointing back to this page + offset so zero rows are
				// skipped across owner/scope filtered pages (D-3).
				if i+1 < len(page.Sessions) {
					return state.ListSessionsResult{
						Sessions:      out,
						NextPageToken: encodeListCursor(curPageToken, i+1),
					}, nil
				}
				return state.ListSessionsResult{
					Sessions:      out,
					NextPageToken: page.NextPageToken,
				}, nil
			}
		}
		skip = 0
		pageToken = page.NextPageToken
		if pageToken == "" {
			break
		}
	}
	return state.ListSessionsResult{
		Sessions:      out,
		NextPageToken: pageToken,
	}, nil
}

// UpdateSessionState merges patch keys into GEAP's sessionState map by
// appending a state-delta event via POST .../sessions/{id}:appendEvent
// (GEAP rejects direct PATCH on sessionState). Keys set to nil emit explicit
// JSON null tombstones in actions.stateDelta so sessionFromDTO omits them on
// subsequent reads. Writes to the same session are serialized per-session
// within this process to preserve deterministic write ordering (D-4, D-10).
func (c *Client) UpdateSessionState(ctx context.Context, sessionID string, patch map[string]any) error {
	for k := range patch {
		if state.IsReservedStateKey(k) {
			return fmt.Errorf("geap update session state %q: %w %q", sessionID, state.ErrReservedStateKey, k)
		}
	}
	if len(patch) == 0 {
		return ctx.Err()
	}
	unlock := c.lockSessionState(sessionID)
	defer unlock()

	delta := make(map[string]any, len(patch))
	for k, v := range patch {
		delta[k] = v
	}

	endpoint := fmt.Sprintf("%s/%s/sessions/%s:appendEvent", c.baseURL, c.engineParent(), url.PathEscape(sessionID))
	payload := geapSessionEvent{
		Author:       stateDeltaEventAuthor,
		InvocationID: newInvocationID(),
		Timestamp:    time.Now().UTC().Format(time.RFC3339Nano),
		Actions: &geapEventActions{
			StateDelta: delta,
		},
	}
	if _, err := c.doJSON(ctx, http.MethodPost, endpoint, payload); err != nil {
		if isNotFound(err) {
			return fmt.Errorf("geap update session state %q: %w", sessionID, state.ErrNotFound)
		}
		return fmt.Errorf("geap update session state %q: %w", sessionID, err)
	}
	return nil
}

func sessionFromDTO(sessionID string, dto geapSessionDTO) state.Session {
	createdAt, _ := time.Parse(time.RFC3339, dto.CreateTime)
	expiresAt, _ := time.Parse(time.RFC3339, dto.ExpireTime)
	scope := stringFromState(dto.SessionState, "scope")
	if scope == "" {
		scope = dto.UserID
	}

	loadedMCPServers := stringSliceFromState(dto.SessionState, "loaded_mcp_servers")
	useRegistry, hasUseRegistry := boolFromState(dto.SessionState, "use_registry")
	if !hasUseRegistry {
		// Backwards compatibility for sessions created before use_registry was persisted.
		useRegistry = slices.Contains(loadedMCPServers, "agentregistry")
	}

	extraState := make(map[string]any)
	for k, v := range dto.SessionState {
		if v == nil || state.IsReservedStateKey(k) {
			continue
		}
		extraState[k] = v
	}
	if len(extraState) == 0 {
		extraState = nil
	}
	requireApproval, _ := boolFromState(dto.SessionState, "require_plan_approval")

	return state.Session{
		SessionID:           sessionID,
		Scope:               scope,
		OwnerSubject:        stringFromState(dto.SessionState, "owner_subject"),
		Model:               stringFromState(dto.SessionState, "model"),
		UseRegistry:         useRegistry,
		ExecutionMode:       stringFromState(dto.SessionState, "execution_mode"),
		RequirePlanApproval: requireApproval,
		LoadedSkills:        stringSliceFromState(dto.SessionState, "loaded_skills"),
		LoadedMCPServers:    loadedMCPServers,
		CreatedAt:           createdAt,
		ExpiresAt:           expiresAt,
		State:               extraState,
	}
}

func (c *Client) listEvents(ctx context.Context, sessionID string) ([]state.TurnEvent, error) {
	base := fmt.Sprintf("%s/%s/sessions/%s/events", c.baseURL, c.engineParent(), url.PathEscape(sessionID))
	events := []state.TurnEvent{}
	pageToken := ""

	for {
		q := url.Values{}
		q.Set("pageSize", strconv.Itoa(maxGEAPEventsPageSize))
		if pageToken != "" {
			q.Set("pageToken", pageToken)
		}
		endpoint := base + "?" + q.Encode()
		raw, err := c.doJSONWithLimit(ctx, http.MethodGet, endpoint, nil, maxSingleSessionBytes)
		if err != nil {
			return nil, fmt.Errorf("geap list events %q: %w", sessionID, err)
		}
		var page geapListEventsResponse
		if err := json.Unmarshal(raw, &page); err != nil {
			return nil, fmt.Errorf("decode geap events %q: %w", sessionID, err)
		}
		for _, ev := range page.SessionEvents {
			if isStateOnlyEvent(ev) {
				continue
			}
			events = append(events, toTurnEvent(ev))
		}
		if page.NextPageToken == "" {
			break
		}
		pageToken = page.NextPageToken
	}
	return events, nil
}

// AppendEvent appends a single user or assistant turn to a GEAP Session.
func (c *Client) AppendEvent(ctx context.Context, sessionID string, event state.TurnEvent) error {
	endpoint := fmt.Sprintf("%s/%s/sessions/%s:appendEvent", c.baseURL, c.engineParent(), url.PathEscape(sessionID))
	ts := event.Timestamp
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	contentRole := "user"
	author := event.Role
	if author == "" {
		author = "user"
	}
	if author != "user" {
		contentRole = "model"
	}

	payload := geapSessionEvent{
		Author:       author,
		InvocationID: newInvocationID(),
		Timestamp:    ts.UTC().Format(time.RFC3339Nano),
		Content: &geapContentDTO{
			Role:  contentRole,
			Parts: []geapPartDTO{{Text: event.Text}},
		},
	}

	if _, err := c.doJSON(ctx, http.MethodPost, endpoint, payload); err != nil {
		if isNotFound(err) {
			return fmt.Errorf("geap append event %q: %w", sessionID, state.ErrNotFound)
		}
		return fmt.Errorf("geap append event %q: %w", sessionID, err)
	}
	return nil
}

// DeleteSession deletes a GEAP Session resource and waits for any returned LRO.
func (c *Client) DeleteSession(ctx context.Context, sessionID string) error {
	endpoint := fmt.Sprintf("%s/%s/sessions/%s", c.baseURL, c.engineParent(), url.PathEscape(sessionID))
	raw, err := c.doJSON(ctx, http.MethodDelete, endpoint, nil)
	if err != nil {
		if isNotFound(err) {
			return fmt.Errorf("geap delete session %q: %w", sessionID, state.ErrNotFound)
		}
		return fmt.Errorf("geap delete session %q: %w", sessionID, err)
	}
	var op lroResponse
	if json.Unmarshal(raw, &op) == nil && strings.Contains(op.Name, "/operations/") {
		if err := c.waitLRO(ctx, op); err != nil {
			return fmt.Errorf("geap delete session %q operation: %w", sessionID, err)
		}
	}
	return nil
}

type geapMemoryDTO struct {
	Name       string            `json:"name"`
	Fact       string            `json:"fact"`
	Scope      map[string]string `json:"scope,omitempty"`
	CreateTime string            `json:"createTime"`
	ExpireTime string            `json:"expireTime"`
}

type retrieveMemoriesResponse struct {
	RetrievedMemories []struct {
		Memory geapMemoryDTO `json:"memory"`
	} `json:"retrievedMemories"`
	NextPageToken string `json:"nextPageToken"`
}

func memoryFromDTO(dto geapMemoryDTO, fallbackScope string) state.Memory {
	createdAt, _ := time.Parse(time.RFC3339, dto.CreateTime)
	expiresAt, _ := time.Parse(time.RFC3339, dto.ExpireTime)
	scope := dto.Scope["scope"]
	if scope == "" {
		scope = fallbackScope
	}
	id := path.Base(strings.TrimRight(dto.Name, "/"))
	if id == "." || id == "/" {
		id = ""
	}
	return state.Memory{
		ID:        id,
		Scope:     scope,
		Fact:      dto.Fact,
		CreatedAt: createdAt,
		ExpiresAt: expiresAt,
	}
}

func memoryScopeMatches(dtoScope map[string]string, want string) bool {
	return len(dtoScope) == 1 && dtoScope["scope"] == want
}

func (c *Client) retrieveMemoriesRaw(ctx context.Context, payload map[string]any) (retrieveMemoriesResponse, error) {
	endpoint := fmt.Sprintf("%s/%s/memories:retrieve", c.baseURL, c.engineParent())
	raw, err := c.doJSON(ctx, http.MethodPost, endpoint, payload)
	if err != nil {
		return retrieveMemoriesResponse{}, err
	}
	var resp retrieveMemoriesResponse
	if err := json.Unmarshal(raw, &resp); err != nil {
		return retrieveMemoriesResponse{}, fmt.Errorf("decode geap retrieved memories: %w", err)
	}
	return resp, nil
}

// RetrieveMemories queries GEAP Memory Bank using semantic similarity search
// (when query is non-empty) or simple scoped retrieval (when query is empty).
func (c *Client) RetrieveMemories(ctx context.Context, scope string, query string, limit int) ([]state.Memory, error) {
	if scope == "" {
		scope = "default"
	}
	if limit <= 0 {
		limit = 5
	}

	payload := map[string]any{
		"scope": map[string]string{"scope": scope},
	}
	if strings.TrimSpace(query) != "" {
		payload["similaritySearchParams"] = map[string]any{
			"searchQuery": query,
			"topK":        limit,
		}
	} else {
		payload["simpleRetrievalParams"] = map[string]any{
			"pageSize": limit,
		}
	}

	resp, err := c.retrieveMemoriesRaw(ctx, payload)
	if err != nil {
		return nil, fmt.Errorf("geap retrieve memories: %w", err)
	}

	out := make([]state.Memory, 0, len(resp.RetrievedMemories))
	for _, item := range resp.RetrievedMemories {
		if strings.TrimSpace(item.Memory.Fact) == "" {
			continue
		}
		out = append(out, memoryFromDTO(item.Memory, scope))
	}
	return out, nil
}

// ListMemories returns a paginated list of memories matching scope exactly via
// GEAP's memories:retrieve RPC with simpleRetrievalParams (GEAP's GET /memories
// does not support scope-based filtering).
func (c *Client) ListMemories(ctx context.Context, opts state.ListMemoriesOptions) (state.ListMemoriesResult, error) {
	scope := opts.Scope
	if scope == "" {
		scope = "default"
	}
	limit := opts.Limit
	if limit <= 0 {
		limit = 20
	}
	if limit > 100 {
		limit = 100
	}

	simpleParams := map[string]any{
		"pageSize": limit,
	}
	pageToken := strings.TrimSpace(opts.PageToken)
	if pageToken != "" {
		simpleParams["pageToken"] = pageToken
	}
	payload := map[string]any{
		"scope":                 map[string]string{"scope": scope},
		"simpleRetrievalParams": simpleParams,
	}

	resp, err := c.retrieveMemoriesRaw(ctx, payload)
	if err != nil {
		var ae *apiError
		if errors.As(err, &ae) && ae.status == http.StatusBadRequest && pageToken != "" {
			return state.ListMemoriesResult{}, fmt.Errorf("geap list memories: %w", state.ErrInvalidPageToken)
		}
		return state.ListMemoriesResult{}, fmt.Errorf("geap list memories: %w", err)
	}

	out := make([]state.Memory, 0, len(resp.RetrievedMemories))
	for _, item := range resp.RetrievedMemories {
		if len(item.Memory.Scope) > 0 && !memoryScopeMatches(item.Memory.Scope, scope) {
			continue
		}
		mem := memoryFromDTO(item.Memory, scope)
		if mem.ID == "" {
			continue
		}
		out = append(out, mem)
	}
	return state.ListMemoriesResult{
		Memories:      out,
		NextPageToken: resp.NextPageToken,
	}, nil
}

// DeleteMemory fetches the memory first to verify its exact scope matches scope
// (returning state.ErrNotFound uniformly on 404 or scope mismatch), then
// deletes it and waits for any returned LRO.
func (c *Client) DeleteMemory(ctx context.Context, scope string, memoryID string) error {
	if scope == "" {
		scope = "default"
	}
	if err := state.ValidateMemoryID(memoryID); err != nil {
		return fmt.Errorf("geap delete memory %q: %w", memoryID, err)
	}
	memURL := fmt.Sprintf("%s/%s/memories/%s", c.baseURL, c.engineParent(), url.PathEscape(memoryID))
	raw, err := c.doJSON(ctx, http.MethodGet, memURL, nil)
	if err != nil {
		if isNotFound(err) {
			return fmt.Errorf("geap delete memory %q: %w", memoryID, state.ErrNotFound)
		}
		return fmt.Errorf("geap get memory %q: %w", memoryID, err)
	}
	var dto geapMemoryDTO
	if err := json.Unmarshal(raw, &dto); err != nil {
		return fmt.Errorf("decode geap memory %q: %w", memoryID, err)
	}
	if !memoryScopeMatches(dto.Scope, scope) {
		return fmt.Errorf("geap delete memory %q: %w", memoryID, state.ErrNotFound)
	}
	return c.deleteMemoryByID(ctx, memoryID)
}

func (c *Client) deleteMemoryByID(ctx context.Context, memoryID string) error {
	memURL := fmt.Sprintf("%s/%s/memories/%s", c.baseURL, c.engineParent(), url.PathEscape(memoryID))
	raw, err := c.doJSON(ctx, http.MethodDelete, memURL, nil)
	if err != nil {
		if isNotFound(err) {
			return fmt.Errorf("geap delete memory %q: %w", memoryID, state.ErrNotFound)
		}
		return fmt.Errorf("geap delete memory %q: %w", memoryID, err)
	}
	var op lroResponse
	if json.Unmarshal(raw, &op) == nil && strings.Contains(op.Name, "/operations/") {
		if err := c.waitLRO(ctx, op); err != nil {
			return fmt.Errorf("geap delete memory %q operation: %w", memoryID, err)
		}
	}
	return nil
}

// DeleteMemories paginates through memories matching scope and deletes them
// concurrently (up to maxMemoryPatchWorkers). Concurrent 404s are ignored.
// Stops after maxPages (10,000 memories) and returns an error after deleting
// the collected batch so callers know to repeat the request.
func (c *Client) DeleteMemories(ctx context.Context, scope string) (int, error) {
	if scope == "" {
		scope = "default"
	}
	const (
		pageSize = 100
		maxPages = 100
	)
	seenTokens := make(map[string]struct{})
	seenIDs := make(map[string]struct{})
	var ids []string
	var extraErrs []error
	pageToken := ""

	for range maxPages {
		res, err := c.ListMemories(ctx, state.ListMemoriesOptions{
			Scope:     scope,
			Limit:     pageSize,
			PageToken: pageToken,
		})
		if err != nil {
			return 0, fmt.Errorf("geap delete memories: %w", err)
		}
		for _, m := range res.Memories {
			if err := state.ValidateMemoryID(m.ID); err != nil {
				extraErrs = append(extraErrs, fmt.Errorf("geap delete memories: %w", err))
				continue
			}
			if _, dup := seenIDs[m.ID]; dup {
				continue
			}
			seenIDs[m.ID] = struct{}{}
			ids = append(ids, m.ID)
		}
		pageToken = strings.TrimSpace(res.NextPageToken)
		if pageToken == "" {
			break
		}
		if _, dup := seenTokens[pageToken]; dup {
			extraErrs = append(extraErrs, fmt.Errorf("geap delete memories: repeated next_page_token %q", pageToken))
			break
		}
		seenTokens[pageToken] = struct{}{}
	}
	if pageToken != "" && len(seenTokens) >= maxPages {
		extraErrs = append(extraErrs, fmt.Errorf("geap delete memories: exceeded %d-page limit; repeat request to remove remaining memories", maxPages))
	}
	if len(ids) == 0 {
		return 0, errors.Join(extraErrs...)
	}

	delErrs := make([]error, len(ids))
	var deleted atomic.Int64
	workers := min(maxMemoryPatchWorkers, len(ids))
	jobs := make(chan int, len(ids))
	for i := range ids {
		jobs <- i
	}
	close(jobs)

	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for idx := range jobs {
				if err := c.deleteMemoryByID(ctx, ids[idx]); err != nil {
					if !errors.Is(err, state.ErrNotFound) {
						delErrs[idx] = err
					}
					continue
				}
				deleted.Add(1)
			}
		}()
	}
	wg.Wait()

	allErrs := append(delErrs, extraErrs...)
	return int(deleted.Load()), errors.Join(allErrs...)
}

// SyncMemoryBankTTL updates the passive ReasoningEngine's Memory Bank default
// TTL (contextSpec.memoryBankConfig.ttlConfig.defaultTtl). Zero TTL is a no-op.
// Requires aiplatform.reasoningEngines.update when invoked at runtime; callers
// typically configure defaultTtl via scripts/setup_infra.sh and invoke this
// method best-effort only when opted in.
func (c *Client) SyncMemoryBankTTL(ctx context.Context, ttl time.Duration) error {
	if err := state.ValidateMemoryBankTTL(ttl); err != nil {
		return fmt.Errorf("geap sync memory bank ttl: %w", err)
	}
	if ttl == 0 {
		return nil
	}
	endpoint := fmt.Sprintf("%s/%s?updateMask=%s", c.baseURL, c.engineParent(), url.QueryEscape("contextSpec.memoryBankConfig.ttlConfig"))
	payload := map[string]any{
		"contextSpec": map[string]any{
			"memoryBankConfig": map[string]any{
				"ttlConfig": map[string]any{
					"defaultTtl": formatProtoDuration(ttl),
				},
			},
		},
	}
	raw, err := c.doJSON(ctx, http.MethodPatch, endpoint, payload)
	if err != nil {
		return fmt.Errorf("geap sync memory bank ttl: %w", err)
	}
	var op lroResponse
	if json.Unmarshal(raw, &op) == nil && strings.Contains(op.Name, "/operations/") {
		if err := c.waitLRO(ctx, op); err != nil {
			return fmt.Errorf("geap sync memory bank ttl operation: %w", err)
		}
	}
	return nil
}

type generateMemoriesLROResponse struct {
	GeneratedMemories []struct {
		Action string `json:"action"`
		Memory struct {
			Name string `json:"name"`
		} `json:"memory"`
	} `json:"generatedMemories"`
}

// GenerateMemories triggers asynchronous LLM-driven memory extraction and
// consolidation in GEAP Memory Bank for the provided conversation events.
// When MemoryBankTTL is positive, revisionTtl is attached so revision history
// does not outlive memories. When a profile overrides memory_bank_ttl to a
// positive duration differing from the engine default, GenerateMemories waits
// on the returned LRO and patches each CREATED/UPDATED memory with the
// override TTL (ADR-0025).
func (c *Client) GenerateMemories(ctx context.Context, scope string, events []state.TurnEvent) error {
	if len(events) == 0 {
		return nil
	}
	if scope == "" {
		scope = "default"
	}

	directEvents := make([]map[string]any, 0, len(events))
	for _, ev := range events {
		if strings.TrimSpace(ev.Text) == "" {
			continue
		}
		role := "user"
		if ev.Role != "user" {
			role = "model"
		}
		directEvents = append(directEvents, map[string]any{
			"content": map[string]any{
				"role":  role,
				"parts": []map[string]string{{"text": ev.Text}},
			},
		})
	}
	if len(directEvents) == 0 {
		return nil
	}

	endpoint := fmt.Sprintf("%s/%s/memories:generate", c.baseURL, c.engineParent())
	payload := map[string]any{
		"scope": map[string]string{"scope": scope},
		"directContentsSource": map[string]any{
			"events": directEvents,
		},
	}
	if c.memoryBankTTL > 0 {
		payload["revisionTtl"] = formatProtoDuration(c.memoryBankTTL)
	}

	raw, err := c.doJSON(ctx, http.MethodPost, endpoint, payload)
	if err != nil {
		return fmt.Errorf("geap generate memories: %w", err)
	}
	if !c.patchGeneratedMemoryTTL {
		return nil
	}

	var op lroResponse
	if err := json.Unmarshal(raw, &op); err != nil {
		return fmt.Errorf("geap generate memories decode lro: %w", err)
	}
	if strings.Contains(op.Name, "/operations/") {
		finalOp, err := c.waitLROResponse(ctx, op)
		if err != nil {
			return fmt.Errorf("geap generate memories operation: %w", err)
		}
		op = finalOp
	}
	if len(op.Response) == 0 {
		return nil
	}
	var genResp generateMemoriesLROResponse
	if err := json.Unmarshal(op.Response, &genResp); err != nil {
		return fmt.Errorf("geap generate memories decode response: %w", err)
	}
	toPatch := make([]string, 0, len(genResp.GeneratedMemories))
	for _, gm := range genResp.GeneratedMemories {
		action := strings.ToUpper(strings.TrimSpace(gm.Action))
		if action != "CREATED" && action != "UPDATED" {
			continue
		}
		memName := strings.TrimSpace(gm.Memory.Name)
		if memName == "" {
			continue
		}
		toPatch = append(toPatch, memName)
	}
	if len(toPatch) == 0 {
		return nil
	}

	patchErrs := make([]error, len(toPatch))
	workers := min(maxMemoryPatchWorkers, len(toPatch))
	jobs := make(chan int, len(toPatch))
	for i := range toPatch {
		jobs <- i
	}
	close(jobs)

	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for idx := range jobs {
				patchErrs[idx] = c.patchMemoryTTL(ctx, toPatch[idx], c.memoryBankTTL)
			}
		}()
	}
	wg.Wait()
	return errors.Join(patchErrs...)
}

func validateGEAPMemoryName(memoryName string) (string, error) {
	trimmed := strings.TrimLeft(strings.TrimSpace(memoryName), "/")
	if trimmed == "" || strings.Contains(trimmed, "..") || !geapMemoryNamePattern.MatchString(trimmed) {
		return "", fmt.Errorf("geap patch memory ttl: invalid memory resource name %q", memoryName)
	}
	return trimmed, nil
}

func validateGEAPOperationName(opName string) (string, error) {
	trimmed := strings.TrimLeft(strings.TrimSpace(opName), "/")
	if trimmed == "" || strings.Contains(trimmed, "..") || !geapOpNamePattern.MatchString(trimmed) {
		return "", fmt.Errorf("geap operation: invalid operation resource name %q", opName)
	}
	return trimmed, nil
}

func (c *Client) patchMemoryTTL(ctx context.Context, memoryName string, ttl time.Duration) error {
	trimmed, err := validateGEAPMemoryName(memoryName)
	if err != nil {
		return err
	}
	endpoint := fmt.Sprintf("%s/%s?updateMask=ttl", c.baseURL, trimmed)
	payload := map[string]any{
		"ttl": formatProtoDuration(ttl),
	}
	raw, err := c.doJSON(ctx, http.MethodPatch, endpoint, payload)
	if err != nil {
		return fmt.Errorf("geap patch memory ttl %q: %w", trimmed, err)
	}
	var op lroResponse
	if json.Unmarshal(raw, &op) == nil && strings.Contains(op.Name, "/operations/") {
		if err := c.waitLRO(ctx, op); err != nil {
			return fmt.Errorf("geap patch memory ttl %q operation: %w", trimmed, err)
		}
	}
	return nil
}

func (c *Client) waitLRO(ctx context.Context, op lroResponse) error {
	_, err := c.waitLROResponse(ctx, op)
	return err
}

func (c *Client) waitLROResponse(ctx context.Context, op lroResponse) (lroResponse, error) {
	waitCtx := ctx
	var cancel context.CancelFunc
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		timeout := c.lroDefaultTimeout
		if timeout <= 0 {
			timeout = lroDefaultTimeout
		}
		waitCtx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}

	interval := c.pollInterval
	if interval <= 0 {
		interval = lroInitialPollInterval
	}
	maxInterval := c.lroMaxPollInterval
	if maxInterval <= 0 {
		maxInterval = lroMaxPollInterval
	}
	if maxInterval < interval {
		maxInterval = interval
	}

	for {
		if op.Done {
			if len(op.Error) > 0 {
				return lroResponse{}, fmt.Errorf("operation %s failed: %v", op.Name, op.Error)
			}
			return op, nil
		}
		trimmedOp, err := validateGEAPOperationName(op.Name)
		if err != nil {
			return lroResponse{}, err
		}
		timer := time.NewTimer(interval)
		select {
		case <-waitCtx.Done():
			timer.Stop()
			return lroResponse{}, fmt.Errorf("operation %s did not complete before deadline: %w", op.Name, waitCtx.Err())
		case <-timer.C:
		}
		if interval < maxInterval {
			interval = min(interval*2, maxInterval)
		}
		opURL := fmt.Sprintf("%s/%s", c.baseURL, trimmedOp)
		raw, err := c.doJSON(waitCtx, http.MethodGet, opURL, nil)
		if err != nil {
			return lroResponse{}, err
		}
		op = lroResponse{}
		if err := json.Unmarshal(raw, &op); err != nil {
			return lroResponse{}, fmt.Errorf("decode lro status: %w", err)
		}
	}
}

func (c *Client) doJSON(ctx context.Context, method, reqURL string, body any) ([]byte, error) {
	return c.doJSONWithLimit(ctx, method, reqURL, body, maxResponseBytes)
}

func (c *Client) doJSONWithLimit(ctx context.Context, method, reqURL string, body any, maxBytes int64) ([]byte, error) {
	var bodyReader io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, fmt.Errorf("marshal request body: %w", err)
		}
		bodyReader = bytes.NewReader(b)
	}

	req, err := http.NewRequestWithContext(ctx, method, reqURL, bodyReader)
	if err != nil {
		return nil, fmt.Errorf("build request %s %s: %w", method, reqURL, err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	tok, err := c.tokens.AccessToken(ctx)
	if err != nil {
		return nil, err
	}
	gcpauth.ApplyAuthHeaders(req, tok, c.projectID)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%s %s: %w", method, reqURL, err)
	}
	defer func() { _ = resp.Body.Close() }()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read response %s: %w", reqURL, err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		if int64(len(raw)) > maxBytes {
			raw = raw[:maxBytes]
		}
		return nil, &apiError{
			status: resp.StatusCode,
			url:    reqURL,
			body:   strings.TrimSpace(string(raw)),
		}
	}
	if int64(len(raw)) > maxBytes {
		return nil, fmt.Errorf("GEAP API %s response exceeded maximum size of %d bytes", reqURL, maxBytes)
	}
	return raw, nil
}

func isNotFound(err error) bool {
	var ae *apiError
	return errors.As(err, &ae) && ae.status == http.StatusNotFound
}

func isStateOnlyEvent(ev geapSessionEvent) bool {
	if ev.Content != nil {
		for _, p := range ev.Content.Parts {
			if strings.TrimSpace(p.Text) != "" {
				return false
			}
		}
	}
	if ev.Actions != nil && len(ev.Actions.StateDelta) > 0 {
		return true
	}
	return ev.Author == stateDeltaEventAuthor
}

func toTurnEvent(ev geapSessionEvent) state.TurnEvent {
	role := ev.Author
	if role == "" && ev.Content != nil {
		role = ev.Content.Role
	}
	if role == "model" {
		role = "assistant"
	}
	var parts []string
	if ev.Content != nil {
		for _, p := range ev.Content.Parts {
			if p.Text != "" {
				parts = append(parts, p.Text)
			}
		}
	}
	ts, _ := time.Parse(time.RFC3339, ev.Timestamp)
	return state.TurnEvent{
		Role:      role,
		Text:      strings.Join(parts, "\n"),
		Timestamp: ts,
	}
}

func stringFromState(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	v, _ := m[key].(string)
	return v
}

func boolFromState(m map[string]any, key string) (bool, bool) {
	if m == nil {
		return false, false
	}
	v, ok := m[key].(bool)
	return v, ok
}

func stringSliceFromState(m map[string]any, key string) []string {
	if m == nil {
		return []string{}
	}
	raw, ok := m[key].([]any)
	if !ok {
		return []string{}
	}
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		if s, ok := item.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func newInvocationID() string {
	buf := make([]byte, 8)
	if _, err := rand.Read(buf); err != nil {
		return fmt.Sprintf("inv-%d", time.Now().UnixNano())
	}
	return "inv-" + hex.EncodeToString(buf)
}
