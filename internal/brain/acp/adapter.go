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

package acp

import (
	"context"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/srinandan/agent-harness/internal/brain"
	"github.com/srinandan/agent-harness/internal/state"
)

const (
	defaultProcessPerSessionLimit = 2
	// defaultSessionMaxAge forces warm ACP sessions to refresh periodically.
	defaultSessionMaxAge       = 45 * time.Minute
	defaultSlotAcquireTimeout  = 15 * time.Second
	defaultSessionSetupTimeout = 30 * time.Second
)

// AdapterOptions configures the generic ACP Brain adapter for any ACP-compliant
// stdio harness binary (e.g., agy, pi-acp).
type AdapterOptions struct {
	Binary              string
	Args                []string
	AuthMethod          string
	DefaultModel        string
	SystemPrompt        string // portable system prompt injected on cold-start hydration
	BeforeStart         func(ctx context.Context) error
	ProcessPerSession   bool          // defaults MaxActiveSessions to 2 when true and MaxActiveSessions <= 0
	MaxActiveSessions   int           // defaults to 2 when ProcessPerSession is enabled
	SessionMaxAge       time.Duration // defaults to 45m; negative disables automatic TTL refresh
	SlotAcquireTimeout  time.Duration // defaults to 15s; bounded wait when all slots are busy
	SessionSetupTimeout time.Duration // defaults to 30s; bounds initialize/session_new/set_model (B-6)
	SessionCWD          string        // optional read-only empty directory for ACP session cwd (never the session workspace)
	PermissionConfig    PermissionPolicyConfig
	Now                 func() time.Time
	Env                 []string
	Logger              *slog.Logger
}

type activeSession struct {
	acpID           string
	cwd             string
	model           string
	lastContextUsed int64
	createdAt       time.Time
	inFlight        int
}

// Adapter implements brain.Harness and brain.SessionCloser over any ACP stdio
// subprocess with LRU session eviction, in-flight turn pinning, TTL refresh,
// and portable cold-start prompt hydration.
type Adapter struct {
	opts   AdapterOptions
	logger *slog.Logger

	// startMu serializes subprocess startup/initialization (BeforeStart,
	// Start, Initialize, Authenticate) so a.mu is never held across blocking
	// I/O. Lock order when acquiring both: startMu before mu.
	startMu sync.Mutex

	mu           sync.Mutex
	stateCh      chan struct{}
	client       *Client
	sessions     map[string]*activeSession
	sessionOrder []string
}

// NewAdapter constructs a generic ACP Brain adapter.
func NewAdapter(opts AdapterOptions) *Adapter {
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}
	return &Adapter{
		opts:     opts,
		logger:   logger,
		stateCh:  make(chan struct{}),
		sessions: make(map[string]*activeSession),
	}
}

// Name returns the basename of the configured ACP harness binary.
func (a *Adapter) Name() string {
	return filepath.Base(a.opts.Binary)
}

// Start launches the ACP subprocess and completes the initialize/auth handshake.
func (a *Adapter) Start(ctx context.Context) error {
	_, err := a.ensureClient(ctx)
	return err
}

// ManagesSessionSlots reports that Adapter manages worker slots and invokes
// TurnRequest.OnSessionAcquired once a slot is acquired (B-4).
func (a *Adapter) ManagesSessionSlots() bool { return true }

// RunTurn executes a single user turn over ACP, lazily creating or re-hydrating
// the ACP session and streaming progress events to emit.
func (a *Adapter) RunTurn(ctx context.Context, req brain.TurnRequest, emit func(brain.Event)) (brain.TurnResult, error) {
	client, entry, activeModel, coldStart, err := a.acquireSession(ctx, req)
	if err != nil {
		return brain.TurnResult{}, err
	}
	if req.OnSessionAcquired != nil {
		req.OnSessionAcquired()
	}

	dropSession := false
	defer func() {
		if dropSession {
			if entry != nil && entry.acpID != "" && client != nil && client.Alive() {
				closeCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				closeErr := client.CloseSession(closeCtx, entry.acpID)
				cancel()
				if closeErr != nil {
					// Agent ignored both cancel and close; kill the wedged
					// subprocess so the next turn starts cleanly instead of
					// sharing a leaked session slot (B-8).
					a.logger.WarnContext(context.Background(), "acp session close failed after cancel; restarting subprocess",
						"session_id", req.SessionID,
						"acp_session_id", entry.acpID,
						"error", closeErr,
					)
					a.invalidateClient(client)
					go func(c *Client) { _ = c.Close() }(client)
				}
			}
			a.dropReservation(req.SessionID, entry)
			return
		}
		a.releaseSession(req.SessionID, entry)
	}()

	promptText := BuildHydratedPrompt(req, strings.TrimSpace(a.opts.SystemPrompt), coldStart)

	a.mu.Lock()
	prevContextUsed := entry.lastContextUsed
	a.mu.Unlock()

	if req.OnUsageUpdate != nil && prevContextUsed > 0 {
		// Seed the turn's context-occupancy baseline from the prior turn on
		// this warm session so mid-turn token growth is measured accurately (B-3).
		req.OnUsageUpdate(prevContextUsed, 0)
	}

	promptRes, err := client.PromptWithUsage(ctx, entry.acpID, promptText, emit, req.OnUsageUpdate)
	if err != nil {
		if !client.Alive() {
			a.invalidateClient(client)
		} else {
			// Close and evict the warm ACP session after any prompt cancellation,
			// timeout, or error so late agent output never bleeds into the next
			// turn and warm ACP state stays aligned with durable history (B-1).
			dropSession = true
		}
		return brain.TurnResult{}, fmt.Errorf("%s run turn: %w", a.Name(), err)
	}
	if promptRes.DroppedEvents > 0 {
		a.logger.WarnContext(ctx, "acp stream dropped events due to slow consumer",
			"session_id", req.SessionID,
			"dropped_events", promptRes.DroppedEvents,
		)
	}
	if promptRes.ContextUsed > 0 {
		a.mu.Lock()
		entry.lastContextUsed = promptRes.ContextUsed
		a.mu.Unlock()
	}
	var usage brain.TokenUsage
	if promptRes.Usage != nil {
		usage.InputTokens = promptRes.Usage.InputTokens
		usage.OutputTokens = promptRes.Usage.OutputTokens
		usage.CachedReadTokens = promptRes.Usage.CachedReadTokens
		usage.CachedWriteTokens = promptRes.Usage.CachedWriteTokens
		usage.ThoughtTokens = promptRes.Usage.ThoughtTokens
		usage.TotalTokens = promptRes.Usage.TotalTokens
	}
	usage.ContextUsed = promptRes.ContextUsed
	usage.ContextSize = promptRes.ContextSize
	return brain.TurnResult{
		FinalText: promptRes.FinalText,
		Model:     activeModel,
		Usage:     usage,
	}, nil
}

// CloseSession releases any active ACP worker associated with logical
// sessionID. It is a no-op if sessionID is not currently warm.
func (a *Adapter) CloseSession(ctx context.Context, sessionID string) error {
	a.mu.Lock()
	client := a.client
	entry, ok := a.sessions[sessionID]
	var (
		acpID string
		cwd   string
	)
	if ok {
		acpID = entry.acpID
		cwd = entry.cwd
		entry.cwd = ""
		delete(a.sessions, sessionID)
		a.removeOrderLocked(sessionID)
		a.notifyLocked()
	}
	a.mu.Unlock()
	removeIsolatedCWD(cwd)

	if !ok || acpID == "" || client == nil || !client.Alive() {
		return nil
	}
	return client.CloseSession(ctx, acpID)
}

// Close terminates the underlying ACP subprocess if running.
func (a *Adapter) Close() error {
	a.startMu.Lock()
	defer a.startMu.Unlock()

	a.mu.Lock()
	client := a.client
	a.client = nil
	cwds := a.collectAndClearSessionsLocked()
	a.notifyLocked()
	a.mu.Unlock()

	for _, dir := range cwds {
		removeIsolatedCWD(dir)
	}
	if client != nil {
		return client.Close()
	}
	return nil
}

func (a *Adapter) createIsolatedSessionCWD() (string, error) {
	if strings.TrimSpace(a.opts.SessionCWD) != "" {
		return a.opts.SessionCWD, nil
	}
	dir, err := os.MkdirTemp("", "agent-harness-acp-cwd-")
	if err != nil {
		return "", fmt.Errorf("create isolated acp cwd: %w", err)
	}
	if err := os.Chmod(dir, 0o500); err != nil { //nolint:gosec // Read-only directory requires owner traverse bit.
		_ = os.RemoveAll(dir)
		return "", fmt.Errorf("lock isolated acp cwd read-only: %w", err)
	}
	return dir, nil
}

func removeIsolatedCWD(dir string) {
	if dir == "" {
		return
	}
	_ = os.Chmod(dir, 0o700) //nolint:gosec // Restore owner rwx on directory before RemoveAll.
	_ = os.RemoveAll(dir)
}

func (a *Adapter) collectAndClearSessionsLocked() []string {
	var cwds []string
	for _, entry := range a.sessions {
		if entry != nil && entry.cwd != "" {
			cwds = append(cwds, entry.cwd)
			entry.cwd = ""
		}
	}
	clear(a.sessions)
	a.sessionOrder = nil
	return cwds
}

func (a *Adapter) now() time.Time {
	if a.opts.Now != nil {
		return a.opts.Now()
	}
	return time.Now()
}

func (a *Adapter) effectiveMaxSessions() int {
	if a.opts.MaxActiveSessions > 0 {
		return a.opts.MaxActiveSessions
	}
	if a.opts.ProcessPerSession || slices.Contains(a.opts.Args, "--process-per-session") {
		return defaultProcessPerSessionLimit
	}
	return 0
}

func (a *Adapter) effectiveSessionMaxAge() time.Duration {
	if a.opts.SessionMaxAge < 0 {
		return 0
	}
	if a.opts.SessionMaxAge == 0 {
		return defaultSessionMaxAge
	}
	return a.opts.SessionMaxAge
}

func (a *Adapter) notifyLocked() {
	close(a.stateCh)
	a.stateCh = make(chan struct{})
}

func (a *Adapter) releaseSession(sessionID string, entry *activeSession) {
	a.mu.Lock()
	if entry != nil && entry.inFlight > 0 {
		entry.inFlight--
	}
	if a.sessions[sessionID] == entry {
		a.touchOrderLocked(sessionID)
	}
	a.notifyLocked()
	a.mu.Unlock()
}

func (a *Adapter) dropReservation(sessionID string, entry *activeSession) {
	var cwd string
	a.mu.Lock()
	if a.sessions[sessionID] == entry {
		delete(a.sessions, sessionID)
		a.removeOrderLocked(sessionID)
	}
	if entry != nil {
		if entry.inFlight > 0 {
			entry.inFlight--
		}
		cwd = entry.cwd
		entry.cwd = ""
	}
	a.notifyLocked()
	a.mu.Unlock()
	removeIsolatedCWD(cwd)
}

func (a *Adapter) effectiveSlotAcquireTimeout() time.Duration {
	if a.opts.SlotAcquireTimeout > 0 {
		return a.opts.SlotAcquireTimeout
	}
	return defaultSlotAcquireTimeout
}

func (a *Adapter) effectiveSessionSetupTimeout() time.Duration {
	if a.opts.SessionSetupTimeout > 0 {
		return a.opts.SessionSetupTimeout
	}
	return defaultSessionSetupTimeout
}

func (a *Adapter) acquireSession(ctx context.Context, req brain.TurnRequest) (*Client, *activeSession, string, bool, error) {
	slotTimer := time.NewTimer(a.effectiveSlotAcquireTimeout())
	defer slotTimer.Stop()

	for {
		setupCtx, cancelSetup := context.WithTimeout(ctx, a.effectiveSessionSetupTimeout())
		client, err := a.ensureClient(setupCtx)
		cancelSetup()
		if err != nil {
			return nil, nil, "", false, err
		}

		a.mu.Lock()
		if a.client != client || !client.Alive() {
			a.mu.Unlock()
			continue
		}

		if entry, exists := a.sessions[req.SessionID]; exists {
			if entry.inFlight > 0 {
				waitCh := a.stateCh
				a.mu.Unlock()
				select {
				case <-waitCh:
					continue
				case <-slotTimer.C:
					return nil, nil, "", false, brain.ErrHarnessBusy
				case <-ctx.Done():
					return nil, nil, "", false, ctx.Err()
				}
			}
			maxAge := a.effectiveSessionMaxAge()
			age := a.now().Sub(entry.createdAt)
			expired := maxAge > 0 && age >= maxAge
			if req.RefreshSession || expired {
				if expired && !req.RefreshSession {
					a.logger.InfoContext(ctx, "refreshing expired acp session",
						"session_id", req.SessionID,
						"acp_session_id", entry.acpID,
						"age", age.String(),
					)
				}
				oldACPID := entry.acpID
				oldCWD := entry.cwd
				entry.cwd = ""
				delete(a.sessions, req.SessionID)
				a.removeOrderLocked(req.SessionID)
				a.notifyLocked()
				a.mu.Unlock()
				removeIsolatedCWD(oldCWD)
				if oldACPID != "" {
					a.closeSessionBestEffort(ctx, client, oldACPID, req.SessionID)
				}
				continue
			}

			entry.inFlight++
			a.touchOrderLocked(req.SessionID)
			acpID := entry.acpID
			activeModel := entry.model
			a.mu.Unlock()

			modelCtx, cancelModel := context.WithTimeout(ctx, a.effectiveSessionSetupTimeout())
			activeModel, err = a.ensureModel(modelCtx, client, entry, acpID, activeModel, req.Model)
			cancelModel()
			if err != nil {
				a.releaseSession(req.SessionID, entry)
				return nil, nil, "", false, err
			}
			return client, entry, activeModel, false, nil
		}

		limit := a.effectiveMaxSessions()
		if limit > 0 && len(a.sessions) >= limit {
			evictLogical, evictACPID, evictCWD, found := a.popOldestIdleLocked()
			if !found {
				waitCh := a.stateCh
				a.mu.Unlock()
				select {
				case <-waitCh:
					continue
				case <-slotTimer.C:
					return nil, nil, "", false, brain.ErrHarnessBusy
				case <-ctx.Done():
					return nil, nil, "", false, ctx.Err()
				}
			}
			a.notifyLocked()
			a.mu.Unlock()
			removeIsolatedCWD(evictCWD)
			if evictACPID != "" {
				a.closeSessionBestEffort(ctx, client, evictACPID, evictLogical)
			}
			continue
		}

		// Reserve the session slot under a.mu, then create the isolated temp
		// directory outside a.mu so filesystem I/O never stalls other sessions.
		entry := &activeSession{inFlight: 1, createdAt: a.now()}
		a.sessions[req.SessionID] = entry
		a.touchOrderLocked(req.SessionID)
		a.mu.Unlock()

		sessionCWD, cwdErr := a.createIsolatedSessionCWD()
		if cwdErr != nil {
			a.dropReservation(req.SessionID, entry)
			return nil, nil, "", false, cwdErr
		}
		if strings.TrimSpace(a.opts.SessionCWD) == "" {
			a.mu.Lock()
			if a.sessions[req.SessionID] != entry {
				a.mu.Unlock()
				removeIsolatedCWD(sessionCWD)
				return nil, nil, "", false, fmt.Errorf("acp session %q closed during initialization", req.SessionID)
			}
			entry.cwd = sessionCWD
			a.mu.Unlock()
		}

		// Start ACP sessions in an empty isolated directory (never the
		// sandbox-writable session workspace) with a bounded setup timeout so a
		// wedged initialize/session_new cannot hang forever (B-6).
		newSessCtx, cancelNewSess := context.WithTimeout(ctx, a.effectiveSessionSetupTimeout())
		res, err := client.NewSessionWithInfo(newSessCtx, sessionCWD, ConvertMCPServers(req.MCPServers))
		cancelNewSess()
		if err != nil {
			a.dropReservation(req.SessionID, entry)
			return nil, nil, "", false, fmt.Errorf("create acp session: %w", err)
		}

		a.mu.Lock()
		if a.sessions[req.SessionID] != entry {
			entry.inFlight--
			a.notifyLocked()
			a.mu.Unlock()
			a.closeSessionBestEffort(ctx, client, res.SessionID, req.SessionID)
			return nil, nil, "", false, fmt.Errorf("acp session %q closed during initialization", req.SessionID)
		}
		entry.acpID = res.SessionID
		entry.createdAt = a.now()
		if res.Models != nil && res.Models.CurrentModelID != "" {
			entry.model = res.Models.CurrentModelID
		}
		activeModel := entry.model
		a.mu.Unlock()

		modelCtx, cancelModel := context.WithTimeout(ctx, a.effectiveSessionSetupTimeout())
		activeModel, err = a.ensureModel(modelCtx, client, entry, res.SessionID, activeModel, req.Model)
		cancelModel()
		if err != nil {
			a.releaseSession(req.SessionID, entry)
			return nil, nil, "", false, err
		}
		return client, entry, activeModel, true, nil
	}
}

func (a *Adapter) ensureModel(ctx context.Context, client *Client, entry *activeSession, acpID, activeModel, requested string) (string, error) {
	desired := strings.TrimSpace(requested)
	if desired == "" {
		desired = strings.TrimSpace(a.opts.DefaultModel)
	}
	if desired != "" && !strings.EqualFold(desired, "auto") && desired != activeModel {
		if err := client.SetModel(ctx, acpID, desired); err != nil {
			return "", fmt.Errorf("set acp model %q: %w", desired, err)
		}
		activeModel = desired
		a.mu.Lock()
		entry.model = activeModel
		a.mu.Unlock()
	}
	if activeModel == "" {
		activeModel = "auto"
	}
	return activeModel, nil
}

func (a *Adapter) popOldestIdleLocked() (string, string, string, bool) {
	for i, logical := range a.sessionOrder {
		entry, ok := a.sessions[logical]
		if !ok || entry.inFlight > 0 {
			continue
		}
		a.sessionOrder = append(a.sessionOrder[:i], a.sessionOrder[i+1:]...)
		delete(a.sessions, logical)
		cwd := entry.cwd
		entry.cwd = ""
		return logical, entry.acpID, cwd, true
	}
	return "", "", "", false
}

func (a *Adapter) closeSessionBestEffort(ctx context.Context, client *Client, acpSessionID, logicalSessionID string) {
	closeCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if err := client.CloseSession(closeCtx, acpSessionID); err != nil {
		a.logger.WarnContext(closeCtx, "acp session close failed",
			"session_id", logicalSessionID,
			"acp_session_id", acpSessionID,
			"error", err,
		)
	}
}

func (a *Adapter) touchOrderLocked(logicalID string) {
	a.removeOrderLocked(logicalID)
	a.sessionOrder = append(a.sessionOrder, logicalID)
}

func (a *Adapter) removeOrderLocked(logicalID string) {
	for i, id := range a.sessionOrder {
		if id == logicalID {
			a.sessionOrder = append(a.sessionOrder[:i], a.sessionOrder[i+1:]...)
			return
		}
	}
}

func (a *Adapter) ensureClient(ctx context.Context) (*Client, error) {
	a.mu.Lock()
	existing := a.client
	a.mu.Unlock()
	if existing != nil && existing.Alive() {
		return existing, nil
	}

	a.startMu.Lock()
	defer a.startMu.Unlock()

	a.mu.Lock()
	if a.client != nil && a.client.Alive() {
		c := a.client
		a.mu.Unlock()
		return c, nil
	}
	cwds := a.collectAndClearSessionsLocked()
	a.notifyLocked()
	a.mu.Unlock()
	for _, dir := range cwds {
		removeIsolatedCWD(dir)
	}

	if a.opts.BeforeStart != nil {
		if err := a.opts.BeforeStart(ctx); err != nil {
			return nil, err
		}
	}

	client, err := Start(ctx, ClientConfig{
		Binary:           a.opts.Binary,
		Args:             a.opts.Args,
		Env:              a.opts.Env,
		PermissionConfig: a.opts.PermissionConfig,
		Logger:           a.logger,
	})
	if err != nil {
		return nil, err
	}

	initRes, err := client.Initialize(ctx)
	if err != nil {
		_ = client.Close()
		return nil, err
	}

	if a.opts.AuthMethod != "" && supportsAuthMethod(initRes.AuthMethods, a.opts.AuthMethod) {
		if err := client.Authenticate(ctx, a.opts.AuthMethod); err != nil {
			_ = client.Close()
			return nil, err
		}
	}

	a.mu.Lock()
	a.client = client
	a.notifyLocked()
	a.mu.Unlock()
	return client, nil
}

func (a *Adapter) invalidateClient(failed *Client) {
	a.mu.Lock()
	if a.client != failed {
		a.mu.Unlock()
		return
	}
	a.client = nil
	cwds := a.collectAndClearSessionsLocked()
	a.notifyLocked()
	a.mu.Unlock()
	for _, dir := range cwds {
		removeIsolatedCWD(dir)
	}
}

func supportsAuthMethod(methods []AuthMethod, target string) bool {
	return slices.ContainsFunc(methods, func(m AuthMethod) bool {
		return m.ID == target
	})
}

// ConvertMCPServers converts brain.MCPServerSpecs into ACP wire format while
// stripping sensitive auth headers on all non-loopback URLs as defense-in-depth
// (ADR-0014). Loopback control-plane URLs (127.0.0.1) retain their ephemeral
// per-session HMAC auth headers.
func ConvertMCPServers(specs []brain.MCPServerSpec) []MCPServer {
	out := make([]MCPServer, 0, len(specs))
	for _, s := range specs {
		stripAuth := !isLoopbackControlPlaneURL(s.URL)
		keys := make([]string, 0, len(s.Headers))
		for k := range s.Headers {
			if stripAuth && isSensitiveMCPHeader(k) {
				continue
			}
			keys = append(keys, k)
		}
		sort.Strings(keys)

		headers := make([]HTTPHeader, 0, len(keys))
		for _, k := range keys {
			headers = append(headers, HTTPHeader{Name: k, Value: s.Headers[k]})
		}
		out = append(out, MCPServer{
			Type:    "http",
			Name:    s.Name,
			URL:     s.URL,
			Headers: headers,
		})
	}
	return out
}

func isLoopbackControlPlaneURL(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return false
	}
	return u.Scheme == "http" && u.User == nil && u.Hostname() == "127.0.0.1" && u.Port() != ""
}

func isSensitiveMCPHeader(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "authorization", "proxy-authorization", "x-user-assertion", "x-goog-api-key",
		"x-api-key", "api-key", "cookie", "x-harness-proxy-token":
		return true
	default:
		return false
	}
}

// BuildHydratedPrompt formats the user prompt with optional portable system
// instructions, retrieved long-term memories, active skill hints, and (on
// cold-start session hydration) recent conversation history.
func BuildHydratedPrompt(req brain.TurnRequest, systemPrompt string, coldStart bool) string {
	var b strings.Builder

	if coldStart && strings.TrimSpace(systemPrompt) != "" {
		b.WriteString("[System Instructions]\n")
		b.WriteString(strings.TrimSpace(systemPrompt))
		b.WriteString("\n\n")
	}

	if len(req.Memories) > 0 {
		b.WriteString("[Long-Term Memory]\n")
		for _, m := range req.Memories {
			fmt.Fprintf(&b, "- %s\n", m.Fact)
		}
		b.WriteString("\n")
	}

	if coldStart && len(req.Skills) > 0 {
		fmt.Fprintf(&b, "[Available Skills]: %s\n\n", strings.Join(req.Skills, ", "))
	}

	if coldStart && len(req.ContextHints) > 0 {
		b.WriteString("[Runtime Context]\n")
		for _, hint := range req.ContextHints {
			fmt.Fprintf(&b, "- %s\n", hint)
		}
		b.WriteString("\n")
	}

	if coldStart && len(req.History) > 0 {
		b.WriteString("[Prior Conversation Context]\n")
		events := boundedColdStartHistory(req.History, maxColdStartHistoryEvents, maxColdStartHistoryBytes)
		if len(events) < len(req.History) {
			b.WriteString("[... earlier conversation history truncated ...]\n")
		}
		for _, ev := range events {
			fmt.Fprintf(&b, "%s: %s\n", ev.Role, ev.Text)
		}
		b.WriteString("\n")
	}

	b.WriteString(req.Message)
	return b.String()
}

const (
	maxColdStartHistoryEvents = 20
	maxColdStartHistoryBytes  = 32 * 1024
)

// boundedColdStartHistory returns the newest suffix of history bounded by both
// event count and total serialized byte budget so cold starts stay bounded (P-4).
func boundedColdStartHistory(history []state.TurnEvent, maxEvents, maxBytes int) []state.TurnEvent {
	if len(history) == 0 {
		return nil
	}
	if maxEvents > 0 && len(history) > maxEvents {
		history = history[len(history)-maxEvents:]
	}
	if maxBytes <= 0 {
		return history
	}
	total := 0
	start := len(history)
	for i := len(history) - 1; i >= 0; i-- {
		evBytes := len(history[i].Role) + len(history[i].Text) + 3
		if total+evBytes > maxBytes {
			break
		}
		total += evBytes
		start = i
	}
	if start < len(history) {
		return history[start:]
	}
	// Even the single newest event exceeds maxBytes: keep a truncated copy of it.
	last := history[len(history)-1]
	keep := maxBytes - len(last.Role) - 24
	if keep < 0 {
		keep = 0
	}
	if len(last.Text) > keep {
		cut := keep
		for cut > 0 && !utf8.RuneStart(last.Text[cut]) {
			cut--
		}
		last.Text = last.Text[:cut] + "...[truncated]"
	}
	return []state.TurnEvent{last}
}
