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

package agy

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/srinandan/agent-harness/internal/brain"
	"github.com/srinandan/agent-harness/internal/brain/acp"
)

const (
	defaultProcessPerSessionLimit = 2
	// defaultSessionMaxAge forces warm ACP sessions to refresh before Google
	// OAuth2 access tokens (60m lifetime) attached to MCP server headers expire.
	defaultSessionMaxAge = 45 * time.Minute
)

// Options configures the ACP Brain adapter (defaults to `agy acp`).
type Options struct {
	Binary            string
	Args              []string
	AuthMethod        string
	DefaultModel      string
	AgentProfile      *brain.AgentProfile
	AgentHomeDir      string        // optional override for tests; defaults to os.UserHomeDir()
	MaxActiveSessions int           // defaults to 2 when --process-per-session is enabled
	SessionMaxAge     time.Duration // defaults to 45m; negative disables automatic TTL refresh
	Now               func() time.Time
	Env               []string
	Logger            *slog.Logger
}

type activeSession struct {
	acpID     string
	model     string
	createdAt time.Time
	inFlight  int
}

// Adapter implements brain.Harness over an ACP stdio subprocess (agy acp by
// default, swappable to any ACP-compatible binary such as pi-acp).
type Adapter struct {
	opts   Options
	logger *slog.Logger

	mu           sync.Mutex
	stateCh      chan struct{} // closed and replaced on in-flight or session-table transitions
	client       *acp.Client
	sessions     map[string]*activeSession // logical session_id -> active ACP session
	sessionOrder []string                  // LRU order of active logical session IDs (oldest first)
}

// NewAdapter constructs an ACP Brain adapter with sane defaults.
func NewAdapter(opts Options) *Adapter {
	if opts.Binary == "" {
		opts.Binary = "agy"
	}
	opts.Args = resolveAgyArgs(opts.Binary, opts.Args, opts.AgentProfile)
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

func resolveAgyArgs(binary string, baseArgs []string, profile *brain.AgentProfile) []string {
	args := append([]string(nil), baseArgs...)
	isAgy := filepath.Base(binary) == "agy"
	if len(args) == 0 && isAgy {
		args = []string{"acp", "--disable-telemetry", "--sandbox"}
	}
	if !isAgy || profile == nil {
		return args
	}
	if !slices.Contains(args, "--process-per-session") {
		args = append(args, "--process-per-session")
	}
	if !hasAgentFlag(args) {
		args = append(args, "--agent", profile.Name)
	}
	return args
}

func hasAgentFlag(args []string) bool {
	for _, a := range args {
		if a == "--agent" || strings.HasPrefix(a, "--agent=") {
			return true
		}
	}
	return false
}

// Name returns the basename of the configured ACP harness binary.
func (a *Adapter) Name() string {
	return filepath.Base(a.opts.Binary)
}

// Start launches the ACP subprocess and completes the initialize/auth handshake.
func (a *Adapter) Start(ctx context.Context) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	_, err := a.ensureClientLocked(ctx)
	return err
}

// RunTurn executes a single user turn over ACP, lazily creating or re-hydrating
// the ACP session and streaming progress events to emit.
func (a *Adapter) RunTurn(ctx context.Context, req brain.TurnRequest, emit func(brain.Event)) (brain.TurnResult, error) {
	client, entry, activeModel, coldStart, err := a.acquireSession(ctx, req)
	if err != nil {
		return brain.TurnResult{}, err
	}
	defer a.releaseSession(req.SessionID, entry)

	promptText := BuildHydratedPrompt(req, coldStart)

	var textBuf strings.Builder
	wrappedEmit := func(ev brain.Event) {
		if ev.Type == brain.EventTextDelta {
			if delta, ok := ev.Data["delta"].(string); ok {
				textBuf.WriteString(delta)
			}
		}
		if emit != nil {
			emit(ev)
		}
	}

	promptRes, err := client.Prompt(ctx, entry.acpID, promptText, wrappedEmit)
	if err != nil {
		if !client.Alive() {
			a.invalidateClient(client)
		}
		return brain.TurnResult{}, fmt.Errorf("agy run turn: %w", err)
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
		FinalText: strings.TrimSpace(textBuf.String()),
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
	var acpID string
	if ok {
		acpID = entry.acpID
		delete(a.sessions, sessionID)
		a.removeOrderLocked(sessionID)
		a.notifyLocked()
	}
	a.mu.Unlock()

	if !ok || acpID == "" || client == nil || !client.Alive() {
		return nil
	}
	return client.CloseSession(ctx, acpID)
}

// Close terminates the underlying ACP subprocess if running.
func (a *Adapter) Close() error {
	a.mu.Lock()
	client := a.client
	a.client = nil
	clear(a.sessions)
	a.sessionOrder = nil
	a.notifyLocked()
	a.mu.Unlock()

	if client != nil {
		return client.Close()
	}
	return nil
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
	if slices.Contains(a.opts.Args, "--process-per-session") {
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
	a.mu.Lock()
	if a.sessions[sessionID] == entry {
		delete(a.sessions, sessionID)
		a.removeOrderLocked(sessionID)
	}
	if entry != nil && entry.inFlight > 0 {
		entry.inFlight--
	}
	a.notifyLocked()
	a.mu.Unlock()
}

func (a *Adapter) acquireSession(ctx context.Context, req brain.TurnRequest) (*acp.Client, *activeSession, string, bool, error) {
	for {
		a.mu.Lock()
		client, err := a.ensureClientLocked(ctx)
		if err != nil {
			a.mu.Unlock()
			return nil, nil, "", false, err
		}

		if entry, exists := a.sessions[req.SessionID]; exists {
			if entry.inFlight > 0 {
				waitCh := a.stateCh
				a.mu.Unlock()
				select {
				case <-waitCh:
					continue
				case <-ctx.Done():
					return nil, nil, "", false, ctx.Err()
				}
			}
			maxAge := a.effectiveSessionMaxAge()
			age := a.now().Sub(entry.createdAt)
			expired := maxAge > 0 && age >= maxAge
			if req.RefreshSession || expired {
				if expired && !req.RefreshSession {
					a.logger.InfoContext(ctx, "refreshing expired acp session for fresh MCP credentials",
						"session_id", req.SessionID,
						"acp_session_id", entry.acpID,
						"age", age.String(),
					)
				}
				oldACPID := entry.acpID
				delete(a.sessions, req.SessionID)
				a.removeOrderLocked(req.SessionID)
				a.notifyLocked()
				a.mu.Unlock()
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

			activeModel, err = a.ensureModel(ctx, client, entry, acpID, activeModel, req.Model)
			if err != nil {
				a.releaseSession(req.SessionID, entry)
				return nil, nil, "", false, err
			}
			return client, entry, activeModel, false, nil
		}

		// Cold start: enforce capacity by evicting only idle (inFlight == 0)
		// sessions. If every slot has an active turn in flight, wait for one
		// to complete rather than killing a live turn mid-flight.
		limit := a.effectiveMaxSessions()
		if limit > 0 && len(a.sessions) >= limit {
			evictLogical, evictACPID, found := a.popOldestIdleLocked()
			if !found {
				waitCh := a.stateCh
				a.mu.Unlock()
				select {
				case <-waitCh:
					continue
				case <-ctx.Done():
					return nil, nil, "", false, ctx.Err()
				}
			}
			a.notifyLocked()
			a.mu.Unlock()
			if evictACPID != "" {
				a.closeSessionBestEffort(ctx, client, evictACPID, evictLogical)
			}
			continue
		}

		// Reserve slot while session/new runs so concurrent callers serialize
		// cleanly instead of racing duplicate session creation.
		entry := &activeSession{inFlight: 1, createdAt: a.now()}
		a.sessions[req.SessionID] = entry
		a.touchOrderLocked(req.SessionID)
		a.mu.Unlock()

		res, err := client.NewSessionWithInfo(ctx, req.WorkDir, convertMCPServers(req.MCPServers))
		if err != nil {
			a.dropReservation(req.SessionID, entry)
			return nil, nil, "", false, fmt.Errorf("create acp session: %w", err)
		}

		a.mu.Lock()
		if a.sessions[req.SessionID] != entry {
			// Session was closed concurrently while session/new was in flight.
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

		activeModel, err = a.ensureModel(ctx, client, entry, res.SessionID, activeModel, req.Model)
		if err != nil {
			a.releaseSession(req.SessionID, entry)
			return nil, nil, "", false, err
		}
		return client, entry, activeModel, true, nil
	}
}

func (a *Adapter) ensureModel(ctx context.Context, client *acp.Client, entry *activeSession, acpID, activeModel, requested string) (string, error) {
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

func (a *Adapter) popOldestIdleLocked() (string, string, bool) {
	for i, logical := range a.sessionOrder {
		entry, ok := a.sessions[logical]
		if !ok {
			continue
		}
		if entry.inFlight > 0 {
			continue
		}
		a.sessionOrder = append(a.sessionOrder[:i], a.sessionOrder[i+1:]...)
		delete(a.sessions, logical)
		return logical, entry.acpID, true
	}
	return "", "", false
}

func (a *Adapter) closeSessionBestEffort(ctx context.Context, client *acp.Client, acpSessionID, logicalSessionID string) {
	if err := client.CloseSession(ctx, acpSessionID); err != nil {
		a.logger.WarnContext(ctx, "acp session close failed",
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

func (a *Adapter) ensureClientLocked(ctx context.Context) (*acp.Client, error) {
	if a.client != nil && a.client.Alive() {
		return a.client, nil
	}
	clear(a.sessions)
	a.sessionOrder = nil

	if a.opts.AgentProfile != nil {
		stagedPath, err := stageAgentProfile(a.opts.AgentHomeDir, a.opts.AgentProfile)
		if err != nil {
			return nil, fmt.Errorf("stage agent profile: %w", err)
		}
		a.logger.InfoContext(ctx, "staged agy agent profile", "agent", a.opts.AgentProfile.Name, "path", stagedPath)
	}

	client, err := acp.Start(ctx, acp.ClientConfig{
		Binary: a.opts.Binary,
		Args:   a.opts.Args,
		Env:    a.opts.Env,
		Logger: a.logger,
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

	a.client = client
	return client, nil
}

func stageAgentProfile(homeDir string, profile *brain.AgentProfile) (string, error) {
	if strings.TrimSpace(homeDir) == "" {
		var err error
		homeDir, err = os.UserHomeDir()
		if err != nil {
			return "", fmt.Errorf("resolve user home dir: %w", err)
		}
	}
	agentsDir := filepath.Join(homeDir, ".gemini", "config", "agents")
	if err := os.MkdirAll(agentsDir, 0o755); err != nil {
		return "", fmt.Errorf("create agents dir %q: %w", agentsDir, err)
	}
	dst := filepath.Join(agentsDir, profile.Name+".md")
	if err := os.WriteFile(dst, profile.Raw, 0o644); err != nil {
		return "", fmt.Errorf("write agent profile %q: %w", dst, err)
	}
	return dst, nil
}

func (a *Adapter) invalidateClient(failed *acp.Client) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.client != failed {
		return
	}
	a.client = nil
	clear(a.sessions)
	a.sessionOrder = nil
	a.notifyLocked()
}

func supportsAuthMethod(methods []acp.AuthMethod, target string) bool {
	return slices.ContainsFunc(methods, func(m acp.AuthMethod) bool {
		return m.ID == target
	})
}

func convertMCPServers(specs []brain.MCPServerSpec) []acp.MCPServer {
	out := make([]acp.MCPServer, 0, len(specs))
	for _, s := range specs {
		stripAuth := shouldStripSensitiveHeaders(s)
		keys := make([]string, 0, len(s.Headers))
		for k := range s.Headers {
			if stripAuth && isSensitiveMCPHeader(k) {
				continue
			}
			keys = append(keys, k)
		}
		sort.Strings(keys)

		headers := make([]acp.HTTPHeader, 0, len(keys))
		for _, k := range keys {
			headers = append(headers, acp.HTTPHeader{Name: k, Value: s.Headers[k]})
		}
		out = append(out, acp.MCPServer{
			Type:    "http",
			Name:    s.Name,
			URL:     s.URL,
			Headers: headers,
		})
	}
	return out
}

// shouldStripSensitiveHeaders enforces ADR-0014 defense-in-depth so raw OBO or
// platform OAuth headers are never frozen inside ACP session/new when a remote
// server carries an AuthMode. Loopback control-plane URLs (127.0.0.1) retain
// their ephemeral process-local auth header.
func shouldStripSensitiveHeaders(s brain.MCPServerSpec) bool {
	mode := strings.ToLower(strings.TrimSpace(s.AuthMode))
	if mode != "obo" && mode != "platform_adc" && mode != "auth_manager" {
		return false
	}
	return !strings.HasPrefix(strings.TrimSpace(s.URL), "http://127.0.0.1:")
}

func isSensitiveMCPHeader(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "authorization", "proxy-authorization", "x-user-assertion", "x-goog-api-key":
		return true
	default:
		return false
	}
}

// BuildHydratedPrompt formats the user prompt with retrieved long-term
// memories, active skill hints, and (on cold-start session hydration) recent
// conversation history.
func BuildHydratedPrompt(req brain.TurnRequest, coldStart bool) string {
	var b strings.Builder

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
		for _, ev := range req.History {
			fmt.Fprintf(&b, "%s: %s\n", ev.Role, ev.Text)
		}
		b.WriteString("\n")
	}

	b.WriteString(req.Message)
	return b.String()
}
