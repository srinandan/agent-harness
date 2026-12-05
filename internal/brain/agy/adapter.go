package agy

import (
	"context"
	"fmt"
	"log/slog"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"

	"github.com/srinandan/agent-harness/internal/brain"
	"github.com/srinandan/agent-harness/internal/brain/acp"
)

// Options configures the ACP Brain adapter (defaults to `agy acp`).
type Options struct {
	Binary       string
	Args         []string
	AuthMethod   string
	DefaultModel string
	Env          []string
	Logger       *slog.Logger
}

// Adapter implements brain.Harness over an ACP stdio subprocess (agy acp by
// default, swappable to any ACP-compatible binary such as pi-acp).
type Adapter struct {
	opts   Options
	logger *slog.Logger

	mu            sync.Mutex
	client        *acp.Client
	sessions      map[string]string // logical session_id -> ACP sessionId
	sessionModels map[string]string // logical session_id -> resolved active model ID
}

// NewAdapter constructs an ACP Brain adapter with sane defaults.
func NewAdapter(opts Options) *Adapter {
	if opts.Binary == "" {
		opts.Binary = "agy"
	}
	if len(opts.Args) == 0 && filepath.Base(opts.Binary) == "agy" {
		opts.Args = []string{"acp", "--disable-telemetry", "--sandbox"}
	}
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}
	return &Adapter{
		opts:          opts,
		logger:        logger,
		sessions:      make(map[string]string),
		sessionModels: make(map[string]string),
	}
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
	client, acpSessionID, activeModel, coldStart, err := a.prepareSession(ctx, req)
	if err != nil {
		return brain.TurnResult{}, err
	}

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

	if _, err := client.Prompt(ctx, acpSessionID, promptText, wrappedEmit); err != nil {
		if !client.Alive() {
			a.invalidateClient()
		}
		return brain.TurnResult{}, fmt.Errorf("agy run turn: %w", err)
	}
	return brain.TurnResult{
		FinalText: strings.TrimSpace(textBuf.String()),
		Model:     activeModel,
	}, nil
}

// Close terminates the underlying ACP subprocess if running.
func (a *Adapter) Close() error {
	a.mu.Lock()
	client := a.client
	a.client = nil
	clear(a.sessions)
	clear(a.sessionModels)
	a.mu.Unlock()

	if client != nil {
		return client.Close()
	}
	return nil
}

func (a *Adapter) prepareSession(ctx context.Context, req brain.TurnRequest) (*acp.Client, string, string, bool, error) {
	a.mu.Lock()
	defer a.mu.Unlock()

	client, err := a.ensureClientLocked(ctx)
	if err != nil {
		return nil, "", "", false, err
	}

	if req.RefreshSession {
		delete(a.sessions, req.SessionID)
		delete(a.sessionModels, req.SessionID)
	}

	acpID, existing := a.sessions[req.SessionID]
	coldStart := !existing
	if !existing {
		res, err := client.NewSessionWithInfo(ctx, req.WorkDir, convertMCPServers(req.MCPServers))
		if err != nil {
			return nil, "", "", false, fmt.Errorf("create acp session: %w", err)
		}
		acpID = res.SessionID
		a.sessions[req.SessionID] = acpID
		if res.Models != nil && res.Models.CurrentModelID != "" {
			a.sessionModels[req.SessionID] = res.Models.CurrentModelID
		}
	}

	desired := strings.TrimSpace(req.Model)
	if desired == "" {
		desired = strings.TrimSpace(a.opts.DefaultModel)
	}
	activeModel := a.sessionModels[req.SessionID]
	if desired != "" && !strings.EqualFold(desired, "auto") && desired != activeModel {
		if err := client.SetModel(ctx, acpID, desired); err != nil {
			return nil, "", "", false, fmt.Errorf("set acp model %q: %w", desired, err)
		}
		activeModel = desired
		a.sessionModels[req.SessionID] = activeModel
	}
	if activeModel == "" {
		activeModel = "auto"
	}
	return client, acpID, activeModel, coldStart, nil
}

func (a *Adapter) ensureClientLocked(ctx context.Context) (*acp.Client, error) {
	if a.client != nil && a.client.Alive() {
		return a.client, nil
	}
	clear(a.sessions)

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

func (a *Adapter) invalidateClient() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.client = nil
	clear(a.sessions)
	clear(a.sessionModels)
}

func supportsAuthMethod(methods []acp.AuthMethod, target string) bool {
	return slices.ContainsFunc(methods, func(m acp.AuthMethod) bool {
		return m.ID == target
	})
}

func convertMCPServers(specs []brain.MCPServerSpec) []acp.MCPServer {
	out := make([]acp.MCPServer, 0, len(specs))
	for _, s := range specs {
		keys := make([]string, 0, len(s.Headers))
		for k := range s.Headers {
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
