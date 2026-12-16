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
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/srinandan/agent-harness/internal/brain"
	"github.com/srinandan/agent-harness/internal/version"
)

const (
	maxScannerBytes         = 4 << 20 // 4 MiB max single JSON-RPC line
	maxTurnSinkTextBytes    = 4 << 20 // 4 MiB max accumulated turn text
	maxLateHandlers         = 256     // max pending late-response handlers
	maxStderrLogLineSize    = 4096
	maxLoggedToolTitleBytes = 128
	closeWaitTimeout        = 5 * time.Second
	cancelAckTimeout        = 1 * time.Second
	turnSinkBufSize         = 256
)

// ClientConfig defines how to launch and talk to an ACP stdio subprocess.
type ClientConfig struct {
	Binary           string
	Args             []string
	Env              []string
	PermissionConfig PermissionPolicyConfig
	CaptureContent   bool
	Logger           *slog.Logger
}

type turnSink struct {
	mu      sync.Mutex
	closed  bool
	ctx     context.Context
	ch      chan brain.Event
	done    chan struct{}
	onEvent func(brain.Event)
	onUsage func(used, size int64)

	textBuf   strings.Builder
	toolCalls int
	dropped   int64
}

func newTurnSink(ctx context.Context, onEvent func(brain.Event), onUsage func(used, size int64)) *turnSink {
	if ctx == nil {
		ctx = context.Background()
	}
	ts := &turnSink{
		ctx:     ctx,
		onEvent: onEvent,
		onUsage: onUsage,
	}
	if onEvent != nil {
		ts.ch = make(chan brain.Event, turnSinkBufSize)
		ts.done = make(chan struct{})
		go func() {
			defer close(ts.done)
			for {
				select {
				case <-ctx.Done():
					return
				case ev, ok := <-ts.ch:
					if !ok {
						return
					}
					onEvent(ev)
				}
			}
		}()
	}
	return ts
}

func (ts *turnSink) emitEvent(ev brain.Event) {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	if ts.closed {
		return
	}
	// Accumulate FinalText and tool-call count on the reader side BEFORE the
	// bounded event queue so a slow SSE consumer never drops answer text or
	// tool accounting (C-7).
	switch ev.Type {
	case brain.EventTextDelta:
		if delta, ok := ev.Data["delta"].(string); ok {
			if rem := maxTurnSinkTextBytes - ts.textBuf.Len(); rem > 0 {
				if len(delta) > rem {
					cut := rem
					for cut > 0 && !utf8.RuneStart(delta[cut]) {
						cut--
					}
					ts.textBuf.WriteString(delta[:cut])
				} else {
					ts.textBuf.WriteString(delta)
				}
			}
		}
	case brain.EventToolCall:
		ts.toolCalls++
	}
	if ts.ch == nil {
		return
	}
	// Non-blocking enqueue so a stalled SSE client never blocks the shared
	// ACP stdout reader goroutine for other sessions (C-3).
	select {
	case ts.ch <- ev:
	default:
		ts.dropped++
	}
}

func (ts *turnSink) snapshotStats() (finalText string, toolCalls int, dropped int64) {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	return strings.TrimSpace(ts.textBuf.String()), ts.toolCalls, ts.dropped
}

func (ts *turnSink) emitUsage(used, size int64) {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	if ts.closed || ts.onUsage == nil {
		return
	}
	ts.onUsage(used, size)
}

func (ts *turnSink) close() {
	ts.mu.Lock()
	if ts.closed {
		ts.mu.Unlock()
		return
	}
	ts.closed = true
	ch := ts.ch
	done := ts.done
	if ch != nil {
		close(ch)
	}
	ts.mu.Unlock()
	if done != nil {
		<-done
	}
}

// Client manages a single bidirectional JSON-RPC 2.0 ACP subprocess over stdio.
type Client struct {
	cfg     ClientConfig
	logger  *slog.Logger
	cmd     *exec.Cmd
	stdin   io.WriteCloser
	writeMu sync.Mutex

	nextID           atomic.Int64
	pendMu           sync.Mutex
	pending          map[string]chan RPCMessage
	lateHandlers     map[string]func(RPCMessage)
	lateHandlerOrder []string

	turnMu   sync.RWMutex
	turns    map[string]*turnSink
	policies map[string]*PermissionPolicy

	done   chan struct{}
	runErr error
	errMu  sync.RWMutex
}

// Start spawns the ACP subprocess and starts its background stdio reader.
func Start(ctx context.Context, cfg ClientConfig) (*Client, error) {
	if cfg.Binary == "" {
		return nil, fmt.Errorf("acp client: binary is required")
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}

	cmd := exec.Command(cfg.Binary, cfg.Args...) //nolint:gosec,noctx // Long-lived ACP subprocess lifecycle is owned by Client.Close, not startup ctx; explicit argv without shell.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if cfg.Env != nil {
		cmd.Env = cfg.Env
	} else {
		cmd.Env = []string{}
	}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, fmt.Errorf("acp stdin pipe: %w", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("acp stdout pipe: %w", err)
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		return nil, fmt.Errorf("acp stderr pipe: %w", err)
	}

	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start acp subprocess %q: %w", cfg.Binary, err)
	}

	c := &Client{
		cfg:          cfg,
		logger:       logger,
		cmd:          cmd,
		stdin:        stdin,
		pending:      make(map[string]chan RPCMessage),
		lateHandlers: make(map[string]func(RPCMessage)),
		turns:        make(map[string]*turnSink),
		policies:     make(map[string]*PermissionPolicy),
		done:         make(chan struct{}),
	}

	go c.drainStderr(stderr)
	go c.readLoop(stdout)

	if ctx.Err() != nil {
		_ = c.Close()
		return nil, ctx.Err()
	}
	return c, nil
}

// Initialize performs the ACP protocol version and capability handshake.
func (c *Client) Initialize(ctx context.Context) (InitializeResult, error) {
	params := InitializeParams{
		ProtocolVersion:    protocolVersion,
		ClientCapabilities: map[string]any{},
		ClientInfo:         ClientInfo{Name: "agent-harness", Version: version.Version},
	}
	var res InitializeResult
	if err := c.call(ctx, "initialize", params, &res); err != nil {
		return InitializeResult{}, fmt.Errorf("acp initialize: %w", err)
	}
	return res, nil
}

// Authenticate invokes the ACP authenticate method with the chosen method ID.
func (c *Client) Authenticate(ctx context.Context, methodID string) error {
	if err := c.call(ctx, "authenticate", AuthenticateParams{MethodID: methodID}, nil); err != nil {
		return fmt.Errorf("acp authenticate(%s): %w", methodID, err)
	}
	return nil
}

// NewSessionWithInfo creates an ACP session and returns the full response
// including the agent's resolved default model ID.
func (c *Client) NewSessionWithInfo(ctx context.Context, cwd string, mcpServers []MCPServer) (SessionNewResult, error) {
	return c.NewSessionWithMeta(ctx, cwd, mcpServers, nil)
}

// NewSessionWithMeta creates an ACP session with optional `_meta` metadata and
// returns the full response including the agent's resolved default model ID.
func (c *Client) NewSessionWithMeta(ctx context.Context, cwd string, mcpServers []MCPServer, meta map[string]any) (SessionNewResult, error) {
	if mcpServers == nil {
		mcpServers = []MCPServer{}
	}
	idKey, ch, err := c.startCall("session/new", SessionNewParams{CWD: cwd, MCPServers: mcpServers, Meta: meta})
	if err != nil {
		return SessionNewResult{}, fmt.Errorf("acp session/new: %w", err)
	}
	var res SessionNewResult
	err = c.awaitCall(ctx, idKey, ch, "session/new", &res, func(late RPCMessage) {
		// If session/new completed after ctx was cancelled, close the leaked
		// ACP session asynchronously so worker processes do not accumulate (C-5).
		if late.Error != nil || len(late.Result) == 0 {
			return
		}
		var lateRes SessionNewResult
		if json.Unmarshal(late.Result, &lateRes) == nil && lateRes.SessionID != "" {
			closeCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			_ = c.CloseSession(closeCtx, lateRes.SessionID)
		}
	})
	if err != nil {
		return SessionNewResult{}, fmt.Errorf("acp session/new: %w", err)
	}
	if res.SessionID == "" {
		return SessionNewResult{}, fmt.Errorf("acp session/new: empty sessionId in response")
	}

	names := make([]string, 0, len(mcpServers))
	for _, s := range mcpServers {
		names = append(names, s.Name)
	}
	c.turnMu.Lock()
	c.policies[res.SessionID] = NewPermissionPolicyWithConfig(names, c.cfg.PermissionConfig)
	c.turnMu.Unlock()
	return res, nil
}

// SetModel switches the active model on an existing ACP session via
// `session/set_model`.
func (c *Client) SetModel(ctx context.Context, sessionID, modelID string) error {
	if err := c.call(ctx, "session/set_model", SetModelParams{SessionID: sessionID, ModelID: modelID}, nil); err != nil {
		return fmt.Errorf("acp session/set_model(%s): %w", modelID, err)
	}
	return nil
}

// CloseSession closes an active ACP session via `session/close` and removes
// its local permission policy and update sink entries.
func (c *Client) CloseSession(ctx context.Context, sessionID string) error {
	defer func() {
		c.turnMu.Lock()
		delete(c.policies, sessionID)
		sink := c.turns[sessionID]
		delete(c.turns, sessionID)
		c.turnMu.Unlock()
		if sink != nil {
			sink.close()
		}
	}()
	if err := c.call(ctx, "session/close", SessionCloseParams{SessionID: sessionID}, nil); err != nil {
		return fmt.Errorf("acp session/close(%s): %w", sessionID, err)
	}
	return nil
}

// PromptWithUsage sends a user prompt to sessionID, streaming mapped updates to
// emit and mid-turn context occupancy updates to onUsage.
func (c *Client) PromptWithUsage(
	ctx context.Context,
	sessionID, text string,
	emit func(brain.Event),
	onUsage func(used, size int64),
) (PromptResult, error) {
	var (
		usageMu     sync.Mutex
		contextUsed int64
		contextSize int64
	)
	sink := newTurnSink(ctx, emit, func(used, size int64) {
		usageMu.Lock()
		contextUsed = used
		contextSize = size
		usageMu.Unlock()
		if onUsage != nil {
			onUsage(used, size)
		}
	})
	c.turnMu.Lock()
	c.turns[sessionID] = sink
	c.turnMu.Unlock()
	defer func() {
		c.turnMu.Lock()
		if c.turns[sessionID] == sink {
			delete(c.turns, sessionID)
		}
		c.turnMu.Unlock()
		// Wait for any in-flight notification callback to finish and block late ones.
		sink.close()
	}()

	params := PromptParams{
		SessionID: sessionID,
		Prompt:    []ContentBlock{{Type: "text", Text: text}},
	}
	idKey, ch, err := c.startCall("session/prompt", params)
	if err != nil {
		return PromptResult{}, fmt.Errorf("acp session/prompt: %w", err)
	}
	defer c.clearPending(idKey, nil)

	select {
	case resp, ok := <-ch:
		if !ok {
			return PromptResult{}, fmt.Errorf("acp session/prompt: %w", c.subprocessErr())
		}
		if resp.Error != nil {
			return PromptResult{}, fmt.Errorf("acp session/prompt: %w", resp.Error)
		}
		var res PromptResult
		if len(resp.Result) > 0 {
			if err := json.Unmarshal(resp.Result, &res); err != nil {
				return PromptResult{}, fmt.Errorf("acp session/prompt: decode result: %w", err)
			}
		}
		usageMu.Lock()
		res.ContextUsed = contextUsed
		res.ContextSize = contextSize
		usageMu.Unlock()
		res.FinalText, res.ToolCalls, res.DroppedEvents = sink.snapshotStats()
		return res, nil
	case <-c.done:
		return PromptResult{}, fmt.Errorf("acp session/prompt: %w", c.subprocessErr())
	case <-ctx.Done():
		// Notify the agent to cancel and wait a bounded grace period for it
		// to acknowledge cancellation before unwinding the turn (B-1).
		_ = c.notify("session/cancel", SessionCancelParams{SessionID: sessionID})
		ackTimer := time.NewTimer(cancelAckTimeout)
		defer ackTimer.Stop()
		select {
		case <-ch:
		case <-c.done:
		case <-ackTimer.C:
		}
		return PromptResult{}, fmt.Errorf("acp session/prompt: %w", ctx.Err())
	}
}

// Alive reports whether the underlying ACP subprocess is still running.
func (c *Client) Alive() bool {
	select {
	case <-c.done:
		return false
	default:
		return true
	}
}

// Close terminates the ACP subprocess and its entire process group cleanly.
func (c *Client) Close() error {
	_ = c.stdin.Close()
	c.killProcessGroup()
	select {
	case <-c.done:
	case <-time.After(closeWaitTimeout):
		c.logger.Warn("acp subprocess did not exit within close timeout")
	}
	return nil
}

func (c *Client) killProcessGroup() {
	if c.cmd == nil || c.cmd.Process == nil {
		return
	}
	pid := c.cmd.Process.Pid
	if pid > 0 {
		if err := syscall.Kill(-pid, syscall.SIGKILL); err == nil {
			return
		}
	}
	_ = c.cmd.Process.Kill()
}

func (c *Client) startCall(method string, params any) (string, chan RPCMessage, error) {
	id := c.nextID.Add(1)
	idKey := strconv.FormatInt(id, 10)
	ch := make(chan RPCMessage, 1)

	c.pendMu.Lock()
	if !c.Alive() {
		c.pendMu.Unlock()
		return "", nil, c.subprocessErr()
	}
	c.pending[idKey] = ch
	c.pendMu.Unlock()

	rawParams, err := json.Marshal(params)
	if err != nil {
		c.clearPending(idKey, nil)
		return "", nil, fmt.Errorf("marshal %s params: %w", method, err)
	}
	msg := RPCMessage{
		JSONRPC: "2.0",
		ID:      json.RawMessage(idKey),
		Method:  method,
		Params:  rawParams,
	}
	if err := c.writeMessage(msg); err != nil {
		c.clearPending(idKey, nil)
		return "", nil, err
	}
	return idKey, ch, nil
}

func (c *Client) clearPending(idKey string, lateHandler func(RPCMessage)) {
	c.pendMu.Lock()
	delete(c.pending, idKey)
	if lateHandler != nil {
		c.setLateHandlerLocked(idKey, lateHandler)
	}
	c.pendMu.Unlock()
}

func (c *Client) setLateHandlerLocked(idKey string, fn func(RPCMessage)) {
	if c.lateHandlers == nil {
		c.lateHandlers = make(map[string]func(RPCMessage))
	}
	if _, exists := c.lateHandlers[idKey]; !exists {
		c.lateHandlerOrder = append(c.lateHandlerOrder, idKey)
	}
	c.lateHandlers[idKey] = fn
	for len(c.lateHandlers) > maxLateHandlers && len(c.lateHandlerOrder) > 0 {
		oldest := c.lateHandlerOrder[0]
		c.lateHandlerOrder = c.lateHandlerOrder[1:]
		delete(c.lateHandlers, oldest)
	}
	if len(c.lateHandlerOrder) > maxLateHandlers*2 {
		compacted := make([]string, 0, len(c.lateHandlers))
		for _, k := range c.lateHandlerOrder {
			if _, ok := c.lateHandlers[k]; ok {
				compacted = append(compacted, k)
			}
		}
		c.lateHandlerOrder = compacted
	}
}

func (c *Client) awaitCall(ctx context.Context, idKey string, ch chan RPCMessage, method string, out any, onLate func(RPCMessage)) error {
	select {
	case resp, ok := <-ch:
		c.clearPending(idKey, nil)
		if !ok {
			return c.subprocessErr()
		}
		if resp.Error != nil {
			return resp.Error
		}
		if out != nil && len(resp.Result) > 0 {
			if err := json.Unmarshal(resp.Result, out); err != nil {
				return fmt.Errorf("decode %s result: %w", method, err)
			}
		}
		return nil
	case <-c.done:
		c.clearPending(idKey, nil)
		return c.subprocessErr()
	case <-ctx.Done():
		// Check under pendMu whether handleIncoming already delivered the
		// response into ch concurrently with cancellation so a session/new
		// reply is never lost (C-9).
		var alreadyArrived *RPCMessage
		c.pendMu.Lock()
		delete(c.pending, idKey)
		select {
		case resp, ok := <-ch:
			if ok {
				alreadyArrived = &resp
			}
		default:
			if onLate != nil {
				c.setLateHandlerLocked(idKey, onLate)
			}
		}
		c.pendMu.Unlock()
		if alreadyArrived != nil && onLate != nil {
			go onLate(*alreadyArrived)
		}
		return ctx.Err()
	}
}

func (c *Client) call(ctx context.Context, method string, params any, out any) error {
	idKey, ch, err := c.startCall(method, params)
	if err != nil {
		return err
	}
	return c.awaitCall(ctx, idKey, ch, method, out, nil)
}

func (c *Client) notify(method string, params any) error {
	rawParams, err := json.Marshal(params)
	if err != nil {
		return err
	}
	return c.writeMessage(RPCMessage{JSONRPC: "2.0", Method: method, Params: rawParams})
}

func (c *Client) writeMessage(msg RPCMessage) error {
	data, err := json.Marshal(msg)
	if err != nil {
		return fmt.Errorf("marshal rpc message: %w", err)
	}
	data = append(data, '\n')

	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if _, err := c.stdin.Write(data); err != nil {
		return fmt.Errorf("write rpc message: %w", err)
	}
	return nil
}

func (c *Client) readLoop(stdout io.Reader) {
	scanner := bufio.NewScanner(stdout)
	scanner.Buffer(make([]byte, 64*1024), maxScannerBytes)

	for scanner.Scan() {
		line := scanner.Bytes()
		if len(line) == 0 {
			continue
		}
		var msg RPCMessage
		if err := json.Unmarshal(line, &msg); err != nil {
			c.logger.Warn("acp malformed json line", "error", err)
			continue
		}
		c.handleIncoming(msg)
	}

	scanErr := scanner.Err()
	// Always kill the entire process group whenever the reader loop ends so a
	// crashed ACP parent never orphans child worker processes (C-5).
	c.killProcessGroup()
	waitErr := c.cmd.Wait()
	if scanErr != nil {
		waitErr = fmt.Errorf("acp stdout read: %w", scanErr)
	}
	if waitErr == nil {
		waitErr = errors.New("acp subprocess exited")
	}

	c.errMu.Lock()
	c.runErr = waitErr
	c.errMu.Unlock()

	close(c.done)
	c.pendMu.Lock()
	for k, ch := range c.pending {
		close(ch)
		delete(c.pending, k)
	}
	clear(c.lateHandlers)
	c.lateHandlerOrder = nil
	c.pendMu.Unlock()
}

func (c *Client) handleIncoming(msg RPCMessage) {
	// Incoming agent->client request (has both method and id).
	if msg.Method != "" && len(msg.ID) > 0 {
		go c.handleAgentRequest(msg)
		return
	}
	// Incoming notification (method, no id).
	if msg.Method != "" {
		c.handleNotification(msg)
		return
	}
	// Response to a client->agent request.
	if len(msg.ID) > 0 {
		key := string(msg.ID)
		c.pendMu.Lock()
		ch, ok := c.pending[key]
		var lateFn func(RPCMessage)
		if ok {
			delete(c.pending, key)
			select {
			case ch <- msg:
			default:
			}
		} else {
			lateFn = c.lateHandlers[key]
			delete(c.lateHandlers, key)
		}
		c.pendMu.Unlock()
		if !ok && lateFn != nil {
			go lateFn(msg)
		}
	}
}

func (c *Client) handleAgentRequest(msg RPCMessage) {
	if msg.Method != "session/request_permission" {
		_ = c.writeMessage(RPCMessage{
			JSONRPC: "2.0",
			ID:      msg.ID,
			Error:   &RPCError{Code: -32601, Message: "client method not supported: " + msg.Method},
		})
		return
	}

	var params PermissionRequestParams
	if err := json.Unmarshal(msg.Params, &params); err != nil {
		_ = c.writeMessage(RPCMessage{
			JSONRPC: "2.0",
			ID:      msg.ID,
			Error:   &RPCError{Code: -32602, Message: "invalid permission request params"},
		})
		return
	}

	c.turnMu.RLock()
	policy := c.policies[params.SessionID]
	c.turnMu.RUnlock()
	var decision PermissionDecision
	if policy == nil {
		decision = denyDecision(params.Options, "unknown ACP session")
	} else {
		decision = policy.Evaluate(params)
	}
	logArgs := []any{
		"acp_session_id", params.SessionID,
		"kind", params.ToolCall.Kind,
		"allowed", decision.Allowed,
		"reason", decision.Reason,
	}
	if c.cfg.CaptureContent {
		if title := sanitizeLogToolTitle(params.ToolCall.Title, maxLoggedToolTitleBytes); title != "" {
			logArgs = append(logArgs, "tool", title)
		}
	}
	c.logger.Info("acp_permission_decision", logArgs...)

	resBytes, err := json.Marshal(decision.Response)
	if err != nil {
		return
	}
	_ = c.writeMessage(RPCMessage{
		JSONRPC: "2.0",
		ID:      msg.ID,
		Result:  resBytes,
	})
}

func sanitizeLogToolTitle(raw string, maxBytes int) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(raw) {
		if unicode.IsControl(r) {
			continue
		}
		b.WriteRune(r)
	}
	s := strings.TrimSpace(b.String())
	if maxBytes > 0 && len(s) > maxBytes {
		cut := maxBytes
		for cut > 0 && !utf8.RuneStart(s[cut]) {
			cut--
		}
		s = s[:cut]
	}
	return s
}

func (c *Client) handleNotification(msg RPCMessage) {
	if msg.Method != "session/update" {
		return
	}
	var params SessionUpdateParams
	if err := json.Unmarshal(msg.Params, &params); err != nil {
		c.logger.Warn("acp invalid session/update", "error", err)
		return
	}
	if params.Update.SessionUpdate == "usage_update" {
		c.turnMu.RLock()
		sink := c.turns[params.SessionID]
		c.turnMu.RUnlock()
		if sink != nil {
			sink.emitUsage(params.Update.Used, params.Update.Size)
		}
		return
	}
	ev, ok := MapUpdate(params)
	if !ok {
		return
	}
	c.turnMu.RLock()
	sink := c.turns[params.SessionID]
	c.turnMu.RUnlock()
	if sink != nil {
		sink.emitEvent(ev)
	}
}

func (c *Client) drainStderr(stderr io.Reader) {
	reader := bufio.NewReaderSize(stderr, 64*1024)
	var lineBuf strings.Builder
	for {
		chunk, isPrefix, err := reader.ReadLine()
		if len(chunk) > 0 && lineBuf.Len() < maxStderrLogLineSize {
			rem := maxStderrLogLineSize - lineBuf.Len()
			if len(chunk) > rem {
				lineBuf.Write(chunk[:rem])
			} else {
				lineBuf.Write(chunk)
			}
		}
		if !isPrefix && lineBuf.Len() > 0 {
			c.logger.Debug("acp_stderr", "line", lineBuf.String())
			lineBuf.Reset()
		}
		if err != nil {
			if lineBuf.Len() > 0 {
				c.logger.Debug("acp_stderr", "line", lineBuf.String())
			}
			return
		}
	}
}

func (c *Client) subprocessErr() error {
	c.errMu.RLock()
	defer c.errMu.RUnlock()
	if c.runErr != nil {
		return fmt.Errorf("acp subprocess unavailable: %w", c.runErr)
	}
	return errors.New("acp subprocess unavailable")
}

// MapUpdate converts an ACP session/update notification into a canonical
// brain.Event aligned with docs/spec/03-contracts.md.
func MapUpdate(params SessionUpdateParams) (brain.Event, bool) {
	u := params.Update
	switch u.SessionUpdate {
	case "agent_thought_chunk":
		text := extractContentText(u.Content)
		if text == "" {
			return brain.Event{}, false
		}
		return brain.Event{
			Type: brain.EventThought,
			Data: map[string]any{"delta": text},
		}, true
	case "plan":
		entries := decodeRawOrString(u.Entries)
		if entries == nil {
			if text := extractContentText(u.Content); text != "" {
				entries = []map[string]any{{"content": text}}
			}
		}
		if entries == nil {
			return brain.Event{}, false
		}
		return brain.Event{
			Type: brain.EventPlan,
			Data: map[string]any{"entries": entries},
		}, true
	case "agent_message_chunk":
		text := extractContentText(u.Content)
		if text == "" {
			return brain.Event{}, false
		}
		return brain.Event{
			Type: brain.EventTextDelta,
			Data: map[string]any{"delta": text},
		}, true
	case "tool_call":
		return brain.Event{
			Type: brain.EventToolCall,
			Data: map[string]any{
				"call_id": u.ToolCallID,
				"name":    u.Title,
				"args":    decodeRawOrString(u.RawInput),
			},
		}, true
	case "tool_call_update":
		if u.Status != "completed" && u.Status != "failed" {
			return brain.Event{}, false
		}
		out := decodeRawOrString(u.RawOutput)
		if out == nil {
			if text := extractContentText(u.Content); text != "" {
				out = text
			}
		}
		return brain.Event{
			Type: brain.EventToolResult,
			Data: map[string]any{
				"call_id": u.ToolCallID,
				"name":    u.Title,
				"status":  u.Status,
				"output":  out,
			},
		}, true
	default:
		return brain.Event{}, false
	}
}

func extractContentText(raw json.RawMessage) string {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return ""
	}
	if strings.HasPrefix(trimmed, "{") {
		var blk ContentBlock
		if err := json.Unmarshal(raw, &blk); err == nil {
			return blk.Text
		}
		return ""
	}
	if strings.HasPrefix(trimmed, "[") {
		var items []struct {
			Text    string        `json:"text"`
			Content *ContentBlock `json:"content"`
		}
		if err := json.Unmarshal(raw, &items); err == nil {
			var parts []string
			for _, it := range items {
				if it.Text != "" {
					parts = append(parts, it.Text)
				} else if it.Content != nil && it.Content.Text != "" {
					parts = append(parts, it.Content.Text)
				}
			}
			return strings.Join(parts, "\n")
		}
	}
	return ""
}

func decodeRawOrString(raw json.RawMessage) any {
	if len(raw) == 0 {
		return nil
	}
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return string(raw)
	}
	return v
}
