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

package hands

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/srinandan/agent-harness/internal/guardrails"
	"github.com/srinandan/agent-harness/internal/outputschema"
	"github.com/srinandan/agent-harness/internal/telemetry"
	"github.com/srinandan/agent-harness/internal/version"
	"go.opentelemetry.io/otel/trace"
)

// StagedSkillResult describes a skill materialized into a session workspace
// by the control plane so credential-less Hands can execute its scripts.
type StagedSkillResult struct {
	Name        string            `json:"name"`
	UID         string            `json:"uid,omitempty"`
	SkillID     string            `json:"skill_id,omitempty"`
	Revision    string            `json:"revision,omitempty"`
	RevisionID  string            `json:"revision_id,omitempty"`
	Source      string            `json:"source,omitempty"`
	Files       []string          `json:"files"`
	FileDigests map[string]string `json:"-"`
	SkillMD     string            `json:"skill_md"`
}

// SkillStager resolves and writes a skill bundle into a session workspace.
type SkillStager func(ctx context.Context, sessionID, skillID string) (StagedSkillResult, error)

// ToolSchemaLookup returns the cached JSON tool definition (including
// inputSchema) served to sessionID for (serverName, toolName) during MCP
// tools/list, backing `get_mcp_tool_schema` for lazy-loaded MCP tools without
// exposing host filesystem reads to the Brain.
type ToolSchemaLookup func(sessionID, serverName, toolName string) (json.RawMessage, bool)

// MCPServerOption configures optional behavior on MCPServer.
type MCPServerOption func(*MCPServer)

// WithSkillStager attaches the control-plane skill materializer behind the
// `stage_skill` MCP tool.
func WithSkillStager(stager SkillStager) MCPServerOption {
	return func(s *MCPServer) {
		s.stager = stager
	}
}

// WithStaticSkillStager attaches the static-only skill materializer used when
// a turn is bound with UseRegistry=false so dynamic registry skills cannot be
// fetched via `stage_skill`.
func WithStaticSkillStager(stager SkillStager) MCPServerOption {
	return func(s *MCPServer) {
		s.staticStager = stager
	}
}

// WithToolSchemaLookup exposes the read-only `get_mcp_tool_schema` tool on the
// loopback Hands MCP server so the Brain can inspect lazy-loaded MCP tool
// schemas cached for the active session by internal/mcpproxy.
func WithToolSchemaLookup(lookup ToolSchemaLookup) MCPServerOption {
	return func(s *MCPServer) {
		s.toolSchemaLookup = lookup
	}
}

// WithGenAITelemetry attaches OpenTelemetry GenAI instrumentation for sandbox
// executions invoked through the loopback Hands MCP server.
func WithGenAITelemetry(genAI *telemetry.GenAI) MCPServerOption {
	return func(s *MCPServer) {
		s.genAI = genAI
	}
}

// WithGuardrail attaches a Guardrail seam that screens untrusted sandbox
// outputs (sandbox_exec and sandbox_read_file) for indirect prompt injection
// and secret leakage before returning them to the Brain.
func WithGuardrail(g guardrails.Guardrail, failOpen bool, logger *slog.Logger) MCPServerOption {
	return func(s *MCPServer) {
		s.guardrail = g
		s.guardrailFailOpen = failOpen
		if logger != nil {
			s.logger = logger
		}
	}
}

// WithSandboxTemplate configures the sandbox template label attached to
// OpenTelemetry sandbox_exec spans and metrics (for example "hands-python").
func WithSandboxTemplate(template string) MCPServerOption {
	return func(s *MCPServer) {
		if t := strings.TrimSpace(template); t != "" {
			s.sandboxTemplate = t
		}
	}
}

// WithOutputSchema registers a schema-validated structured output tool on the
// loopback Hands MCP server (ADR-0020).
func WithOutputSchema(spec *outputschema.Spec) MCPServerOption {
	return func(s *MCPServer) {
		s.outputSchema = spec
	}
}

// WithWorkspaceQuota enforces a per-session workspace byte quota across
// sandbox_write_file, stage_skill, and sandbox_exec. Quota checks are disabled
// when workspaceRoot is empty or maxBytes <= 0.
func WithWorkspaceQuota(workspaceRoot string, maxBytes int64) MCPServerOption {
	return func(s *MCPServer) {
		s.workspaceRoot = strings.TrimSpace(workspaceRoot)
		s.maxWorkspaceBytes = maxBytes
	}
}

// TurnBindingOptions configures per-turn execution constraints on Hands MCP.
type TurnBindingOptions struct {
	OnSkill             func(StagedSkillResult)
	OnStructuredOutput  func(outputschema.Result)
	OnOutputSchemaError func(string)
	ReadOnly            bool
	UseRegistry         bool
	BeforeToolCall      func() error // optional pre-execution budget/guard gate (B-3)
}

type activeTurnBinding struct {
	token               uint64
	ctx                 context.Context
	spanCtx             trace.SpanContext
	onSkill             func(StagedSkillResult)
	onStructuredOutput  func(outputschema.Result)
	onOutputSchemaError func(string)
	readOnly            bool
	useRegistry         bool
	beforeToolCall      func() error
}

// MCPServer exposes sandbox_exec, sandbox_read_file, sandbox_write_file, and
// (when configured) stage_skill and the structured output tool over loopback
// Streamable HTTP on 127.0.0.1 with an ephemeral bearer token.
type MCPServer struct {
	executor          Executor
	stager            SkillStager
	staticStager      SkillStager
	toolSchemaLookup  ToolSchemaLookup
	outputSchema      *outputschema.Spec
	genAI             *telemetry.GenAI
	guardrail         guardrails.Guardrail
	guardrailFailOpen bool
	sandboxTemplate   string
	workspaceRoot     string
	maxWorkspaceBytes int64
	logger            *slog.Logger
	tokenKey          []byte
	listener          net.Listener
	server            *http.Server

	turnMu      sync.RWMutex
	activeTurns map[string]activeTurnBinding
	nextBindTok atomic.Uint64
}

// StartMCPServer binds an ephemeral loopback HTTP MCP server for Hands tools.
func StartMCPServer(executor Executor, opts ...MCPServerOption) (*MCPServer, error) {
	tokenKey, err := randomKeyBytes(32)
	if err != nil {
		return nil, fmt.Errorf("generate hands MCP loopback key: %w", err)
	}
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("listen loopback hands MCP server: %w", err)
	}

	s := &MCPServer{
		executor:        executor,
		guardrail:       guardrails.Noop{},
		sandboxTemplate: "local",
		logger:          slog.Default(),
		tokenKey:        tokenKey,
		listener:        ln,
		activeTurns:     make(map[string]activeTurnBinding),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /mcp/{session_id}", s.handleRPC)

	s.server = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		if err := s.server.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			s.logger.Error("loopback hands MCP server exited unexpectedly", "error", err)
		}
	}()
	return s, nil
}

// EndpointForSession returns the session-bound MCP URL and per-session HMAC
// bearer auth headers so the Brain harness cannot forge or switch session IDs.
func (s *MCPServer) EndpointForSession(sessionID string) (string, map[string]string) {
	url := fmt.Sprintf("http://%s/mcp/%s", s.listener.Addr().String(), sessionID)
	headers := map[string]string{"Authorization": "Bearer " + s.sessionToken(sessionID)}
	return url, headers
}

func (s *MCPServer) sessionToken(sessionID string) string {
	mac := hmac.New(sha256.New, s.tokenKey)
	_, _ = mac.Write([]byte(sessionID))
	return hex.EncodeToString(mac.Sum(nil))
}

// BindSessionTurnWithOptions binds the active turn context, read-only mode,
// skill provenance callback, and pre-execution tool gate to sessionID.
func (s *MCPServer) BindSessionTurnWithOptions(sessionID string, ctx context.Context, opts TurnBindingOptions) func() {
	if s == nil || sessionID == "" {
		return func() {}
	}
	if ctx == nil {
		ctx = context.Background()
	}
	tok := s.nextBindTok.Add(1)
	binding := activeTurnBinding{
		token:               tok,
		ctx:                 ctx,
		spanCtx:             trace.SpanContextFromContext(ctx),
		onSkill:             opts.OnSkill,
		onStructuredOutput:  opts.OnStructuredOutput,
		onOutputSchemaError: opts.OnOutputSchemaError,
		readOnly:            opts.ReadOnly,
		useRegistry:         opts.UseRegistry,
		beforeToolCall:      opts.BeforeToolCall,
	}
	s.turnMu.Lock()
	s.activeTurns[sessionID] = binding
	s.turnMu.Unlock()

	return func() {
		s.turnMu.Lock()
		if cur, ok := s.activeTurns[sessionID]; ok && cur.token == tok {
			delete(s.activeTurns, sessionID)
		}
		s.turnMu.Unlock()
	}
}

func (s *MCPServer) lookupTurnBinding(sessionID string) (activeTurnBinding, bool) {
	if s == nil {
		return activeTurnBinding{}, false
	}
	s.turnMu.RLock()
	b, ok := s.activeTurns[sessionID]
	s.turnMu.RUnlock()
	return b, ok
}

func (s *MCPServer) hasWorkspaceQuota() bool {
	return s.maxWorkspaceBytes > 0 && s.workspaceRoot != ""
}

// Close gracefully shuts down the loopback MCP HTTP server.
func (s *MCPServer) Close(ctx context.Context) error {
	return s.server.Shutdown(ctx)
}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      any             `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcResponse struct {
	JSONRPC string    `json:"jsonrpc"`
	ID      any       `json:"id,omitempty"`
	Result  any       `json:"result,omitempty"`
	Error   *rpcError `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func (s *MCPServer) handleRPC(w http.ResponseWriter, r *http.Request) {
	authHeader := r.Header.Get("Authorization")
	if authHeader == "" {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	sessionID := r.PathValue("session_id")
	if err := ValidateSessionID(sessionID); err != nil {
		http.Error(w, "invalid session_id", http.StatusBadRequest)
		return
	}
	if !s.authorize(sessionID, authHeader) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	var req rpcRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2<<20)).Decode(&req); err != nil {
		writeRPC(w, rpcResponse{JSONRPC: "2.0", Error: &rpcError{Code: -32700, Message: "invalid json"}})
		return
	}

	reqCtx := r.Context()
	if !trace.SpanContextFromContext(reqCtx).IsValid() {
		if binding, ok := s.lookupTurnBinding(sessionID); ok && binding.spanCtx.IsValid() {
			reqCtx = trace.ContextWithSpanContext(reqCtx, binding.spanCtx)
		}
	}

	resp := s.dispatch(reqCtx, sessionID, req)
	writeRPC(w, resp)
}

func (s *MCPServer) authorize(sessionID, header string) bool {
	const prefix = "Bearer "
	if sessionID == "" || !strings.HasPrefix(header, prefix) {
		return false
	}
	provided := header[len(prefix):]
	expected := s.sessionToken(sessionID)
	return subtle.ConstantTimeCompare([]byte(provided), []byte(expected)) == 1
}

func (s *MCPServer) dispatch(ctx context.Context, sessionID string, req rpcRequest) rpcResponse {
	switch req.Method {
	case "initialize":
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"protocolVersion": "2025-03-26",
				"capabilities":    map[string]any{"tools": map[string]any{}},
				"serverInfo":      map[string]any{"name": "hands", "version": version.Version},
			},
		}
	case "tools/list":
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  map[string]any{"tools": handsToolSchemas(s.stager != nil || s.staticStager != nil, s.toolSchemaLookup != nil, s.outputSchema)},
		}
	case "tools/call":
		return s.handleToolCall(ctx, sessionID, req.ID, req.Params)
	default:
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &rpcError{Code: -32601, Message: "method not found: " + req.Method},
		}
	}
}

func (s *MCPServer) handleToolCall(ctx context.Context, sessionID string, id any, rawParams json.RawMessage) rpcResponse {
	binding, ok := s.lookupTurnBinding(sessionID)
	if !ok {
		return toolErrorResponse(id, "tool call denied: no active turn bound for session")
	}
	if binding.ctx != nil && binding.ctx.Err() != nil {
		return toolErrorResponse(id, "tool call denied: active turn was canceled")
	}
	if binding.beforeToolCall != nil {
		if err := binding.beforeToolCall(); err != nil {
			return toolErrorResponse(id, err.Error())
		}
	}
	if binding.ctx != nil {
		var cancel context.CancelFunc
		ctx, cancel = context.WithCancel(ctx)
		stop := context.AfterFunc(binding.ctx, cancel)
		defer func() {
			stop()
			cancel()
		}()
	}

	var params struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	}
	if err := json.Unmarshal(rawParams, &params); err != nil {
		return rpcResponse{JSONRPC: "2.0", ID: id, Error: &rpcError{Code: -32602, Message: "invalid tool call params"}}
	}

	switch params.Name {
	case "sandbox_exec":
		return s.callSandboxExec(ctx, sessionID, id, params.Arguments, binding)
	case "sandbox_read_file":
		return s.callSandboxReadFile(ctx, sessionID, id, params.Arguments)
	case "sandbox_write_file":
		return s.callSandboxWriteFile(ctx, sessionID, id, params.Arguments, binding)
	case "stage_skill":
		return s.callStageSkill(ctx, sessionID, id, params.Arguments, binding)
	case "get_mcp_tool_schema":
		return s.callGetMCPToolSchema(sessionID, id, params.Arguments)
	default:
		if s.outputSchema != nil && params.Name == s.outputSchema.ToolName {
			return s.callEmitStructuredOutput(ctx, sessionID, id, params.Arguments, binding)
		}
		return rpcResponse{JSONRPC: "2.0", ID: id, Error: &rpcError{Code: -32602, Message: "unknown tool: " + params.Name}}
	}
}

func (s *MCPServer) callSandboxExec(ctx context.Context, sessionID string, id any, rawArgs json.RawMessage, binding activeTurnBinding) rpcResponse {
	if binding.readOnly {
		return toolErrorResponse(id, "sandbox_exec is denied during the read-only planning phase")
	}
	var args struct {
		Command        []string `json:"command"`
		TimeoutSeconds int      `json:"timeout_seconds"`
	}
	if err := json.Unmarshal(rawArgs, &args); err != nil {
		return toolErrorResponse(id, "invalid sandbox_exec arguments")
	}
	var (
		quotaSessionDir string
		preExecSnap     workspaceQuotaSnapshot
	)
	if s.hasWorkspaceQuota() {
		dir, err := EnsureSessionDir(s.workspaceRoot, sessionID)
		if err != nil {
			return toolErrorResponse(id, fmt.Sprintf("workspace quota check failed: %v", err))
		}
		used, err := WorkspaceDirSize(dir)
		if err != nil {
			return toolErrorResponse(id, fmt.Sprintf("workspace quota check failed: %v", err))
		}
		if used > s.maxWorkspaceBytes {
			return toolErrorResponse(id, fmt.Sprintf("session workspace exceeds maximum quota of %d bytes", s.maxWorkspaceBytes))
		}
		snap, err := snapshotWorkspaceForQuota(dir)
		if err != nil {
			return toolErrorResponse(id, fmt.Sprintf("workspace quota snapshot failed: %v", err))
		}
		quotaSessionDir = dir
		preExecSnap = snap
	}
	var endSpan func(int, bool, error)
	if s.genAI != nil {
		ctx, endSpan = s.genAI.StartSandboxExec(ctx, sessionID, s.sandboxTemplate, args.Command)
	}
	res, err := s.executor.Exec(ctx, sessionID, ExecRequest{
		Command: args.Command,
		Timeout: time.Duration(args.TimeoutSeconds) * time.Second,
	})
	if endSpan != nil {
		endSpan(res.ExitCode, res.TimedOut, err)
	}
	if quotaSessionDir != "" {
		afterUsed, sizeErr := WorkspaceDirSize(quotaSessionDir)
		if sizeErr != nil {
			return toolErrorResponse(id, fmt.Sprintf("workspace quota check failed after sandbox_exec: %v", sizeErr))
		}
		if afterUsed > s.maxWorkspaceBytes {
			if cleanErr := enforceExecWorkspaceQuota(quotaSessionDir, s.maxWorkspaceBytes, preExecSnap); cleanErr != nil {
				s.logger.WarnContext(ctx, "failed to clean over-quota files after sandbox_exec",
					"session_id", sessionID, "error", cleanErr)
			}
			return toolErrorResponse(id, fmt.Sprintf("session workspace quota of %d bytes was exceeded; over-quota files written by sandbox_exec were removed", s.maxWorkspaceBytes))
		}
	}
	if err != nil {
		return toolErrorResponse(id, err.Error())
	}
	combined := strings.TrimSpace(strings.Join([]string{res.Stdout, res.Stderr}, "\n"))
	if ok, blockMsg := s.screenToolOutput(ctx, sessionID, "sandbox_exec", combined); !ok {
		return toolErrorResponse(id, blockMsg)
	}
	payload, _ := json.Marshal(res)
	return toolTextResponse(id, string(payload), false)
}

func (s *MCPServer) callSandboxReadFile(ctx context.Context, sessionID string, id any, rawArgs json.RawMessage) rpcResponse {
	var args struct {
		Path string `json:"path"`
	}
	if err := json.Unmarshal(rawArgs, &args); err != nil {
		return toolErrorResponse(id, "invalid sandbox_read_file arguments")
	}
	var (
		data []byte
		err  error
	)
	if br, ok := s.executor.(BoundedFileReader); ok {
		data, err = br.ReadFileBounded(ctx, sessionID, args.Path, MaxSandboxToolReadBytes)
	} else {
		data, err = s.executor.ReadFile(ctx, sessionID, args.Path)
		if err == nil && len(data) > MaxSandboxToolReadBytes {
			err = fmt.Errorf("read workspace file %q: %w", args.Path, ErrFileTooLarge)
		}
	}
	if err != nil {
		return toolErrorResponse(id, err.Error())
	}
	text := string(data)
	if ok, blockMsg := s.screenToolOutput(ctx, sessionID, "sandbox_read_file", text); !ok {
		return toolErrorResponse(id, blockMsg)
	}
	return toolTextResponse(id, text, false)
}

func (s *MCPServer) screenToolOutput(ctx context.Context, sessionID, toolName, output string) (bool, string) {
	if s.guardrail == nil || !s.guardrail.Enabled() || strings.TrimSpace(output) == "" {
		return true, ""
	}
	checkCtx, endCheck := s.genAI.StartGuardrailCheck(ctx, telemetry.GuardrailCheckParams{
		SessionID: sessionID,
		Stage:     string(guardrails.StageToolOutput),
	})
	decision, err := s.guardrail.ScreenToolOutput(checkCtx, toolName, output)
	if err != nil {
		if s.guardrailFailOpen {
			endCheck("fail_open", nil, err)
			s.logger.WarnContext(ctx, "tool output guardrail screening failed; allowing (fail-open)",
				"session_id", sessionID, "tool", toolName, "stage", string(guardrails.StageToolOutput), "error", err)
			return true, ""
		}
		endCheck("error", nil, err)
		s.logger.ErrorContext(ctx, "tool output guardrail screening failed; blocking (fail-closed)",
			"session_id", sessionID, "tool", toolName, "stage", string(guardrails.StageToolOutput), "error", err)
		return false, fmt.Sprintf("Tool output from %s blocked because Model Armor screening failed (fail-closed).", toolName)
	}
	if !decision.Allowed {
		matched := decision.MatchedFilters
		if matched == nil {
			matched = []string{}
		}
		endCheck("blocked", matched, nil)
		s.logger.WarnContext(ctx, "guardrail blocked tool output",
			"session_id", sessionID,
			"tool", toolName,
			"stage", string(guardrails.StageToolOutput),
			"template", decision.Template,
			"matched_filters", matched,
			"reason", decision.Reason,
		)
		return false, fmt.Sprintf("Tool output from %s was blocked by Model Armor guardrail (%s).", toolName, decision.Reason)
	}
	endCheck("allowed", nil, nil)
	return true, ""
}

func (s *MCPServer) callSandboxWriteFile(ctx context.Context, sessionID string, id any, rawArgs json.RawMessage, binding activeTurnBinding) rpcResponse {
	if binding.readOnly {
		return toolErrorResponse(id, "sandbox_write_file is denied during the read-only planning phase")
	}
	var args struct {
		Path    string `json:"path"`
		Content string `json:"content"`
	}
	if err := json.Unmarshal(rawArgs, &args); err != nil {
		return toolErrorResponse(id, "invalid sandbox_write_file arguments")
	}
	cleanTarget := filepath.ToSlash(filepath.Clean(strings.ReplaceAll(strings.TrimSpace(args.Path), "\\", "/")))
	if isAgentsPath(cleanTarget) {
		return toolErrorResponse(id, "writing under .agents/ is forbidden")
	}
	if s.hasWorkspaceQuota() {
		if msg, ok := s.checkWriteFileQuota(sessionID, cleanTarget, int64(len(args.Content))); !ok {
			return toolErrorResponse(id, msg)
		}
	}
	if err := s.executor.WriteFile(ctx, sessionID, cleanTarget, []byte(args.Content)); err != nil {
		return toolErrorResponse(id, err.Error())
	}
	return toolTextResponse(id, "ok", false)
}

func (s *MCPServer) callStageSkill(ctx context.Context, sessionID string, id any, rawArgs json.RawMessage, binding activeTurnBinding) rpcResponse {
	if binding.readOnly {
		return toolErrorResponse(id, "stage_skill is denied during the read-only planning phase")
	}
	stager := s.stager
	if !binding.useRegistry && s.staticStager != nil {
		stager = s.staticStager
	} else if stager == nil {
		stager = s.staticStager
	}
	if stager == nil {
		return toolErrorResponse(id, "stage_skill is not configured")
	}
	var args struct {
		SkillID string `json:"skill_id"`
	}
	if err := json.Unmarshal(rawArgs, &args); err != nil || strings.TrimSpace(args.SkillID) == "" {
		return toolErrorResponse(id, "invalid stage_skill arguments: skill_id is required")
	}
	requestedID := strings.TrimSpace(args.SkillID)
	stageCtx, endStage := s.genAI.StartSkillStage(ctx, sessionID, requestedID, "lazy_stage_skill")

	var (
		quotaSessionDir string
		preExistingDirs map[string]struct{}
	)
	if s.hasWorkspaceQuota() {
		dir, err := EnsureSessionDir(s.workspaceRoot, sessionID)
		if err != nil {
			endStage(telemetry.SkillProvenance{}, err)
			return toolErrorResponse(id, fmt.Sprintf("workspace quota check failed: %v", err))
		}
		used, err := WorkspaceDirSize(dir)
		if err != nil {
			endStage(telemetry.SkillProvenance{}, err)
			return toolErrorResponse(id, fmt.Sprintf("workspace quota check failed: %v", err))
		}
		if used > s.maxWorkspaceBytes {
			msg := fmt.Sprintf("session workspace exceeds maximum quota of %d bytes", s.maxWorkspaceBytes)
			endStage(telemetry.SkillProvenance{}, errors.New(msg))
			return toolErrorResponse(id, msg)
		}
		quotaSessionDir = dir
		preExistingDirs = listStagedSkillDirs(dir)
	}

	res, err := stager(stageCtx, sessionID, requestedID)
	prov := telemetry.SkillProvenance{
		Name:         res.Name,
		UID:          res.UID,
		SkillID:      res.SkillID,
		Revision:     res.Revision,
		RevisionID:   res.RevisionID,
		Source:       res.Source,
		StageTrigger: "lazy_stage_skill",
	}
	if err != nil {
		endStage(prov, err)
		return toolErrorResponse(id, err.Error())
	}

	if quotaSessionDir != "" {
		afterUsed, sizeErr := WorkspaceDirSize(quotaSessionDir)
		if sizeErr != nil {
			if _, existed := preExistingDirs[res.Name]; !existed {
				s.removeStagedSkill(stageCtx, sessionID, res.Name)
			}
			msg := fmt.Sprintf("workspace quota check failed: %v", sizeErr)
			endStage(prov, errors.New(msg))
			return toolErrorResponse(id, msg)
		}
		if afterUsed > s.maxWorkspaceBytes {
			// Pre-stage usage was <= maxWorkspaceBytes, so staging pushed the
			// workspace over quota (either newly staged or expanded on update).
			s.removeStagedSkill(stageCtx, sessionID, res.Name)
			msg := fmt.Sprintf("session workspace exceeds maximum quota of %d bytes", s.maxWorkspaceBytes)
			endStage(prov, errors.New(msg))
			return toolErrorResponse(id, msg)
		}
	}

	payload, _ := json.Marshal(res)
	screenInput := string(payload)
	if strings.TrimSpace(res.SkillMD) != "" {
		screenInput = res.SkillMD + "\n" + screenInput
	}
	if ok, blockMsg := s.screenToolOutput(stageCtx, sessionID, "stage_skill", screenInput); !ok {
		s.removeStagedSkill(stageCtx, sessionID, res.Name)
		endStage(prov, errors.New(blockMsg))
		return toolErrorResponse(id, blockMsg)
	}
	endStage(prov, nil)

	s.logger.InfoContext(stageCtx, "skill_staged",
		"session_id", sessionID,
		"skill", res.Name,
		"skill_uid", res.UID,
		"skill_id", res.SkillID,
		"skill_revision", res.Revision,
		"skill_revision_id", res.RevisionID,
		"skill_source", res.Source,
		"stage_trigger", "lazy_stage_skill",
	)
	if binding.onSkill != nil {
		binding.onSkill(res)
	}
	return toolTextResponse(id, string(payload), false)
}

func (s *MCPServer) removeStagedSkill(ctx context.Context, sessionID, skillName string) {
	if s.executor == nil {
		return
	}
	name, err := validateSkillDirName(skillName)
	if err != nil {
		return
	}
	dir, err := s.executor.PrepareWorkspace(ctx, sessionID)
	if err != nil || dir == "" {
		return
	}
	if err := RemoveStagedSkill(dir, name); err != nil {
		s.logger.WarnContext(ctx, "remove blocked staged skill failed", "session_id", sessionID, "skill", name, "error", err)
	}
}

func (s *MCPServer) callGetMCPToolSchema(sessionID string, id any, rawArgs json.RawMessage) rpcResponse {
	if s.toolSchemaLookup == nil {
		return toolErrorResponse(id, "MCP tool schema lookup is not configured")
	}
	var args struct {
		ServerName string `json:"server_name"`
		ToolName   string `json:"tool_name"`
	}
	if err := json.Unmarshal(rawArgs, &args); err != nil {
		return toolErrorResponse(id, "invalid get_mcp_tool_schema arguments")
	}
	serverName := strings.TrimSpace(args.ServerName)
	toolName := strings.TrimSpace(args.ToolName)
	if serverName == "" || toolName == "" || strings.ContainsAny(serverName, " \t\r\n\x00") || strings.ContainsAny(toolName, " \t\r\n\x00") {
		return toolErrorResponse(id, "server_name and tool_name must be non-empty single tokens")
	}
	raw, ok := s.toolSchemaLookup(sessionID, serverName, toolName)
	if !ok {
		return toolErrorResponse(id, fmt.Sprintf("MCP tool schema not found for server %q tool %q", serverName, toolName))
	}
	return toolTextResponse(id, string(raw), false)
}

func (s *MCPServer) callEmitStructuredOutput(ctx context.Context, sessionID string, id any, rawArgs json.RawMessage, binding activeTurnBinding) rpcResponse {
	if s.outputSchema == nil {
		return toolErrorResponse(id, "structured output schema is not configured")
	}
	if binding.readOnly {
		return toolErrorResponse(id, fmt.Sprintf("%s is denied during the read-only planning phase", s.outputSchema.ToolName))
	}
	res, err := s.outputSchema.Validate(rawArgs)
	if err != nil {
		if binding.onOutputSchemaError != nil {
			binding.onOutputSchemaError(err.Error())
		}
		s.logger.WarnContext(ctx, "structured output schema validation failed",
			"session_id", sessionID,
			"tool", s.outputSchema.ToolName,
			"artifact", s.outputSchema.ArtifactName,
			"error", err.Error(),
		)
		return toolErrorResponse(id, "output schema validation failed: "+err.Error())
	}
	if binding.onStructuredOutput != nil {
		binding.onStructuredOutput(res)
	}
	s.logger.InfoContext(ctx, "structured_output_captured",
		"session_id", sessionID,
		"tool", s.outputSchema.ToolName,
		"artifact", res.ArtifactName,
		"size_bytes", res.SizeBytes,
	)
	return toolTextResponse(id, fmt.Sprintf("Structured output validated and recorded for artifact %q.", res.ArtifactName), false)
}

func toolTextResponse(id any, text string, isErr bool) rpcResponse {
	return rpcResponse{
		JSONRPC: "2.0",
		ID:      id,
		Result: map[string]any{
			"content": []map[string]any{{"type": "text", "text": text}},
			"isError": isErr,
		},
	}
}

func toolErrorResponse(id any, msg string) rpcResponse {
	return toolTextResponse(id, msg, true)
}

func writeRPC(w http.ResponseWriter, resp rpcResponse) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

func randomKeyBytes(numBytes int) ([]byte, error) {
	buf := make([]byte, numBytes)
	if _, err := rand.Read(buf); err != nil {
		return nil, err
	}
	return buf, nil
}

func handsToolSchemas(includeStageSkill, includeToolSchema bool, outSchema *outputschema.Spec) []map[string]any {
	tools := []map[string]any{
		{
			"name":        "sandbox_exec",
			"description": "Execute a command inside the isolated Cloud Run Sandbox workspace. The default Hands image is distroless Python 3 with no shell (/bin/sh); invoke python3 directly (for example, [\"python3\", \"scripts/run.py\"] or [\"python3\", \"-c\", \"...\"]).",
			"inputSchema": map[string]any{
				"type":     "object",
				"required": []string{"command"},
				"properties": map[string]any{
					"command":         map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
					"timeout_seconds": map[string]any{"type": "integer", "minimum": 1, "maximum": 120},
				},
			},
		},
		{
			"name":        "sandbox_read_file",
			"description": "Read a file relative to the isolated session workspace.",
			"inputSchema": map[string]any{
				"type":       "object",
				"required":   []string{"path"},
				"properties": map[string]any{"path": map[string]any{"type": "string"}},
			},
		},
		{
			"name":        "sandbox_write_file",
			"description": "Write a file relative to the isolated session workspace.",
			"inputSchema": map[string]any{
				"type":     "object",
				"required": []string{"path", "content"},
				"properties": map[string]any{
					"path":    map[string]any{"type": "string"},
					"content": map[string]any{"type": "string"},
				},
			},
		},
	}
	if includeStageSkill {
		tools = append(tools, map[string]any{
			"name":        "stage_skill",
			"description": "Fetch a skill from the configured skill provider (e.g., Agent Registry or local static skills), safely unzip it into the isolated session sandbox workspace, and return its SKILL.md and staged file paths.",
			"inputSchema": map[string]any{
				"type":       "object",
				"required":   []string{"skill_id"},
				"properties": map[string]any{"skill_id": map[string]any{"type": "string"}},
			},
		})
	}
	if includeToolSchema {
		tools = append(tools, map[string]any{
			"name":        "get_mcp_tool_schema",
			"description": "Return the cached JSON tool definition and inputSchema for a lazy-loaded MCP tool in this session. Call this before invoking a lazy tool via call_mcp_tool.",
			"inputSchema": map[string]any{
				"type":     "object",
				"required": []string{"server_name", "tool_name"},
				"properties": map[string]any{
					"server_name": map[string]any{"type": "string", "description": "Name of the attached MCP server."},
					"tool_name":   map[string]any{"type": "string", "description": "Exact name of the tool on that MCP server."},
				},
			},
		})
	}
	if outSchema != nil {
		tools = append(tools, map[string]any{
			"name":        outSchema.ToolName,
			"description": outSchema.ToolDescription(),
			"inputSchema": outputschema.InlineLocalDefs(outSchema.RawSchema),
		})
	}
	return tools
}
