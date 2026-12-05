package hands

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"
)

// MCPServer exposes sandbox_exec, sandbox_read_file, and sandbox_write_file
// over loopback Streamable HTTP on 127.0.0.1 with an ephemeral bearer token.
type MCPServer struct {
	executor Executor
	token    string
	listener net.Listener
	server   *http.Server
}

// StartMCPServer binds an ephemeral loopback HTTP MCP server for Hands tools.
func StartMCPServer(executor Executor) (*MCPServer, error) {
	token, err := randomHexToken(32)
	if err != nil {
		return nil, fmt.Errorf("generate hands MCP bearer token: %w", err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("listen loopback hands MCP server: %w", err)
	}

	s := &MCPServer{
		executor: executor,
		token:    token,
		listener: ln,
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /mcp/{session_id}", s.handleRPC)

	s.server = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		_ = s.server.Serve(ln)
	}()
	return s, nil
}

// EndpointForSession returns the session-bound MCP URL and auth headers so the
// Brain harness cannot forge or switch session IDs via tool arguments.
func (s *MCPServer) EndpointForSession(sessionID string) (string, map[string]string) {
	url := fmt.Sprintf("http://%s/mcp/%s", s.listener.Addr().String(), sessionID)
	headers := map[string]string{"Authorization": "Bearer " + s.token}
	return url, headers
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
	if !s.authorize(r.Header.Get("Authorization")) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	sessionID := r.PathValue("session_id")
	if err := ValidateSessionID(sessionID); err != nil {
		http.Error(w, "invalid session_id", http.StatusBadRequest)
		return
	}

	var req rpcRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2<<20)).Decode(&req); err != nil {
		writeRPC(w, rpcResponse{JSONRPC: "2.0", Error: &rpcError{Code: -32700, Message: "invalid json"}})
		return
	}

	resp := s.dispatch(r.Context(), sessionID, req)
	writeRPC(w, resp)
}

func (s *MCPServer) authorize(header string) bool {
	const prefix = "Bearer "
	if !strings.HasPrefix(header, prefix) {
		return false
	}
	provided := header[len(prefix):]
	return subtle.ConstantTimeCompare([]byte(provided), []byte(s.token)) == 1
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
				"serverInfo":      map[string]any{"name": "hands", "version": "0.1.0"},
			},
		}
	case "tools/list":
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  map[string]any{"tools": handsToolSchemas()},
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
	var params struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	}
	if err := json.Unmarshal(rawParams, &params); err != nil {
		return rpcResponse{JSONRPC: "2.0", ID: id, Error: &rpcError{Code: -32602, Message: "invalid tool call params"}}
	}

	switch params.Name {
	case "sandbox_exec":
		return s.callSandboxExec(ctx, sessionID, id, params.Arguments)
	case "sandbox_read_file":
		return s.callSandboxReadFile(ctx, sessionID, id, params.Arguments)
	case "sandbox_write_file":
		return s.callSandboxWriteFile(ctx, sessionID, id, params.Arguments)
	default:
		return rpcResponse{JSONRPC: "2.0", ID: id, Error: &rpcError{Code: -32602, Message: "unknown tool: " + params.Name}}
	}
}

func (s *MCPServer) callSandboxExec(ctx context.Context, sessionID string, id any, rawArgs json.RawMessage) rpcResponse {
	var args struct {
		Command        []string `json:"command"`
		TimeoutSeconds int      `json:"timeout_seconds"`
	}
	if err := json.Unmarshal(rawArgs, &args); err != nil {
		return toolErrorResponse(id, "invalid sandbox_exec arguments")
	}
	res, err := s.executor.Exec(ctx, sessionID, ExecRequest{
		Command: args.Command,
		Timeout: time.Duration(args.TimeoutSeconds) * time.Second,
	})
	if err != nil {
		return toolErrorResponse(id, err.Error())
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
	data, err := s.executor.ReadFile(ctx, sessionID, args.Path)
	if err != nil {
		return toolErrorResponse(id, err.Error())
	}
	return toolTextResponse(id, string(data), false)
}

func (s *MCPServer) callSandboxWriteFile(ctx context.Context, sessionID string, id any, rawArgs json.RawMessage) rpcResponse {
	var args struct {
		Path    string `json:"path"`
		Content string `json:"content"`
	}
	if err := json.Unmarshal(rawArgs, &args); err != nil {
		return toolErrorResponse(id, "invalid sandbox_write_file arguments")
	}
	if err := s.executor.WriteFile(ctx, sessionID, args.Path, []byte(args.Content)); err != nil {
		return toolErrorResponse(id, err.Error())
	}
	return toolTextResponse(id, "ok", false)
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

func randomHexToken(numBytes int) (string, error) {
	buf := make([]byte, numBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

func handsToolSchemas() []map[string]any {
	return []map[string]any{
		{
			"name":        "sandbox_exec",
			"description": "Execute a command inside the isolated Cloud Run Sandbox workspace.",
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
}
