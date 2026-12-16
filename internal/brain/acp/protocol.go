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

import "encoding/json"

const protocolVersion = 1

// RPCMessage represents any JSON-RPC 2.0 request, notification, or response.
type RPCMessage struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *RPCError       `json:"error,omitempty"`
}

// RPCError carries a JSON-RPC 2.0 error object.
type RPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func (e *RPCError) Error() string {
	return e.Message
}

// InitializeParams is sent as the first client->agent handshake message.
type InitializeParams struct {
	ProtocolVersion    int            `json:"protocolVersion"`
	ClientCapabilities map[string]any `json:"clientCapabilities"`
	ClientInfo         ClientInfo     `json:"clientInfo"`
}

// ClientInfo identifies the Go control plane to the ACP harness.
type ClientInfo struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// AuthMethod describes one authentication mechanism advertised by an ACP agent.
type AuthMethod struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
}

// InitializeResult captures relevant fields from the agent's initialize reply.
type InitializeResult struct {
	ProtocolVersion int          `json:"protocolVersion"`
	AuthMethods     []AuthMethod `json:"authMethods,omitempty"`
}

// AuthenticateParams selects a headless auth method (e.g., agent-platform).
type AuthenticateParams struct {
	MethodID string `json:"methodId"`
}

// HTTPHeader is an ACP key/value header entry for HTTP MCP servers.
type HTTPHeader struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// MCPServer matches the ACP v1 HTTP MCP server descriptor.
type MCPServer struct {
	Type    string       `json:"type"`
	Name    string       `json:"name"`
	URL     string       `json:"url"`
	Headers []HTTPHeader `json:"headers,omitempty"`
}

// SessionNewParams creates a new ACP session rooted at CWD with attached MCPs.
type SessionNewParams struct {
	CWD        string         `json:"cwd"`
	MCPServers []MCPServer    `json:"mcpServers"`
	Meta       map[string]any `json:"_meta,omitempty"`
}

// SessionModels reports model selection metadata returned by session/new.
type SessionModels struct {
	CurrentModelID string `json:"currentModelId,omitempty"`
}

// SessionNewResult carries the agent-assigned ACP session identifier and
// resolved default model metadata.
type SessionNewResult struct {
	SessionID string         `json:"sessionId"`
	Models    *SessionModels `json:"models,omitempty"`
}

// SetModelParams switches the active model for an existing ACP session.
type SetModelParams struct {
	SessionID string `json:"sessionId"`
	ModelID   string `json:"modelId"`
}

// ContentBlock represents one prompt content block sent to session/prompt.
type ContentBlock struct {
	Type string `json:"type"`
	Text string `json:"text,omitempty"`
}

// PromptParams submits a user turn to an active ACP session.
type PromptParams struct {
	SessionID string         `json:"sessionId"`
	Prompt    []ContentBlock `json:"prompt"`
}

// Usage carries per-turn token counts returned on ACP PromptResult.
type Usage struct {
	InputTokens       int64 `json:"inputTokens"`
	OutputTokens      int64 `json:"outputTokens"`
	CachedReadTokens  int64 `json:"cachedReadTokens"`
	CachedWriteTokens int64 `json:"cachedWriteTokens"`
	ThoughtTokens     int64 `json:"thoughtTokens"`
	TotalTokens       int64 `json:"totalTokens"`
}

// PromptResult is returned when a session/prompt turn completes.
type PromptResult struct {
	StopReason    string `json:"stopReason"`
	Usage         *Usage `json:"usage,omitempty"`
	ContextUsed   int64  `json:"-"`
	ContextSize   int64  `json:"-"`
	FinalText     string `json:"-"`
	ToolCalls     int    `json:"-"`
	DroppedEvents int64  `json:"-"`
}

// SessionCancelParams requests cancellation of an in-flight prompt turn.
type SessionCancelParams struct {
	SessionID string `json:"sessionId"`
}

// SessionCloseParams closes an active ACP session and releases its worker.
type SessionCloseParams struct {
	SessionID string `json:"sessionId"`
}

// SessionUpdateParams wraps streaming agent->client turn notifications.
type SessionUpdateParams struct {
	SessionID string        `json:"sessionId"`
	Update    SessionUpdate `json:"update"`
}

// SessionUpdate covers the canonical ACP update notification shapes.
// Content may be a single ContentBlock (message/thought chunks) or an array of
// content items (tool_call_update).
type SessionUpdate struct {
	SessionUpdate string          `json:"sessionUpdate"`
	Content       json.RawMessage `json:"content,omitempty"`
	Entries       json.RawMessage `json:"entries,omitempty"`
	ToolCallID    string          `json:"toolCallId,omitempty"`
	Title         string          `json:"title,omitempty"`
	Kind          string          `json:"kind,omitempty"`
	Status        string          `json:"status,omitempty"`
	RawInput      json.RawMessage `json:"rawInput,omitempty"`
	RawOutput     json.RawMessage `json:"rawOutput,omitempty"`
	Used          int64           `json:"used,omitempty"`
	Size          int64           `json:"size,omitempty"`
}

// PermissionOption is one choice presented by session/request_permission.
type PermissionOption struct {
	OptionID string `json:"optionId"`
	Name     string `json:"name"`
	Kind     string `json:"kind"`
}

// PermissionToolCall identifies the action the agent is asking to perform.
type PermissionToolCall struct {
	ToolCallID string          `json:"toolCallId"`
	Name       string          `json:"name,omitempty"`
	Title      string          `json:"title"`
	Kind       string          `json:"kind"`
	RawInput   json.RawMessage `json:"rawInput,omitempty"`
}

// PermissionRequestParams is sent agent->client before sensitive tool actions.
type PermissionRequestParams struct {
	SessionID string             `json:"sessionId"`
	ToolCall  PermissionToolCall `json:"toolCall"`
	Options   []PermissionOption `json:"options"`
}

// PermissionResponse encodes the client's allow/deny decision for ACP.
type PermissionResponse struct {
	Outcome PermissionOutcome `json:"outcome"`
}

// PermissionOutcome holds either a selected optionId or a cancelled outcome.
type PermissionOutcome struct {
	Outcome  string `json:"outcome"`
	OptionID string `json:"optionId,omitempty"`
}
