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
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/srinandan/agent-harness/internal/outputschema"
)

func TestMCPServerStructuredOutputTool(t *testing.T) {
	spec, err := outputschema.Parse([]byte(`{
		"type": "object",
		"title": "TradeProposal",
		"required": ["ticker", "quantity"],
		"additionalProperties": false,
		"properties": {
			"ticker": {"type": "string", "minLength": 1},
			"quantity": {"type": "integer", "minimum": 1}
		}
	}`), outputschema.LoadOptions{
		Mode:         outputschema.ModeOptional,
		ArtifactName: "hitl_proposal",
		ToolName:     "emit_structured_output",
	})
	if err != nil {
		t.Fatalf("Parse() error = %v", err)
	}

	exec := NewLocalExecutor(t.TempDir())
	srv, err := StartMCPServer(exec, WithOutputSchema(spec))
	if err != nil {
		t.Fatalf("StartMCPServer() error = %v", err)
	}
	defer func() { _ = srv.Close(context.Background()) }()

	sessionID := "sess_schema_01"
	endpoint, headers := srv.EndpointForSession(sessionID)

	callRPC := func(method string, params any) map[string]any {
		t.Helper()
		body, _ := json.Marshal(map[string]any{
			"jsonrpc": "2.0",
			"id":      1,
			"method":  method,
			"params":  params,
		})
		req, err := http.NewRequest(http.MethodPost, endpoint, bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status = %d, want 200", resp.StatusCode)
		}
		var out map[string]any
		if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
			t.Fatal(err)
		}
		return out
	}

	// 1. tools/list advertises the structured output tool with inputSchema.
	listResp := callRPC("tools/list", map[string]any{})
	tools := listResp["result"].(map[string]any)["tools"].([]any)
	found := false
	for _, raw := range tools {
		tool := raw.(map[string]any)
		if tool["name"] == "emit_structured_output" {
			found = true
			if tool["inputSchema"] == nil {
				t.Fatal("expected inputSchema on emit_structured_output tool")
			}
		}
	}
	if !found {
		t.Fatalf("emit_structured_output missing from tools/list: %+v", tools)
	}

	// 2. Denied during ReadOnly planning phase.
	unbindRO := srv.BindSessionTurnWithOptions(sessionID, context.Background(), TurnBindingOptions{ReadOnly: true})
	roResp := callRPC("tools/call", map[string]any{
		"name":      "emit_structured_output",
		"arguments": map[string]any{"ticker": "AAPL", "quantity": 5},
	})
	unbindRO()
	roRes := roResp["result"].(map[string]any)
	if roRes["isError"] != true {
		t.Fatalf("expected readOnly denial, got %+v", roResp)
	}

	// 3. Active turn captures valid calls, rejects invalid calls without clobbering, and last valid wins.
	var captured []outputschema.Result
	var schemaErrs []string
	unbind := srv.BindSessionTurnWithOptions(sessionID, context.Background(), TurnBindingOptions{
		OnStructuredOutput: func(res outputschema.Result) {
			captured = append(captured, res)
		},
		OnOutputSchemaError: func(msg string) {
			schemaErrs = append(schemaErrs, msg)
		},
	})
	defer unbind()

	badResp := callRPC("tools/call", map[string]any{
		"name":      "emit_structured_output",
		"arguments": map[string]any{"ticker": "AAPL"},
	})
	if badResp["result"].(map[string]any)["isError"] != true {
		t.Fatalf("expected schema error for missing quantity, got %+v", badResp)
	}
	if len(schemaErrs) != 1 || len(captured) != 0 {
		t.Fatalf("expected 1 schema error and 0 captures, got errs=%d captures=%d", len(schemaErrs), len(captured))
	}

	okResp := callRPC("tools/call", map[string]any{
		"name":      "emit_structured_output",
		"arguments": map[string]any{"ticker": "AAPL", "quantity": 10},
	})
	if okResp["result"].(map[string]any)["isError"] != false {
		t.Fatalf("expected valid call success, got %+v", okResp)
	}
	if len(captured) != 1 || captured[0].ArtifactName != "hitl_proposal" {
		t.Fatalf("unexpected captured result: %+v", captured)
	}

	// Second invalid call does not append a capture.
	badResp2 := callRPC("tools/call", map[string]any{
		"name":      "emit_structured_output",
		"arguments": map[string]any{"ticker": "AAPL", "quantity": 0},
	})
	if badResp2["result"].(map[string]any)["isError"] != true {
		t.Fatalf("expected validation error for quantity=0, got %+v", badResp2)
	}
	if len(captured) != 1 || len(schemaErrs) != 2 {
		t.Fatalf("expected captures=1 errs=2, got captures=%d errs=%d", len(captured), len(schemaErrs))
	}

	// Second valid call supersedes first.
	okResp2 := callRPC("tools/call", map[string]any{
		"name":      "emit_structured_output",
		"arguments": map[string]any{"ticker": "VTI", "quantity": 3},
	})
	if okResp2["result"].(map[string]any)["isError"] != false {
		t.Fatalf("expected second valid call success, got %+v", okResp2)
	}
	if len(captured) != 2 || captured[1].Data["ticker"] != "VTI" {
		t.Fatalf("expected second capture with VTI, got %+v", captured)
	}
}

func TestMCPServerOmitsStructuredOutputToolWhenUnconfigured(t *testing.T) {
	tools := handsToolSchemas(true, false, nil)
	for _, tool := range tools {
		if name, _ := tool["name"].(string); strings.Contains(name, "structured_output") {
			t.Fatalf("unexpected structured output tool when nil spec: %+v", tools)
		}
	}
}

func TestHandsToolSchemasInlinesLocalDefs(t *testing.T) {
	spec, err := outputschema.Parse([]byte(`{
		"type": "object",
		"required": ["rules"],
		"properties": {
			"rules": {
				"type": "array",
				"items": {"$ref": "#/$defs/rule"}
			}
		},
		"$defs": {
			"rule": {
				"type": "object",
				"required": ["id"],
				"properties": {
					"id": {"type": "string"}
				}
			}
		}
	}`), outputschema.LoadOptions{
		Mode:         outputschema.ModeRequired,
		ArtifactName: "verdict",
		ToolName:     "emit_structured_output",
	})
	if err != nil {
		t.Fatalf("Parse() error = %v", err)
	}

	tools := handsToolSchemas(false, false, spec)
	var schema map[string]any
	for _, tool := range tools {
		if tool["name"] == "emit_structured_output" {
			schema, _ = tool["inputSchema"].(map[string]any)
		}
	}
	if schema == nil {
		t.Fatalf("emit_structured_output missing from handsToolSchemas")
	}
	raw, err := json.Marshal(schema)
	if err != nil {
		t.Fatalf("marshal inputSchema: %v", err)
	}
	if strings.Contains(string(raw), `"$defs"`) || strings.Contains(string(raw), `"$ref"`) {
		t.Fatalf("expected $defs/$ref to be inlined in handsToolSchemas, got %s", string(raw))
	}
	if !strings.Contains(string(raw), `"id"`) {
		t.Fatalf("expected inlined rule property in handsToolSchemas, got %s", string(raw))
	}
}
