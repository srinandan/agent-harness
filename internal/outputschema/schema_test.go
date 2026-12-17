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

package outputschema

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"
)

const sampleVerdictSchema = `{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://example.com/schemas/reviewer-verdict.schema.json",
  "title": "ReviewerVerdict",
  "description": "Audit verdict for a proposed trade.",
  "type": "object",
  "required": ["overall_pass", "rule_results"],
  "additionalProperties": false,
  "properties": {
    "overall_pass": { "type": "boolean" },
    "rule_results": {
      "type": "array",
      "minItems": 1,
      "items": { "$ref": "#/$defs/rule" }
    }
  },
  "$defs": {
    "rule": {
      "type": "object",
      "required": ["rule_id", "passed"],
      "additionalProperties": false,
      "properties": {
        "rule_id": { "type": "string", "minLength": 1 },
        "passed": { "type": "boolean" }
      }
    }
  }
}`

func TestParseAndValidate(t *testing.T) {
	spec, err := Parse([]byte(sampleVerdictSchema), LoadOptions{
		Mode:         ModeRequired,
		ArtifactName: "reviewer_verdict",
		ToolName:     "emit_structured_output",
		MaxBytes:     DefaultMaxBytes,
		MaxRetries:   1,
	})
	if err != nil {
		t.Fatalf("Parse() error = %v", err)
	}
	if !spec.Required() {
		t.Fatal("expected Required() == true")
	}
	if spec.SchemaID != "https://example.com/schemas/reviewer-verdict.schema.json" {
		t.Fatalf("SchemaID = %q", spec.SchemaID)
	}
	if len(spec.SchemaSHA256) != 64 {
		t.Fatalf("expected 64-char sha256, got %q", spec.SchemaSHA256)
	}
	if !strings.Contains(spec.ToolDescription(), "Audit verdict for a proposed trade.") {
		t.Fatalf("unexpected ToolDescription: %q", spec.ToolDescription())
	}
	if !strings.Contains(spec.ContextHint(), "MUST call") {
		t.Fatalf("unexpected required ContextHint: %q", spec.ContextHint())
	}

	validPayload := json.RawMessage(`{"overall_pass":true,"rule_results":[{"rule_id":"excluded_ticker","passed":true}]}`)
	res, err := spec.Validate(validPayload)
	if err != nil {
		t.Fatalf("Validate(valid) error = %v", err)
	}
	if res.ArtifactName != "reviewer_verdict" || res.SizeBytes != len(res.RawJSON) || res.SizeBytes == 0 {
		t.Fatalf("unexpected Result: %+v", res)
	}
	if got, _ := res.Data["overall_pass"].(bool); !got {
		t.Fatalf("expected overall_pass=true, got %+v", res.Data)
	}

	// Missing required field fails validation with actionable error.
	if _, err := spec.Validate(json.RawMessage(`{"overall_pass":true}`)); err == nil {
		t.Fatal("expected validation error for missing rule_results")
	}
	// Wrong nested type fails validation.
	if _, err := spec.Validate(json.RawMessage(`{"overall_pass":"yes","rule_results":[{"rule_id":"r1","passed":true}]}`)); err == nil {
		t.Fatal("expected validation error for non-boolean overall_pass")
	}
	// Unknown field fails additionalProperties: false.
	if _, err := spec.Validate(json.RawMessage(`{"overall_pass":true,"extra":1,"rule_results":[{"rule_id":"r1","passed":true}]}`)); err == nil {
		t.Fatal("expected validation error for unknown field")
	}
	// Non-object root fails.
	if _, err := spec.Validate(json.RawMessage(`[1,2,3]`)); err == nil {
		t.Fatal("expected error for JSON array root")
	}
	if _, err := spec.Validate(json.RawMessage(`null`)); err == nil {
		t.Fatal("expected error for JSON null")
	}
	if _, err := spec.Validate(json.RawMessage(`{}{} `)); err == nil {
		t.Fatal("expected error for trailing JSON tokens")
	}
}

func TestParseRejectsUnsafeOrInvalidSchemas(t *testing.T) {
	tests := []struct {
		name    string
		raw     string
		opts    LoadOptions
		wantErr string
	}{
		{
			name:    "empty",
			raw:     "   ",
			wantErr: "empty",
		},
		{
			name:    "non-object root type",
			raw:     `{"type":"array","items":{"type":"string"}}`,
			wantErr: `must be "object"`,
		},
		{
			name:    "external http ref",
			raw:     `{"type":"object","properties":{"x":{"$ref":"https://evil.example/schema.json"}}}`,
			wantErr: "external $ref",
		},
		{
			name:    "external relative file ref inside array",
			raw:     `{"type":"object","allOf":[{"$ref":"other.json"}]}`,
			wantErr: "external $ref",
		},
		{
			name:    "external dynamicRef",
			raw:     `{"type":"object","properties":{"x":{"$dynamicRef":"http://169.254.169.254/latest"}}}`,
			wantErr: "external $dynamicRef",
		},
		{
			name:    "external mixed-case $Ref",
			raw:     `{"type":"object","properties":{"x":{"$Ref":"https://evil.example/schema.json"}}}`,
			wantErr: "external $Ref",
		},
		{
			name:    "external uppercase $REF",
			raw:     `{"type":"object","properties":{"x":{"$REF":"https://evil.example/schema.json"}}}`,
			wantErr: "external $REF",
		},
		{
			name:    "external mixed-case $DynamicRef",
			raw:     `{"type":"object","properties":{"x":{"$DynamicRef":"https://evil.example/schema.json"}}}`,
			wantErr: "external $DynamicRef",
		},
		{
			name:    "external uppercase $DYNAMICREF",
			raw:     `{"type":"object","properties":{"x":{"$DYNAMICREF":"https://evil.example/schema.json"}}}`,
			wantErr: "external $DYNAMICREF",
		},
		{
			name:    "invalid mode",
			raw:     `{"type":"object"}`,
			opts:    LoadOptions{Mode: Mode("strict")},
			wantErr: "invalid output schema mode",
		},
		{
			name:    "invalid artifact name",
			raw:     `{"type":"object"}`,
			opts:    LoadOptions{ArtifactName: "Bad Name!"},
			wantErr: "invalid output artifact name",
		},
		{
			name:    "invalid tool name",
			raw:     `{"type":"object"}`,
			opts:    LoadOptions{ToolName: "bad-tool"},
			wantErr: "invalid output tool name",
		},
		{
			name:    "reserved hands tool name",
			raw:     `{"type":"object"}`,
			opts:    LoadOptions{ToolName: "sandbox_exec"},
			wantErr: "conflicts with built-in hands tool",
		},
		{
			name:    "reserved get_mcp_tool_schema tool name",
			raw:     `{"type":"object"}`,
			opts:    LoadOptions{ToolName: "get_mcp_tool_schema"},
			wantErr: "conflicts with built-in hands tool",
		},
		{
			name:    "max bytes too small",
			raw:     `{"type":"object"}`,
			opts:    LoadOptions{MaxBytes: 512},
			wantErr: "invalid output max bytes",
		},
		{
			name:    "max retries out of range",
			raw:     `{"type":"object"}`,
			opts:    LoadOptions{MaxRetries: 5},
			wantErr: "invalid output max retries",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse([]byte(tc.raw), tc.opts)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("Parse() error = %v, want substring %q", err, tc.wantErr)
			}
		})
	}
}

func TestValidatePayloadSizeLimit(t *testing.T) {
	spec, err := Parse([]byte(`{"type":"object","properties":{"text":{"type":"string"}}}`), LoadOptions{
		Mode:     ModeOptional,
		MaxBytes: MinMaxBytes,
	})
	if err != nil {
		t.Fatalf("Parse() error = %v", err)
	}
	if spec.Required() {
		t.Fatal("expected optional mode Required() == false")
	}
	if !strings.Contains(spec.ContextHint(), "reply normally") {
		t.Fatalf("unexpected optional ContextHint: %q", spec.ContextHint())
	}

	oversized := `{"text":"` + strings.Repeat("a", MinMaxBytes) + `"}`
	if _, err := spec.Validate(json.RawMessage(oversized)); err == nil || !strings.Contains(err.Error(), "exceeds maximum allowed size") {
		t.Fatalf("expected size limit error, got %v", err)
	}
}

func TestLoadFromDisk(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "proposal.schema.json")
	if err := os.WriteFile(path, []byte(`{"type":"object","title":"Proposal","properties":{"ticker":{"type":"string"}}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	spec, err := Load(LoadOptions{Path: path, Mode: ModeOptional, ArtifactName: "hitl_proposal"})
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if spec.SchemaID != "proposal.schema.json" {
		t.Fatalf("expected fallback SchemaID to filename, got %q", spec.SchemaID)
	}
	if !strings.Contains(spec.ToolDescription(), "Schema: Proposal.") {
		t.Fatalf("unexpected ToolDescription: %q", spec.ToolDescription())
	}

	// Directory path rejected.
	if _, err := Load(LoadOptions{Path: dir}); err == nil || !strings.Contains(err.Error(), "regular file") {
		t.Fatalf("expected regular file error for directory, got %v", err)
	}
	// Missing file rejected.
	if _, err := Load(LoadOptions{Path: filepath.Join(dir, "missing.json")}); err == nil {
		t.Fatal("expected error for missing file")
	}
	// Oversized schema file rejected.
	bigPath := filepath.Join(dir, "big.schema.json")
	if err := os.WriteFile(bigPath, []byte(strings.Repeat(" ", MaxSchemaFileBytes+10)), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(LoadOptions{Path: bigPath}); err == nil || !strings.Contains(err.Error(), "exceeds max size") {
		t.Fatalf("expected oversized schema error, got %v", err)
	}
}

func TestInlineLocalDefs(t *testing.T) {
	spec, err := Parse([]byte(sampleVerdictSchema), LoadOptions{Mode: ModeRequired})
	if err != nil {
		t.Fatalf("Parse() error = %v", err)
	}
	inlined := InlineLocalDefs(spec.RawSchema)
	if _, hasDefs := inlined["$defs"]; hasDefs {
		t.Fatalf("expected $defs to be stripped, got %+v", inlined)
	}
	raw, err := json.Marshal(inlined)
	if err != nil {
		t.Fatalf("marshal inlined schema: %v", err)
	}
	if strings.Contains(string(raw), `"$ref"`) || strings.Contains(string(raw), `"$defs"`) {
		t.Fatalf("expected no remaining $ref/$defs in %s", string(raw))
	}
	if !strings.Contains(string(raw), `"rule_id"`) {
		t.Fatalf("expected inlined rule properties in %s", string(raw))
	}

	// Recursive cycle should terminate cleanly without dangling $ref.
	cyclic := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"node": map[string]any{"$ref": "#/definitions/TreeNode", "description": "root node"},
		},
		"definitions": map[string]any{
			"TreeNode": map[string]any{
				"type": "object",
				"properties": map[string]any{
					"child": map[string]any{"$ref": "#/definitions/TreeNode"},
				},
			},
		},
	}
	cyclicInlined := InlineLocalDefs(cyclic)
	cyclicRaw, err := json.Marshal(cyclicInlined)
	if err != nil {
		t.Fatalf("marshal cyclic inlined schema: %v", err)
	}
	if strings.Contains(string(cyclicRaw), `"$ref"`) || strings.Contains(string(cyclicRaw), `"definitions"`) {
		t.Fatalf("expected cyclic schema to strip $ref/definitions, got %s", string(cyclicRaw))
	}
	if !strings.Contains(string(cyclicRaw), `"root node"`) {
		t.Fatalf("expected sibling description to be preserved, got %s", string(cyclicRaw))
	}
}

func TestTruncateStringPreservesUTF8(t *testing.T) {
	s := "hello 世界 🚀 world"
	for limit := 0; limit <= len(s); limit++ {
		got := truncateString(s, limit)
		if !utf8.ValidString(got) {
			t.Fatalf("truncateString(%q, %d) produced invalid UTF-8: %q", s, limit, got)
		}
	}
}
