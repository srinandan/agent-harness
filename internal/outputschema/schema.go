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
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/google/jsonschema-go/jsonschema"
)

// Mode controls whether structured output emission is disabled, optional, or required.
type Mode string

const (
	ModeNone     Mode = "none"
	ModeOptional Mode = "optional"
	ModeRequired Mode = "required"

	DefaultArtifactName = "structured_output"
	DefaultToolName     = "emit_structured_output"
	DefaultMaxBytes     = 32 * 1024
	MinMaxBytes         = 1024
	MaxAllowedBytes     = 48 * 1024
	MaxSchemaFileBytes  = 128 * 1024
	DefaultMaxRetries   = 1
	MaxAllowedRetries   = 2

	maxValidationErrBytes = 1024
	maxInlineRefDepth     = 16
	maxInlineVisitedNodes = 2048
)

var (
	artifactNamePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)
	toolNamePattern     = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)

	reservedHandsTools = map[string]struct{}{
		"sandbox_exec":        {},
		"sandbox_read_file":   {},
		"sandbox_write_file":  {},
		"stage_skill":         {},
		"get_mcp_tool_schema": {},
	}
)

// LoadOptions configures compilation and enforcement behavior for an output schema.
type LoadOptions struct {
	Path         string
	Mode         Mode
	ArtifactName string
	ToolName     string
	MaxBytes     int
	MaxRetries   int
}

// Spec holds an immutable compiled JSON Schema output contract.
type Spec struct {
	Mode         Mode
	ArtifactName string
	ToolName     string
	Title        string
	Description  string
	SchemaID     string
	SchemaSHA256 string
	RawSchema    map[string]any
	MaxBytes     int
	MaxRetries   int

	resolved *jsonschema.Resolved
}

// Result holds a validated structured output payload captured during a turn.
type Result struct {
	ArtifactName string         `json:"artifact_name"`
	SchemaID     string         `json:"schema_id,omitempty"`
	SchemaSHA256 string         `json:"schema_sha256,omitempty"`
	Data         map[string]any `json:"data"`
	RawJSON      []byte         `json:"-"`
	SizeBytes    int            `json:"size_bytes"`
}

// ValidateArtifactName validates an output artifact name.
func ValidateArtifactName(name string) error {
	if !artifactNamePattern.MatchString(name) {
		return fmt.Errorf("invalid output artifact name %q: must match %s", name, artifactNamePattern.String())
	}
	return nil
}

// ValidateToolName validates a synthetic output tool name and blocks collisions
// with built-in Hands MCP tools.
func ValidateToolName(name string) error {
	if !toolNamePattern.MatchString(name) {
		return fmt.Errorf("invalid output tool name %q: must match %s", name, toolNamePattern.String())
	}
	if _, reserved := reservedHandsTools[name]; reserved {
		return fmt.Errorf("invalid output tool name %q: conflicts with built-in hands tool", name)
	}
	return nil
}

// Load reads, validates, and compiles a JSON Schema file from disk.
func Load(opts LoadOptions) (*Spec, error) {
	path := strings.TrimSpace(opts.Path)
	if path == "" {
		return nil, errors.New("output schema file path is empty")
	}
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("stat output schema %q: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("output schema %q must be a regular file", path)
	}
	if info.Size() > MaxSchemaFileBytes {
		return nil, fmt.Errorf("output schema %q exceeds max size of %d bytes", path, MaxSchemaFileBytes)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open output schema %q: %w", path, err)
	}
	defer func() { _ = f.Close() }()

	raw, err := io.ReadAll(io.LimitReader(f, MaxSchemaFileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read output schema %q: %w", path, err)
	}
	if len(raw) > MaxSchemaFileBytes {
		return nil, fmt.Errorf("output schema %q exceeds max size of %d bytes", path, MaxSchemaFileBytes)
	}
	opts.Path = path
	return Parse(raw, opts)
}

// Parse validates and compiles raw JSON Schema bytes into an immutable Spec.
func Parse(raw []byte, opts LoadOptions) (*Spec, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, errors.New("output schema is empty")
	}
	if len(raw) > MaxSchemaFileBytes {
		return nil, fmt.Errorf("output schema exceeds max size of %d bytes", MaxSchemaFileBytes)
	}

	mode := opts.Mode
	if mode == "" {
		mode = ModeOptional
	}
	if mode != ModeOptional && mode != ModeRequired {
		return nil, fmt.Errorf("invalid output schema mode %q: must be %q or %q", mode, ModeOptional, ModeRequired)
	}

	artifactName := strings.TrimSpace(opts.ArtifactName)
	if artifactName == "" {
		artifactName = DefaultArtifactName
	}
	if err := ValidateArtifactName(artifactName); err != nil {
		return nil, err
	}

	toolName := strings.TrimSpace(opts.ToolName)
	if toolName == "" {
		toolName = DefaultToolName
	}
	if err := ValidateToolName(toolName); err != nil {
		return nil, err
	}

	maxBytes := opts.MaxBytes
	if maxBytes == 0 {
		maxBytes = DefaultMaxBytes
	}
	if maxBytes < MinMaxBytes || maxBytes > MaxAllowedBytes {
		return nil, fmt.Errorf("invalid output max bytes %d: must be between %d and %d", maxBytes, MinMaxBytes, MaxAllowedBytes)
	}

	maxRetries := opts.MaxRetries
	if maxRetries < 0 || maxRetries > MaxAllowedRetries {
		return nil, fmt.Errorf("invalid output max retries %d: must be between 0 and %d", maxRetries, MaxAllowedRetries)
	}

	rawMap, err := decodeStrictJSONObject(raw)
	if err != nil {
		return nil, fmt.Errorf("parse output schema JSON object: %w", err)
	}
	if err := rejectExternalRefs(rawMap); err != nil {
		return nil, err
	}

	var parsed jsonschema.Schema
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return nil, fmt.Errorf("decode output JSON schema: %w", err)
	}
	if parsed.Type != "object" {
		return nil, fmt.Errorf("output schema root \"type\" must be \"object\" (got %q)", parsed.Type)
	}
	resolved, err := parsed.Resolve(&jsonschema.ResolveOptions{Loader: nil})
	if err != nil {
		return nil, fmt.Errorf("resolve output JSON schema: %w", err)
	}

	schemaID := strings.TrimSpace(parsed.ID)
	if schemaID == "" && strings.TrimSpace(opts.Path) != "" {
		schemaID = filepath.Base(opts.Path)
	}
	sum := sha256.Sum256(raw)

	return &Spec{
		Mode:         mode,
		ArtifactName: artifactName,
		ToolName:     toolName,
		Title:        strings.TrimSpace(parsed.Title),
		Description:  strings.TrimSpace(parsed.Description),
		SchemaID:     schemaID,
		SchemaSHA256: hex.EncodeToString(sum[:]),
		RawSchema:    rawMap,
		MaxBytes:     maxBytes,
		MaxRetries:   maxRetries,
		resolved:     resolved,
	}, nil
}

// Required reports whether every completed turn must emit a validated output.
func (s *Spec) Required() bool {
	return s != nil && s.Mode == ModeRequired
}

// ToolDescription builds a concise MCP tool description for tools/list.
func (s *Spec) ToolDescription() string {
	base := fmt.Sprintf("Emit a validated JSON object for the %q output artifact.", s.ArtifactName)
	if s.Description != "" {
		return base + " " + s.Description
	}
	if s.Title != "" {
		return base + " Schema: " + s.Title + "."
	}
	return base
}

// ContextHint returns deterministic model guidance injected into TurnRequest.ContextHints.
func (s *Spec) ContextHint() string {
	if s == nil {
		return ""
	}
	if s.Mode == ModeRequired {
		return fmt.Sprintf(
			"Before completing every turn, you MUST call the %q tool on the \"hands\" MCP server with a JSON object conforming to its schema for the %q output artifact. Do not wrap the JSON payload in Markdown code fences in your text reply.",
			s.ToolName, s.ArtifactName,
		)
	}
	return fmt.Sprintf(
		"When your response produces a structured %q payload, emit it by calling the %q tool on the \"hands\" MCP server instead of embedding a raw JSON code fence in your prose. For ordinary conversational answers that do not require a structured payload, reply normally without calling %q.",
		s.ArtifactName, s.ToolName, s.ToolName,
	)
}

// Validate checks raw JSON tool arguments against size bounds and the compiled
// JSON Schema, returning a canonical validated Result.
func (s *Spec) Validate(rawArgs json.RawMessage) (Result, error) {
	if s == nil || s.resolved == nil {
		return Result{}, errors.New("output schema is not initialized")
	}
	trimmed := bytes.TrimSpace(rawArgs)
	if len(trimmed) == 0 {
		return Result{}, errors.New("structured output arguments must be a non-empty JSON object")
	}
	if len(trimmed) > s.MaxBytes {
		return Result{}, fmt.Errorf("structured output payload (%d bytes) exceeds maximum allowed size (%d bytes)", len(trimmed), s.MaxBytes)
	}

	obj, err := decodeStrictJSONObject(trimmed)
	if err != nil {
		return Result{}, fmt.Errorf("invalid structured output JSON: %w", err)
	}
	if err := s.resolved.Validate(obj); err != nil {
		return Result{}, errors.New(truncateString(err.Error(), maxValidationErrBytes))
	}

	canonical, err := json.Marshal(obj)
	if err != nil {
		return Result{}, fmt.Errorf("marshal canonical structured output: %w", err)
	}
	if len(canonical) > s.MaxBytes {
		return Result{}, fmt.Errorf("structured output payload (%d bytes) exceeds maximum allowed size (%d bytes)", len(canonical), s.MaxBytes)
	}

	return Result{
		ArtifactName: s.ArtifactName,
		SchemaID:     s.SchemaID,
		SchemaSHA256: s.SchemaSHA256,
		Data:         obj,
		RawJSON:      canonical,
		SizeBytes:    len(canonical),
	}, nil
}

func decodeStrictJSONObject(raw []byte) (map[string]any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	var obj map[string]any
	if err := dec.Decode(&obj); err != nil {
		return nil, err
	}
	if obj == nil {
		return nil, errors.New("expected JSON object, got null")
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return nil, errors.New("unexpected trailing tokens after JSON object")
	}
	return obj, nil
}

// rejectExternalRefs recursively rejects any $ref or $dynamicRef that does not
// point to a local fragment (#...), preventing SSRF or host file reads.
func rejectExternalRefs(v any) error {
	switch cur := v.(type) {
	case map[string]any:
		for k, val := range cur {
			if strings.EqualFold(k, "$ref") || strings.EqualFold(k, "$dynamicRef") {
				ref, ok := val.(string)
				if !ok {
					return fmt.Errorf("invalid %s: must be a string", k)
				}
				if !strings.HasPrefix(strings.TrimSpace(ref), "#") {
					return fmt.Errorf("external %s %q is disallowed; only local fragment references (#/...) are permitted", k, ref)
				}
				continue
			}
			if err := rejectExternalRefs(val); err != nil {
				return err
			}
		}
	case []any:
		for _, item := range cur {
			if err := rejectExternalRefs(item); err != nil {
				return err
			}
		}
	}
	return nil
}

// InlineLocalDefs recursively dereferences local `#/$defs/...` and
// `#/definitions/...` JSON Schema `$ref` pointers and strips `$defs` /
// `definitions` so ACP / Gemini tool converters (such as `agy acp`) that drop
// schemas containing unresolved `$defs`/`$ref` accept the tool schema (S7).
// Recursive cycles and expansion-budget limits fall back cleanly by stripping
// the dangling `$ref`.
func InlineLocalDefs(schema map[string]any) map[string]any {
	if schema == nil {
		return nil
	}
	defs := map[string]any{}
	hasDefs := false
	for _, key := range []string{"$defs", "definitions"} {
		if m, ok := schema[key].(map[string]any); ok {
			hasDefs = true
			maps.Copy(defs, m)
		}
	}
	if !hasDefs {
		return schema
	}

	root := make(map[string]any, len(schema))
	for k, v := range schema {
		if k == "$defs" || k == "definitions" {
			continue
		}
		root[k] = v
	}
	budget := maxInlineVisitedNodes
	resolved := resolveSchemaNode(root, defs, 0, map[string]bool{}, &budget)
	if m, ok := resolved.(map[string]any); ok {
		return m
	}
	return root
}

func resolveSchemaNode(node any, defs map[string]any, depth int, active map[string]bool, budget *int) any {
	if budget != nil {
		if *budget <= 0 {
			return stripLocalRefFallback(node)
		}
		*budget--
	}
	if depth > maxInlineRefDepth {
		return stripLocalRefFallback(node)
	}
	switch v := node.(type) {
	case map[string]any:
		if ref, ok := v["$ref"].(string); ok {
			if name, ok := localDefName(ref); ok {
				if target, exists := defs[name]; exists {
					if !active[name] && depth < maxInlineRefDepth && (budget == nil || *budget > 0) {
						active[name] = true
						resolvedTarget := resolveSchemaNode(target, defs, depth+1, active, budget)
						delete(active, name)
						if tm, ok := resolvedTarget.(map[string]any); ok {
							merged := make(map[string]any, len(tm)+len(v))
							maps.Copy(merged, tm)
							for sk, sv := range v {
								if sk == "$ref" {
									continue
								}
								merged[sk] = resolveSchemaNode(sv, defs, depth+1, active, budget)
							}
							return merged
						}
						return resolvedTarget
					}
					return stripLocalRefFallback(v)
				}
			}
		}
		out := make(map[string]any, len(v))
		for k, val := range v {
			if k == "$defs" || k == "definitions" {
				continue
			}
			out[k] = resolveSchemaNode(val, defs, depth+1, active, budget)
		}
		return out
	case []any:
		out := make([]any, len(v))
		for i, elem := range v {
			out[i] = resolveSchemaNode(elem, defs, depth+1, active, budget)
		}
		return out
	default:
		return node
	}
}

func stripLocalRefFallback(node any) any {
	m, ok := node.(map[string]any)
	if !ok {
		return node
	}
	ref, hasRef := m["$ref"].(string)
	if !hasRef {
		return node
	}
	if _, isLocal := localDefName(ref); !isLocal {
		return node
	}
	out := make(map[string]any, len(m))
	for k, v := range m {
		if k == "$ref" || k == "$defs" || k == "definitions" {
			continue
		}
		out[k] = v
	}
	if _, hasType := out["type"]; !hasType {
		out["type"] = "object"
	}
	return out
}

func localDefName(ref string) (string, bool) {
	for _, prefix := range []string{"#/$defs/", "#/definitions/"} {
		if name, ok := strings.CutPrefix(ref, prefix); ok && name != "" && !strings.Contains(name, "/") {
			name = strings.ReplaceAll(name, "~1", "/")
			return strings.ReplaceAll(name, "~0", "~"), true
		}
	}
	return "", false
}

func truncateString(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	if maxBytes <= 0 {
		return "...[truncated]"
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "...[truncated]"
}
