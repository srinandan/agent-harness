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

package mcpproxy

import (
	"bytes"
	"encoding/json"
	"maps"
	"strings"
)

const (
	maxSchemaRefDepth     = 16
	maxSchemaVisitedNodes = 2048
)

var (
	defsNeedle        = []byte(`"$defs"`)
	definitionsNeedle = []byte(`"definitions"`)
)

// inlineToolsListSchemaRefs dereferences JSON Schema `$defs`/`definitions` and
// `#/$defs/...` `$ref` pointers inside MCP `tools/list` tool `inputSchema`
// objects. Many ACP / Gemini tool converters (including `agy acp`) drop MCP
// tools whose `inputSchema` contains unresolved `$defs`/`$ref` (emitted by
// Google Cloud OneMCP / ESF servers such as `mapstools.googleapis.com/mcp`).
//
// Returns (rewrittenJSON, true) only when at least one tool's `inputSchema`
// was modified; otherwise returns (raw, false) untouched.
func inlineToolsListSchemaRefs(raw []byte) ([]byte, bool) {
	if !bytes.Contains(raw, defsNeedle) && !bytes.Contains(raw, definitionsNeedle) {
		return raw, false
	}

	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return raw, false
	}
	if !inlineToolsListDocRefs(doc) {
		return raw, false
	}
	out, err := json.Marshal(doc)
	if err != nil {
		return raw, false
	}
	return out, true
}

// inlineToolsListDocRefs inlines `$defs`/`definitions` in-place across every
// tool's `inputSchema` inside an already-parsed tools/list JSON-RPC document,
// avoiding redundant marshal/unmarshal round-trips in Tier 1 and Tier 2 paths.
func inlineToolsListDocRefs(doc map[string]any) bool {
	result, ok := doc["result"].(map[string]any)
	if !ok {
		return false
	}
	tools, ok := result["tools"].([]any)
	if !ok || len(tools) == 0 {
		return false
	}

	changed := false
	for _, item := range tools {
		tool, ok := item.(map[string]any)
		if !ok {
			continue
		}
		schema, ok := tool["inputSchema"].(map[string]any)
		if !ok {
			continue
		}
		inlined, modified := inlineSchemaDefs(schema)
		if modified {
			tool["inputSchema"] = inlined
			changed = true
		}
	}
	return changed
}

func inlineSchemaDefs(schema map[string]any) (map[string]any, bool) {
	defs := map[string]any{}
	hasDefs := false
	for _, key := range []string{"$defs", "definitions"} {
		if m, ok := schema[key].(map[string]any); ok {
			hasDefs = true
			maps.Copy(defs, m)
		}
	}
	if !hasDefs {
		return schema, false
	}

	root := make(map[string]any, len(schema))
	for k, v := range schema {
		if k == "$defs" || k == "definitions" {
			continue
		}
		root[k] = v
	}
	budget := maxSchemaVisitedNodes
	resolved := resolveSchemaNode(root, defs, 0, map[string]bool{}, &budget)
	if m, ok := resolved.(map[string]any); ok {
		return m, true
	}
	return root, true
}

func resolveSchemaNode(node any, defs map[string]any, depth int, active map[string]bool, budget *int) any {
	if budget != nil {
		if *budget <= 0 {
			return stripLocalRefFallback(node)
		}
		*budget--
	}
	if depth > maxSchemaRefDepth {
		return stripLocalRefFallback(node)
	}
	switch v := node.(type) {
	case map[string]any:
		if ref, ok := v["$ref"].(string); ok {
			if name, ok := localDefName(ref); ok {
				if target, exists := defs[name]; exists {
					if !active[name] && depth < maxSchemaRefDepth && (budget == nil || *budget > 0) {
						active[name] = true
						resolvedTarget := resolveSchemaNode(target, defs, depth+1, active, budget)
						delete(active, name)
						if tm, ok := resolvedTarget.(map[string]any); ok {
							merged := make(map[string]any, len(tm)+len(v))
							maps.Copy(merged, tm)
							// Preserve sibling annotations (e.g. description) from the referring site.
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
					// Recursive cycle or expansion budget hit: strip dangling local
					// $ref so stripped $defs never leave unresolved pointers.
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

// stripLocalRefFallback recursively walks nested maps and slices to remove
// dangling local `$ref` pointers and `$defs`/`definitions` blocks whenever
// expansion stops due to recursion cycles, depth limits, or node budgets.
func stripLocalRefFallback(node any) any {
	switch v := node.(type) {
	case map[string]any:
		strippedRef := false
		if ref, hasRef := v["$ref"].(string); hasRef {
			if _, isLocal := localDefName(ref); isLocal {
				strippedRef = true
			}
		}
		out := make(map[string]any, len(v))
		for k, val := range v {
			if k == "$defs" || k == "definitions" {
				continue
			}
			if strippedRef && k == "$ref" {
				continue
			}
			out[k] = stripLocalRefFallback(val)
		}
		if strippedRef {
			if _, hasType := out["type"]; !hasType {
				out["type"] = "object"
			}
		}
		return out
	case []any:
		out := make([]any, len(v))
		for i, elem := range v {
			out[i] = stripLocalRefFallback(elem)
		}
		return out
	default:
		return node
	}
}

func localDefName(ref string) (string, bool) {
	for _, prefix := range []string{"#/$defs/", "#/definitions/"} {
		if name, ok := strings.CutPrefix(ref, prefix); ok && name != "" && !strings.Contains(name, "/") {
			return unescapeJSONPointer(name), true
		}
	}
	return "", false
}

func unescapeJSONPointer(token string) string {
	token = strings.ReplaceAll(token, "~1", "/")
	return strings.ReplaceAll(token, "~0", "~")
}
