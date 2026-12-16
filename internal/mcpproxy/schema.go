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
	"errors"
	"maps"
	"strings"
	"unicode/utf8"
)

const (
	maxSchemaRefDepth      = 16
	maxSchemaVisitedNodes  = 2048
	maxSchemaExpandedBytes = maxProxyBodyBytes
	maxSchemaEstimateDepth = 128
)

var (
	defsNeedle              = []byte(`"$defs"`)
	definitionsNeedle       = []byte(`"definitions"`)
	errSchemaExpansionLimit = errors.New("schema expansion exceeded maximum allowed size")
)

type boundedBuffer struct {
	buf bytes.Buffer
	max int
}

func (b *boundedBuffer) Write(p []byte) (int, error) {
	if b.buf.Len()+len(p) > b.max {
		return 0, errSchemaExpansionLimit
	}
	return b.buf.Write(p)
}

func marshalSchemaDocBounded(doc any, limit int) ([]byte, error) {
	// Allow 1 extra byte for json.Encoder's trailing newline, then trim it.
	bw := &boundedBuffer{max: limit + 1}
	enc := json.NewEncoder(bw)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(doc); err != nil {
		if errors.Is(err, errSchemaExpansionLimit) {
			return nil, errSchemaExpansionLimit
		}
		return nil, err
	}
	out := bytes.TrimSuffix(bw.buf.Bytes(), []byte("\n"))
	if len(out) > limit {
		return nil, errSchemaExpansionLimit
	}
	return out, nil
}

func chargeSchemaBytes(budget *int, n int) error {
	if budget == nil {
		return nil
	}
	if n > *budget {
		*budget = 0
		return errSchemaExpansionLimit
	}
	*budget -= n
	return nil
}

func chargeJSONStringBytes(budget *int, s string) error {
	if budget == nil {
		return nil
	}
	// Fast path: raw string plus quotes already exceeds remaining budget.
	if len(s)+2 > *budget {
		*budget = 0
		return errSchemaExpansionLimit
	}
	n := 2
	for i := 0; i < len(s); {
		c := s[i]
		if c < utf8.RuneSelf {
			switch {
			case c == '"' || c == '\\':
				n += 2
			case c < 0x20:
				n += 6
			default:
				n++
			}
			i++
		} else {
			r, size := utf8.DecodeRuneInString(s[i:])
			switch {
			case r == utf8.RuneError && size == 1:
				n += 3 // U+FFFD replacement
			case r == '\u2028' || r == '\u2029':
				n += 6
			default:
				n += size
			}
			i += size
		}
		if n > *budget {
			*budget = 0
			return errSchemaExpansionLimit
		}
	}
	*budget -= n
	return nil
}

func chargeScalarBytes(budget *int, node any) error {
	if budget == nil {
		return nil
	}
	switch v := node.(type) {
	case string:
		return chargeJSONStringBytes(budget, v)
	case nil:
		return chargeSchemaBytes(budget, 4)
	case bool:
		return chargeSchemaBytes(budget, 5)
	case json.Number:
		return chargeSchemaBytes(budget, len(v))
	case float64:
		return chargeSchemaBytes(budget, 24)
	case int, int64, uint64:
		return chargeSchemaBytes(budget, 20)
	default:
		return chargeSchemaBytes(budget, 32)
	}
}

func chargeValueBytes(budget *int, node any, depth int) error {
	if budget == nil {
		return nil
	}
	if depth > maxSchemaEstimateDepth {
		return errSchemaExpansionLimit
	}
	switch v := node.(type) {
	case map[string]any:
		if err := chargeSchemaBytes(budget, 2); err != nil {
			return err
		}
		for k, val := range v {
			if err := chargeJSONStringBytes(budget, k); err != nil {
				return err
			}
			if err := chargeSchemaBytes(budget, 2); err != nil {
				return err
			}
			if err := chargeValueBytes(budget, val, depth+1); err != nil {
				return err
			}
		}
		return nil
	case []any:
		if err := chargeSchemaBytes(budget, 2); err != nil {
			return err
		}
		for _, elem := range v {
			if err := chargeSchemaBytes(budget, 1); err != nil {
				return err
			}
			if err := chargeValueBytes(budget, elem, depth+1); err != nil {
				return err
			}
		}
		return nil
	default:
		return chargeScalarBytes(budget, node)
	}
}

func schemaHasDefs(schema map[string]any) bool {
	if _, ok := schema["$defs"].(map[string]any); ok {
		return true
	}
	if _, ok := schema["definitions"].(map[string]any); ok {
		return true
	}
	return false
}

// inlineToolsListSchemaRefs dereferences JSON Schema `$defs`/`definitions` and
// `#/$defs/...` `$ref` pointers inside MCP `tools/list` tool `inputSchema`
// objects. Many ACP / Gemini tool converters (including `agy acp`) drop MCP
// tools whose `inputSchema` contains unresolved `$defs`/`$ref` (emitted by
// Google Cloud OneMCP / ESF servers such as `mapstools.googleapis.com/mcp`).
//
// Returns (rewrittenJSON, true, nil) only when at least one tool's `inputSchema`
// was modified; returns (raw, false, nil) when unmodified or non-JSON; and
// returns an error when expanded output exceeds maxSchemaExpandedBytes.
func inlineToolsListSchemaRefs(raw []byte) ([]byte, bool, error) {
	if !bytes.Contains(raw, defsNeedle) && !bytes.Contains(raw, definitionsNeedle) {
		return raw, false, nil
	}

	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return raw, false, nil
	}
	changed, err := inlineToolsListDocRefs(doc)
	if err != nil {
		return nil, false, err
	}
	if !changed {
		return raw, false, nil
	}
	out, err := marshalSchemaDocBounded(doc, maxSchemaExpandedBytes)
	if err != nil {
		return nil, false, err
	}
	return out, true, nil
}

// inlineToolsListDocRefs inlines `$defs`/`definitions` in-place across every
// tool's `inputSchema` inside an already-parsed tools/list JSON-RPC document,
// enforcing a cumulative document-wide expanded byte budget of
// maxSchemaExpandedBytes before serialization.
func inlineToolsListDocRefs(doc map[string]any) (bool, error) {
	result, ok := doc["result"].(map[string]any)
	if !ok {
		return false, nil
	}
	tools, ok := result["tools"].([]any)
	if !ok || len(tools) == 0 {
		return false, nil
	}

	hasAnyDefs := false
	for _, item := range tools {
		tool, ok := item.(map[string]any)
		if !ok {
			continue
		}
		if schema, ok := tool["inputSchema"].(map[string]any); ok && schemaHasDefs(schema) {
			hasAnyDefs = true
			break
		}
	}
	if !hasAnyDefs {
		return false, nil
	}

	byteBudget := maxSchemaExpandedBytes
	// Charge top-level envelope and result fields outside result.tools.
	for k, v := range doc {
		if k == "result" {
			continue
		}
		if err := chargeJSONStringBytes(&byteBudget, k); err != nil {
			return false, err
		}
		if err := chargeValueBytes(&byteBudget, v, 0); err != nil {
			return false, err
		}
	}
	for k, v := range result {
		if k == "tools" {
			continue
		}
		if err := chargeJSONStringBytes(&byteBudget, k); err != nil {
			return false, err
		}
		if err := chargeValueBytes(&byteBudget, v, 0); err != nil {
			return false, err
		}
	}

	type schemaUpdate struct {
		tool   map[string]any
		schema map[string]any
	}
	var updates []schemaUpdate
	for _, item := range tools {
		tool, ok := item.(map[string]any)
		if !ok {
			if err := chargeValueBytes(&byteBudget, item, 0); err != nil {
				return false, err
			}
			continue
		}
		schema, hasSchema := tool["inputSchema"].(map[string]any)
		inlineThis := hasSchema && schemaHasDefs(schema)
		for k, v := range tool {
			if inlineThis && k == "inputSchema" {
				if err := chargeJSONStringBytes(&byteBudget, k); err != nil {
					return false, err
				}
				if err := chargeSchemaBytes(&byteBudget, 2); err != nil {
					return false, err
				}
				continue
			}
			if err := chargeJSONStringBytes(&byteBudget, k); err != nil {
				return false, err
			}
			if err := chargeSchemaBytes(&byteBudget, 2); err != nil {
				return false, err
			}
			if err := chargeValueBytes(&byteBudget, v, 0); err != nil {
				return false, err
			}
		}
		if !inlineThis {
			continue
		}
		inlined, modified, err := inlineSchemaDefs(schema, &byteBudget)
		if err != nil {
			return false, err
		}
		if modified {
			updates = append(updates, schemaUpdate{tool: tool, schema: inlined})
		}
	}
	if len(updates) == 0 {
		return false, nil
	}
	for _, u := range updates {
		u.tool["inputSchema"] = u.schema
	}
	return true, nil
}

func inlineSchemaDefs(schema map[string]any, byteBudget *int) (map[string]any, bool, error) {
	defs := map[string]any{}
	hasDefs := false
	for _, key := range []string{"$defs", "definitions"} {
		if m, ok := schema[key].(map[string]any); ok {
			hasDefs = true
			maps.Copy(defs, m)
		}
	}
	if !hasDefs {
		return schema, false, nil
	}

	root := make(map[string]any, len(schema))
	for k, v := range schema {
		if k == "$defs" || k == "definitions" {
			continue
		}
		root[k] = v
	}
	nodeBudget := maxSchemaVisitedNodes
	resolved, err := resolveSchemaNode(root, defs, 0, map[string]bool{}, &nodeBudget, byteBudget)
	if err != nil {
		return nil, false, err
	}
	if m, ok := resolved.(map[string]any); ok {
		return m, true, nil
	}
	return root, true, nil
}

func resolveSchemaNode(node any, defs map[string]any, depth int, active map[string]bool, nodeBudget, byteBudget *int) (any, error) {
	if nodeBudget != nil {
		if *nodeBudget <= 0 {
			return stripLocalRefFallbackWithBudget(node, byteBudget, 0)
		}
		*nodeBudget--
	}
	if depth > maxSchemaRefDepth {
		return stripLocalRefFallbackWithBudget(node, byteBudget, 0)
	}
	switch v := node.(type) {
	case map[string]any:
		if ref, ok := v["$ref"].(string); ok {
			if name, ok := localDefName(ref); ok {
				if target, exists := defs[name]; exists {
					if !active[name] && depth < maxSchemaRefDepth && (nodeBudget == nil || *nodeBudget > 0) {
						active[name] = true
						resolvedTarget, err := resolveSchemaNode(target, defs, depth+1, active, nodeBudget, byteBudget)
						delete(active, name)
						if err != nil {
							return nil, err
						}
						if tm, ok := resolvedTarget.(map[string]any); ok {
							merged := make(map[string]any, len(tm)+len(v))
							maps.Copy(merged, tm)
							// Preserve sibling annotations (e.g. description) from the referring site.
							for sk, sv := range v {
								if sk == "$ref" {
									continue
								}
								if err := chargeJSONStringBytes(byteBudget, sk); err != nil {
									return nil, err
								}
								if err := chargeSchemaBytes(byteBudget, 2); err != nil {
									return nil, err
								}
								resolvedSibling, err := resolveSchemaNode(sv, defs, depth+1, active, nodeBudget, byteBudget)
								if err != nil {
									return nil, err
								}
								merged[sk] = resolvedSibling
							}
							return merged, nil
						}
						return resolvedTarget, nil
					}
					// Recursive cycle or expansion budget hit: strip dangling local
					// $ref so stripped $defs never leave unresolved pointers.
					return stripLocalRefFallbackWithBudget(v, byteBudget, 0)
				}
			}
		}
		if err := chargeSchemaBytes(byteBudget, 2); err != nil {
			return nil, err
		}
		out := make(map[string]any, len(v))
		for k, val := range v {
			if k == "$defs" || k == "definitions" {
				continue
			}
			if err := chargeJSONStringBytes(byteBudget, k); err != nil {
				return nil, err
			}
			if err := chargeSchemaBytes(byteBudget, 2); err != nil {
				return nil, err
			}
			resolvedVal, err := resolveSchemaNode(val, defs, depth+1, active, nodeBudget, byteBudget)
			if err != nil {
				return nil, err
			}
			out[k] = resolvedVal
		}
		return out, nil
	case []any:
		if err := chargeSchemaBytes(byteBudget, 2); err != nil {
			return nil, err
		}
		out := make([]any, len(v))
		for i, elem := range v {
			if err := chargeSchemaBytes(byteBudget, 1); err != nil {
				return nil, err
			}
			resolvedElem, err := resolveSchemaNode(elem, defs, depth+1, active, nodeBudget, byteBudget)
			if err != nil {
				return nil, err
			}
			out[i] = resolvedElem
		}
		return out, nil
	default:
		if err := chargeScalarBytes(byteBudget, node); err != nil {
			return nil, err
		}
		return node, nil
	}
}

// stripLocalRefFallback recursively walks nested maps and slices to remove
// dangling local `$ref` pointers and `$defs`/`definitions` blocks whenever
// expansion stops due to recursion cycles, depth limits, or node budgets.
func stripLocalRefFallback(node any) any {
	out, _ := stripLocalRefFallbackWithBudget(node, nil, 0)
	return out
}

func stripLocalRefFallbackWithBudget(node any, byteBudget *int, depth int) (any, error) {
	if byteBudget != nil && depth > maxSchemaEstimateDepth {
		return nil, errSchemaExpansionLimit
	}
	switch v := node.(type) {
	case map[string]any:
		strippedRef := false
		if ref, hasRef := v["$ref"].(string); hasRef {
			if _, isLocal := localDefName(ref); isLocal {
				strippedRef = true
			}
		}
		if err := chargeSchemaBytes(byteBudget, 2); err != nil {
			return nil, err
		}
		out := make(map[string]any, len(v))
		for k, val := range v {
			if k == "$defs" || k == "definitions" {
				continue
			}
			if strippedRef && k == "$ref" {
				continue
			}
			if err := chargeJSONStringBytes(byteBudget, k); err != nil {
				return nil, err
			}
			if err := chargeSchemaBytes(byteBudget, 2); err != nil {
				return nil, err
			}
			strippedVal, err := stripLocalRefFallbackWithBudget(val, byteBudget, depth+1)
			if err != nil {
				return nil, err
			}
			out[k] = strippedVal
		}
		if strippedRef {
			if _, hasType := out["type"]; !hasType {
				if err := chargeSchemaBytes(byteBudget, len(`"type":"object",`)); err != nil {
					return nil, err
				}
				out["type"] = "object"
			}
		}
		return out, nil
	case []any:
		if err := chargeSchemaBytes(byteBudget, 2); err != nil {
			return nil, err
		}
		out := make([]any, len(v))
		for i, elem := range v {
			if err := chargeSchemaBytes(byteBudget, 1); err != nil {
				return nil, err
			}
			strippedElem, err := stripLocalRefFallbackWithBudget(elem, byteBudget, depth+1)
			if err != nil {
				return nil, err
			}
			out[i] = strippedElem
		}
		return out, nil
	default:
		if err := chargeScalarBytes(byteBudget, node); err != nil {
			return nil, err
		}
		return node, nil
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
