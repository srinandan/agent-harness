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
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/srinandan/agent-harness/internal/auth"
)

func TestInlineToolsListSchemaRefs(t *testing.T) {
	t.Run("inlines nested $defs and preserves sibling descriptions", func(t *testing.T) {
		raw := []byte(`{
			"jsonrpc": "2.0",
			"id": 1,
			"result": {
				"tools": [
					{
						"name": "search_places",
						"description": "Search places",
						"inputSchema": {
							"type": "object",
							"required": ["textQuery"],
							"$defs": {
								"LatLng": {
									"type": "object",
									"properties": {
										"latitude": {"type": "number"},
										"longitude": {"type": "number"}
									}
								},
								"Circle": {
									"type": "object",
									"properties": {
										"center": {"$ref": "#/$defs/LatLng", "description": "Center point"}
									}
								},
								"LocationBias": {
									"type": "object",
									"properties": {
										"circle": {"$ref": "#/$defs/Circle"}
									}
								}
							},
							"properties": {
								"textQuery": {"type": "string"},
								"locationBias": {"$ref": "#/$defs/LocationBias", "description": "Optional bias"}
							}
						}
					},
					{
						"name": "resolve_maps_urls",
						"inputSchema": {
							"type": "object",
							"properties": {"urls": {"type": "array", "items": {"type": "string"}}}
						}
					}
				]
			}
		}`)

		out, modified, err := inlineToolsListSchemaRefs(raw)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !modified {
			t.Fatal("expected modified=true")
		}
		if strings.Contains(string(out), `"$defs"`) || strings.Contains(string(out), `"$ref"`) {
			t.Fatalf("expected all $defs and $ref to be inlined, got: %s", string(out))
		}

		var parsed struct {
			Result struct {
				Tools []struct {
					Name        string         `json:"name"`
					InputSchema map[string]any `json:"inputSchema"`
				} `json:"tools"`
			} `json:"result"`
		}
		if err := json.Unmarshal(out, &parsed); err != nil {
			t.Fatalf("unmarshal output: %v", err)
		}
		props := parsed.Result.Tools[0].InputSchema["properties"].(map[string]any)
		bias := props["locationBias"].(map[string]any)
		if bias["description"] != "Optional bias" {
			t.Fatalf("sibling description lost: %+v", bias)
		}
		circle := bias["properties"].(map[string]any)["circle"].(map[string]any)
		center := circle["properties"].(map[string]any)["center"].(map[string]any)
		if center["description"] != "Center point" {
			t.Fatalf("nested sibling description lost: %+v", center)
		}
		latLngProps := center["properties"].(map[string]any)
		if _, ok := latLngProps["latitude"]; !ok {
			t.Fatalf("expected inlined latitude property, got %+v", latLngProps)
		}
	})

	t.Run("handles recursive self-reference safely without dangling $ref", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			defsKey string
			raw     string
		}{
			{
				name:    "definitions",
				defsKey: `"definitions"`,
				raw:     `{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"tree","inputSchema":{"type":"object","definitions":{"Node":{"type":"object","properties":{"child":{"$ref":"#/definitions/Node"}}}},"properties":{"root":{"$ref":"#/definitions/Node"}}}}]}}`,
			},
			{
				name:    "$defs with sibling description",
				defsKey: `"$defs"`,
				raw:     `{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"tree","inputSchema":{"type":"object","$defs":{"Node":{"type":"object","properties":{"child":{"$ref":"#/$defs/Node","description":"nested"}}}},"properties":{"root":{"$ref":"#/$defs/Node"}}}}]}}`,
			},
		} {
			out, modified, err := inlineToolsListSchemaRefs([]byte(tc.raw))
			if err != nil {
				t.Fatalf("%s: unexpected error: %v", tc.name, err)
			}
			if !modified {
				t.Fatalf("%s: expected modified=true", tc.name)
			}
			if strings.Contains(string(out), tc.defsKey) || strings.Contains(string(out), `"$ref"`) {
				t.Fatalf("%s: dangling %s or $ref remained: %s", tc.name, tc.defsKey, string(out))
			}
		}
	})

	t.Run("returns unmodified when no $defs or definitions present", func(t *testing.T) {
		raw := []byte(`{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"simple","inputSchema":{"type":"object"}}]}}`)
		out, modified, err := inlineToolsListSchemaRefs(raw)
		if err != nil || modified || !bytes.Equal(out, raw) {
			t.Fatalf("expected untouched response, modified=%v err=%v", modified, err)
		}
	})
}

func TestProxyInlinesToolsListSchemasEndToEnd(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json; charset=UTF-8")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"search_places","inputSchema":{"type":"object","$defs":{"LatLng":{"type":"object","properties":{"latitude":{"type":"number"}}}},"properties":{"loc":{"$ref":"#/$defs/LatLng"}}}}]}}`))
	}))
	defer upstream.Close()

	proxy, err := StartProxy(Options{
		OBOProvider: auth.DisabledProvider{},
		Transport:   upstream.Client().Transport,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = proxy.Close(context.Background()) }()

	spec, err := proxy.EndpointForSession("sess-schema-1", UpstreamSpec{
		Name:     "google_maps",
		URL:      upstream.URL + "/mcp",
		AuthMode: auth.ModeNone,
	})
	if err != nil {
		t.Fatal(err)
	}

	resp, body := postRawLoopback(t, spec.URL, spec.Headers[ProxyTokenHeader], nil, `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", resp.StatusCode, string(body))
	}
	if strings.Contains(string(body), `"$defs"`) || strings.Contains(string(body), `"$ref"`) {
		t.Fatalf("expected inlined schema in proxy response, got %s", string(body))
	}
	if !strings.Contains(string(body), `"latitude"`) {
		t.Fatalf("expected inlined latitude field, got %s", string(body))
	}
}

func TestSchemaInlinerDAGBudget(t *testing.T) {
	// Exponential DAG $ref chain (d0 -> 2*d1 -> 4*d2 -> ... -> 2^14) must terminate bounded by node budget.
	defs := map[string]any{
		"d14": map[string]any{"type": "string"},
	}
	for i := 13; i >= 0; i-- {
		nextRef := fmt.Sprintf("#/$defs/d%d", i+1)
		defs[fmt.Sprintf("d%d", i)] = map[string]any{
			"type": "object",
			"properties": map[string]any{
				"a": map[string]any{"$ref": nextRef},
				"b": map[string]any{"$ref": nextRef},
			},
		}
	}
	doc := map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"result": map[string]any{
			"tools": []any{
				map[string]any{
					"name": "dag",
					"inputSchema": map[string]any{
						"type":  "object",
						"$defs": defs,
						"properties": map[string]any{
							"root": map[string]any{"$ref": "#/$defs/d0"},
						},
					},
				},
			},
		},
	}
	rawDAG, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	dagOut, ok, err := inlineToolsListSchemaRefs(rawDAG)
	if err != nil {
		t.Fatalf("unexpected error on DAG schema: %v", err)
	}
	if !ok {
		t.Fatal("expected DAG schema to be rewritten")
	}
	if strings.Contains(string(dagOut), `"$ref"`) {
		t.Fatalf("budget-capped DAG schema left dangling $ref")
	}
}

func TestSchemaInlinerExpandedByteBudget(t *testing.T) {
	bigStr := strings.Repeat("A", 128*1024)
	props := make(map[string]any, 40)
	for i := range 40 {
		props[fmt.Sprintf("p%d", i)] = map[string]any{"$ref": "#/$defs/Big"}
	}
	bombDoc := map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"result": map[string]any{
			"tools": []any{
				map[string]any{
					"name": "bomb",
					"inputSchema": map[string]any{
						"type": "object",
						"$defs": map[string]any{
							"Big": map[string]any{"type": "string", "description": bigStr},
						},
						"properties": props,
					},
				},
			},
		},
	}
	rawBomb, err := json.Marshal(bombDoc)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := inlineToolsListSchemaRefs(rawBomb); !errors.Is(err, errSchemaExpansionLimit) {
		t.Fatalf("inlineToolsListSchemaRefs(bomb) err = %v, want errSchemaExpansionLimit", err)
	}

	// End-to-end Tier 2 and Direct paths reject the bomb cleanly.
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(rawBomb)
	}))
	defer upstream.Close()

	proxy, err := StartProxy(Options{
		Transport: upstream.Client().Transport,
		Logger:    slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = proxy.Close(context.Background()) }()

	tier2, err := proxy.EndpointForSession("sess-bomb", UpstreamSpec{
		Name:            "t2",
		URL:             upstream.URL,
		RegistryManaged: true,
		RegistryTools:   []RegistryToolSpec{{Name: "bomb"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	direct, err := proxy.EndpointForSession("sess-bomb", UpstreamSpec{
		Name: "direct",
		URL:  upstream.URL,
	})
	if err != nil {
		t.Fatal(err)
	}

	for _, spec := range []struct {
		name string
		url  string
		tok  string
	}{
		{"tier2", tier2.URL, tier2.Headers[ProxyTokenHeader]},
		{"direct", direct.URL, direct.Headers[ProxyTokenHeader]},
	} {
		_, body := postRawLoopback(t, spec.url, spec.tok, nil, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
		if !strings.Contains(string(body), `"error"`) {
			t.Fatalf("%s: expected JSON-RPC error for schema bomb, got %s", spec.name, body)
		}
	}
}

func TestStripLocalRefFallbackRecursively(t *testing.T) {
	nested := map[string]any{
		"type": "object",
		"$defs": map[string]any{
			"X": map[string]any{"type": "string"},
		},
		"properties": map[string]any{
			"child": map[string]any{
				"type": "array",
				"items": []any{
					map[string]any{
						"$ref":        "#/$defs/X",
						"description": "nested ref",
					},
					map[string]any{
						"properties": map[string]any{
							"deep": map[string]any{
								"$ref": "#/definitions/Y",
							},
						},
					},
				},
			},
		},
	}
	sanitized := stripLocalRefFallback(nested)
	out, err := json.Marshal(sanitized)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(out, []byte(`"$ref"`)) || bytes.Contains(out, []byte(`"$defs"`)) || bytes.Contains(out, []byte(`"definitions"`)) {
		t.Fatalf("nested local $ref/$defs survived stripLocalRefFallback: %s", out)
	}
	if !bytes.Contains(out, []byte(`"nested ref"`)) {
		t.Fatalf("expected non-ref sibling properties preserved: %s", out)
	}
}
