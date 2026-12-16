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
	"io"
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

	t.Run("handles recursive self-reference safely without infinite loop", func(t *testing.T) {
		raw := []byte(`{
			"jsonrpc": "2.0",
			"id": 1,
			"result": {
				"tools": [{
					"name": "tree",
					"inputSchema": {
						"type": "object",
						"definitions": {
							"Node": {
								"type": "object",
								"properties": {
									"child": {"$ref": "#/definitions/Node"}
								}
							}
						},
						"properties": {
							"root": {"$ref": "#/definitions/Node"}
						}
					}
				}]
			}
		}`)

		out, modified, err := inlineToolsListSchemaRefs(raw)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !modified {
			t.Fatal("expected modified=true")
		}
		if strings.Contains(string(out), `"definitions"`) {
			t.Fatalf("expected definitions stripped, got %s", string(out))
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

	req, _ := http.NewRequest(http.MethodPost, spec.URL, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(ProxyTokenHeader, spec.Headers[ProxyTokenHeader])

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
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
