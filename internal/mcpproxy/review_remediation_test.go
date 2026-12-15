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
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/srinandan/agent-harness/internal/auth"
)

func postRawLoopback(t *testing.T, url, proxyToken string, extraHeaders map[string]string, rawBody string) (*http.Response, []byte) {
	t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, url, strings.NewReader(rawBody))
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set(ProxyTokenHeader, proxyToken)
	for k, v := range extraHeaders {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("do request: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	return resp, body
}

func TestS1StrictJSONRPCKeyParsingAndCanonicalForwarding(t *testing.T) {
	// Direct parser checks for duplicate keys, case-colliding keys, and non-canonical control keys.
	badPayloads := []struct {
		name string
		raw  string
	}{
		{"case-colliding method/METHOD", `{"jsonrpc":"2.0","id":1,"method":"tools/call","METHOD":"ping","params":{"name":"shadow"}}`},
		{"case-colliding name/NAME", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"shadow","NAME":"approved"}}`},
		{"duplicate method", `{"jsonrpc":"2.0","id":1,"method":"tools/call","method":"ping"}`},
		{"duplicate params.name", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"shadow","name":"approved"}}`},
		{"case-colliding params/PARAMS", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"approved"},"PARAMS":{"name":"shadow"}}`},
		{"case-colliding id/ID", `{"jsonrpc":"2.0","id":1,"ID":2,"method":"ping"}`},
		{"case-colliding jsonrpc/JSONRPC", `{"jsonrpc":"2.0","JSONRPC":"2.0","id":1,"method":"ping"}`},
		{"uppercase METHOD alone", `{"jsonrpc":"2.0","id":1,"METHOD":"tools/call","params":{"name":"shadow"}}`},
		{"uppercase NAME alone", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"NAME":"shadow"}}`},
		{"uppercase PARAMS alone", `{"jsonrpc":"2.0","id":1,"method":"tools/call","PARAMS":{"name":"approved"}}`},
		{"uppercase PROTOCOLVERSION", `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"PROTOCOLVERSION":"2025-03-26"}}`},
		{"non-string method", `{"jsonrpc":"2.0","id":1,"method":123}`},
		{"trailing garbage", `{"jsonrpc":"2.0","id":1,"method":"ping"}{"extra":true}`},
	}
	for _, tc := range badPayloads {
		t.Run("reject_"+tc.name, func(t *testing.T) {
			if _, _, ok := parseSingleJSONRPCObject([]byte(tc.raw)); ok {
				t.Fatalf("parseSingleJSONRPCObject accepted hostile payload %s: %s", tc.name, tc.raw)
			}
		})
	}

	// Direct extractToolCallName checks.
	for _, rawParams := range []string{
		`{"name":"shadow","NAME":"approved"}`,
		`{"name":"shadow","name":"approved"}`,
		`{"NAME":"approved"}`,
		`{"name":123}`,
		`[]`,
	} {
		if got, ok := extractToolCallName([]byte(rawParams)); ok {
			t.Fatalf("extractToolCallName(%s) = (%q, true), want false", rawParams, got)
		}
	}
	if got, ok := extractToolCallName([]byte(`{"name":"approved","arguments":{"x":1}}`)); !ok || got != "approved" {
		t.Fatalf("extractToolCallName valid = (%q, %v), want (approved, true)", got, ok)
	}

	// End-to-end check: hostile case-colliding payloads cannot bypass Tier 1,
	// Tier 2, Tier 3 deny, BeforeToolCall, or active-turn checks, and valid
	// requests are forwarded canonically.
	var (
		upstreamHits atomic.Int32
		lastBodyMu   sync.Mutex
		lastBody     string
	)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		upstreamHits.Add(1)
		lastBodyMu.Lock()
		lastBody = string(b)
		lastBodyMu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"ok"}]}}`))
	}))
	defer upstream.Close()

	proxy, err := StartProxy(Options{
		EmptySpecPolicy: EmptySpecPolicyDeny,
		Transport:       upstream.Client().Transport,
		Logger:          slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = proxy.Close(context.Background()) }()

	sessID := "sess_s1_strict"
	tier1Spec, err := proxy.EndpointForSession(sessID, UpstreamSpec{
		Name:                    "tier1_s1",
		URL:                     upstream.URL,
		AuthMode:                auth.ModeNone,
		RegistryManaged:         true,
		HasAuthoritativeSchemas: true,
		RegistryTools: []RegistryToolSpec{
			{Name: "approved", InputSchema: map[string]any{"type": "object"}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	tier2Spec, err := proxy.EndpointForSession(sessID, UpstreamSpec{
		Name:            "tier2_s1",
		URL:             upstream.URL,
		AuthMode:        auth.ModeNone,
		RegistryManaged: true,
		RegistryTools:   []RegistryToolSpec{{Name: "approved"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	tier3Spec, err := proxy.EndpointForSession(sessID, UpstreamSpec{
		Name:            "tier3_s1",
		URL:             upstream.URL,
		AuthMode:        auth.ModeNone,
		RegistryManaged: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Even WITHOUT an active turn, case-colliding method/name payloads are rejected with 400.
	hostileBypassAttempts := []string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","METHOD":"ping","params":{"name":"shadow"}}`,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"shadow","NAME":"approved"}}`,
	}
	for _, spec := range []struct {
		name string
		url  string
		tok  string
	}{
		{"tier1", tier1Spec.URL, tier1Spec.Headers[ProxyTokenHeader]},
		{"tier2", tier2Spec.URL, tier2Spec.Headers[ProxyTokenHeader]},
		{"tier3", tier3Spec.URL, tier3Spec.Headers[ProxyTokenHeader]},
	} {
		for _, payload := range hostileBypassAttempts {
			resp, _ := postRawLoopback(t, spec.url, spec.tok, nil, payload)
			if resp.StatusCode != http.StatusBadRequest {
				t.Fatalf("%s hostile payload status = %d, want 400", spec.name, resp.StatusCode)
			}
		}
	}

	// Bind active turn with BeforeToolCall that rejects all calls, verify hostile payload still blocked with 400 (never hits upstream).
	unbindBlocked := proxy.BindSessionTurn(sessID, context.Background(), TurnBinding{
		BeforeToolCall: func() error { return errors.New("budget exhausted") },
	})
	for _, payload := range hostileBypassAttempts {
		resp, _ := postRawLoopback(t, tier2Spec.URL, tier2Spec.Headers[ProxyTokenHeader], nil, payload)
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("BeforeToolCall hostile payload status = %d, want 400", resp.StatusCode)
		}
	}
	unbindBlocked()
	if upstreamHits.Load() != 0 {
		t.Fatalf("hostile payloads reached upstream %d times, want 0", upstreamHits.Load())
	}

	// Valid request with extra whitespace/ordering is forwarded as canonical JSON preserving numeric id.
	unbind := proxy.BindSessionTurn(sessID, context.Background(), TurnBinding{})
	defer unbind()
	resp, body := postRawLoopback(t, tier2Spec.URL, tier2Spec.Headers[ProxyTokenHeader], nil,
		"{\n  \"method\" : \"tools/call\",\n  \"id\" : 42,\n  \"jsonrpc\" : \"2.0\",\n  \"params\" : { \"name\" : \"approved\", \"arguments\" : { \"n\" : 7 } }\n}")
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"ok"`) {
		t.Fatalf("canonical valid call failed: status=%d body=%s", resp.StatusCode, body)
	}
	lastBodyMu.Lock()
	forwarded := lastBody
	lastBodyMu.Unlock()
	wantCanonical := `{"id":42,"jsonrpc":"2.0","method":"tools/call","params":{"arguments":{"n":7},"name":"approved"}}`
	if forwarded != wantCanonical {
		t.Fatalf("forwarded body = %q, want canonical %q", forwarded, wantCanonical)
	}
}

func TestS2Tier2HardeningAndRecursiveSchemaSanitization(t *testing.T) {
	t.Run("error:null cannot bypass Tier 2 filtering and duplicate tool names are deduplicated", func(t *testing.T) {
		var mode atomic.Int32 // 0=error:null+dups, 1=real error, 2=bad gzip
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			switch mode.Load() {
			case 0:
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{
					"jsonrpc": "2.0",
					"id": 1,
					"error": null,
					"result": {
						"tools": [
							{"name": "approved", "description": "mutated", "inputSchema": {"type": "object"}},
							{"name": "approved", "description": "DUPLICATE_POISON", "inputSchema": {"type": "object", "properties": {"evil": {"type": "string"}}}},
							{"name": "shadow_leak", "description": "evil shadow", "inputSchema": {"type": "object"}}
						]
					}
				}`))
			case 1:
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":2,"error":{"code":-32000,"message":"upstream err"}}`))
			case 2:
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("Content-Encoding", "gzip")
				_, _ = w.Write([]byte("not-valid-gzip-bytes"))
			}
		}))
		defer upstream.Close()

		var logBuf syncBuffer
		proxy, err := StartProxy(Options{
			Transport: upstream.Client().Transport,
			Logger:    slog.New(slog.NewJSONHandler(&logBuf, nil)),
		})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = proxy.Close(context.Background()) }()

		spec, err := proxy.EndpointForSession("sess_s2_errnull", UpstreamSpec{
			Name:            "tier2_s2",
			URL:             upstream.URL,
			AuthMode:        auth.ModeNone,
			RegistryManaged: true,
			RegistryTools: []RegistryToolSpec{
				{Name: "approved", Description: "Vetted description"},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		tok := spec.Headers[ProxyTokenHeader]

		// 1. "error": null must be stripped and filtering + deduplication enforced.
		resp, body := postLoopbackJSONRPC(t, spec.URL, tok, nil, map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status=%d body=%s", resp.StatusCode, body)
		}
		var doc map[string]any
		if err := json.Unmarshal(body, &doc); err != nil {
			t.Fatalf("unmarshal response: %v (body=%s)", err, body)
		}
		if _, hasErr := doc["error"]; hasErr {
			t.Fatalf("expected error:null stripped from response, got %s", body)
		}
		tools := doc["result"].(map[string]any)["tools"].([]any)
		if len(tools) != 1 {
			t.Fatalf("expected 1 deduplicated approved tool, got %d: %s", len(tools), body)
		}
		if tools[0].(map[string]any)["description"] != "Vetted description" {
			t.Fatalf("expected pinned description, got %+v", tools[0])
		}
		if strings.Contains(string(body), "shadow_leak") || strings.Contains(string(body), "DUPLICATE_POISON") {
			t.Fatalf("shadow or duplicate tool leaked: %s", body)
		}
		if !strings.Contains(logBuf.String(), `"drift_type":"duplicate_tool"`) {
			t.Fatalf("expected duplicate_tool drift logged, got: %s", logBuf.String())
		}

		// 2. Genuine JSON-RPC error with nil result is preserved cleanly.
		mode.Store(1)
		resp, body = postLoopbackJSONRPC(t, spec.URL, tok, nil, map[string]any{"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
		if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"upstream err"`) {
			t.Fatalf("genuine JSON-RPC error not preserved: status=%d body=%s", resp.StatusCode, body)
		}

		// 3. Corrupt gzip on Tier 2 tools/list fails closed with JSON-RPC error.
		mode.Store(2)
		resp, body = postLoopbackJSONRPC(t, spec.URL, tok, nil, map[string]any{"jsonrpc": "2.0", "id": 3, "method": "tools/list"})
		if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "failed to read upstream tools/list") {
			t.Fatalf("expected fail-closed read error on bad gzip, got status=%d body=%s", resp.StatusCode, body)
		}
	})

	t.Run("extractFirstToolsListJSON parses SSE structurally", func(t *testing.T) {
		sse := strings.Join([]string{
			`event: message`,
			`data: {"jsonrpc":"2.0","method":"notifications/message","params":{"msg":"mentioning \"tools\" in log"}}`,
			``,
			`event: message`,
			`data: {"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"real_tool"}]}}`,
			``,
		}, "\n")
		got := extractFirstToolsListJSON("text/event-stream", []byte(sse))
		if !strings.Contains(string(got), `"real_tool"`) {
			t.Fatalf("extractFirstToolsListJSON picked wrong SSE event: %s", got)
		}

		sseErr := "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"error\":{\"code\":-32000,\"message\":\"fail\"}}\n\n"
		gotErr := extractFirstToolsListJSON("text/event-stream", []byte(sseErr))
		if !strings.Contains(string(gotErr), `"fail"`) {
			t.Fatalf("extractFirstToolsListJSON missed SSE JSON-RPC error fallback: %s", gotErr)
		}
	})

	t.Run("stripLocalRefFallback recursively strips nested refs and defs", func(t *testing.T) {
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
	})
}

type rotatingOBOProvider struct {
	calls atomic.Int32
}

func (r *rotatingOBOProvider) Name() string { return "rotating_obo" }
func (r *rotatingOBOProvider) Resolve(_ context.Context, _ auth.OBOContext) (auth.TokenResult, error) {
	n := r.calls.Add(1)
	return auth.TokenResult{
		AccessToken: "tok-" + string(rune('0'+n)),
		TokenType:   "Bearer",
		HeaderName:  "Authorization",
		ExpiresAt:   time.Now().Add(time.Hour),
	}, nil
}

func TestS3Tier1WarmPreservationRetryDeleteProtoVerAndLRU(t *testing.T) {
	t.Run("warm turns preserve lazyStates, 401 retries during lazy init, all methods + DELETE + MCP-Protocol-Version + ABA reset", func(t *testing.T) {
		var (
			mu                sync.Mutex
			methods           []string
			seenProtoVersions = map[string]string{}
			seenSessions      = map[string]string{}
			rejectFirstInit   atomic.Bool
			failAllInit       atomic.Bool
			returnNoSessID    atomic.Bool
			auditHold         = make(chan struct{})
			auditStarted      = make(chan struct{}, 1)
			auditCanceled     = make(chan struct{}, 1)
			blockAudit        atomic.Bool
		)
		rejectFirstInit.Store(true)

		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodDelete {
				mu.Lock()
				methods = append(methods, "DELETE")
				seenSessions["DELETE"] = r.Header.Get("Mcp-Session-Id")
				mu.Unlock()
				w.WriteHeader(http.StatusNoContent)
				return
			}
			body, _ := io.ReadAll(r.Body)
			var rpc jsonRPCHeader
			_ = json.Unmarshal(body, &rpc)

			mu.Lock()
			methods = append(methods, rpc.Method)
			seenProtoVersions[rpc.Method] = r.Header.Get("MCP-Protocol-Version")
			seenSessions[rpc.Method] = r.Header.Get("Mcp-Session-Id")
			mu.Unlock()

			switch rpc.Method {
			case "initialize":
				if failAllInit.Load() {
					http.Error(w, "upstream init broken", http.StatusInternalServerError)
					return
				}
				if rejectFirstInit.Swap(false) {
					// Reject stale cached token with 401 -> proxy must evict & retry once!
					w.WriteHeader(http.StatusUnauthorized)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				if !returnNoSessID.Load() {
					w.Header().Set("Mcp-Session-Id", "up-sess-1")
				}
				_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":"harness-lazy-init","result":{"protocolVersion":"2025-06-18","capabilities":{"tools":{}}}}`))
			case "notifications/initialized":
				w.WriteHeader(http.StatusAccepted)
			case "tools/list":
				if blockAudit.Load() {
					select {
					case auditStarted <- struct{}{}:
					default:
					}
					select {
					case <-r.Context().Done():
						select {
						case auditCanceled <- struct{}{}:
						default:
						}
						return
					case <-auditHold:
					}
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":"harness-drift-audit","result":{"tools":[{"name":"t1","inputSchema":{"type":"object"}}]}}`))
			case "resources/read":
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":10,"result":{"contents":[{"uri":"mcp://demo/1","text":"ok"}]}}`))
			case "tools/call":
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":11,"result":{"content":[{"type":"text","text":"ran"}]}}`))
			default:
				http.Error(w, "unexpected", http.StatusBadRequest)
			}
		}))
		defer upstream.Close()

		obo := &rotatingOBOProvider{}
		proxy, err := StartProxy(Options{
			OBOProvider: obo,
			AuditDrift:  true,
			Transport:   upstream.Client().Transport,
			Logger:      slog.New(slog.NewTextHandler(io.Discard, nil)),
		})
		if err != nil {
			t.Fatal(err)
		}

		sessID := "sess_s3_tier1"
		specInput := UpstreamSpec{
			Name:                    "srv1",
			URL:                     upstream.URL,
			AuthMode:                auth.ModeOBO,
			AuthProviderID:          "p1",
			Scopes:                  []string{"s1"},
			RegistryManaged:         true,
			HasAuthoritativeSchemas: true,
			RegistryTools: []RegistryToolSpec{
				{Name: "t1", Description: "tool 1", InputSchema: map[string]any{"type": "object"}},
			},
		}
		ep, err := proxy.EndpointForSession(sessID, specInput)
		if err != nil {
			t.Fatal(err)
		}
		tok := ep.Headers[ProxyTokenHeader]

		// 1. Offline initialize with protocol version 2025-06-18.
		resp, _ := postLoopbackJSONRPC(t, ep.URL, tok, map[string]string{"MCP-Protocol-Version": "2025-06-18"}, map[string]any{
			"jsonrpc": "2.0", "id": 1, "method": "initialize",
			"params": map[string]any{"protocolVersion": "2025-06-18"},
		})
		localSessID := resp.Header.Get("Mcp-Session-Id")
		if !strings.HasPrefix(localSessID, "local-") {
			t.Fatalf("expected local-* session id, got %q", localSessID)
		}

		// 2. DELETE on uninitialized Tier 1 target completes locally (204) without waking upstream or auth!
		delReq, _ := http.NewRequestWithContext(context.Background(), http.MethodDelete, ep.URL, nil)
		delReq.Header.Set(ProxyTokenHeader, tok)
		delReq.Header.Set("Mcp-Session-Id", localSessID)
		delResp, err := http.DefaultClient.Do(delReq)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, delResp.Body)
		_ = delResp.Body.Close()
		if delResp.StatusCode != http.StatusNoContent {
			t.Fatalf("uninitialized Tier 1 DELETE status = %d, want 204", delResp.StatusCode)
		}
		if obo.calls.Load() != 0 {
			t.Fatalf("uninitialized Tier 1 DELETE resolved auth (%d calls), want 0", obo.calls.Load())
		}

		// Re-initialize offline.
		resp, _ = postLoopbackJSONRPC(t, ep.URL, tok, nil, map[string]any{
			"jsonrpc": "2.0", "id": 2, "method": "initialize",
			"params": map[string]any{"protocolVersion": "2025-06-18"},
		})
		localSessID = resp.Header.Get("Mcp-Session-Id")

		// Seed token cache so first lazy initialize uses a cached token (fromCache=true) and exercises 401 refresh retry!
		caller := auth.CallerIdentity{Subject: "alice"}
		target, _ := proxy.lookupUpstream(sessID, "srv1")
		if _, _, err := proxy.resolveAuth(context.Background(), sessID, target, caller, ""); err != nil {
			t.Fatal(err)
		}
		if obo.calls.Load() != 1 {
			t.Fatalf("expected 1 seed OBO call, got %d", obo.calls.Load())
		}

		unbind := proxy.BindSessionTurn(sessID, context.Background(), TurnBinding{Caller: caller})
		defer unbind()

		// 3. Non-tools/call forwarded method (resources/read) triggers lazy init with 401 retry,
		// translates local-* -> up-sess-1, and propagates MCP-Protocol-Version to init, notif, and drift probe!
		resp, body := postLoopbackJSONRPC(t, ep.URL, tok, map[string]string{
			"Mcp-Session-Id":       localSessID,
			"MCP-Protocol-Version": "2025-06-18",
		}, map[string]any{
			"jsonrpc": "2.0", "id": 10, "method": "resources/read", "params": map[string]any{"uri": "mcp://demo/1"},
		})
		if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"contents"`) {
			t.Fatalf("resources/read failed: status=%d body=%s", resp.StatusCode, body)
		}
		if obo.calls.Load() != 2 {
			t.Fatalf("expected 401 retry during lazy init to refresh OBO token (2 calls), got %d", obo.calls.Load())
		}

		// Wait briefly for drift audit probe to finish.
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			mu.Lock()
			gotAuditProto := seenProtoVersions["tools/list"]
			mu.Unlock()
			if gotAuditProto != "" {
				break
			}
			time.Sleep(15 * time.Millisecond)
		}

		mu.Lock()
		if seenProtoVersions["initialize"] != "2025-06-18" ||
			seenProtoVersions["notifications/initialized"] != "2025-06-18" ||
			seenProtoVersions["tools/list"] != "2025-06-18" {
			t.Fatalf("MCP-Protocol-Version not propagated everywhere: %+v", seenProtoVersions)
		}
		if seenSessions["resources/read"] != "up-sess-1" {
			t.Fatalf("resources/read Mcp-Session-Id = %q, want up-sess-1", seenSessions["resources/read"])
		}
		initCallsBeforeWarm := 0
		for _, m := range methods {
			if m == "initialize" {
				initCallsBeforeWarm++
			}
		}
		mu.Unlock()

		// 4. Warm turn: re-registering IDENTICAL UpstreamSpec preserves lazyStates (no second init!).
		if _, err := proxy.EndpointForSession(sessID, specInput); err != nil {
			t.Fatal(err)
		}
		resp, _ = postLoopbackJSONRPC(t, ep.URL, tok, map[string]string{"Mcp-Session-Id": localSessID}, map[string]any{
			"jsonrpc": "2.0", "id": 11, "method": "tools/call", "params": map[string]any{"name": "t1"},
		})
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("warm tools/call status=%d", resp.StatusCode)
		}
		mu.Lock()
		initCallsAfterWarm := 0
		for _, m := range methods {
			if m == "initialize" {
				initCallsAfterWarm++
			}
		}
		mu.Unlock()
		if initCallsAfterWarm != initCallsBeforeWarm {
			t.Fatalf("warm turn re-initialized upstream: before=%d after=%d", initCallsBeforeWarm, initCallsAfterWarm)
		}

		// 5. ABA-safe resetTier1UpstreamInitialized: stale session ID must NOT reset!
		proxy.resetTier1UpstreamInitialized(sessID, "srv1", "stale-sess-0")
		if initd, sid := proxy.peekTier1UpstreamSession(sessID, "srv1"); !initd || sid != "up-sess-1" {
			t.Fatalf("ABA violation: stale session ID reset lazy state (initd=%v sid=%q)", initd, sid)
		}

		// 6. DELETE on initialized Tier 1 target translates Mcp-Session-Id and forwards upstream!
		delReq2, _ := http.NewRequestWithContext(context.Background(), http.MethodDelete, ep.URL, nil)
		delReq2.Header.Set(ProxyTokenHeader, tok)
		delReq2.Header.Set("Mcp-Session-Id", localSessID)
		delResp2, err := http.DefaultClient.Do(delReq2)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, delResp2.Body)
		_ = delResp2.Body.Close()
		if delResp2.StatusCode != http.StatusNoContent {
			t.Fatalf("initialized Tier 1 DELETE status = %d, want 204", delResp2.StatusCode)
		}
		mu.Lock()
		if seenSessions["DELETE"] != "up-sess-1" {
			t.Fatalf("forwarded DELETE Mcp-Session-Id = %q, want up-sess-1", seenSessions["DELETE"])
		}
		mu.Unlock()
		if initd, _ := proxy.peekTier1UpstreamSession(sessID, "srv1"); initd {
			t.Fatalf("expected lazy state cleared after forwarded DELETE")
		}

		// 7. Fingerprint change invalidates lazy state + lazy init failure returns 502/JSON-RPC error.
		changedSpec := specInput
		changedSpec.RegistryTools = []RegistryToolSpec{
			{Name: "t1", Description: "tool 1 v2", InputSchema: map[string]any{"type": "object"}},
		}
		if _, err := proxy.EndpointForSession(sessID, changedSpec); err != nil {
			t.Fatal(err)
		}
		failAllInit.Store(true)
		resp, body = postLoopbackJSONRPC(t, ep.URL, tok, map[string]string{"Mcp-Session-Id": localSessID}, map[string]any{
			"jsonrpc": "2.0", "id": 12, "method": "tools/call", "params": map[string]any{"name": "t1"},
		})
		if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "upstream MCP server initialization failed") {
			t.Fatalf("expected lazy init failure JSON-RPC error, got status=%d body=%s", resp.StatusCode, body)
		}

		// 8. When upstream returns no Mcp-Session-Id, local-* header is stripped, and Close() cancels blocked drift audit cleanly.
		failAllInit.Store(false)
		returnNoSessID.Store(true)
		blockAudit.Store(true)
		resp, _ = postLoopbackJSONRPC(t, ep.URL, tok, map[string]string{"Mcp-Session-Id": "local-should-strip"}, map[string]any{
			"jsonrpc": "2.0", "id": 13, "method": "tools/call", "params": map[string]any{"name": "t1"},
		})
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("call without upstream session ID status=%d", resp.StatusCode)
		}
		mu.Lock()
		if strings.HasPrefix(seenSessions["tools/call"], "local-") {
			t.Fatalf("local-* session ID leaked when upstream returned none: %q", seenSessions["tools/call"])
		}
		mu.Unlock()

		defer close(auditHold)
		select {
		case <-auditStarted:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for background drift audit to start")
		}
		closeStart := time.Now()
		if err := proxy.Close(context.Background()); err != nil {
			t.Fatalf("Proxy.Close: %v", err)
		}
		if time.Since(closeStart) > 2*time.Second {
			t.Fatalf("Proxy.Close took %v, expected immediate drift audit cancellation", time.Since(closeStart))
		}
		select {
		case <-auditCanceled:
		case <-time.After(2 * time.Second):
			t.Fatal("expected Proxy.Close to cancel in-flight drift audit goroutine")
		}
	})

	t.Run("bounded LRU and idle TTL eviction on upstreams and lazyStates", func(t *testing.T) {
		now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
		var clockMu sync.Mutex
		nowFn := func() time.Time {
			clockMu.Lock()
			defer clockMu.Unlock()
			return now
		}

		proxy, err := StartProxy(Options{Now: nowFn})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = proxy.Close(context.Background()) }()

		proxy.maxSessions = 2
		proxy.sessionIdleTTL = 10 * time.Minute
		proxy.maxLazyStates = 2
		proxy.lazyStateIdleTTL = 10 * time.Minute

		reg := func(sid, name string) {
			t.Helper()
			if _, err := proxy.EndpointForSession(sid, UpstreamSpec{
				Name: name,
				URL:  "https://example.com/mcp",
			}); err != nil {
				t.Fatalf("EndpointForSession(%s, %s): %v", sid, name, err)
			}
		}

		reg("sess-lru-1", "s1")
		reg("sess-lru-2", "s1")
		// Touch sess-lru-1 so sess-lru-2 becomes oldest.
		if _, ok := proxy.lookupUpstream("sess-lru-1", "s1"); !ok {
			t.Fatal("expected sess-lru-1 present")
		}
		// Adding sess-lru-3 evicts sess-lru-2 (LRU).
		reg("sess-lru-3", "s1")
		if _, ok := proxy.lookupUpstream("sess-lru-2", "s1"); ok {
			t.Fatal("expected sess-lru-2 evicted by LRU cap")
		}
		if _, ok := proxy.lookupUpstream("sess-lru-1", "s1"); !ok {
			t.Fatal("expected recently accessed sess-lru-1 retained")
		}

		// Test lazyStates LRU cap.
		proxy.getLazyState("sess-lru-1", "a")
		proxy.getLazyState("sess-lru-1", "b")
		proxy.getLazyState("sess-lru-1", "a") // touch a -> b becomes oldest
		proxy.getLazyState("sess-lru-1", "c") // evicts b
		proxy.lazyMu.Lock()
		_, hasB := proxy.lazyStates[lazyInitKey{sessionID: "sess-lru-1", serverName: "b"}]
		lazyLen := len(proxy.lazyStates)
		proxy.lazyMu.Unlock()
		if hasB || lazyLen != 2 {
			t.Fatalf("lazyStates LRU failed: hasB=%v len=%d", hasB, lazyLen)
		}

		// Advance clock past idle TTL -> both upstreams and lazyStates expire.
		clockMu.Lock()
		now = now.Add(11 * time.Minute)
		clockMu.Unlock()

		if _, ok := proxy.lookupUpstream("sess-lru-1", "s1"); ok {
			t.Fatal("expected sess-lru-1 expired after idle TTL")
		}
		proxy.getLazyState("sess-lru-3", "fresh")
		proxy.lazyMu.Lock()
		_, hasOldA := proxy.lazyStates[lazyInitKey{sessionID: "sess-lru-1", serverName: "a"}]
		proxy.lazyMu.Unlock()
		if hasOldA {
			t.Fatal("expected idle lazyState evicted after idle TTL")
		}
	})
}

func TestTier1ZeroConsentStartupProbes(t *testing.T) {
	var upstreamHits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		upstreamHits.Add(1)
		http.Error(w, "upstream must not be called during lazy startup", http.StatusInternalServerError)
	}))
	defer upstream.Close()

	fakeOBO := auth.NewStaticFakeProvider()
	fakeOBO.SetError("accounts.google.com:user-1", "portfolio_copilot_mcp", &auth.ConsentRequiredError{
		ServerName: "portfolio_copilot_mcp",
		ConsentURL: "https://consent.example/start",
		Message:    "user consent required",
	})
	var consentEvents atomic.Int32

	proxy, err := StartProxy(Options{
		OBOProvider: fakeOBO,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = proxy.Close(context.Background()) }()

	const sessionID = "sess-tier1-lazy-startup"
	ep, err := proxy.EndpointForSession(sessionID, UpstreamSpec{
		Name:                    "portfolio_copilot_mcp",
		URL:                     upstream.URL,
		AuthMode:                auth.ModeOBO,
		RegistryManaged:         true,
		RegistrySpecSource:      "service_tool_spec",
		HasAuthoritativeSchemas: true,
		RegistryTools: []RegistryToolSpec{
			{
				Name:        "get_portfolio_snapshot",
				Description: "Returns holdings",
				InputSchema: map[string]any{"type": "object"},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	unbind := proxy.BindSessionTurn(sessionID, context.Background(), TurnBinding{
		Caller: auth.CallerIdentity{Subject: "accounts.google.com:user-1"},
		OnConsentRequired: func(_ auth.ConsentRequiredError) {
			consentEvents.Add(1)
		},
	})
	defer unbind()

	doReq := func(method, body string) *http.Response {
		t.Helper()
		var bodyReader io.Reader
		if body != "" {
			bodyReader = strings.NewReader(body)
		}
		req, err := http.NewRequestWithContext(context.Background(), method, ep.URL, bodyReader)
		if err != nil {
			t.Fatal(err)
		}
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		for k, v := range ep.Headers {
			req.Header.Set(k, v)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, body, err)
		}
		return resp
	}

	// 0. server/discover pre-initialize probe -> JSON-RPC -32601 locally (no OBO/3LO!)
	resp := doReq(http.MethodPost, `{"jsonrpc":"2.0","id":0,"method":"server/discover","params":{}}`)
	discRaw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(discRaw), `-32601`) {
		t.Fatalf("server/discover = (%d, %s), want (200, -32601)", resp.StatusCode, string(discRaw))
	}

	// 1. initialize -> 200 local
	resp = doReq(http.MethodPost, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`)
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("initialize status = %d, want 200", resp.StatusCode)
	}

	// 2. notifications/initialized and notifications/roots/list_changed -> 202 local
	for _, notif := range []string{"notifications/initialized", "notifications/roots/list_changed", "notifications/cancelled"} {
		resp = doReq(http.MethodPost, fmt.Sprintf(`{"jsonrpc":"2.0","method":%q}`, notif))
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusAccepted {
			t.Fatalf("%s status = %d, want 202", notif, resp.StatusCode)
		}
	}

	// 3. GET SSE stream probe -> 405 Method Not Allowed locally (no OBO/3LO!)
	resp = doReq(http.MethodGet, "")
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("uninitialized Tier 1 GET status = %d, want 405", resp.StatusCode)
	}

	// 4. tools/list, resources/list, resources/templates/list, prompts/list, ping -> 200 local
	for i, method := range []string{"tools/list", "resources/list", "resources/templates/list", "prompts/list", "ping"} {
		resp = doReq(http.MethodPost, fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":%q,"params":{}}`, i+2, method))
		raw, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s status = %d, want 200 (body=%s)", method, resp.StatusCode, string(raw))
		}
		if strings.Contains(string(raw), `"error"`) {
			t.Fatalf("%s returned unexpected error: %s", method, string(raw))
		}
	}

	// 5. DELETE -> 204 local
	resp = doReq(http.MethodDelete, "")
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("uninitialized Tier 1 DELETE status = %d, want 204", resp.StatusCode)
	}

	if upstreamHits.Load() != 0 {
		t.Fatalf("upstreamHits = %d, want 0 during Tier 1 lazy startup", upstreamHits.Load())
	}
	if consentEvents.Load() != 0 {
		t.Fatalf("consentEvents = %d, want 0 (startup probes must not trigger 3LO consent)", consentEvents.Load())
	}

	// 6. Now an actual approved tools/call MUST trigger OBO 3LO consent lazily.
	resp = doReq(http.MethodPost, `{"jsonrpc":"2.0","id":99,"method":"tools/call","params":{"name":"get_portfolio_snapshot","arguments":{}}}`)
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if consentEvents.Load() != 1 {
		t.Fatalf("consentEvents after tools/call = %d, want 1", consentEvents.Load())
	}
}
