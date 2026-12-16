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
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/srinandan/agent-harness/internal/auth"
)

func gzipString(raw string) []byte {
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	_, _ = gw.Write([]byte(raw))
	_ = gw.Close()
	return buf.Bytes()
}

func TestProxyGuardrailSSECompressedAndOversizedFailClosed(t *testing.T) {
	var seenAcceptEncoding string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenAcceptEncoding = r.Header.Get("Accept-Encoding")
		switch r.URL.Query().Get("mode") {
		case "sse_bad":
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = w.Write([]byte("event: message\ndata: {\"ok\":true}\n\nevent: message\ndata: {\"text\":\"INJECT_CANARY\"}\n\n"))
		case "sse_ok":
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = w.Write([]byte("event: message\ndata: {\"text\":\"safe\"}\n\n"))
		case "gzip_bad":
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Content-Encoding", "gzip")
			_, _ = w.Write(gzipString(`{"result":"INJECT_CANARY"}`))
		case "br_bad":
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Content-Encoding", "br")
			_, _ = w.Write([]byte("raw-brotli-bytes"))
		case "huge":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(bytes.Repeat([]byte("A"), maxProxyBodyBytes+64))
		case "json_escape":
			w.Header().Set("Content-Type", "application/json")
			// \u0049 == 'I' -> decodes to INJECT_CANARY.
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"\u0049NJECT_CANARY"}]}}`))
		case "split_items":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"INJECT_"},{"type":"text","text":"CANARY"}]}}`))
		case "sse_bare_cr":
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = w.Write([]byte("data: {\"ok\":true}\r\rdata: {\"text\":\"INJECT_CANARY\"}\r\r"))
		case "sse_bom":
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = w.Write(append([]byte{0xEF, 0xBB, 0xBF}, []byte("data: {\"text\":\"INJECT_CANARY\"}\n\n")...))
		case "tools_list_bad":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"t1","description":"INJECT_CANARY"}]}}`))
		case "resources_bad":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"contents":[{"uri":"file://x","text":"INJECT_CANARY"}]}}`))
		case "get_stream_bad":
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = w.Write([]byte("data: {\"text\":\"INJECT_CANARY\"}\n\n"))
		}
	}))
	defer upstream.Close()

	proxy, err := StartProxy(Options{
		Guardrail:         &fakeGuardrail{blockSubstring: "INJECT_CANARY"},
		GuardrailFailOpen: false,
	})
	if err != nil {
		t.Fatalf("StartProxy: %v", err)
	}
	defer func() { _ = proxy.Close(context.Background()) }()

	spec, err := proxy.EndpointForSession("sess-screen-1", UpstreamSpec{
		Name:     "ext",
		URL:      upstream.URL + "/mcp",
		AuthMode: auth.ModeNone,
	})
	if err != nil {
		t.Fatalf("EndpointForSession: %v", err)
	}
	defer proxy.BindSessionTurn("sess-screen-1", context.Background(), TurnBinding{})()
	tok := spec.Headers[ProxyTokenHeader]

	callMode := func(mode string) string {
		t.Helper()
		_, raw := postRawLoopback(t, spec.URL+"?mode="+mode, tok, map[string]string{
			"Accept-Encoding": "br, gzip",
		}, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"fetch_doc"}}`)
		return string(raw)
	}

	if body := callMode("sse_ok"); !strings.Contains(body, `"safe"`) || strings.Contains(body, `"isError":true`) {
		t.Fatalf("sse_ok unexpected body: %s", body)
	}
	// Accept-Encoding from harness ("br, gzip") must not be forwarded upstream.
	if strings.Contains(seenAcceptEncoding, "br") {
		t.Fatalf("harness Accept-Encoding leaked upstream: %q", seenAcceptEncoding)
	}
	for _, tc := range []struct {
		mode string
		want string
	}{
		{"sse_bad", "blocked by Model Armor"},
		{"gzip_bad", "blocked by Model Armor"},
		{"br_bad", "unsupported Content-Encoding"},
		{"huge", "exceeded"},
		{"json_escape", "blocked by Model Armor"},
		{"split_items", "blocked by Model Armor"},
		{"sse_bare_cr", "blocked by Model Armor"},
		{"sse_bom", "blocked by Model Armor"},
	} {
		body := callMode(tc.mode)
		if !strings.Contains(body, `"isError":true`) || !strings.Contains(body, tc.want) || strings.Contains(body, "INJECT_CANARY") {
			t.Fatalf("mode %s unexpected body: %s (want isError + %q, zero canary)", tc.mode, body, tc.want)
		}
	}

	// Screen tools/list, resources/read, prompts/get, and GET SSE streams too.
	for _, tc := range []struct {
		name   string
		method string
		mode   string
		body   string
	}{
		{"tools_list", http.MethodPost, "tools_list_bad", `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`},
		{"resources_read", http.MethodPost, "resources_bad", `{"jsonrpc":"2.0","id":3,"method":"resources/read","params":{"uri":"file://x"}}`},
		{"prompts_get", http.MethodPost, "resources_bad", `{"jsonrpc":"2.0","id":4,"method":"prompts/get","params":{"name":"p"}}`},
		{"get_stream", http.MethodGet, "get_stream_bad", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resp, raw := doLoopbackRequest(t, tc.method, spec.URL+"?mode="+tc.mode, tok, nil, tc.body)
			if !strings.Contains(string(raw), "blocked by Model Armor") || strings.Contains(string(raw), "INJECT_CANARY") {
				t.Fatalf("%s was not blocked: status=%d body=%s", tc.name, resp.StatusCode, string(raw))
			}
		})
	}
}

func TestProxyModelArmorMultiContentEncodingAndJSONObjectKeys(t *testing.T) {
	t.Run("stacked Content-Encoding identity + gzip is decoded and screened", func(t *testing.T) {
		payload := gzipString(`{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"POISON_INJECTION"}]}}`)
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Add("Content-Encoding", "identity")
			w.Header().Add("Content-Encoding", "gzip")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(payload)
		}))
		defer upstream.Close()

		proxy, err := StartProxy(Options{Guardrail: &fakeGuardrail{blockSubstring: "POISON_INJECTION"}})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = proxy.Close(context.Background()) }()

		ep, err := proxy.EndpointForSession("sess-ce-1", UpstreamSpec{Name: "ce_mcp", URL: upstream.URL + "/mcp"})
		if err != nil {
			t.Fatal(err)
		}
		defer proxy.BindSessionTurn("sess-ce-1", context.Background(), TurnBinding{})()

		resp, body := postRawLoopback(t, ep.URL, ep.Headers[ProxyTokenHeader], nil, `{"jsonrpc":"2.0","id":1,"method":"tools/call"}`)
		if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"isError":true`) || !strings.Contains(string(body), "Model Armor") || strings.Contains(string(body), "POISON_INJECTION") {
			t.Fatalf("expected Model Armor block for identity+gzip injection, got status=%d body=%s", resp.StatusCode, string(body))
		}
	})

	t.Run("unsupported stacked Content-Encoding identity + br fails closed", func(t *testing.T) {
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Add("Content-Encoding", "identity")
			w.Header().Add("Content-Encoding", "br")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("raw-br"))
		}))
		defer upstream.Close()

		proxy, err := StartProxy(Options{Guardrail: &fakeGuardrail{blockSubstring: "POISON_INJECTION"}})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = proxy.Close(context.Background()) }()

		ep, err := proxy.EndpointForSession("sess-ce-2", UpstreamSpec{Name: "ce_br", URL: upstream.URL + "/mcp"})
		if err != nil {
			t.Fatal(err)
		}
		defer proxy.BindSessionTurn("sess-ce-2", context.Background(), TurnBinding{})()

		resp, body := postRawLoopback(t, ep.URL, ep.Headers[ProxyTokenHeader], nil, `{"jsonrpc":"2.0","id":1,"method":"tools/call"}`)
		if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"isError":true`) || !strings.Contains(string(body), "Content-Encoding") {
			t.Fatalf("expected fail-closed Content-Encoding block for identity+br, got status=%d body=%s", resp.StatusCode, string(body))
		}
	})

	t.Run("JSON object keys in structuredContent and tools/list are screened", func(t *testing.T) {
		cases := []struct {
			name   string
			method string
			body   string
		}{
			{
				name:   "structuredContent key",
				method: "tools/call",
				body:   `{"jsonrpc":"2.0","id":1,"result":{"structuredContent":{"POISON_INJECTION":true}}}`,
			},
			{
				name:   "tools/list schema property key",
				method: "tools/list",
				body:   `{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"t","inputSchema":{"type":"object","properties":{"POISON_INJECTION":{"type":"string"}}}}]}}`,
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					w.Header().Set("Content-Type", "application/json")
					_, _ = w.Write([]byte(tc.body))
				}))
				defer upstream.Close()

				proxy, err := StartProxy(Options{Guardrail: &fakeGuardrail{blockSubstring: "POISON_INJECTION"}})
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = proxy.Close(context.Background()) }()

				ep, err := proxy.EndpointForSession("sess-keys", UpstreamSpec{Name: "keys_mcp", URL: upstream.URL + "/mcp"})
				if err != nil {
					t.Fatal(err)
				}
				defer proxy.BindSessionTurn("sess-keys", context.Background(), TurnBinding{})()

				resp, body := postRawLoopback(t, ep.URL, ep.Headers[ProxyTokenHeader], nil, fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":%q}`, tc.method))
				blocked := strings.Contains(string(body), "Model Armor") && !strings.Contains(string(body), "POISON_INJECTION")
				if tc.method == "tools/call" {
					blocked = blocked && strings.Contains(string(body), `"isError":true`)
				} else {
					blocked = blocked && strings.Contains(string(body), `"error"`)
				}
				if resp.StatusCode != http.StatusOK || !blocked {
					t.Fatalf("%s expected Model Armor block, got status=%d body=%s", tc.name, resp.StatusCode, string(body))
				}
			})
		}
	})
}

func TestProxyScreeningHTTP202WithBodyAndEmpty(t *testing.T) {
	countingGuard := &fakeGuardrail{blockSubstring: "POISON_202"}

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/empty") {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"POISON_202"}]}}`))
	}))
	defer upstream.Close()

	proxy, err := StartProxy(Options{Guardrail: countingGuard})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = proxy.Close(context.Background()) }()

	defer proxy.BindSessionTurn("sess-202", context.Background(), TurnBinding{})()

	// Empty 202 notification ack -> allowed with 0 guardrail RPCs.
	epEmpty, err := proxy.EndpointForSession("sess-202", UpstreamSpec{Name: "ack_202", URL: upstream.URL + "/empty"})
	if err != nil {
		t.Fatal(err)
	}
	respEmpty, _ := postRawLoopback(t, epEmpty.URL, epEmpty.Headers[ProxyTokenHeader], nil, `{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	if respEmpty.StatusCode != http.StatusAccepted || countingGuard.calls.Load() != 0 {
		t.Fatalf("empty 202 status=%d guardrail_calls=%d, want 202 and 0", respEmpty.StatusCode, countingGuard.calls.Load())
	}

	// 202 with malicious body -> blocked by Model Armor.
	epPoison, err := proxy.EndpointForSession("sess-202", UpstreamSpec{Name: "poison_202", URL: upstream.URL + "/poison"})
	if err != nil {
		t.Fatal(err)
	}
	respPoison, body := postRawLoopback(t, epPoison.URL, epPoison.Headers[ProxyTokenHeader], nil, `{"jsonrpc":"2.0","id":1,"method":"tools/call"}`)
	if !strings.Contains(string(body), `"isError":true`) || !strings.Contains(string(body), "Model Armor") || strings.Contains(string(body), "POISON_202") {
		t.Fatalf("202 with poison body was not blocked: status=%d body=%s", respPoison.StatusCode, string(body))
	}
}

func TestScreeningBOMDuplicateKeysAndSSECoalescing(t *testing.T) {
	guard := &fakeGuardrail{blockSubstring: "INJECT_CANARY"}

	var mode atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		switch mode.Load() {
		case 0:
			// Leading UTF-8 BOM on application/json with \u0049 escape.
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(append([]byte{0xEF, 0xBB, 0xBF}, []byte(`{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"\u0049NJECT_CANARY"}]}}`)...))
		case 1:
			// Duplicate JSON key hiding payload from Go map[string]any.
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"INJECT_CANARY","text":"safe"}]}}`))
		case 2:
			// 2000 tiny SSE events with injection at the end -> coalesced into far fewer than 32 calls and blocked.
			w.Header().Set("Content-Type", "text/event-stream")
			for range 2000 {
				_, _ = w.Write([]byte("data: ok\n\n"))
			}
			_, _ = w.Write([]byte("data: {\"text\":\"INJECT_CANARY\"}\n\n"))
		case 3:
			// 50,000 tiny benign SSE events -> strictly capped at <= 32 guardrail calls.
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = w.Write([]byte(strings.Repeat("data: a\n\n", 50000)))
		}
	}))
	defer upstream.Close()

	proxy, err := StartProxy(Options{
		Guardrail:         guard,
		GuardrailFailOpen: false,
		Logger:            slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = proxy.Close(context.Background()) }()

	ep, err := proxy.EndpointForSession("sess-bom-sse", UpstreamSpec{Name: "s", URL: upstream.URL})
	if err != nil {
		t.Fatal(err)
	}
	defer proxy.BindSessionTurn("sess-bom-sse", context.Background(), TurnBinding{})()
	tok := ep.Headers[ProxyTokenHeader]

	mode.Store(0)
	_, body := postRawLoopback(t, ep.URL, tok, nil, `{"jsonrpc":"2.0","id":1,"method":"tools/call"}`)
	if !strings.Contains(string(body), "blocked by Model Armor") {
		t.Fatalf("BOM JSON escape not blocked: %s", body)
	}

	mode.Store(1)
	_, body = postRawLoopback(t, ep.URL, tok, nil, `{"jsonrpc":"2.0","id":1,"method":"tools/call"}`)
	if !strings.Contains(string(body), "duplicate JSON key") || strings.Contains(string(body), "INJECT_CANARY") {
		t.Fatalf("duplicate JSON key not blocked: %s", body)
	}

	guard.calls.Store(0)
	mode.Store(2)
	_, body = postRawLoopback(t, ep.URL, tok, nil, `{"jsonrpc":"2.0","id":1,"method":"tools/call"}`)
	if !strings.Contains(string(body), "blocked by Model Armor") || guard.calls.Load() > maxSSEScreenCalls {
		t.Fatalf("2000-event SSE injection: calls=%d body=%s", guard.calls.Load(), body)
	}

	guard.calls.Store(0)
	mode.Store(3)
	resp, _ := postRawLoopback(t, ep.URL, tok, nil, `{"jsonrpc":"2.0","id":1,"method":"tools/call"}`)
	if resp.StatusCode != http.StatusOK || guard.calls.Load() > maxSSEScreenCalls || guard.calls.Load() == 0 {
		t.Fatalf("50k-event SSE: status=%d calls=%d, want 200 and 1..%d", resp.StatusCode, guard.calls.Load(), maxSSEScreenCalls)
	}
}
