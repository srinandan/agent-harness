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
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/srinandan/agent-harness/internal/auth"
)

func TestStrictJSONRPCKeyParsingAndCanonicalForwarding(t *testing.T) {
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

	sessID := "sess_strict_rpc"
	tier1Spec, err := proxy.EndpointForSession(sessID, UpstreamSpec{
		Name:                    "tier1_strict",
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
		Name:            "tier2_strict",
		URL:             upstream.URL,
		AuthMode:        auth.ModeNone,
		RegistryManaged: true,
		RegistryTools:   []RegistryToolSpec{{Name: "approved"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	tier3Spec, err := proxy.EndpointForSession(sessID, UpstreamSpec{
		Name:            "tier3_strict",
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

	// Reject batch arrays, non-objects, and empty POST bodies with 400.
	for _, tc := range []struct {
		name string
		body string
	}{
		{"batch array", `[{"jsonrpc":"2.0","id":1,"method":"tools/call"}]`},
		{"non-object string", `"not-an-object"`},
		{"empty body", ``},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hitsBefore := upstreamHits.Load()
			resp, _ := postRawLoopback(t, tier2Spec.URL, tier2Spec.Headers[ProxyTokenHeader], nil, tc.body)
			if resp.StatusCode != http.StatusBadRequest || upstreamHits.Load() != hitsBefore {
				t.Fatalf("%s: status=%d hits_delta=%d, want 400 delta=0", tc.name, resp.StatusCode, upstreamHits.Load()-hitsBefore)
			}
		})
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
