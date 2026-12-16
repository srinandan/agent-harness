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

package gchat

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestAppCommandIDStringAndNumericJSON(t *testing.T) {
	cfg := validTestConfig()
	agent := &stubAgentClient{
		card: AgentCard{Name: "Slash Bot", Description: "Tests slash commands"},
	}
	h, err := NewHandler(HandlerDeps{Config: cfg, Verifier: stubVerifier{}, Agent: agent})
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	routes := h.Routes()

	cases := []struct {
		name     string
		rawID    string
		wantCode int
		wantText string
	}{
		{
			name:     "string /new (ProtoJSON)",
			rawID:    `"1"`,
			wantCode: http.StatusOK,
			wantText: "fresh conversation session",
		},
		{
			name:     "string /help (ProtoJSON)",
			rawID:    `"2"`,
			wantCode: http.StatusOK,
			wantText: "Slash Bot",
		},
		{
			name:     "string /status (ProtoJSON)",
			rawID:    `"3"`,
			wantCode: http.StatusOK,
			wantText: "Slash Bot status",
		},
		{
			name:     "numeric /help",
			rawID:    `2`,
			wantCode: http.StatusOK,
			wantText: "Slash Bot",
		},
		{
			name:     "whole float /new (Workspace Add-on event)",
			rawID:    `1.0`,
			wantCode: http.StatusOK,
			wantText: "fresh conversation session",
		},
		{
			name:     "whole float /help (Workspace Add-on event)",
			rawID:    `2.0`,
			wantCode: http.StatusOK,
			wantText: "Slash Bot",
		},
		{
			name:     "whole float /status (Workspace Add-on event)",
			rawID:    `3.0`,
			wantCode: http.StatusOK,
			wantText: "Slash Bot status",
		},
		{
			name:     "whole float string /new",
			rawID:    `"1.0"`,
			wantCode: http.StatusOK,
			wantText: "fresh conversation session",
		},
		{
			name:     "null appCommandId",
			rawID:    `null`,
			wantCode: http.StatusOK,
			wantText: "Unknown command",
		},
		{
			name:     "empty string appCommandId",
			rawID:    `""`,
			wantCode: http.StatusOK,
			wantText: "Unknown command",
		},
		{
			name:     "non-integer string rejected",
			rawID:    `"not-a-number"`,
			wantCode: http.StatusBadRequest,
		},
		{
			name:     "boolean appCommandId rejected",
			rawID:    `true`,
			wantCode: http.StatusBadRequest,
		},
		{
			name:     "float appCommandId rejected",
			rawID:    `1.5`,
			wantCode: http.StatusBadRequest,
		},
		{
			name:     "whole float beyond 2^53 rejected",
			rawID:    `1e300`,
			wantCode: http.StatusBadRequest,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw := `{"commonEventObject":{"hostApp":"CHAT"},"chat":{"user":{"name":"users/1","domainId":"dom1"},"appCommandPayload":{"appCommandMetadata":{"appCommandId":` + tc.rawID + `,"appCommandType":"SLASH_COMMAND"},"space":{"name":"spaces/DM1","singleUserBotDm":true}}}}`
			req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(raw))
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()
			routes.ServeHTTP(rec, req)

			if rec.Code != tc.wantCode {
				t.Fatalf("expected HTTP %d, got %d: %s", tc.wantCode, rec.Code, rec.Body.String())
			}
			if tc.wantCode == http.StatusOK {
				msg := decodeSync(t, rec).HostAppDataAction.ChatDataAction.CreateMessageAction.Message
				if !strings.Contains(msg.Text, tc.wantText) {
					t.Fatalf("expected response containing %q, got %q", tc.wantText, msg.Text)
				}
			}
		})
	}
}

func TestAppCommandMetadataUnmarshalJSONEdgeCases(t *testing.T) {
	cases := []struct {
		name    string
		rawJSON string
		wantID  int64
		wantErr bool
	}{
		{name: "omitted", rawJSON: `{"appCommandType":"SLASH_COMMAND"}`, wantID: 0},
		{name: "whitespace string", rawJSON: `{"appCommandId":"  3.0  "}`, wantID: 3},
		{name: "trailing zeros", rawJSON: `{"appCommandId":2.000}`, wantID: 2},
		{name: "scientific whole number", rawJSON: `{"appCommandId":3e0}`, wantID: 3},
		{name: "scientific string whole number", rawJSON: `{"appCommandId":"1e2"}`, wantID: 100},
		{name: "exact int64 string above 2^53", rawJSON: `{"appCommandId":"9007199254740993"}`, wantID: 9007199254740993},
		{name: "exact int64 number above 2^53", rawJSON: `{"appCommandId":9007199254740993}`, wantID: 9007199254740993},
		{name: "max exact float int (2^53 - 1)", rawJSON: `{"appCommandId":9007199254740991.0}`, wantID: 9007199254740991},
		{name: "float at 2^53 rejected", rawJSON: `{"appCommandId":9007199254740992.0}`, wantErr: true},
		{name: "negative float at -2^53 rejected", rawJSON: `{"appCommandId":-9007199254740992.0}`, wantErr: true},
		{name: "fractional string rejected", rawJSON: `{"appCommandId":"1.5"}`, wantErr: true},
		{name: "negative fractional rejected", rawJSON: `{"appCommandId":-1.5}`, wantErr: true},
		{name: "NaN string rejected", rawJSON: `{"appCommandId":"NaN"}`, wantErr: true},
		{name: "Inf string rejected", rawJSON: `{"appCommandId":"Inf"}`, wantErr: true},
		{name: "-Inf string rejected", rawJSON: `{"appCommandId":"-Inf"}`, wantErr: true},
		{name: "Go underscore literal rejected", rawJSON: `{"appCommandId":"1_000.0"}`, wantErr: true},
		{name: "Go hex float literal rejected", rawJSON: `{"appCommandId":"0x1p0"}`, wantErr: true},
		{name: "object rejected", rawJSON: `{"appCommandId":{}}`, wantErr: true},
		{name: "array rejected", rawJSON: `{"appCommandId":[1]}`, wantErr: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var meta AppCommandMetadata
			err := json.Unmarshal([]byte(tc.rawJSON), &meta)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error for %s, got id=%d", tc.rawJSON, meta.AppCommandID)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error for %s: %v", tc.rawJSON, err)
			}
			if meta.AppCommandID != tc.wantID {
				t.Fatalf("got id=%d, want %d", meta.AppCommandID, tc.wantID)
			}
		})
	}
}
