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

package acp

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"
)

func TestM22PermissionDecisionLogGatesToolTitle(t *testing.T) {
	longTitle := "Run\nsecret-query-" + strings.Repeat("z", 200)
	params, err := json.Marshal(PermissionRequestParams{
		SessionID: "acp-sess-1",
		ToolCall:  PermissionToolCall{Title: longTitle, Kind: "execute"},
		Options:   []PermissionOption{{OptionID: "deny", Kind: "reject_once"}},
	})
	if err != nil {
		t.Fatal(err)
	}

	for _, capture := range []bool{false, true} {
		var logBuf bytes.Buffer
		var out nopWriteCloser
		c := &Client{
			cfg:          ClientConfig{CaptureContent: capture},
			logger:       slog.New(slog.NewJSONHandler(&logBuf, nil)),
			stdin:        &out,
			pending:      make(map[string]chan RPCMessage),
			lateHandlers: make(map[string]func(RPCMessage)),
			turns:        make(map[string]*turnSink),
			policies:     make(map[string]*PermissionPolicy),
			done:         make(chan struct{}),
		}
		c.handleAgentRequest(RPCMessage{JSONRPC: "2.0", ID: json.RawMessage(`1`), Method: "session/request_permission", Params: params})

		var entry map[string]any
		if err := json.Unmarshal(bytes.TrimSpace(logBuf.Bytes()), &entry); err != nil {
			t.Fatalf("capture=%v invalid log JSON %q: %v", capture, logBuf.String(), err)
		}
		toolVal, hasTool := entry["tool"].(string)
		if !capture && hasTool {
			t.Fatalf("capture=false leaked tool field in acp_permission_decision: %q", toolVal)
		}
		if capture {
			if !hasTool || !strings.HasPrefix(toolVal, "Runsecret-query-") || len(toolVal) > maxLoggedToolTitleBytes {
				t.Fatalf("capture=true unexpected tool field %q (len=%d)", toolVal, len(toolVal))
			}
		}
	}
}
