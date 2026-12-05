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

package brain

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseAndLoadAgentProfile(t *testing.T) {
	tests := []struct {
		name     string
		content  string
		wantName string
		wantDesc string
		wantBody string
		wantErr  string
	}{
		{
			name: "valid profile with quoted fields",
			content: `---
name: "weather-advisor"
description: 'Weather specialist'
tools: []
inheritMcp: true
---

# Role & Identity
You are a weather specialist.
`,
			wantName: "weather-advisor",
			wantDesc: "Weather specialist",
			wantBody: "# Role & Identity\nYou are a weather specialist.",
		},
		{
			name:     "valid profile with unquoted fields and CRLF",
			content:  "---\r\nname: ops_agent-1\r\ndescription: Ops helper\r\n---\r\n# Role\r\nHelp ops.",
			wantName: "ops_agent-1",
			wantDesc: "Ops helper",
			wantBody: "# Role\nHelp ops.",
		},
		{
			name:    "missing opening delimiter",
			content: "name: foo\n---\n# Role\nHi",
			wantErr: "opening YAML frontmatter",
		},
		{
			name:    "missing closing delimiter",
			content: "---\nname: foo\n# Role\nHi",
			wantErr: "closing YAML frontmatter",
		},
		{
			name:    "missing name",
			content: "---\ndescription: no name\n---\n# Role\nHi",
			wantErr: "invalid or missing name",
		},
		{
			name:    "path traversal in name rejected",
			content: "---\nname: ../evil\n---\n# Role\nHi",
			wantErr: "invalid or missing name",
		},
		{
			name:    "uppercase name rejected",
			content: "---\nname: BadName\n---\n# Role\nHi",
			wantErr: "invalid or missing name",
		},
		{
			name:    "empty body rejected",
			content: "---\nname: valid-name\n---\n   \n",
			wantErr: "system prompt body must not be empty",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p, err := ParseAgentProfile([]byte(tc.content), "test.md")
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("err = %v, want substring %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if p.Name != tc.wantName || p.Description != tc.wantDesc || p.Body != tc.wantBody {
				t.Fatalf("got %+v, want name=%q desc=%q body=%q", p, tc.wantName, tc.wantDesc, tc.wantBody)
			}
		})
	}

	t.Run("LoadAgentProfile reads file and handles missing paths", func(t *testing.T) {
		if _, err := LoadAgentProfile("  "); err == nil {
			t.Fatal("expected error for empty path")
		}
		if _, err := LoadAgentProfile(filepath.Join(t.TempDir(), "missing.md")); err == nil {
			t.Fatal("expected error for missing file")
		}

		path := filepath.Join(t.TempDir(), "default.md")
		raw := "---\nname: agent-harness-default\ndescription: test\n---\n# Role\nHello.\n"
		if err := os.WriteFile(path, []byte(raw), 0o644); err != nil {
			t.Fatal(err)
		}
		p, err := LoadAgentProfile(path)
		if err != nil {
			t.Fatalf("LoadAgentProfile failed: %v", err)
		}
		if p.Name != "agent-harness-default" || string(p.Raw) != raw || p.Path != path {
			t.Fatalf("unexpected profile: %+v", p)
		}
	})
}
