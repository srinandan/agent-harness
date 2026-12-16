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
	"time"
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
		if p.SessionTTL != nil || p.MemoryBankTTL != nil {
			t.Fatalf("expected nil TTL pointers when omitted, got session=%v memory=%v", p.SessionTTL, p.MemoryBankTTL)
		}
		if string(p.StagedRaw()) != raw {
			t.Fatalf("StagedRaw() differed when no TTL keys set:\n%s", string(p.StagedRaw()))
		}
	})

	t.Run("TTL frontmatter overrides and StagedRaw stripping", func(t *testing.T) {
		durPtr := func(d time.Duration) *time.Duration { return &d }
		ttlTests := []struct {
			name          string
			content       string
			wantSession   *time.Duration
			wantMemory    *time.Duration
			wantStagedSub []string
			wantAbsent    []string
			wantErr       string
		}{
			{
				name:          "valid session_ttl and memory_bank_ttl",
				content:       "---\nname: ttl-agent\ndescription: TTL test\nsession_ttl: \"720h\"\nmemory_bank_ttl: 360h\ntools: []\n---\n# Role\nWork.\n",
				wantSession:   durPtr(720 * time.Hour),
				wantMemory:    durPtr(360 * time.Hour),
				wantStagedSub: []string{"name: ttl-agent", "tools: []", "# Role\nWork."},
				wantAbsent:    []string{"session_ttl", "memory_bank_ttl"},
			},
			{
				name:          "explicit zero disables global default",
				content:       "---\r\nname: immortal-agent\r\nsession_ttl: \"0\"\r\nmemory_bank_ttl: 0s\r\n---\r\n# Role\r\nStay.\r\n",
				wantSession:   durPtr(0),
				wantMemory:    durPtr(0),
				wantStagedSub: []string{"name: immortal-agent\r\n", "# Role\r\nStay."},
				wantAbsent:    []string{"session_ttl", "memory_bank_ttl"},
			},
			{
				name:          "quoted keys, trailing comments, and indented delimiter inside block scalar",
				content:       "---\nname: comment-agent # inline comment\ndescription: |\n  line one\n  ---\n  line two\n\"session_ttl\": 48h # two days\n'memory_bank_ttl': \"720h\" # thirty days\n---\n# Role\nWork.\n",
				wantSession:   durPtr(48 * time.Hour),
				wantMemory:    durPtr(720 * time.Hour),
				wantStagedSub: []string{"name: comment-agent", "  ---", "# Role\nWork."},
				wantAbsent:    []string{"session_ttl", "memory_bank_ttl"},
			},
			{
				name:    "session_ttl below 24h rejected",
				content: "---\nname: bad-ttl\nsession_ttl: 12h\n---\n# Role\nHi.\n",
				wantErr: "invalid session_ttl",
			},
			{
				name:    "negative session_ttl rejected",
				content: "---\nname: bad-ttl\nsession_ttl: -48h\n---\n# Role\nHi.\n",
				wantErr: "invalid session_ttl",
			},
			{
				name:    "malformed session_ttl rejected",
				content: "---\nname: bad-ttl\nsession_ttl: not-a-duration\n---\n# Role\nHi.\n",
				wantErr: "invalid session_ttl",
			},
			{
				name:    "negative memory_bank_ttl rejected",
				content: "---\nname: bad-ttl\nmemory_bank_ttl: -1m\n---\n# Role\nHi.\n",
				wantErr: "invalid memory_bank_ttl",
			},
			{
				name:    "malformed memory_bank_ttl rejected",
				content: "---\nname: bad-ttl\nmemory_bank_ttl: forever\n---\n# Role\nHi.\n",
				wantErr: "invalid memory_bank_ttl",
			},
		}

		for _, tc := range ttlTests {
			t.Run(tc.name, func(t *testing.T) {
				p, err := ParseAgentProfile([]byte(tc.content), "ttl.md")
				if tc.wantErr != "" {
					if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
						t.Fatalf("err = %v, want substring %q", err, tc.wantErr)
					}
					return
				}
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				if (p.SessionTTL == nil) != (tc.wantSession == nil) || (p.SessionTTL != nil && *p.SessionTTL != *tc.wantSession) {
					t.Fatalf("SessionTTL = %v, want %v", p.SessionTTL, tc.wantSession)
				}
				if (p.MemoryBankTTL == nil) != (tc.wantMemory == nil) || (p.MemoryBankTTL != nil && *p.MemoryBankTTL != *tc.wantMemory) {
					t.Fatalf("MemoryBankTTL = %v, want %v", p.MemoryBankTTL, tc.wantMemory)
				}
				staged := string(p.StagedRaw())
				for _, sub := range tc.wantStagedSub {
					if !strings.Contains(staged, sub) {
						t.Fatalf("StagedRaw() missing %q:\n%s", sub, staged)
					}
				}
				for _, absent := range tc.wantAbsent {
					if strings.Contains(staged, absent) {
						t.Fatalf("StagedRaw() leaked control-plane key %q:\n%s", absent, staged)
					}
				}
			})
		}
	})
}

func TestShippedDefaultProfileDisablesCustomizations(t *testing.T) {
	profilePath := filepath.Join("..", "..", "agents", "default.md")
	raw, err := os.ReadFile(profilePath)
	if err != nil {
		t.Fatalf("read shipped profile %s: %v", profilePath, err)
	}
	if !strings.Contains(string(raw), "inheritCustomizations: false") {
		t.Fatalf("shipped agents/default.md missing inheritCustomizations: false")
	}
}
