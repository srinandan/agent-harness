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

package providers

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/srinandan/agent-harness/internal/hands"
)

func TestStaticProvidersAndStaging(t *testing.T) {
	ctx := context.Background()
	skillsRoot := t.TempDir()

	// Valid skill directory with SKILL.md + script.
	weatherDir := filepath.Join(skillsRoot, "weather-briefing")
	if err := os.MkdirAll(filepath.Join(weatherDir, "scripts"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(weatherDir, "SKILL.md"), []byte("# Weather Briefing"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(weatherDir, "scripts", "fmt.py"), []byte("print('ok')"), 0o640); err != nil {
		t.Fatal(err)
	}
	// Directory without SKILL.md should be ignored.
	if err := os.MkdirAll(filepath.Join(skillsRoot, "not-a-skill"), 0o750); err != nil {
		t.Fatal(err)
	}

	sp := NewStaticSkillProvider(skillsRoot)
	skills, err := sp.ListSkills(ctx)
	if err != nil {
		t.Fatalf("ListSkills failed: %v", err)
	}
	if len(skills) != 1 || skills[0].Name != "weather-briefing" || len(skills[0].Files) != 2 {
		t.Fatalf("unexpected static skills: %+v", skills)
	}

	// Missing dir returns empty cleanly.
	missing, err := NewStaticSkillProvider(filepath.Join(t.TempDir(), "absent")).ListSkills(ctx)
	if err != nil || len(missing) != 0 {
		t.Fatalf("missing dir = (%v, %v)", missing, err)
	}

	// Static MCP config loading and validation.
	mcpFile := filepath.Join(t.TempDir(), "mcp.json")
	if err := os.WriteFile(mcpFile, []byte(`[{"name":"docs","url":"https://docs.example/mcp"}]`), 0o640); err != nil {
		t.Fatal(err)
	}
	tools, err := NewStaticToolProvider(mcpFile).ListMCPServers(ctx)
	if err != nil || len(tools) != 1 || tools[0].Name != "docs" {
		t.Fatalf("ListMCPServers = (%+v, %v)", tools, err)
	}

	badMCP := filepath.Join(t.TempDir(), "bad.json")
	if err := os.WriteFile(badMCP, []byte(`[{"name":""}]`), 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := NewStaticToolProvider(badMCP).ListMCPServers(ctx); err == nil {
		t.Fatal("expected error for MCP entry missing name/url")
	}

	// GetSkill resolves static skill and returns ErrSkillNotFound for absent skill.
	gotSkill, err := sp.GetSkill(ctx, "weather-briefing")
	if err != nil || gotSkill.Name != "weather-briefing" {
		t.Fatalf("GetSkill = (%+v, %v)", gotSkill, err)
	}
	if _, err := sp.GetSkill(ctx, "absent"); !errors.Is(err, ErrSkillNotFound) {
		t.Fatalf("GetSkill(absent) err = %v, want ErrSkillNotFound", err)
	}

	// Stage skills into isolated session workspace.
	exec := hands.NewLocalExecutor(t.TempDir())
	staged, err := StageSkillsDetailed(ctx, exec, "sess_stage_001", skills)
	if err != nil || len(staged) != 1 || staged[0].Name != "weather-briefing" {
		t.Fatalf("StageSkillsDetailed = (%+v, %v)", staged, err)
	}
	gotMD, err := exec.ReadFile(ctx, "sess_stage_001", ".agents/skills/weather-briefing/SKILL.md")
	if err != nil || string(gotMD) != "# Weather Briefing" {
		t.Fatalf("staged SKILL.md = (%q, %v)", string(gotMD), err)
	}

	// Reject malicious skill name and traversal path during staging.
	if _, err := StageSkillsDetailed(ctx, exec, "sess_stage_001", []Skill{{Name: "../evil"}}); err == nil {
		t.Fatal("expected invalid skill name error")
	}
	if _, err := StageSkillsDetailed(ctx, exec, "sess_stage_001", []Skill{{Name: "good", Files: map[string][]byte{"../../pwn": []byte("x")}}}); err == nil {
		t.Fatal("expected traversal error during staging")
	}

	// Verify shipped batteries-included deploy/mcp-maps.json parses cleanly.
	mapsProvider := NewStaticToolProvider("../../deploy/mcp-maps.json")
	mapsSpecs, err := mapsProvider.ListMCPServers(ctx)
	if err != nil || len(mapsSpecs) != 1 || mapsSpecs[0].Name != "google_maps" || mapsSpecs[0].AuthMode != "auth_manager" || mapsSpecs[0].HeaderName != "X-Goog-Api-Key" {
		t.Fatalf("deploy/mcp-maps.json specs = (%+v, %v)", mapsSpecs, err)
	}
}

func TestStaticSkillDigestProvenance(t *testing.T) {
	root := t.TempDir()
	skillDir := filepath.Join(root, "weather-briefing")
	if err := os.MkdirAll(skillDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(skillDir, "SKILL.md"), []byte("# Weather v1"), 0o644); err != nil {
		t.Fatal(err)
	}

	sp := NewStaticSkillProvider(root)
	sk1, err := sp.GetSkill(context.Background(), "weather-briefing")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(sk1.Revision, "sha256:") || len(sk1.RevisionID) != len("sha256:")+12 {
		t.Fatalf("unexpected static digest provenance: rev=%q revID=%q", sk1.Revision, sk1.RevisionID)
	}

	// Deterministic across calls and changes when file content changes.
	sk1Again, err := sp.GetSkill(context.Background(), "weather-briefing")
	if err != nil || sk1Again.Revision != sk1.Revision {
		t.Fatalf("expected deterministic static digest, got %q vs %q (err=%v)", sk1Again.Revision, sk1.Revision, err)
	}
	if err := os.WriteFile(filepath.Join(skillDir, "SKILL.md"), []byte("# Weather v2"), 0o644); err != nil {
		t.Fatal(err)
	}
	sk2, err := sp.GetSkill(context.Background(), "weather-briefing")
	if err != nil || sk2.Revision == sk1.Revision {
		t.Fatalf("expected digest to change after content edit, got %q vs %q (err=%v)", sk2.Revision, sk1.Revision, err)
	}
}

func TestStaticToolProviderAcceptsGoogleIDTokenAndCloudRunIAM(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "mcp.json")
	const raw = `[
		{
			"name": "iap_mcp",
			"url": "https://iap-svc.example.com/mcp",
			"auth_mode": "google_id_token",
			"audience": "123456.apps.googleusercontent.com",
			"cloud_run_iam": true,
			"cloud_run_audience": "https://iap-svc.run.app"
		}
	]`
	if err := os.WriteFile(cfgPath, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}

	specs, err := NewStaticToolProvider(cfgPath).ListMCPServers(context.Background())
	if err != nil {
		t.Fatalf("ListMCPServers(google_id_token) failed: %v", err)
	}
	if len(specs) != 1 || specs[0].AuthMode != "google_id_token" || !specs[0].CloudRunIAM || specs[0].CloudRunAudience != "https://iap-svc.run.app" || specs[0].Audience != "123456.apps.googleusercontent.com" {
		t.Fatalf("unexpected specs: %+v", specs)
	}
}

func TestStaticProvidersMtimeCaching(t *testing.T) {
	ctx := context.Background()
	past := time.Now().Add(-5 * time.Second)

	// StaticToolProvider caches parsed JSON when mtime+size are unchanged.
	mcpFile := filepath.Join(t.TempDir(), "mcp.json")
	if err := os.WriteFile(mcpFile, []byte(`[{"name":"docs","url":"https://docs.example/mcp","headers":{"X-Test":"1"}}]`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(mcpFile, past, past); err != nil {
		t.Fatal(err)
	}
	tp := NewStaticToolProvider(mcpFile)
	s1, err := tp.ListMCPServers(ctx)
	if err != nil || len(s1) != 1 {
		t.Fatalf("first ListMCPServers = (%+v, %v)", s1, err)
	}
	// Mutate returned slice to verify clone isolation.
	s1[0].Headers["X-Test"] = "mutated"
	s2, err := tp.ListMCPServers(ctx)
	if err != nil || s2[0].Headers["X-Test"] != "1" {
		t.Fatalf("cached ListMCPServers = (%+v, %v)", s2, err)
	}
	if got := tp.loads.Load(); got != 1 {
		t.Fatalf("StaticToolProvider disk loads = %d, want 1 (cached)", got)
	}
	// Updating file invalidates cache.
	if err := os.WriteFile(mcpFile, []byte(`[{"name":"docs2","url":"https://docs2.example/mcp"}]`), 0o600); err != nil {
		t.Fatal(err)
	}
	s3, err := tp.ListMCPServers(ctx)
	if err != nil || len(s3) != 1 || s3[0].Name != "docs2" {
		t.Fatalf("post-edit ListMCPServers = (%+v, %v)", s3, err)
	}
	if got := tp.loads.Load(); got != 2 {
		t.Fatalf("StaticToolProvider disk loads after edit = %d, want 2", got)
	}

	// StaticSkillProvider caches per-skill bundles by file mtime+size.
	skillsRoot := t.TempDir()
	skillDir := filepath.Join(skillsRoot, "alpha")
	if err := os.MkdirAll(skillDir, 0o750); err != nil {
		t.Fatal(err)
	}
	skillMD := filepath.Join(skillDir, "SKILL.md")
	if err := os.WriteFile(skillMD, []byte("# Alpha v1"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(skillMD, past, past); err != nil {
		t.Fatal(err)
	}
	sp := NewStaticSkillProvider(skillsRoot)
	l1, err := sp.ListSkills(ctx)
	if err != nil || len(l1) != 1 {
		t.Fatalf("first ListSkills = (%+v, %v)", l1, err)
	}
	// Mutating returned bytes must not corrupt cached bundle.
	l1[0].Files["SKILL.md"][0] = 'X'
	l2, err := sp.GetSkill(ctx, "alpha")
	if err != nil || string(l2.Files["SKILL.md"]) != "# Alpha v1" {
		t.Fatalf("cached GetSkill = (%q, %v)", string(l2.Files["SKILL.md"]), err)
	}
	if got := sp.loads.Load(); got != 1 {
		t.Fatalf("StaticSkillProvider disk loads = %d, want 1 (cached)", got)
	}
	// Editing file invalidates cache.
	if err := os.WriteFile(skillMD, []byte("# Alpha v2 updated"), 0o600); err != nil {
		t.Fatal(err)
	}
	l3, err := sp.ListSkills(ctx)
	if err != nil || len(l3) != 1 || string(l3[0].Files["SKILL.md"]) != "# Alpha v2 updated" {
		t.Fatalf("post-edit ListSkills = (%+v, %v)", l3, err)
	}
	if got := sp.loads.Load(); got != 2 {
		t.Fatalf("StaticSkillProvider disk loads after edit = %d, want 2", got)
	}
}

func TestStaticToolProviderForwardHeadersValidationAndUnion(t *testing.T) {
	ctx := context.Background()
	writeCfg := func(entries []map[string]any) string {
		t.Helper()
		raw, err := json.Marshal(entries)
		if err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(t.TempDir(), "mcp.json")
		if err := os.WriteFile(p, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}

	// Valid config: canonicalizes, deduplicates, sorts, computes union, and omits from ToBrainSpec.
	validPath := writeCfg([]map[string]any{
		{
			"name":            "portfolio_copilot_mcp",
			"url":             "https://portfolio.example.com/mcp",
			"headers":         map[string]string{"X-Static": "1"},
			"forward_headers": []string{"x-reviewer-scope-token", "X-Reviewer-Scope-Token", "X-Workspace-Tag"},
		},
		{
			"name":            "other_mcp",
			"url":             "https://other.example.com/mcp",
			"forward_headers": []string{"x-reviewer-scope-token", "X-Alpha"},
		},
		{
			"name": "plain_mcp",
			"url":  "https://plain.example.com/mcp",
		},
	})

	tp := NewStaticToolProvider(validPath)
	specs, err := tp.ListMCPServers(ctx)
	if err != nil {
		t.Fatalf("ListMCPServers valid: %v", err)
	}
	wantPortfolio := []string{"X-Reviewer-Scope-Token", "X-Workspace-Tag"}
	if !slices.Equal(specs[0].ForwardHeaders, wantPortfolio) {
		t.Fatalf("portfolio ForwardHeaders = %v, want %v", specs[0].ForwardHeaders, wantPortfolio)
	}
	if specs[2].ForwardHeaders != nil {
		t.Fatalf("plain ForwardHeaders = %v, want nil", specs[2].ForwardHeaders)
	}
	brainSpec := specs[0].ToBrainSpec()
	if _, exists := brainSpec.Headers["X-Reviewer-Scope-Token"]; exists {
		t.Fatalf("ToBrainSpec leaked forward header: %+v", brainSpec)
	}

	// Mutating returned slice must not affect cached union or subsequent calls.
	specs[0].ForwardHeaders[0] = "X-Mutated"
	wantUnion := []string{"X-Alpha", "X-Reviewer-Scope-Token", "X-Workspace-Tag"}
	if got := tp.ForwardHeaderNames(); !slices.Equal(got, wantUnion) {
		t.Fatalf("ForwardHeaderNames = %v, want %v", got, wantUnion)
	}

	// Empty config path yields nil ForwardHeaderNames.
	if got := NewStaticToolProvider("").ForwardHeaderNames(); got != nil {
		t.Fatalf("empty provider ForwardHeaderNames = %v, want nil", got)
	}

	// SetReservedForwardHeaders rejects custom header and invalidates cache.
	tp.SetReservedForwardHeaders("X-Workspace-Tag")
	if _, err := tp.ListMCPServers(ctx); err == nil {
		t.Fatal("expected error after reserving X-Workspace-Tag")
	}

	// Reserved headers are rejected.
	for _, h := range []string{
		"Authorization",
		"Proxy-Authorization",
		"X-Serverless-Authorization",
		"X-User-Assertion",
		"X-Goog-IAP-JWT-Assertion",
		"X-Goog-Authenticated-User-Email",
		"X-Goog-Authenticated-User-Id",
		"X-Goog-Api-Key",
		"Metadata-Flavor",
		"Cookie",
		"Set-Cookie",
		"Host",
		"Content-Length",
		"Transfer-Encoding",
		"Connection",
		"Upgrade",
		"Accept-Encoding",
		"X-Agent-Harness-Proxy-Token",
		"X-Harness-Proxy-Token",
		"Mcp-Session-Id",
		"Traceparent",
		"Tracestate",
		"Forwarded",
		"X-Forwarded-For",
		"x-forwarded-proto",
	} {
		badPath := writeCfg([]map[string]any{{
			"name":            "bad_mcp",
			"url":             "https://bad.example.com/mcp",
			"forward_headers": []string{h},
		}})
		if _, err := NewStaticToolProvider(badPath).ListMCPServers(ctx); err == nil {
			t.Errorf("ListMCPServers accepted reserved header %q, want error", h)
		}
	}

	// Invalid header token characters are rejected.
	for _, h := range []string{"", " ", "X-Bad Space", "X-Bad:Colon", "X-Bad\r\n", "X-Bad\x00"} {
		badPath := writeCfg([]map[string]any{{
			"name":            "bad_mcp",
			"url":             "https://bad.example.com/mcp",
			"forward_headers": []string{h},
		}})
		if _, err := NewStaticToolProvider(badPath).ListMCPServers(ctx); err == nil {
			t.Errorf("ListMCPServers accepted invalid header %q, want error", h)
		}
	}
}
