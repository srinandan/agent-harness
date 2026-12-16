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

package agy

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/srinandan/agent-harness/internal/brain"
)

func TestTrack2M17StageAgentProfileValidationAndSymlink(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Cleanup(func() { _ = os.Chmod(filepath.Join(home, ".gemini", "config", "agents"), 0o700) })

	if _, err := stageAgentProfile(nil); err == nil {
		t.Fatal("expected error for nil profile")
	}
	for _, bad := range []string{"", "../evil", "BAD", "a/b", "a\\b"} {
		if _, err := stageAgentProfile(&brain.AgentProfile{Name: bad, Raw: []byte("x")}); err == nil {
			t.Fatalf("expected error for invalid profile name %q", bad)
		}
	}

	outside := filepath.Join(t.TempDir(), "victim.md")
	if err := os.WriteFile(outside, []byte("original"), 0o600); err != nil {
		t.Fatal(err)
	}
	agentsDir := filepath.Join(home, ".gemini", "config", "agents")
	if err := os.MkdirAll(agentsDir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(agentsDir, "demo.md")); err != nil {
		t.Fatal(err)
	}
	if _, err := stageAgentProfile(&brain.AgentProfile{Name: "demo", Raw: []byte("overwritten")}); err == nil {
		t.Fatal("expected error when staging over symlink")
	}
	got, err := os.ReadFile(outside)
	if err != nil || string(got) != "original" {
		t.Fatalf("symlink target was modified: (%q, %v)", string(got), err)
	}

	dst, err := stageAgentProfile(&brain.AgentProfile{Name: "valid-agent", Raw: []byte("---\nname: valid-agent\n---\nhi\n")})
	if err != nil {
		t.Fatalf("valid profile failed: %v", err)
	}
	if data, err := os.ReadFile(dst); err != nil || string(data) != "---\nname: valid-agent\n---\nhi\n" {
		t.Fatalf("unexpected staged profile: (%q, %v)", string(data), err)
	}
}
