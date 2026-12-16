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

package hands

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func TestH05EnsureSessionDirPreCreatesAgentsAndRefusesSymlinks(t *testing.T) {
	t.Run("creates .agents/skills as 0755, zero dir size, and removes cleanly", func(t *testing.T) {
		root := t.TempDir()
		sessID := "sess-h05-dirs-01"
		dir, err := EnsureSessionDir(root, sessID)
		if err != nil {
			t.Fatalf("EnsureSessionDir failed: %v", err)
		}
		for _, sub := range []string{".agents", filepath.Join(".agents", "skills")} {
			info, statErr := os.Lstat(filepath.Join(dir, sub))
			if statErr != nil {
				t.Fatalf("Lstat %q failed: %v", sub, statErr)
			}
			if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
				t.Fatalf("%q mode = %v, want real directory", sub, info.Mode())
			}
			if info.Mode().Perm() != 0o755 {
				t.Fatalf("%q perm = %o, want 0755", sub, info.Mode().Perm())
			}
		}
		if sz, err := WorkspaceDirSize(dir); err != nil || sz != 0 {
			t.Fatalf("WorkspaceDirSize = (%d, %v), want (0, nil)", sz, err)
		}
		if err := RemoveSessionDir(root, sessID); err != nil {
			t.Fatalf("RemoveSessionDir failed: %v", err)
		}
		if _, err := os.Stat(dir); !os.IsNotExist(err) {
			t.Fatalf("session dir still exists after RemoveSessionDir: %v", err)
		}
	})

	t.Run("refuses symlink .agents without chmodding outside target", func(t *testing.T) {
		root := t.TempDir()
		outside := filepath.Join(t.TempDir(), "outside")
		if err := os.Mkdir(outside, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(outside, 0o700); err != nil {
			t.Fatal(err)
		}
		sessDir := filepath.Join(root, "sess-h05-sym-01")
		if err := os.Mkdir(sessDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, filepath.Join(sessDir, ".agents")); err != nil {
			t.Fatal(err)
		}
		if _, err := EnsureSessionDir(root, "sess-h05-sym-01"); !errors.Is(err, ErrPathEscape) {
			t.Fatalf("EnsureSessionDir err = %v, want ErrPathEscape", err)
		}
		info, err := os.Stat(outside)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o700 {
			t.Fatalf("outside perm changed to %o, want 0700", info.Mode().Perm())
		}
	})

	t.Run("refuses symlink .agents/skills and non-dir .agents", func(t *testing.T) {
		root := t.TempDir()
		sess1 := filepath.Join(root, "sess-h05-sym-02")
		if err := os.MkdirAll(filepath.Join(sess1, ".agents"), 0o755); err != nil {
			t.Fatal(err)
		}
		target := filepath.Join(sess1, "other")
		if err := os.Mkdir(target, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, filepath.Join(sess1, ".agents", "skills")); err != nil {
			t.Fatal(err)
		}
		if _, err := EnsureSessionDir(root, "sess-h05-sym-02"); !errors.Is(err, ErrPathEscape) {
			t.Fatalf("EnsureSessionDir symlink skills err = %v, want ErrPathEscape", err)
		}

		sess2 := filepath.Join(root, "sess-h05-file-03")
		if err := os.Mkdir(sess2, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(sess2, ".agents"), []byte("not-a-dir"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := EnsureSessionDir(root, "sess-h05-file-03"); !errors.Is(err, ErrPathEscape) {
			t.Fatalf("EnsureSessionDir non-dir .agents err = %v, want ErrPathEscape", err)
		}
	})
}

func TestH05SandboxWriteFileQuotaAndSymlinkRejection(t *testing.T) {
	root := t.TempDir()
	exec := NewLocalExecutor(root)
	srv, err := StartMCPServer(exec, WithWorkspaceQuota(root, 100))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close(context.Background()) })

	sessID := "sess-h05-write-01"
	url, headers := srv.EndpointForSession(sessID)
	defer srv.BindSessionTurnWithOptions(sessID, context.Background(), TurnBindingOptions{})()

	// 60 bytes allowed.
	if isErr, text := callHandsMCPTool(t, url, headers, "sandbox_write_file", map[string]any{
		"path":    "a.txt",
		"content": strings.Repeat("a", 60),
	}); isErr {
		t.Fatalf("60B write failed: %s", text)
	}

	// Extra 50 bytes rejected (60 + 50 = 110 > 100).
	if isErr, text := callHandsMCPTool(t, url, headers, "sandbox_write_file", map[string]any{
		"path":    "b.txt",
		"content": strings.Repeat("b", 50),
	}); !isErr || !strings.Contains(text, "quota") {
		t.Fatalf("expected quota error, got isErr=%v text=%q", isErr, text)
	}

	// Overwriting existing 60B file with 80B allowed without double-counting.
	if isErr, text := callHandsMCPTool(t, url, headers, "sandbox_write_file", map[string]any{
		"path":    "a.txt",
		"content": strings.Repeat("c", 80),
	}); isErr {
		t.Fatalf("overwrite to 80B failed: %s", text)
	}

	// Filling exact remaining 20 bytes allowed (80 + 20 = 100).
	if isErr, text := callHandsMCPTool(t, url, headers, "sandbox_write_file", map[string]any{
		"path":    "b.txt",
		"content": strings.Repeat("d", 20),
	}); isErr {
		t.Fatalf("exact quota 20B write failed: %s", text)
	}

	// Rejecting symlink file target and symlink parent directory.
	sessDir := filepath.Join(root, sessID)
	if err := os.Symlink(filepath.Join(sessDir, "a.txt"), filepath.Join(sessDir, "link.txt")); err != nil {
		t.Fatal(err)
	}
	if isErr, text := callHandsMCPTool(t, url, headers, "sandbox_write_file", map[string]any{
		"path":    "link.txt",
		"content": "x",
	}); !isErr || !strings.Contains(text, "symlink") {
		t.Fatalf("expected symlink rejection, got isErr=%v text=%q", isErr, text)
	}

	if err := os.Symlink(filepath.Join(sessDir, ".agents"), filepath.Join(sessDir, "alias")); err != nil {
		t.Fatal(err)
	}
	if isErr, text := callHandsMCPTool(t, url, headers, "sandbox_write_file", map[string]any{
		"path":    "alias/evil.txt",
		"content": "x",
	}); !isErr || !strings.Contains(text, "symlink") {
		t.Fatalf("expected symlink parent rejection, got isErr=%v text=%q", isErr, text)
	}
}

func TestH05StageSkillQuotaEnforcementAndCleanup(t *testing.T) {
	root := t.TempDir()
	exec := NewLocalExecutor(root)
	var stagerCalls atomic.Int32

	stager := func(ctx context.Context, sessionID, skillID string) (StagedSkillResult, error) {
		stagerCalls.Add(1)
		switch skillID {
		case "projects/p/locations/l/skills/small":
			_ = exec.WriteFile(ctx, sessionID, ".agents/skills/small/SKILL.md", []byte(strings.Repeat("s", 40)))
			return StagedSkillResult{
				Name:        "small",
				Files:       []string{".agents/skills/small/SKILL.md"},
				FileDigests: map[string]string{"SKILL.md": sha256Hex([]byte(strings.Repeat("s", 40)))},
				SkillMD:     strings.Repeat("s", 40),
			}, nil
		case "projects/p/locations/l/skills/huge":
			_ = exec.WriteFile(ctx, sessionID, ".agents/skills/huge/SKILL.md", []byte(strings.Repeat("h", 80)))
			return StagedSkillResult{
				Name:    "huge",
				Files:   []string{".agents/skills/huge/SKILL.md"},
				SkillMD: strings.Repeat("h", 80),
			}, nil
		default:
			return StagedSkillResult{}, errors.New("unknown skill")
		}
	}

	srv, err := StartMCPServer(exec, WithSkillStager(stager), WithWorkspaceQuota(root, 100))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close(context.Background()) })

	sessID := "sess-h05-stage-01"
	url, headers := srv.EndpointForSession(sessID)
	var onSkillCount atomic.Int32
	var lastResult StagedSkillResult
	defer srv.BindSessionTurnWithOptions(sessID, context.Background(), TurnBindingOptions{
		UseRegistry: true,
		OnSkill: func(res StagedSkillResult) {
			onSkillCount.Add(1)
			lastResult = res
		},
	})()

	// Small skill fits (40 <= 100), triggers OnSkill with FileDigests intact, and hides digests from tool JSON.
	isErr, text := callHandsMCPTool(t, url, headers, "stage_skill", map[string]any{"skill_id": "projects/p/locations/l/skills/small"})
	if isErr {
		t.Fatalf("small stage_skill failed: %s", text)
	}
	if onSkillCount.Load() != 1 || lastResult.FileDigests["SKILL.md"] == "" {
		t.Fatalf("expected OnSkill with FileDigests, got count=%d digests=%v", onSkillCount.Load(), lastResult.FileDigests)
	}
	if strings.Contains(text, "file_digests") || strings.Contains(text, "FileDigests") {
		t.Fatalf("FileDigests should not be serialized into MCP tool payload: %s", text)
	}

	// Huge skill pushes total to 120 > 100; rejected, removed, and OnSkill not called.
	isErr, text = callHandsMCPTool(t, url, headers, "stage_skill", map[string]any{"skill_id": "projects/p/locations/l/skills/huge"})
	if !isErr || !strings.Contains(text, "quota") {
		t.Fatalf("expected quota error, got isErr=%v text=%q", isErr, text)
	}
	if onSkillCount.Load() != 1 {
		t.Fatalf("OnSkill count = %d, want 1", onSkillCount.Load())
	}
	if _, statErr := os.Stat(filepath.Join(root, sessID, ".agents", "skills", "huge")); !os.IsNotExist(statErr) {
		t.Fatalf("over-quota staged skill dir should have been removed: %v", statErr)
	}
	if _, statErr := os.Stat(filepath.Join(root, sessID, ".agents", "skills", "small", "SKILL.md")); statErr != nil {
		t.Fatalf("previously staged small skill should remain intact: %v", statErr)
	}

	// Already over quota rejects before invoking stager.
	if err := exec.WriteFile(context.Background(), sessID, "bloat.bin", make([]byte, 120)); err != nil {
		t.Fatal(err)
	}
	beforeCalls := stagerCalls.Load()
	isErr, text = callHandsMCPTool(t, url, headers, "stage_skill", map[string]any{"skill_id": "projects/p/locations/l/skills/small"})
	if !isErr || !strings.Contains(text, "quota") || stagerCalls.Load() != beforeCalls {
		t.Fatalf("expected pre-check quota error without calling stager: isErr=%v text=%q calls=%d->%d", isErr, text, beforeCalls, stagerCalls.Load())
	}
}

func TestH05SandboxExecQuotaEnforcementAndCleanup(t *testing.T) {
	root := t.TempDir()
	outsideFile := filepath.Join(t.TempDir(), "keep-outside.txt")
	if err := os.WriteFile(outsideFile, []byte("precious"), 0o600); err != nil {
		t.Fatal(err)
	}

	exec := NewLocalExecutor(root)
	srv, err := StartMCPServer(exec, WithWorkspaceQuota(root, 100))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close(context.Background()) })

	sessID := "sess-h05-exec-01"
	url, headers := srv.EndpointForSession(sessID)
	defer srv.BindSessionTurnWithOptions(sessID, context.Background(), TurnBindingOptions{})()

	if err := exec.WriteFile(context.Background(), sessID, "keep.txt", []byte(strings.Repeat("k", 20))); err != nil {
		t.Fatal(err)
	}
	if err := exec.WriteFile(context.Background(), sessID, "grow.txt", []byte(strings.Repeat("g", 10))); err != nil {
		t.Fatal(err)
	}

	// 1. Exec within quota succeeds.
	isErr, text := callHandsMCPTool(t, url, headers, "sandbox_exec", map[string]any{
		"command": []string{"sh", "-c", "printf '12345' > small.txt && echo ok"},
	})
	if isErr {
		t.Fatalf("within-quota exec failed: %s", text)
	}
	var execRes ExecResult
	if err := json.Unmarshal([]byte(text), &execRes); err != nil || strings.TrimSpace(execRes.Stdout) != "ok" {
		t.Fatalf("unexpected exec result: %q err=%v", text, err)
	}

	// 2. Exec creating a big new file + nested subdir + symlink while slightly growing grow.txt:
	// removing newly created entries suffices, so grow.txt and keep.txt stay intact, and outside symlink target is untouched.
	cmd := "mkdir -p tmpdir && dd if=/dev/zero of=tmpdir/big.bin bs=1 count=120 2>/dev/null && ln -s '" + outsideFile + "' tmpdir/out.link && printf '12345' >> grow.txt"
	isErr, text = callHandsMCPTool(t, url, headers, "sandbox_exec", map[string]any{
		"command": []string{"sh", "-c", cmd},
	})
	if !isErr || !strings.Contains(text, "quota") || !strings.Contains(text, "removed") {
		t.Fatalf("expected quota error with removal notice, got isErr=%v text=%q", isErr, text)
	}
	sessDir := filepath.Join(root, sessID)
	if _, err := os.Stat(filepath.Join(sessDir, "tmpdir")); !os.IsNotExist(err) {
		t.Fatalf("new tmpdir should have been removed: %v", err)
	}
	if _, err := os.Stat(outsideFile); err != nil {
		t.Fatalf("outside symlink target must NOT be removed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(sessDir, "keep.txt")); err != nil {
		t.Fatalf("keep.txt should remain: %v", err)
	}
	if _, err := os.Stat(filepath.Join(sessDir, "grow.txt")); err != nil {
		t.Fatalf("grow.txt should remain when removing new files brings usage within quota: %v", err)
	}

	// 3. Exec growing an existing file past quota (with no new files) removes the grown file but keeps unchanged files.
	isErr, text = callHandsMCPTool(t, url, headers, "sandbox_exec", map[string]any{
		"command": []string{"sh", "-c", "dd if=/dev/zero bs=1 count=150 >> grow.txt 2>/dev/null"},
	})
	if !isErr || !strings.Contains(text, "quota") {
		t.Fatalf("expected quota error on grown file, got isErr=%v text=%q", isErr, text)
	}
	if _, err := os.Stat(filepath.Join(sessDir, "grow.txt")); !os.IsNotExist(err) {
		t.Fatalf("grown file should have been removed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(sessDir, "keep.txt")); err != nil {
		t.Fatalf("unchanged keep.txt should remain: %v", err)
	}

	// 4. Already over quota rejects immediately without running command.
	if err := exec.WriteFile(context.Background(), sessID, "prebloat.bin", make([]byte, 120)); err != nil {
		t.Fatal(err)
	}
	isErr, text = callHandsMCPTool(t, url, headers, "sandbox_exec", map[string]any{
		"command": []string{"sh", "-c", "touch should-not-exist"},
	})
	if !isErr || !strings.Contains(text, "quota") {
		t.Fatalf("expected pre-exec quota error, got isErr=%v text=%q", isErr, text)
	}
	if _, err := os.Stat(filepath.Join(sessDir, "should-not-exist")); !os.IsNotExist(err) {
		t.Fatalf("command should not have executed when already over quota")
	}
}
