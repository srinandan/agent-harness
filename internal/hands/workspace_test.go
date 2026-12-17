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
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidateSessionID(t *testing.T) {
	tests := []struct {
		id      string
		wantErr bool
	}{
		{"sess_01234567", false},
		{"abc-123_XYZ", false},
		{"short", true},
		{"../escape", true},
		{"sess/nested", true},
		{"sess with spaces", true},
		{strings.Repeat("a", 65), true},
	}
	for _, tc := range tests {
		err := ValidateSessionID(tc.id)
		if (err != nil) != tc.wantErr {
			t.Errorf("ValidateSessionID(%q) err=%v, wantErr=%v", tc.id, err, tc.wantErr)
		}
		if tc.wantErr && !errors.Is(err, ErrInvalidSessionID) {
			t.Errorf("ValidateSessionID(%q) err=%v, want ErrInvalidSessionID", tc.id, err)
		}
	}
}

func TestResolvePathSecurityBoundary(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	outsideFile := filepath.Join(outside, "secret.txt")
	if err := os.WriteFile(outsideFile, []byte("top-secret"), 0o600); err != nil {
		t.Fatal(err)
	}

	sessionDir, err := EnsureSessionDir(root, "sess_security01")
	if err != nil {
		t.Fatal(err)
	}

	// Create a symlink inside the session pointing outside.
	if err := os.Symlink(outside, filepath.Join(sessionDir, "escape_dir")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideFile, filepath.Join(sessionDir, "escape_file")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside, "nonexistent"), filepath.Join(sessionDir, "broken_escape")); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name    string
		relPath string
		wantErr bool
	}{
		{"simple relative file", "output/forecast.json", false},
		{"nested new path", "a/b/c/data.txt", false},
		{"empty path", "", true},
		{"dot only", ".", true},
		{"parent traversal", "../other_session/data.txt", true},
		{"nested traversal", "sub/../../outside.txt", true},
		{"absolute path", "/etc/passwd", true},
		{"null byte", "foo\x00bar", true},
		{"symlink file escape", "escape_file", true},
		{"symlink dir read escape", "escape_dir/secret.txt", true},
		{"symlink dir write escape", "escape_dir/new_file.txt", true},
		{"broken symlink escape", "broken_escape", true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ResolvePath(sessionDir, tc.relPath)
			if tc.wantErr {
				if !errors.Is(err, ErrPathEscape) {
					t.Fatalf("ResolvePath(%q) = (%q, %v), want ErrPathEscape", tc.relPath, got, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("ResolvePath(%q) unexpected error: %v", tc.relPath, err)
			}
			if !strings.HasPrefix(got, sessionDir) {
				t.Fatalf("resolved path %q outside sessionDir %q", got, sessionDir)
			}
		})
	}
}

func TestRemoveWorkspaceSecurityAndIdempotency(t *testing.T) {
	root := t.TempDir()
	exec := NewLocalExecutor(root)
	const sessID = "sess_rm_test_01"

	if err := exec.WriteFile(context.Background(), sessID, "notes.txt", []byte("hi")); err != nil {
		t.Fatal(err)
	}
	if err := exec.RemoveWorkspace(context.Background(), sessID); err != nil {
		t.Fatalf("RemoveWorkspace failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, sessID)); !os.IsNotExist(err) {
		t.Fatalf("expected session dir removed, stat err = %v", err)
	}

	// Idempotent on missing directory and missing root.
	if err := exec.RemoveWorkspace(context.Background(), sessID); err != nil {
		t.Fatalf("repeat RemoveWorkspace failed: %v", err)
	}
	if err := RemoveSessionDir(filepath.Join(root, "does-not-exist"), sessID); err != nil {
		t.Fatalf("RemoveSessionDir missing root failed: %v", err)
	}

	// Rejects invalid session IDs / path traversal.
	if err := exec.RemoveWorkspace(context.Background(), "../escape"); !errors.Is(err, ErrInvalidSessionID) {
		t.Fatalf("traversal RemoveWorkspace err = %v, want ErrInvalidSessionID", err)
	}

	// Refuses to follow a symlinked session directory outside root.
	outside := t.TempDir()
	symSession := "sess_symlink_01"
	if err := os.Symlink(outside, filepath.Join(root, symSession)); err != nil {
		t.Fatal(err)
	}
	if err := exec.RemoveWorkspace(context.Background(), symSession); !errors.Is(err, ErrPathEscape) {
		t.Fatalf("symlink RemoveWorkspace err = %v, want ErrPathEscape", err)
	}
	if _, err := os.Stat(outside); err != nil {
		t.Fatalf("outside directory must remain intact: %v", err)
	}
}

func TestEnsureSessionDirTraversalPermissions(t *testing.T) {
	root := t.TempDir()
	dir, err := EnsureSessionDir(root, "sess_perm_01")
	if err != nil {
		t.Fatalf("EnsureSessionDir: %v", err)
	}
	info, err := os.Stat(dir)
	if err != nil {
		t.Fatalf("Stat(%q): %v", dir, err)
	}
	if got := info.Mode().Perm(); got&0o005 != 0o005 {
		t.Fatalf("session dir mode = %o, want world read+traverse bits (0755) for Cloud Run Sandbox subPath mount", got)
	}

	localRoot := filepath.Join(t.TempDir(), "local-ws")
	t.Setenv("K_SERVICE", "")
	if _, err := EnsureSessionDir(localRoot, "sess_local_01"); err != nil {
		t.Fatalf("EnsureSessionDir local: %v", err)
	}
	localInfo, err := os.Stat(localRoot)
	if err != nil {
		t.Fatalf("Stat(%q): %v", localRoot, err)
	}
	if got := localInfo.Mode().Perm(); got != 0o700 {
		t.Fatalf("local workspace root mode = %o, want 0700", got)
	}
}

func TestEnsureSessionDirPreCreatesAgentsAndRefusesSymlinks(t *testing.T) {
	t.Run("creates .agents/skills as 0755, zero dir size, and removes cleanly", func(t *testing.T) {
		root := t.TempDir()
		sessID := "sess-dirs-01"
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
		sessDir := filepath.Join(root, "sess-sym-01")
		if err := os.Mkdir(sessDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, filepath.Join(sessDir, ".agents")); err != nil {
			t.Fatal(err)
		}
		if _, err := EnsureSessionDir(root, "sess-sym-01"); !errors.Is(err, ErrPathEscape) {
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
		sess1 := filepath.Join(root, "sess-sym-02")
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
		if _, err := EnsureSessionDir(root, "sess-sym-02"); !errors.Is(err, ErrPathEscape) {
			t.Fatalf("EnsureSessionDir symlink skills err = %v, want ErrPathEscape", err)
		}

		sess2 := filepath.Join(root, "sess-file-03")
		if err := os.Mkdir(sess2, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(sess2, ".agents"), []byte("not-a-dir"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := EnsureSessionDir(root, "sess-file-03"); !errors.Is(err, ErrPathEscape) {
			t.Fatalf("EnsureSessionDir non-dir .agents err = %v, want ErrPathEscape", err)
		}
	})
}

func TestEnsureSessionDirDoesNotChmodSymlinkTarget(t *testing.T) {
	root := t.TempDir()
	outside := filepath.Join(t.TempDir(), "secret_dir")
	if err := os.Mkdir(outside, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(outside, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "sess-symlink")); err != nil {
		t.Fatal(err)
	}
	if _, err := EnsureSessionDir(root, "sess-symlink"); !errors.Is(err, ErrPathEscape) {
		t.Fatalf("EnsureSessionDir on symlink = %v, want ErrPathEscape", err)
	}
	info, err := os.Stat(outside)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o700 {
		t.Fatalf("outside target mode changed to %o, want 0700", info.Mode().Perm())
	}
}
