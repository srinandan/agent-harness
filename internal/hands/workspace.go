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
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/srinandan/agent-harness/internal/state"
)

// ValidateSessionID ensures sessionID contains only safe directory characters
// so it can safely populate Cloud Run Sandbox subPath placeholders.
func ValidateSessionID(sessionID string) error {
	return state.ValidateSessionID(sessionID)
}

// EnsureSessionDir creates and returns the resolved directory for sessionID
// strictly under root.
func EnsureSessionDir(root, sessionID string) (string, error) {
	if err := ValidateSessionID(sessionID); err != nil {
		return "", err
	}
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return "", fmt.Errorf("resolve workspace root: %w", err)
	}
	rootMode := os.FileMode(0o700)
	if strings.TrimSpace(os.Getenv("K_SERVICE")) != "" {
		rootMode = 0o755
	}
	if err := os.MkdirAll(absRoot, rootMode); err != nil { //nolint:gosec // Workspace root is 0755 on Cloud Run for Sandbox subPath container traversal and 0700 on local hosts.
		return "", fmt.Errorf("create workspace root: %w", err)
	}
	realRoot, err := filepath.EvalSymlinks(absRoot)
	if err != nil {
		return "", fmt.Errorf("eval workspace root symlinks: %w", err)
	}
	dir := filepath.Join(realRoot, sessionID)
	if !isWithin(realRoot, dir) {
		return "", fmt.Errorf("%w: session dir %q", ErrPathEscape, sessionID)
	}
	if info, lstatErr := os.Lstat(dir); lstatErr == nil && info.Mode()&os.ModeSymlink != 0 { //nolint:gosec // sessionID is validated by ValidateSessionID and dir is checked with isWithin(realRoot, dir).
		return "", fmt.Errorf("%w: symlink session dir %q", ErrPathEscape, sessionID)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil { //nolint:gosec // sessionID is validated by ValidateSessionID; 0755 is required for Cloud Run Sandbox subPath container traversal.
		return "", fmt.Errorf("create session workspace: %w", err)
	}
	if info, lstatErr := os.Lstat(dir); lstatErr != nil { //nolint:gosec // sessionID is validated by ValidateSessionID and dir is checked with isWithin(realRoot, dir).
		return "", fmt.Errorf("stat session workspace: %w", lstatErr)
	} else if info.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("%w: symlink session dir %q", ErrPathEscape, sessionID)
	}
	realDir, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return "", fmt.Errorf("eval session workspace symlinks: %w", err)
	}
	if !isWithin(realRoot, realDir) || realDir == realRoot {
		return "", fmt.Errorf("%w: symlink session dir %q", ErrPathEscape, sessionID)
	}
	if err := os.Chmod(realDir, 0o755); err != nil { //nolint:gosec // Ensure o+rx even under restrictive process umask so Hands sandbox container can traverse /workspace.
		return "", fmt.Errorf("chmod session workspace: %w", err)
	}
	if err := ensureAgentsDirs(realDir); err != nil {
		return "", err
	}
	return realDir, nil
}

func ensureAgentsDirs(realDir string) error {
	rfs, err := os.OpenRoot(realDir)
	if err != nil {
		return fmt.Errorf("open session workspace root: %w", err)
	}
	defer func() { _ = rfs.Close() }()
	if err := ensureSessionSubdir(rfs, ".agents"); err != nil {
		return err
	}
	return ensureSessionSubdir(rfs, filepath.Join(".agents", "skills"))
}

func ensureSessionSubdir(rfs *os.Root, rel string) error {
	if info, err := rfs.Lstat(rel); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: symlink workspace subdir %q", ErrPathEscape, rel)
		}
		if !info.IsDir() {
			return fmt.Errorf("%w: workspace subdir %q is not a directory", ErrPathEscape, rel)
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("stat workspace subdir %q: %w", rel, err)
	} else if err := rfs.Mkdir(rel, 0o755); err != nil && !os.IsExist(err) { //nolint:gosec // 0755 is required for Cloud Run Sandbox read-only subPath traversal.
		return fmt.Errorf("create workspace subdir %q: %w", rel, err)
	}
	f, err := rfs.OpenFile(rel, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return fmt.Errorf("%w: symlink workspace subdir %q", ErrPathEscape, rel)
		}
		return fmt.Errorf("open workspace subdir %q: %w", rel, err)
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return fmt.Errorf("stat workspace subdir %q: %w", rel, err)
	}
	if !info.IsDir() {
		return fmt.Errorf("%w: workspace subdir %q is not a directory", ErrPathEscape, rel)
	}
	if err := f.Chmod(0o755); err != nil { //nolint:gosec // Ensure o+rx even under restrictive process umask so Hands sandbox container can traverse /workspace/.agents.
		return fmt.Errorf("chmod workspace subdir %q: %w", rel, err)
	}
	return nil
}

// RemoveSessionDir safely removes the per-session workspace directory strictly
// under root. It is idempotent when the workspace does not exist and refuses
// symlink or traversal targets outside root.
func RemoveSessionDir(root, sessionID string) error {
	if err := ValidateSessionID(sessionID); err != nil {
		return err
	}
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return fmt.Errorf("resolve workspace root: %w", err)
	}
	realRoot, err := filepath.EvalSymlinks(absRoot)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("eval workspace root symlinks: %w", err)
	}
	rfs, err := os.OpenRoot(realRoot)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("open workspace root: %w", err)
	}
	defer func() { _ = rfs.Close() }()
	info, err := rfs.Lstat(sessionID)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("stat session workspace: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: symlink session dir %q", ErrPathEscape, sessionID)
	}
	if err := rfs.RemoveAll(sessionID); err != nil {
		return fmt.Errorf("remove session workspace: %w", err)
	}
	return nil
}

// WorkspaceDirSize returns the total size in bytes of regular files inside
// sessionDir.
func WorkspaceDirSize(sessionDir string) (int64, error) {
	var total int64
	err := filepath.WalkDir(sessionDir, func(p string, d os.DirEntry, walkErr error) error { //nolint:gosec // sessionDir is bounded under the configured workspace root via EnsureSessionDir.
		if walkErr != nil {
			if os.IsNotExist(walkErr) {
				return nil
			}
			return walkErr
		}
		if d.IsDir() {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			if os.IsNotExist(err) {
				return nil
			}
			return err
		}
		if info.Mode().IsRegular() {
			total += info.Size()
		}
		return nil
	})
	return total, err
}

// ResolvePath resolves relPath strictly inside sessionDir, rejecting empty
// paths, absolute paths, ".." traversal, null bytes, and symlink escapes.
func ResolvePath(sessionDir, relPath string) (string, error) {
	if relPath == "" || strings.ContainsRune(relPath, '\x00') {
		return "", fmt.Errorf("%w: invalid empty or null path", ErrPathEscape)
	}
	if filepath.IsAbs(relPath) {
		return "", fmt.Errorf("%w: absolute path %q not allowed", ErrPathEscape, relPath)
	}

	realBase, err := filepath.EvalSymlinks(sessionDir)
	if err != nil {
		return "", fmt.Errorf("resolve session dir: %w", err)
	}

	cleaned := filepath.Clean(relPath)
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("%w: %q", ErrPathEscape, relPath)
	}

	candidate := filepath.Join(realBase, cleaned)
	if !isWithin(realBase, candidate) {
		return "", fmt.Errorf("%w: %q", ErrPathEscape, relPath)
	}

	// Walk upward to the deepest existing ancestor and resolve symlinks so a
	// symlinked directory cannot redirect reads or new writes outside realBase.
	if err := verifyExistingAncestors(realBase, candidate); err != nil {
		return "", err
	}
	return candidate, nil
}

func verifyExistingAncestors(realBase, target string) error {
	cur := target
	for {
		info, err := os.Lstat(cur) //nolint:gosec // target is cleaned and checked with isWithin(realBase, target) before walking ancestors.
		if err == nil {
			resolved, evalErr := filepath.EvalSymlinks(cur)
			if evalErr != nil {
				// Broken symlink pointing outside or unreadable: fail closed.
				if info.Mode()&os.ModeSymlink != 0 {
					return fmt.Errorf("%w: unresolved symlink %q", ErrPathEscape, cur)
				}
				return fmt.Errorf("eval symlinks %q: %w", cur, evalErr)
			}
			if !isWithin(realBase, resolved) {
				return fmt.Errorf("%w: symlink escape via %q", ErrPathEscape, cur)
			}
			return nil
		}
		if !os.IsNotExist(err) {
			return fmt.Errorf("stat %q: %w", cur, err)
		}
		parent := filepath.Dir(cur)
		if parent == cur || parent == realBase {
			return nil
		}
		cur = parent
	}
}

func isWithin(base, target string) bool {
	rel, err := filepath.Rel(base, target)
	if err != nil {
		return false
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)))
}

// SanitizedEnv returns a minimal environment containing zero Brain/GCP secrets.
func SanitizedEnv(homeDir string) []string {
	if homeDir == "" {
		homeDir = "/workspace"
	}
	return []string{
		"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"HOME=" + homeDir,
		"LANG=C.UTF-8",
	}
}
