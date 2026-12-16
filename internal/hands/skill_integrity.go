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
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
	"syscall"
)

const (
	maxSkillVerifyFileBytes int64 = 16 << 20
	maxWorkspaceWalkDepth         = 64
	maxWorkspaceWalkEntries       = 100000
)

func validateSkillDirName(skillName string) (string, error) {
	name := strings.TrimSpace(skillName)
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, "/\\\x00") {
		return "", fmt.Errorf("%w: invalid skill directory name %q", ErrPathEscape, skillName)
	}
	return name, nil
}

func verifyRootDirEntry(rfs *os.Root, rel string) (bool, error) {
	info, err := rfs.Lstat(rel)
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return true, fmt.Errorf("%w: symlink workspace dir %q", ErrPathEscape, rel)
	}
	if !info.IsDir() {
		return true, fmt.Errorf("%w: workspace dir %q is not a directory", ErrPathEscape, rel)
	}
	return true, nil
}

// VerifyStagedSkill verifies that `.agents/skills/<skillName>/` inside
// sessionDir contains no symlinks, no non-regular files, no unexpected files or
// directories, and matches every expected relative POSIX path's lowercase hex
// SHA-256 digest.
func VerifyStagedSkill(sessionDir, skillName string, expected map[string]string) error {
	name, err := validateSkillDirName(skillName)
	if err != nil {
		return err
	}
	if len(expected) == 0 {
		return fmt.Errorf("no expected digests recorded for staged skill %q", name)
	}
	rfs, err := os.OpenRoot(sessionDir)
	if err != nil {
		return fmt.Errorf("open session workspace root: %w", err)
	}
	defer func() { _ = rfs.Close() }()

	for _, ancestor := range []string{".agents", filepath.Join(".agents", "skills")} {
		exists, checkErr := verifyRootDirEntry(rfs, ancestor)
		if checkErr != nil {
			return checkErr
		}
		if !exists {
			return fmt.Errorf("missing workspace dir %q for staged skill %q", ancestor, name)
		}
	}
	skillRel := filepath.Join(".agents", "skills", name)
	exists, err := verifyRootDirEntry(rfs, skillRel)
	if err != nil {
		return err
	}
	if !exists {
		return fmt.Errorf("staged skill directory %q does not exist", name)
	}

	expectedDirs := make(map[string]struct{})
	for rel := range expected {
		for dir := path.Dir(rel); dir != "." && dir != "/"; dir = path.Dir(dir) {
			expectedDirs[dir] = struct{}{}
		}
	}

	seen := make(map[string]struct{}, len(expected))
	walkErr := walkRootDir(rfs, skillRel, maxWorkspaceWalkDepth, maxWorkspaceWalkEntries, false, func(relPosix string, info os.FileInfo) (bool, error) {
		if info.Mode()&os.ModeSymlink != 0 {
			return false, fmt.Errorf("unexpected symlink %q in staged skill %q", relPosix, name)
		}
		if info.IsDir() {
			if _, ok := expectedDirs[relPosix]; !ok {
				return false, fmt.Errorf("unexpected directory %q in staged skill %q", relPosix, name)
			}
			return false, nil
		}
		if !info.Mode().IsRegular() {
			return false, fmt.Errorf("unexpected non-regular entry %q in staged skill %q", relPosix, name)
		}
		want, ok := expected[relPosix]
		if !ok {
			return false, fmt.Errorf("unexpected extra file %q in staged skill %q", relPosix, name)
		}
		got, hashErr := hashRegularFileInRoot(rfs, filepath.Join(skillRel, filepath.FromSlash(relPosix)), maxSkillVerifyFileBytes)
		if hashErr != nil {
			return false, fmt.Errorf("hash %q in staged skill %q: %w", relPosix, name, hashErr)
		}
		if got != want {
			return false, fmt.Errorf("digest mismatch for %q in staged skill %q", relPosix, name)
		}
		seen[relPosix] = struct{}{}
		return false, nil
	})
	if walkErr != nil {
		return walkErr
	}
	for rel := range expected {
		if _, ok := seen[rel]; !ok {
			return fmt.Errorf("missing expected file %q in staged skill %q", rel, name)
		}
	}
	return nil
}

// RemoveStagedSkill safely removes `.agents/skills/<skillName>` inside
// sessionDir without following symlinks in `.agents`, `.agents/skills`, or the
// skill entry itself. Missing entries are ignored.
func RemoveStagedSkill(sessionDir, skillName string) error {
	name, err := validateSkillDirName(skillName)
	if err != nil {
		return err
	}
	rfs, err := os.OpenRoot(sessionDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("open session workspace root: %w", err)
	}
	defer func() { _ = rfs.Close() }()

	for _, ancestor := range []string{".agents", filepath.Join(".agents", "skills")} {
		exists, checkErr := verifyRootDirEntry(rfs, ancestor)
		if checkErr != nil {
			return checkErr
		}
		if !exists {
			return nil
		}
	}
	skillRel := filepath.Join(".agents", "skills", name)
	info, err := rfs.Lstat(skillRel)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		if rmErr := rfs.Remove(skillRel); rmErr != nil && !os.IsNotExist(rmErr) {
			return rmErr
		}
		return nil
	}
	if err := rfs.RemoveAll(skillRel); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

func listStagedSkillDirs(sessionDir string) map[string]struct{} {
	out := make(map[string]struct{})
	rfs, err := os.OpenRoot(sessionDir)
	if err != nil {
		return out
	}
	defer func() { _ = rfs.Close() }()

	for _, ancestor := range []string{".agents", filepath.Join(".agents", "skills")} {
		exists, checkErr := verifyRootDirEntry(rfs, ancestor)
		if checkErr != nil || !exists {
			return out
		}
	}
	entries, err := openDirEntriesNoFollow(rfs, filepath.Join(".agents", "skills"))
	if err != nil {
		return out
	}
	for _, entry := range entries {
		out[entry.Name()] = struct{}{}
	}
	return out
}

func hashRegularFileInRoot(rfs *os.Root, rel string, maxBytes int64) (string, error) {
	f, err := rfs.OpenFile(rel, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()

	info, err := f.Stat()
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("%w: %q", ErrNotRegularFile, rel)
	}
	if info.Size() > maxBytes {
		return "", fmt.Errorf("%w: %q (%d > %d)", ErrFileTooLarge, rel, info.Size(), maxBytes)
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, maxBytes+1))
	if err != nil {
		return "", err
	}
	if n > maxBytes {
		return "", fmt.Errorf("%w: %q (>%d)", ErrFileTooLarge, rel, maxBytes)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func openDirEntriesNoFollow(rfs *os.Root, rel string) ([]os.DirEntry, error) {
	f, err := rfs.OpenFile(rel, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return f.ReadDir(-1)
}

func walkRootDir(
	rfs *os.Root,
	startRel string,
	maxDepth int,
	maxEntries int,
	ignoreNotExist bool,
	fn func(relPosix string, info os.FileInfo) (skipDir bool, err error),
) error {
	visited := 0
	var walk func(curRel, curPosix string, depth int) error
	walk = func(curRel, curPosix string, depth int) error {
		if depth > maxDepth {
			return fmt.Errorf("%w: workspace directory nesting exceeds %d", ErrPathEscape, maxDepth)
		}
		entries, err := openDirEntriesNoFollow(rfs, curRel)
		if err != nil {
			if ignoreNotExist && os.IsNotExist(err) {
				return nil
			}
			return err
		}
		for _, entry := range entries {
			visited++
			if visited > maxEntries {
				return fmt.Errorf("%w: workspace entry count exceeds %d", ErrPathEscape, maxEntries)
			}
			childName := entry.Name()
			childRel := childName
			if curRel != "." {
				childRel = filepath.Join(curRel, childName)
			}
			childPosix := childName
			if curPosix != "" {
				childPosix = curPosix + "/" + childName
			}
			info, err := rfs.Lstat(childRel)
			if err != nil {
				if ignoreNotExist && os.IsNotExist(err) {
					continue
				}
				return err
			}
			skipDir, err := fn(childPosix, info)
			if err != nil {
				return err
			}
			if info.IsDir() && info.Mode()&os.ModeSymlink == 0 && !skipDir {
				if err := walk(childRel, childPosix, depth+1); err != nil {
					return err
				}
			}
		}
		return nil
	}
	return walk(startRel, "", 0)
}
