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
	"sort"
	"strings"
	"syscall"
)

type workspaceQuotaSnapshot struct {
	files map[string]int64
	dirs  map[string]struct{}
	other map[string]struct{}
}

func (s *MCPServer) checkWriteFileQuota(sessionID, cleanTarget string, newLen int64) (string, bool) {
	if cleanTarget == "" || cleanTarget == "." || cleanTarget == ".." || strings.HasPrefix(cleanTarget, "../") || strings.HasPrefix(cleanTarget, "/") || strings.ContainsRune(cleanTarget, '\x00') {
		return ErrPathEscape.Error(), false
	}
	sessionDir, err := EnsureSessionDir(s.workspaceRoot, sessionID)
	if err != nil {
		return fmt.Sprintf("workspace quota check failed: %v", err), false
	}
	used, err := WorkspaceDirSize(sessionDir)
	if err != nil {
		return fmt.Sprintf("workspace quota check failed: %v", err), false
	}
	rfs, err := os.OpenRoot(sessionDir)
	if err != nil {
		return fmt.Sprintf("workspace quota check failed: %v", err), false
	}
	defer func() { _ = rfs.Close() }()

	existing, err := existingRegularFileSizeNoSymlink(rfs, cleanTarget)
	if err != nil {
		if errors.Is(err, ErrPathEscape) {
			return err.Error(), false
		}
		return fmt.Sprintf("workspace quota check failed: %v", err), false
	}
	base := max(used-existing, 0)
	if newLen < 0 || newLen > s.maxWorkspaceBytes || base > s.maxWorkspaceBytes-newLen {
		return fmt.Sprintf("session workspace exceeds maximum quota of %d bytes", s.maxWorkspaceBytes), false
	}
	return "", true
}

func existingRegularFileSizeNoSymlink(rfs *os.Root, cleanTarget string) (int64, error) {
	parts := strings.Split(cleanTarget, "/")
	cur := ""
	for i, part := range parts {
		if part == "" || part == "." {
			continue
		}
		if cur == "" {
			cur = part
		} else {
			cur = filepath.Join(cur, part)
		}
		info, err := rfs.Lstat(cur)
		if err != nil {
			if os.IsNotExist(err) {
				return 0, nil
			}
			return 0, err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return 0, fmt.Errorf("%w: symlink path %q not allowed", ErrPathEscape, cleanTarget)
		}
		isLast := i == len(parts)-1
		if isLast {
			if info.Mode().IsRegular() {
				return info.Size(), nil
			}
			return 0, nil
		}
		if !info.IsDir() {
			return 0, fmt.Errorf("parent path %q is not a directory", filepath.ToSlash(cur))
		}
	}
	return 0, nil
}

func snapshotWorkspaceForQuota(sessionDir string) (workspaceQuotaSnapshot, error) {
	snap := workspaceQuotaSnapshot{
		files: make(map[string]int64),
		dirs:  make(map[string]struct{}),
		other: make(map[string]struct{}),
	}
	rfs, err := os.OpenRoot(sessionDir)
	if err != nil {
		return snap, err
	}
	defer func() { _ = rfs.Close() }()

	err = walkRootDir(rfs, ".", maxWorkspaceWalkDepth, maxWorkspaceWalkEntries, true, func(relPosix string, info os.FileInfo) (bool, error) {
		if isAgentsPath(relPosix) {
			return info.IsDir(), nil
		}
		switch {
		case info.Mode()&os.ModeSymlink != 0:
			snap.other[relPosix] = struct{}{}
		case info.IsDir():
			snap.dirs[relPosix] = struct{}{}
		case info.Mode().IsRegular():
			snap.files[relPosix] = info.Size()
		default:
			snap.other[relPosix] = struct{}{}
		}
		return false, nil
	})
	return snap, err
}

func enforceExecWorkspaceQuota(sessionDir string, maxBytes int64, before workspaceQuotaSnapshot) error {
	rfs, err := os.OpenRoot(sessionDir)
	if err != nil {
		return err
	}
	defer func() { _ = rfs.Close() }()

	var (
		newEntries []string
		grownFiles []string
		newDirs    []string
	)
	walkErr := walkRootDir(rfs, ".", maxWorkspaceWalkDepth, maxWorkspaceWalkEntries, true, func(relPosix string, info os.FileInfo) (bool, error) {
		if isAgentsPath(relPosix) {
			return info.IsDir(), nil
		}
		switch {
		case info.Mode()&os.ModeSymlink != 0:
			if _, existed := before.other[relPosix]; !existed {
				newEntries = append(newEntries, relPosix)
			}
		case info.IsDir():
			if _, existed := before.dirs[relPosix]; !existed {
				newDirs = append(newDirs, relPosix)
			}
		case info.Mode().IsRegular():
			prevSize, existed := before.files[relPosix]
			if !existed {
				newEntries = append(newEntries, relPosix)
			} else if info.Size() > prevSize {
				grownFiles = append(grownFiles, relPosix)
			}
		default:
			if _, existed := before.other[relPosix]; !existed {
				newEntries = append(newEntries, relPosix)
			}
		}
		return false, nil
	})

	var firstErr error
	recordErr := func(e error) {
		if e != nil && firstErr == nil {
			firstErr = e
		}
	}
	recordErr(walkErr)

	for _, rel := range newEntries {
		if rmErr := rfs.Remove(filepath.FromSlash(rel)); rmErr != nil && !os.IsNotExist(rmErr) {
			recordErr(rmErr)
		}
	}

	afterCleanup, sizeErr := WorkspaceDirSize(sessionDir)
	if sizeErr != nil {
		recordErr(sizeErr)
	} else if afterCleanup > maxBytes {
		for _, rel := range grownFiles {
			if rmErr := rfs.Remove(filepath.FromSlash(rel)); rmErr != nil && !os.IsNotExist(rmErr) {
				recordErr(rmErr)
			}
		}
	}

	sort.Slice(newDirs, func(i, j int) bool {
		di := strings.Count(newDirs[i], "/")
		dj := strings.Count(newDirs[j], "/")
		if di != dj {
			return di > dj
		}
		return newDirs[i] > newDirs[j]
	})
	for _, rel := range newDirs {
		if rmErr := rfs.Remove(filepath.FromSlash(rel)); rmErr != nil && !os.IsNotExist(rmErr) && !errors.Is(rmErr, syscall.ENOTEMPTY) && !errors.Is(rmErr, syscall.EEXIST) {
			recordErr(rmErr)
		}
	}
	return firstErr
}
