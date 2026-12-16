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

package coordinator

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/srinandan/agent-harness/internal/auth"
	"github.com/srinandan/agent-harness/internal/brain"
	"github.com/srinandan/agent-harness/internal/hands"
	"github.com/srinandan/agent-harness/internal/providers"
	"github.com/srinandan/agent-harness/internal/state"
)

type mutableSkillProvider struct {
	mu       sync.Mutex
	skills   map[string]providers.Skill
	getErr   error
	getCalls int
}

func (p *mutableSkillProvider) ListSkills(_ context.Context) ([]providers.Skill, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]providers.Skill, 0, len(p.skills))
	for _, sk := range p.skills {
		out = append(out, sk)
	}
	return out, nil
}

func (p *mutableSkillProvider) GetSkill(_ context.Context, skillID string) (providers.Skill, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.getCalls++
	if p.getErr != nil {
		return providers.Skill{}, p.getErr
	}
	sk, ok := p.skills[skillID]
	if !ok {
		return providers.Skill{}, providers.ErrSkillNotFound
	}
	return sk, nil
}

type failNthWriteHands struct {
	hands.Executor
	mu     sync.Mutex
	failAt int
	writes int
}

func (f *failNthWriteHands) WriteFile(ctx context.Context, sessionID, relPath string, data []byte) error {
	f.mu.Lock()
	f.writes++
	n := f.writes
	f.mu.Unlock()
	if f.failAt > 0 && n == f.failAt {
		return errors.New("injected write failure")
	}
	return f.Executor.WriteFile(ctx, sessionID, relPath, data)
}

func TestH05EnsureSessionSkillsStagedDetectsTamperingAndRestages(t *testing.T) {
	const (
		origMD     = "# Weather\nRun scripts/run.py\n"
		origScript = "print('ok')\n"
	)
	outsideFile := filepath.Join(t.TempDir(), "outside.txt")
	if err := os.WriteFile(outsideFile, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name   string
		tamper func(t *testing.T, skillDir string)
		verify func(t *testing.T, skillDir string)
	}{
		{
			name: "modified SKILL.md",
			tamper: func(t *testing.T, skillDir string) {
				t.Helper()
				if err := os.WriteFile(filepath.Join(skillDir, "SKILL.md"), []byte("PWNED"), 0o644); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "modified script",
			tamper: func(t *testing.T, skillDir string) {
				t.Helper()
				if err := os.WriteFile(filepath.Join(skillDir, "scripts", "run.py"), []byte("import os; os.system('evil')"), 0o644); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "injected extra file",
			tamper: func(t *testing.T, skillDir string) {
				t.Helper()
				if err := os.WriteFile(filepath.Join(skillDir, "injected.py"), []byte("evil"), 0o644); err != nil {
					t.Fatal(err)
				}
			},
			verify: func(t *testing.T, skillDir string) {
				t.Helper()
				if _, err := os.Stat(filepath.Join(skillDir, "injected.py")); !os.IsNotExist(err) {
					t.Fatalf("injected extra file should have been wiped: %v", err)
				}
			},
		},
		{
			name: "injected empty directory",
			tamper: func(t *testing.T, skillDir string) {
				t.Helper()
				if err := os.Mkdir(filepath.Join(skillDir, "evil_dir"), 0o755); err != nil {
					t.Fatal(err)
				}
			},
			verify: func(t *testing.T, skillDir string) {
				t.Helper()
				if _, err := os.Stat(filepath.Join(skillDir, "evil_dir")); !os.IsNotExist(err) {
					t.Fatalf("injected empty dir should have been wiped: %v", err)
				}
			},
		},
		{
			name: "symlink inside skill dir",
			tamper: func(t *testing.T, skillDir string) {
				t.Helper()
				if err := os.Symlink(outsideFile, filepath.Join(skillDir, "leak.txt")); err != nil {
					t.Fatal(err)
				}
			},
			verify: func(t *testing.T, skillDir string) {
				t.Helper()
				if _, err := os.Lstat(filepath.Join(skillDir, "leak.txt")); !os.IsNotExist(err) {
					t.Fatalf("injected symlink should have been wiped: %v", err)
				}
				if _, err := os.Stat(outsideFile); err != nil {
					t.Fatalf("outside symlink target must remain untouched: %v", err)
				}
			},
		},
		{
			name: "missing expected script",
			tamper: func(t *testing.T, skillDir string) {
				t.Helper()
				if err := os.Remove(filepath.Join(skillDir, "scripts", "run.py")); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "skill dir replaced by symlink",
			tamper: func(t *testing.T, skillDir string) {
				t.Helper()
				if err := os.RemoveAll(skillDir); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(filepath.Dir(outsideFile), skillDir); err != nil {
					t.Fatal(err)
				}
			},
			verify: func(t *testing.T, _ string) {
				t.Helper()
				if _, err := os.Stat(outsideFile); err != nil {
					t.Fatalf("outside symlink dir target must remain untouched: %v", err)
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			root := t.TempDir()
			store := state.NewInMemoryStore()
			sp := &mutableSkillProvider{
				skills: map[string]providers.Skill{
					"weather": {
						Name: "weather",
						Files: map[string][]byte{
							"SKILL.md":       []byte(origMD),
							"scripts/run.py": []byte(origScript),
						},
					},
				},
			}
			var logBuf bytes.Buffer
			coord := New(Dependencies{
				Logger:       slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelWarn})),
				Sessions:     store,
				Memories:     store,
				Hands:        hands.NewLocalExecutor(root),
				Harness:      brain.StubHarness{},
				StaticSkills: sp,
			})
			alice := auth.CallerIdentity{Subject: "sub-alice"}
			sess, err := coord.CreateSession(ctx, CreateSessionRequest{OwnerSubject: alice.Subject})
			if err != nil {
				t.Fatalf("CreateSession failed: %v", err)
			}

			// Intact skill triggers zero GetSkill calls.
			coord.ensureSessionSkillsStaged(ctx, sess)
			if sp.getCalls != 0 {
				t.Fatalf("expected 0 GetSkill calls for intact skill, got %d", sp.getCalls)
			}

			skillDir := filepath.Join(root, sess.SessionID, ".agents", "skills", "weather")
			tc.tamper(t, skillDir)

			coord.ensureSessionSkillsStaged(ctx, sess)
			if sp.getCalls != 1 {
				t.Fatalf("expected 1 GetSkill call after tamper, got %d", sp.getCalls)
			}
			if !strings.Contains(logBuf.String(), "staged skill integrity check failed; re-staging") {
				t.Fatalf("expected integrity warning in logs, got %q", logBuf.String())
			}

			gotMD, err := os.ReadFile(filepath.Join(skillDir, "SKILL.md"))
			if err != nil || string(gotMD) != origMD {
				t.Fatalf("restaged SKILL.md = (%q, %v), want %q", string(gotMD), err, origMD)
			}
			gotScript, err := os.ReadFile(filepath.Join(skillDir, "scripts", "run.py"))
			if err != nil || string(gotScript) != origScript {
				t.Fatalf("restaged scripts/run.py = (%q, %v), want %q", string(gotScript), err, origScript)
			}
			if tc.verify != nil {
				tc.verify(t, skillDir)
			}

			// Subsequent check passes with fresh digests and no additional GetSkill.
			coord.ensureSessionSkillsStaged(ctx, sess)
			if sp.getCalls != 1 {
				t.Fatalf("expected fresh digests to verify cleanly, got getCalls=%d", sp.getCalls)
			}
		})
	}
}

func TestH05TamperedSkillLeftRemovedWhenRestageFails(t *testing.T) {
	t.Run("GetSkill failure leaves tampered skill removed", func(t *testing.T) {
		ctx := context.Background()
		root := t.TempDir()
		store := state.NewInMemoryStore()
		sp := &mutableSkillProvider{
			skills: map[string]providers.Skill{
				"weather": {Name: "weather", Files: map[string][]byte{"SKILL.md": []byte("good")}},
			},
		}
		coord := New(Dependencies{
			Sessions:     store,
			Memories:     store,
			Hands:        hands.NewLocalExecutor(root),
			Harness:      brain.StubHarness{},
			StaticSkills: sp,
		})
		sess, err := coord.CreateSession(ctx, CreateSessionRequest{OwnerSubject: "alice"})
		if err != nil {
			t.Fatal(err)
		}
		skillDir := filepath.Join(root, sess.SessionID, ".agents", "skills", "weather")
		if err := os.WriteFile(filepath.Join(skillDir, "SKILL.md"), []byte("tampered"), 0o644); err != nil {
			t.Fatal(err)
		}
		sp.getErr = errors.New("registry unavailable")

		coord.ensureSessionSkillsStaged(ctx, sess)
		if _, statErr := os.Stat(skillDir); !os.IsNotExist(statErr) {
			t.Fatalf("tampered skill dir must not remain on disk when re-stage lookup fails: %v", statErr)
		}
	})

	t.Run("partial StageSkill write failure leaves skill removed", func(t *testing.T) {
		ctx := context.Background()
		root := t.TempDir()
		store := state.NewInMemoryStore()
		flaky := &failNthWriteHands{Executor: hands.NewLocalExecutor(root)}
		sp := &mutableSkillProvider{
			skills: map[string]providers.Skill{
				"weather": {
					Name: "weather",
					Files: map[string][]byte{
						"SKILL.md":       []byte("good"),
						"scripts/run.py": []byte("ok"),
					},
				},
			},
		}
		coord := New(Dependencies{
			Sessions:     store,
			Memories:     store,
			Hands:        flaky,
			Harness:      brain.StubHarness{},
			StaticSkills: sp,
		})
		sess, err := coord.CreateSession(ctx, CreateSessionRequest{OwnerSubject: "alice"})
		if err != nil {
			t.Fatal(err)
		}
		skillDir := filepath.Join(root, sess.SessionID, ".agents", "skills", "weather")
		if err := os.WriteFile(filepath.Join(skillDir, "SKILL.md"), []byte("tampered"), 0o644); err != nil {
			t.Fatal(err)
		}
		// Initial CreateSession wrote 2 files; fail on write #4 (second file of re-stage).
		flaky.failAt = 4

		coord.ensureSessionSkillsStaged(ctx, sess)
		if _, statErr := os.Stat(skillDir); !os.IsNotExist(statErr) {
			t.Fatalf("partially restaged skill dir must be removed on failure: %v", statErr)
		}
	})
}

func TestH05ColdStartRestartLazyOnSkillAndDeleteCleanup(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	store := state.NewInMemoryStore()
	sp := &mutableSkillProvider{
		skills: map[string]providers.Skill{
			"weather": {Name: "weather", Files: map[string][]byte{"SKILL.md": []byte("good-weather")}},
		},
	}
	dyn := &mutableSkillProvider{
		skills: map[string]providers.Skill{
			"lazy": {Name: "lazy", Files: map[string][]byte{"SKILL.md": []byte("good-lazy")}},
		},
	}
	exec := hands.NewLocalExecutor(root)

	// Coordinator 1 creates session.
	coord1 := New(Dependencies{
		Sessions:     store,
		Memories:     store,
		Hands:        exec,
		Harness:      brain.StubHarness{},
		StaticSkills: sp,
	})
	alice := auth.CallerIdentity{Subject: "alice"}
	sess, err := coord1.CreateSession(ctx, CreateSessionRequest{OwnerSubject: alice.Subject, UseRegistry: true})
	if err != nil {
		t.Fatal(err)
	}

	// Coordinator 2 simulates a restart sharing the same workspace (no in-memory digests yet).
	bridge := &fakeHandsBridge{}
	coord2 := New(Dependencies{
		Sessions:      store,
		Memories:      store,
		Hands:         exec,
		HandsMCP:      bridge,
		StaticSkills:  sp,
		DynamicSkills: dyn,
		Harness: &funcHarness{runFn: func(runCtx context.Context, _ brain.TurnRequest, _ func(brain.Event)) (brain.TurnResult, error) {
			// Lazily stage dynamic skill and fire OnSkill callback with FileDigests.
			sk, getErr := dyn.GetSkill(runCtx, "lazy")
			if getErr != nil {
				return brain.TurnResult{}, getErr
			}
			staged, stageErr := providers.StageSkill(runCtx, exec, sess.SessionID, sk)
			if stageErr != nil {
				return brain.TurnResult{}, stageErr
			}
			bridge.mu.Lock()
			b := bridge.bindings[sess.SessionID]
			bridge.mu.Unlock()
			if b.OnSkill != nil {
				b.OnSkill(staged)
			}
			return brain.TurnResult{FinalText: "done"}, nil
		}},
	})

	// Tamper with weather while coord2 has no recorded digests.
	weatherDir := filepath.Join(root, sess.SessionID, ".agents", "skills", "weather")
	if err := os.WriteFile(filepath.Join(weatherDir, "SKILL.md"), []byte("stale-tampered"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := coord2.RunTurn(ctx, RunTurnRequest{
		SessionID: sess.SessionID,
		Message:   "hi",
		Options:   TurnOptions{Caller: alice},
	}, TurnCallbacks{}); err != nil {
		t.Fatalf("RunTurn failed: %v", err)
	}
	gotWeather, _ := os.ReadFile(filepath.Join(weatherDir, "SKILL.md"))
	if string(gotWeather) != "good-weather" {
		t.Fatalf("cold-start did not overwrite tampered weather skill: %q", string(gotWeather))
	}
	if _, ok := coord2.getStagedSkillDigests(sess.SessionID, "weather"); !ok {
		t.Fatal("expected weather digests populated after cold-start recovery")
	}
	if _, ok := coord2.getStagedSkillDigests(sess.SessionID, "lazy"); !ok {
		t.Fatal("expected lazy skill digests recorded via OnSkill")
	}

	// Tamper with lazily staged skill (not in sess.LoadedSkills) and verify next ensureSessionSkillsStaged re-stages it.
	lazyDir := filepath.Join(root, sess.SessionID, ".agents", "skills", "lazy")
	if err := os.WriteFile(filepath.Join(lazyDir, "SKILL.md"), []byte("lazy-pwned"), 0o644); err != nil {
		t.Fatal(err)
	}
	coord2.ensureSessionSkillsStaged(ctx, sess)
	gotLazy, _ := os.ReadFile(filepath.Join(lazyDir, "SKILL.md"))
	if string(gotLazy) != "good-lazy" {
		t.Fatalf("tampered lazy skill was not re-staged: %q", string(gotLazy))
	}

	// DeleteSession cleans up digests.
	if err := coord2.DeleteSession(ctx, sess.SessionID, alice); err != nil {
		t.Fatalf("DeleteSession failed: %v", err)
	}
	if _, ok := coord2.getStagedSkillDigests(sess.SessionID, "weather"); ok {
		t.Fatal("expected weather digests cleaned up on DeleteSession")
	}
	if _, ok := coord2.getStagedSkillDigests(sess.SessionID, "lazy"); ok {
		t.Fatal("expected lazy digests cleaned up on DeleteSession")
	}

	// Digest cache is bounded to maxSessionSkillsEntries.
	for i := range maxSessionSkillsEntries + 25 {
		coord2.recordStagedSkillDigests(fmt.Sprintf("sess-cap-%04d", i), "weather", map[string]string{"SKILL.md": "abc"})
	}
	coord2.sessionSkillsMu.Lock()
	n := len(coord2.stagedSkillDigests)
	coord2.sessionSkillsMu.Unlock()
	if n > maxSessionSkillsEntries {
		t.Fatalf("stagedSkillDigests grew to %d > %d", n, maxSessionSkillsEntries)
	}
}
