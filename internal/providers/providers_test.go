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
	"crypto/sha256"
	"encoding/hex"
	"testing"

	"github.com/srinandan/agent-harness/internal/hands"
)

type fakeSkillProvider struct{ skills []Skill }

func (f fakeSkillProvider) ListSkills(_ context.Context) ([]Skill, error) { return f.skills, nil }

func (f fakeSkillProvider) GetSkill(_ context.Context, skillID string) (Skill, error) {
	for _, sk := range f.skills {
		if sk.Name == skillID {
			return sk, nil
		}
	}
	return Skill{}, ErrSkillNotFound
}

func TestCompositeProvidersOverridePrecedence(t *testing.T) {
	ctx := context.Background()
	p1 := fakeSkillProvider{skills: []Skill{
		{Name: "alpha", Source: "static", Files: map[string][]byte{"SKILL.md": []byte("static-alpha")}},
		{Name: "beta", Source: "static", Files: map[string][]byte{"SKILL.md": []byte("static-beta")}},
	}}
	p2 := fakeSkillProvider{skills: []Skill{
		{Name: "alpha", Source: "agent-registry", Files: map[string][]byte{"SKILL.md": []byte("dynamic-alpha")}},
	}}

	comp := NewCompositeSkillProvider(nil, p1, p2)
	got, err := comp.ListSkills(ctx)
	if err != nil || len(got) != 2 {
		t.Fatalf("Composite ListSkills = (%+v, %v)", got, err)
	}
	if got[0].Name != "alpha" || got[0].Source != "agent-registry" {
		t.Fatalf("expected dynamic override for alpha, got %+v", got[0])
	}
	gotAlpha, err := comp.GetSkill(ctx, "alpha")
	if err != nil || gotAlpha.Source != "agent-registry" {
		t.Fatalf("Composite GetSkill(alpha) = (%+v, %v)", gotAlpha, err)
	}
	gotBeta, err := comp.GetSkill(ctx, "beta")
	if err != nil || gotBeta.Source != "static" {
		t.Fatalf("Composite GetSkill(beta) = (%+v, %v)", gotBeta, err)
	}
}

func TestShortRevisionIDAndStagingProvenance(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{"empty", "", ""},
		{"agent registry resource", "projects/p/locations/global/skills/s/revisions/rev-abc123", "rev-abc123"},
		{"sha256 digest", "sha256:0123456789abcdef0123456789abcdef", "sha256:0123456789ab"},
		{"plain revision", "v1.2.3", "v1.2.3"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := ShortRevisionID(tc.in); got != tc.want {
				t.Fatalf("ShortRevisionID(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}

	// StageSkillsDetailed preserves UID, SkillID, Revision, and RevisionID.
	exec := hands.NewLocalExecutor(t.TempDir())
	staged, err := StageSkillsDetailed(context.Background(), exec, "sess_prov_01", []Skill{{
		Name:       "open-meteo",
		UID:        "uid-123",
		SkillID:    "urn:skill:open-meteo",
		Revision:   "projects/p/locations/global/skills/open-meteo/revisions/rev-99",
		RevisionID: "rev-99",
		Source:     "agent-registry",
		Files:      map[string][]byte{"SKILL.md": []byte("# Open Meteo")},
	}})
	if err != nil || len(staged) != 1 {
		t.Fatalf("StageSkillsDetailed = (%+v, %v)", staged, err)
	}
	if staged[0].UID != "uid-123" || staged[0].SkillID != "urn:skill:open-meteo" || staged[0].RevisionID != "rev-99" {
		t.Fatalf("staged provenance lost: %+v", staged[0])
	}
}

func TestStageSkillPopulatesFileDigests(t *testing.T) {
	exec := hands.NewLocalExecutor(t.TempDir())
	skillMD := []byte("# Weather\nUse scripts/run.py\n")
	script := []byte("print('sunny')\n")
	sk := Skill{
		Name: "weather",
		Files: map[string][]byte{
			"SKILL.md":       skillMD,
			"scripts/run.py": script,
		},
	}
	res, err := StageSkill(context.Background(), exec, "sess_digests_01", sk)
	if err != nil {
		t.Fatalf("StageSkill failed: %v", err)
	}
	sumHex := func(b []byte) string {
		s := sha256.Sum256(b)
		return hex.EncodeToString(s[:])
	}
	wantMD := sumHex(skillMD)
	wantScript := sumHex(script)
	if len(res.FileDigests) != 2 || res.FileDigests["SKILL.md"] != wantMD || res.FileDigests["scripts/run.py"] != wantScript {
		t.Fatalf("FileDigests = %+v, want SKILL.md=%s scripts/run.py=%s", res.FileDigests, wantMD, wantScript)
	}
	computed, err := SkillFileDigests(sk)
	if err != nil {
		t.Fatalf("SkillFileDigests failed: %v", err)
	}
	if computed["SKILL.md"] != wantMD || computed["scripts/run.py"] != wantScript {
		t.Fatalf("SkillFileDigests = %+v, mismatch with StageSkill", computed)
	}
	if _, err := SkillFileDigests(Skill{Name: "bad", Files: map[string][]byte{"../escape": []byte("x")}}); err == nil {
		t.Fatal("expected SkillFileDigests to reject traversal path")
	}
}
