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

package gchat

import (
	"strings"
	"testing"
	"time"
)

func TestSessionStoreLRUAndTTLEviction(t *testing.T) {
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	store := NewSessionStoreWithOptions(2, 10*time.Minute, func() time.Time { return now })

	s1 := &Space{Name: "spaces/S1", SingleUserBotDm: true}
	s2 := &Space{Name: "spaces/S2", SingleUserBotDm: true}
	s3 := &Space{Name: "spaces/S3", SingleUserBotDm: true}
	u := &User{Name: "users/1", DomainID: "dom1"}

	store.Set(s1, u, "", "ctx1")
	now = now.Add(1 * time.Minute)
	store.Set(s2, u, "", "ctx2")

	// Access s1 so s2 becomes least recently used.
	now = now.Add(1 * time.Minute)
	if got := store.Get(s1, u, ""); got != "ctx1" {
		t.Fatalf("expected ctx1, got %q", got)
	}

	// Inserting s3 evicts s2 (LRU), keeping s1 and s3.
	now = now.Add(1 * time.Minute)
	store.Set(s3, u, "", "ctx3")
	if store.Len() != 2 {
		t.Fatalf("expected Len=2, got %d", store.Len())
	}
	if got := store.Get(s2, u, ""); got != "" {
		t.Fatalf("expected s2 to be LRU-evicted, got %q", got)
	}
	if got := store.Get(s1, u, ""); got != "ctx1" {
		t.Fatalf("expected s1 to remain, got %q", got)
	}

	// Advance past idleTTL (10m) -> all idle entries expire.
	now = now.Add(11 * time.Minute)
	if store.Len() != 0 {
		t.Fatalf("expected Len=0 after TTL expiry, got %d", store.Len())
	}
	if got := store.Get(s1, u, ""); got != "" {
		t.Fatalf("expected s1 expired after TTL, got %q", got)
	}

	// Purging more than maxEntries spaces bounds spacePurgeSeq and advances floor safely.
	epOld := store.SpaceEpoch("spaces/OLD")
	store.PurgeSpace("spaces/P1")
	store.PurgeSpace("spaces/P2")
	store.PurgeSpace("spaces/P3")
	if ok := store.SetIfEpoch(&Space{Name: "spaces/OLD", SingleUserBotDm: true}, u, "", "stale", epOld); ok {
		t.Fatalf("expected SetIfEpoch with evicted epoch to fail closed")
	}
}

func TestRandomIDFormatAndUniqueness(t *testing.T) {
	// randomID uses 16 random bytes (32 hex chars).
	id1, id2 := randomID("gt"), randomID("gt")
	if !strings.HasPrefix(id1, "gt_") || len(strings.TrimPrefix(id1, "gt_")) != 32 || id1 == id2 {
		t.Fatalf("unexpected randomID values: %q, %q", id1, id2)
	}
}

func TestSessionStorePerUserIsolation(t *testing.T) {
	store := NewSessionStore()
	store.SetPerUser(true)
	space := &Space{Name: "spaces/TEAM", SpaceType: "SPACE"}
	thread := "spaces/TEAM/threads/T1"
	alice := &User{Name: "users/1001"}
	bob := &User{Name: "users/2002"}

	store.Set(space, alice, thread, "ctx-alice")
	store.Set(space, bob, thread, "ctx-bob")
	if got := store.Get(space, alice, thread); got != "ctx-alice" {
		t.Fatalf("alice ctx = %q, want ctx-alice", got)
	}
	if got := store.Get(space, bob, thread); got != "ctx-bob" {
		t.Fatalf("bob ctx = %q, want ctx-bob", got)
	}
	// Missing user fails closed in per-user mode.
	store.Set(space, nil, thread, "ctx-anon")
	if got := store.Get(space, nil, thread); got != "" {
		t.Fatalf("nil user ctx = %q, want empty", got)
	}

	ep := store.SpaceEpoch(space.Name)
	store.SetPendingOwnerIfEpoch(space, alice, thread, alice.Name, ep)
	if got := store.PendingOwner(space, bob, thread); got != "" {
		t.Fatalf("bob pending owner = %q, want empty", got)
	}
	// Bob's reset must not touch Alice's session or pending owner.
	store.Reset(space, bob, thread)
	if got := store.Get(space, alice, thread); got != "ctx-alice" {
		t.Fatalf("alice ctx after bob reset = %q, want ctx-alice", got)
	}
	if got := store.PendingOwner(space, alice, thread); got != alice.Name {
		t.Fatalf("alice pending owner after bob reset = %q, want %q", got, alice.Name)
	}
	// PurgeSpace removes all users in the space.
	if removed := store.PurgeSpace(space.Name); removed != 1 {
		t.Fatalf("PurgeSpace removed = %d, want 1", removed)
	}
	if got := store.Get(space, alice, thread); got != "" {
		t.Fatalf("alice ctx after PurgeSpace = %q, want empty", got)
	}
}
