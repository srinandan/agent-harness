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

package geap

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/srinandan/agent-harness/internal/gcpauth"
	"github.com/srinandan/agent-harness/internal/state"
)

func TestBatch3GEAPPagingMidPageCursorAndConcurrentStateUpdates(t *testing.T) {
	// Simulate a single GEAP page containing 5 sessions (4 owned by alice, 1 by bob)
	// and verify limit=2 returns all 4 alice sessions across 2 calls with zero dropped rows (D-3).
	allSessions := []geapSessionDTO{
		{Name: "projects/p/locations/us-central1/reasoningEngines/e1/sessions/s1", CreateTime: time.Now().UTC().Format(time.RFC3339), SessionState: map[string]any{"owner_subject": "alice", "scope": "s"}},
		{Name: "projects/p/locations/us-central1/reasoningEngines/e1/sessions/s2", CreateTime: time.Now().UTC().Format(time.RFC3339), SessionState: map[string]any{"owner_subject": "bob", "scope": "s"}},
		{Name: "projects/p/locations/us-central1/reasoningEngines/e1/sessions/s3", CreateTime: time.Now().UTC().Format(time.RFC3339), SessionState: map[string]any{"owner_subject": "alice", "scope": "s"}},
		{Name: "projects/p/locations/us-central1/reasoningEngines/e1/sessions/s4", CreateTime: time.Now().UTC().Format(time.RFC3339), SessionState: map[string]any{"owner_subject": "alice", "scope": "s"}},
		{Name: "projects/p/locations/us-central1/reasoningEngines/e1/sessions/s5", CreateTime: time.Now().UTC().Format(time.RFC3339), SessionState: map[string]any{"owner_subject": "alice", "scope": "s"}},
	}

	var (
		mu         sync.Mutex
		sessStates = map[string]map[string]any{
			"s1": {"owner_subject": "alice", "scope": "s"},
		}
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/projects/p/locations/us-central1/reasoningEngines/e1/sessions":
			_ = json.NewEncoder(w).Encode(geapListSessionsResponse{Sessions: allSessions})
		case r.Method == http.MethodGet && r.URL.Path == "/projects/p/locations/us-central1/reasoningEngines/e1/sessions/s1":
			mu.Lock()
			cp := make(map[string]any, len(sessStates["s1"]))
			for k, v := range sessStates["s1"] {
				cp[k] = v
			}
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(geapSessionDTO{
				Name:         "projects/p/locations/us-central1/reasoningEngines/e1/sessions/s1",
				SessionState: cp,
			})
		case r.Method == http.MethodPost && r.URL.Path == "/projects/p/locations/us-central1/reasoningEngines/e1/sessions/s1:appendEvent":
			var ev geapSessionEvent
			_ = json.NewDecoder(r.Body).Decode(&ev)
			time.Sleep(15 * time.Millisecond)
			mu.Lock()
			if ev.Actions != nil {
				for k, v := range ev.Actions.StateDelta {
					sessStates["s1"][k] = v
				}
			}
			mu.Unlock()
			_, _ = w.Write([]byte(`{}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	client, err := NewClient(Config{
		ProjectID:     "p",
		Location:      "us-central1",
		AgentEngineID: "e1",
		BaseURL:       srv.URL,
		HTTPClient:    srv.Client(),
		Tokens:        gcpauth.StaticTokenProvider("tok"),
	})
	if err != nil {
		t.Fatal(err)
	}

	var gotIDs []string
	token := ""
	for range 5 {
		res, err := client.ListSessions(context.Background(), state.ListSessionsOptions{
			OwnerSubject: "alice",
			Limit:        2,
			PageToken:    token,
		})
		if err != nil {
			t.Fatalf("ListSessions failed: %v", err)
		}
		for _, s := range res.Sessions {
			gotIDs = append(gotIDs, s.SessionID)
		}
		if res.NextPageToken == "" {
			break
		}
		token = res.NextPageToken
	}
	want := []string{"s1", "s3", "s4", "s5"}
	if len(gotIDs) != len(want) {
		t.Fatalf("got sessions %v, want %v (mid-page rows were dropped)", gotIDs, want)
	}
	for i := range want {
		if gotIDs[i] != want[i] {
			t.Fatalf("got sessions %v, want %v", gotIDs, want)
		}
	}

	// A-7: Malformed v1: cursor returns ErrInvalidPageToken.
	if _, err := client.ListSessions(context.Background(), state.ListSessionsOptions{PageToken: "v1:!!!not-base64"}); !errors.Is(err, state.ErrInvalidPageToken) {
		t.Fatalf("malformed cursor err = %v, want ErrInvalidPageToken", err)
	}

	// D-4: Concurrent UpdateSessionState writes on the same session must not lose either key.
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_ = client.UpdateSessionState(context.Background(), "s1", map[string]any{"key_a": "val_a"})
	}()
	go func() {
		defer wg.Done()
		_ = client.UpdateSessionState(context.Background(), "s1", map[string]any{"key_b": "val_b"})
	}()
	wg.Wait()

	mu.Lock()
	finalState := sessStates["s1"]
	mu.Unlock()
	if finalState["key_a"] != "val_a" || finalState["key_b"] != "val_b" {
		t.Fatalf("concurrent UpdateSessionState lost an update: %+v", finalState)
	}
}
