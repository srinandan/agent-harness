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
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/srinandan/agent-harness/internal/gcpauth"
	"github.com/srinandan/agent-harness/internal/state"
	"github.com/srinandan/agent-harness/internal/state/statetest"
)

func TestGEAPClientSessionStoreConformance(t *testing.T) {
	statetest.RunSessionStoreConformance(t, func(t *testing.T) state.SessionStore {
		t.Helper()
		const base = "/v1beta1/projects/demo-proj/locations/us-central1/reasoningEngines/999"

		type stored struct {
			dto    geapSessionDTO
			events []geapSessionEvent
		}
		var (
			mu       sync.Mutex
			sessions = map[string]*stored{}
			order    []string
		)

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			defer mu.Unlock()

			switch {
			case r.Method == http.MethodPost && r.URL.Path == base+"/sessions":
				sid := r.URL.Query().Get("sessionId")
				if _, exists := sessions[sid]; exists {
					http.Error(w, "already exists", http.StatusConflict)
					return
				}
				var body struct {
					UserID       string         `json:"userId"`
					SessionState map[string]any `json:"sessionState"`
				}
				_ = json.NewDecoder(r.Body).Decode(&body)
				st := map[string]any{}
				for k, v := range body.SessionState {
					st[k] = v
				}
				sessions[sid] = &stored{
					dto: geapSessionDTO{
						Name:         base + "/sessions/" + sid,
						UserID:       body.UserID,
						CreateTime:   time.Now().UTC().Format(time.RFC3339),
						SessionState: st,
					},
				}
				order = append(order, sid)
				_ = json.NewEncoder(w).Encode(map[string]any{"done": true})

			case r.Method == http.MethodGet && r.URL.Path == base+"/sessions":
				pageSize, _ := strconv.Atoi(r.URL.Query().Get("pageSize"))
				if pageSize <= 0 {
					pageSize = 20
				}
				var filterUserID string
				if rawFilter := strings.TrimSpace(r.URL.Query().Get("filter")); strings.HasPrefix(rawFilter, "user_id=") {
					if unq, err := strconv.Unquote(strings.TrimPrefix(rawFilter, "user_id=")); err == nil {
						filterUserID = unq
					}
				}
				var matching []geapSessionDTO
				for _, sid := range order {
					rec, ok := sessions[sid]
					if !ok {
						continue
					}
					if filterUserID != "" && rec.dto.UserID != filterUserID {
						continue
					}
					matching = append(matching, rec.dto)
				}
				start := 0
				if pt := r.URL.Query().Get("pageToken"); pt != "" {
					idx, err := strconv.Atoi(pt)
					if err != nil || idx < 0 || idx > len(matching) {
						http.Error(w, "invalid pageToken", http.StatusBadRequest)
						return
					}
					start = idx
				}
				var list []geapSessionDTO
				nextToken := ""
				for i := start; i < len(matching); i++ {
					list = append(list, matching[i])
					if len(list) >= pageSize {
						if i+1 < len(matching) {
							nextToken = strconv.Itoa(i + 1)
						}
						break
					}
				}
				_ = json.NewEncoder(w).Encode(geapListSessionsResponse{
					Sessions:      list,
					NextPageToken: nextToken,
				})

			case strings.HasPrefix(r.URL.Path, base+"/sessions/"):
				rest := strings.TrimPrefix(r.URL.Path, base+"/sessions/")
				switch {
				case r.Method == http.MethodPost && strings.HasSuffix(rest, ":appendEvent"):
					sid := strings.TrimSuffix(rest, ":appendEvent")
					rec, ok := sessions[sid]
					if !ok {
						http.Error(w, "not found", http.StatusNotFound)
						return
					}
					var ev geapSessionEvent
					_ = json.NewDecoder(r.Body).Decode(&ev)
					rec.events = append(rec.events, ev)
					_, _ = w.Write([]byte(`{}`))

				case r.Method == http.MethodGet && strings.HasSuffix(rest, "/events"):
					sid := strings.TrimSuffix(rest, "/events")
					rec, ok := sessions[sid]
					if !ok {
						http.Error(w, "not found", http.StatusNotFound)
						return
					}
					_ = json.NewEncoder(w).Encode(geapListEventsResponse{SessionEvents: rec.events})

				case r.Method == http.MethodGet:
					rec, ok := sessions[rest]
					if !ok {
						http.Error(w, "not found", http.StatusNotFound)
						return
					}
					_ = json.NewEncoder(w).Encode(rec.dto)

				case r.Method == http.MethodPatch:
					rec, ok := sessions[rest]
					if !ok {
						http.Error(w, "not found", http.StatusNotFound)
						return
					}
					var body struct {
						SessionState map[string]any `json:"sessionState"`
					}
					_ = json.NewDecoder(r.Body).Decode(&body)
					// Merge semantics: a key is only removed if explicitly sent
					// as JSON null, pinning D-7 null-tombstone behavior.
					if rec.dto.SessionState == nil {
						rec.dto.SessionState = map[string]any{}
					}
					for k, v := range body.SessionState {
						if v == nil {
							delete(rec.dto.SessionState, k)
						} else {
							rec.dto.SessionState[k] = v
						}
					}
					_ = json.NewEncoder(w).Encode(map[string]any{"done": true})

				case r.Method == http.MethodDelete:
					if _, ok := sessions[rest]; !ok {
						http.Error(w, "not found", http.StatusNotFound)
						return
					}
					delete(sessions, rest)
					_ = json.NewEncoder(w).Encode(map[string]any{"done": true})
				default:
					http.NotFound(w, r)
				}
			default:
				http.NotFound(w, r)
			}
		}))
		t.Cleanup(srv.Close)

		c, err := NewClient(Config{
			ProjectID:     "demo-proj",
			Location:      "us-central1",
			AgentEngineID: "999",
			BaseURL:       srv.URL + "/v1beta1",
			HTTPClient:    srv.Client(),
			Tokens:        gcpauth.StaticTokenProvider("tok"),
		})
		if err != nil {
			t.Fatalf("NewClient: %v", err)
		}
		c.pollInterval = time.Millisecond
		return c
	})
}
