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

	"github.com/srinandan/agent-harness/internal/state"
	"github.com/srinandan/agent-harness/internal/state/statetest"
)

func newFakeGEAPConformanceStore(t *testing.T, ttl time.Duration, now func() time.Time) state.SessionStore {
	t.Helper()
	if now == nil {
		now = time.Now
	}

	type stored struct {
		dto       geapSessionDTO
		events    []geapSessionEvent
		expiresAt time.Time
	}
	var (
		mu       sync.Mutex
		sessions = map[string]*stored{}
		order    []string
	)
	live := func(sid string) (*stored, bool) {
		rec, ok := sessions[sid]
		if !ok {
			return nil, false
		}
		if !rec.expiresAt.IsZero() && !now().UTC().Before(rec.expiresAt) {
			delete(sessions, sid)
			return nil, false
		}
		return rec, true
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()

		switch {
		case r.Method == http.MethodPost && r.URL.Path == testEngineBase+"/sessions":
			sid := r.URL.Query().Get("sessionId")
			if _, exists := live(sid); exists {
				http.Error(w, "already exists", http.StatusConflict)
				return
			}
			var body struct {
				UserID       string         `json:"userId"`
				TTL          string         `json:"ttl"`
				SessionState map[string]any `json:"sessionState"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			st := map[string]any{}
			for k, v := range body.SessionState {
				st[k] = v
			}
			created := now().UTC()
			var exp time.Time
			var expStr string
			if body.TTL != "" {
				if d, err := time.ParseDuration(body.TTL); err == nil && d > 0 {
					exp = created.Add(d)
					expStr = exp.Format(time.RFC3339)
				}
			}
			sessions[sid] = &stored{
				dto: geapSessionDTO{
					Name:         testEngineBase + "/sessions/" + sid,
					UserID:       body.UserID,
					CreateTime:   created.Format(time.RFC3339),
					ExpireTime:   expStr,
					SessionState: st,
				},
				expiresAt: exp,
			}
			order = append(order, sid)
			_ = json.NewEncoder(w).Encode(map[string]any{"done": true})

		case r.Method == http.MethodGet && r.URL.Path == testEngineBase+"/sessions":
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
			seen := map[string]bool{}
			for _, sid := range order {
				if seen[sid] {
					continue
				}
				rec, ok := live(sid)
				if !ok {
					continue
				}
				seen[sid] = true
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

		case strings.HasPrefix(r.URL.Path, testEngineBase+"/sessions/"):
			rest := strings.TrimPrefix(r.URL.Path, testEngineBase+"/sessions/")
			switch {
			case r.Method == http.MethodPost && strings.HasSuffix(rest, ":appendEvent"):
				sid := strings.TrimSuffix(rest, ":appendEvent")
				rec, ok := live(sid)
				if !ok {
					http.Error(w, "not found", http.StatusNotFound)
					return
				}
				var ev geapSessionEvent
				_ = json.NewDecoder(r.Body).Decode(&ev)
				if ev.Actions != nil && len(ev.Actions.StateDelta) > 0 {
					if rec.dto.SessionState == nil {
						rec.dto.SessionState = map[string]any{}
					}
					for k, v := range ev.Actions.StateDelta {
						rec.dto.SessionState[k] = v
					}
				}
				rec.events = append(rec.events, ev)
				_, _ = w.Write([]byte(`{}`))

			case r.Method == http.MethodGet && strings.HasSuffix(rest, "/events"):
				sid := strings.TrimSuffix(rest, "/events")
				rec, ok := live(sid)
				if !ok {
					http.Error(w, "not found", http.StatusNotFound)
					return
				}
				_ = json.NewEncoder(w).Encode(geapListEventsResponse{SessionEvents: rec.events})

			case r.Method == http.MethodGet:
				rec, ok := live(rest)
				if !ok {
					http.Error(w, "not found", http.StatusNotFound)
					return
				}
				_ = json.NewEncoder(w).Encode(rec.dto)

			case r.Method == http.MethodPatch:
				http.Error(w, "Can't update the session state, you can only update it by appending an event.", http.StatusBadRequest)

			case r.Method == http.MethodDelete:
				if _, ok := live(rest); !ok {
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

	c := newTestClient(t, srv, func(cfg *Config) { cfg.SessionTTL = ttl })
	c.pollInterval = time.Millisecond
	return c
}

func TestGEAPClientSessionStoreConformance(t *testing.T) {
	statetest.RunSessionStoreConformance(t, func(t *testing.T) state.SessionStore {
		t.Helper()
		return newFakeGEAPConformanceStore(t, 0, nil)
	})
	statetest.RunSessionStoreTTLConformance(t, newFakeGEAPConformanceStore)
}
