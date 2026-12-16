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
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

type fakeFirestoreServer struct {
	mu           sync.Mutex
	docs         map[string]fsDocument // full doc name -> doc
	listPageSize int
	requests     []string // "METHOD /path"
	listTxParams []string
	commitWrites []fsWrite
	failNext     int    // optional HTTP status code to return once
	failBody     string // optional body for failNext (defaults to "injected failure")
	txSeq        int
	versionSeq   int
	activeTxs    map[string]bool
	rolledBack   []string
	server       *httptest.Server
}

func newFakeFirestoreServer(t *testing.T, listPageSize int) *fakeFirestoreServer {
	t.Helper()
	f := &fakeFirestoreServer{
		docs:         make(map[string]fsDocument),
		listPageSize: listPageSize,
		activeTxs:    make(map[string]bool),
	}
	f.server = httptest.NewServer(http.HandlerFunc(f.handle))
	t.Cleanup(f.server.Close)
	return f
}

func (f *fakeFirestoreServer) nextVersionLocked() string {
	f.versionSeq++
	return time.Date(2026, 12, 16, 0, 0, 0, f.versionSeq*1000, time.UTC).Format(time.RFC3339Nano)
}

func (f *fakeFirestoreServer) handle(w http.ResponseWriter, r *http.Request) {
	if got := r.Header.Get("Authorization"); got != "Bearer test-token" {
		http.Error(w, "missing bearer token", http.StatusUnauthorized)
		return
	}
	if got := r.Header.Get("x-goog-user-project"); got == "" {
		http.Error(w, "missing quota project", http.StatusBadRequest)
		return
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	f.requests = append(f.requests, r.Method+" "+r.URL.Path)
	if f.failNext != 0 {
		code := f.failNext
		body := f.failBody
		f.failNext = 0
		f.failBody = ""
		if body == "" {
			body = "injected failure"
		}
		w.WriteHeader(code)
		_, _ = w.Write([]byte(body))
		return
	}

	// Strip leading "/v1/".
	resource := strings.TrimPrefix(r.URL.Path, "/v1/")
	switch r.Method {
	case http.MethodGet:
		if strings.HasSuffix(resource, "/files") {
			f.handleList(w, r, resource)
			return
		}
		doc, ok := f.docs[resource]
		if !ok {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(doc)
	case http.MethodPost:
		if strings.HasSuffix(resource, "/documents:beginTransaction") {
			f.txSeq++
			txID := fmt.Sprintf("tx-%d", f.txSeq)
			f.activeTxs[txID] = true
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(fsBeginTransactionResponse{Transaction: txID})
			return
		}
		if strings.HasSuffix(resource, "/documents:rollback") {
			var req fsRollbackRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			delete(f.activeTxs, req.Transaction)
			f.rolledBack = append(f.rolledBack, req.Transaction)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{}`))
			return
		}
		if strings.HasSuffix(resource, "/documents:commit") {
			var req fsCommitRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			if req.Transaction != "" {
				if !f.activeTxs[req.Transaction] {
					http.Error(w, "unknown transaction", http.StatusBadRequest)
					return
				}
				delete(f.activeTxs, req.Transaction)
			}
			// Check preconditions atomically before mutating.
			for _, wr := range req.Writes {
				if wr.CurrentDocument == nil {
					continue
				}
				target := wr.Delete
				if wr.Update != nil {
					target = wr.Update.Name
				}
				existing, exists := f.docs[target]
				if wr.CurrentDocument.Exists != nil {
					want := *wr.CurrentDocument.Exists
					if exists != want {
						w.Header().Set("Content-Type", "application/json")
						if !want {
							w.WriteHeader(http.StatusConflict)
							_, _ = w.Write([]byte(`{"error":{"code":409,"status":"ALREADY_EXISTS","message":"document already exists"}}`))
						} else {
							w.WriteHeader(http.StatusNotFound)
							_, _ = w.Write([]byte(`{"error":{"code":404,"status":"NOT_FOUND","message":"document not found"}}`))
						}
						return
					}
				}
				if wr.CurrentDocument.UpdateTime != "" {
					if !exists || existing.UpdateTime != wr.CurrentDocument.UpdateTime {
						w.Header().Set("Content-Type", "application/json")
						w.WriteHeader(http.StatusBadRequest)
						_, _ = w.Write([]byte(`{"error":{"code":400,"status":"FAILED_PRECONDITION","message":"updateTime mismatch"}}`))
						return
					}
				}
			}
			f.commitWrites = append(f.commitWrites, req.Writes...)
			commitTime := f.nextVersionLocked()
			results := make([]fsWriteResult, len(req.Writes))
			for i, wr := range req.Writes {
				if wr.Update != nil && wr.Update.Name != "" {
					doc := *wr.Update
					doc.UpdateTime = f.nextVersionLocked()
					f.docs[doc.Name] = doc
					results[i] = fsWriteResult{UpdateTime: doc.UpdateTime}
				} else if wr.Delete != "" {
					delete(f.docs, wr.Delete)
					results[i] = fsWriteResult{}
				}
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(fsCommitResponse{WriteResults: results, CommitTime: commitTime})
			return
		}
		http.Error(w, "not found", http.StatusNotFound)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (f *fakeFirestoreServer) handleList(w http.ResponseWriter, r *http.Request, collection string) {
	prefix := collection + "/"
	var names []string
	for name := range f.docs {
		if strings.HasPrefix(name, prefix) {
			names = append(names, name)
		}
	}
	sort.Strings(names)

	start := 0
	if tok := r.URL.Query().Get("pageToken"); tok != "" {
		if idx, err := strconv.Atoi(tok); err == nil && idx >= 0 {
			start = idx
		}
	}
	pageSize := f.listPageSize
	if pageSize <= 0 {
		pageSize = 100
	}
	end := min(start+pageSize, len(names))
	mask := r.URL.Query().Get("mask.fieldPaths")
	if tx := r.URL.Query().Get("transaction"); tx != "" {
		f.listTxParams = append(f.listTxParams, tx)
	}

	var pageDocs []fsDocument
	for _, name := range names[start:end] {
		doc := f.docs[name]
		if mask == "ownerSubject" {
			masked := fsDocument{Name: doc.Name, UpdateTime: doc.UpdateTime, Fields: map[string]fsValue{}}
			if v, ok := doc.Fields["ownerSubject"]; ok {
				masked.Fields["ownerSubject"] = v
			}
			doc = masked
		}
		pageDocs = append(pageDocs, doc)
	}

	var nextTok string
	if end < len(names) {
		nextTok = strconv.Itoa(end)
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(fsListDocumentsResponse{
		Documents:     pageDocs,
		NextPageToken: nextTok,
	})
}

func (f *fakeFirestoreServer) seedDoc(project, db, coll, sessionID, docID, relPath, owner, content, sha string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	name := fmt.Sprintf("projects/%s/databases/%s/documents/%s/%s/files/%s", project, db, coll, sessionID, docID)
	sizeStr := strconv.Itoa(len(content))
	fields := map[string]fsValue{
		"path":         {StringValue: &relPath},
		"ownerSubject": {StringValue: &owner},
		"content":      {StringValue: &content},
		"sizeBytes":    {IntegerValue: &sizeStr},
	}
	if sha != "" {
		fields["sha256"] = fsValue{StringValue: &sha}
	}
	f.docs[name] = fsDocument{Name: name, UpdateTime: f.nextVersionLocked(), Fields: fields}
	return name
}

func (f *fakeFirestoreServer) setDocExpireAt(docName, ts string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	doc := f.docs[docName]
	doc.Fields["expireAt"] = fsValue{TimestampValue: &ts}
	f.docs[docName] = doc
}

func (f *fakeFirestoreServer) docCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.docs)
}

func (f *fakeFirestoreServer) resetRequests() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.requests = nil
}

func (f *fakeFirestoreServer) recordedRequests() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]string, len(f.requests))
	copy(out, f.requests)
	return out
}

func (f *fakeFirestoreServer) recordedCommitWrites() []fsWrite {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]fsWrite, len(f.commitWrites))
	copy(out, f.commitWrites)
	return out
}

func mustNewFirestoreStore(t *testing.T, cfg FirestoreStoreConfig) *FirestoreWorkspaceStore {
	t.Helper()
	store, err := NewFirestoreWorkspaceStore(cfg)
	if err != nil {
		t.Fatalf("NewFirestoreWorkspaceStore: %v", err)
	}
	return store
}

func mustWriteFile(t *testing.T, p string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		t.Fatalf("mkdir %s: %v", p, err)
	}
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatalf("write %s: %v", p, err)
	}
}
