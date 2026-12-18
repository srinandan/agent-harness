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

package gcpauth

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestIsProjectNumber(t *testing.T) {
	cases := []struct {
		in   string
		want bool
	}{
		{"0", true},
		{"123456789012", true},
		{"", false},
		{" 123", false},
		{"123 ", false},
		{"123-456", false},
		{"my-project", false},
		{"123abc", false},
		{"١٢٣", false},
	}
	for _, tc := range cases {
		if got := IsProjectNumber(tc.in); got != tc.want {
			t.Errorf("IsProjectNumber(%q) = %v, want %v", tc.in, got, tc.want)
		}
	}
}

func TestMetadataProjectNumber(t *testing.T) {
	t.Run("numeric expected project skips metadata request", func(t *testing.T) {
		var hits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			hits.Add(1)
			w.WriteHeader(http.StatusInternalServerError)
		}))
		defer srv.Close()

		c := &metadataProjectClient{baseURL: srv.URL, httpClient: srv.Client()}
		got, err := c.projectNumber(context.Background(), " 123456789012 ")
		if err != nil {
			t.Fatalf("projectNumber: %v", err)
		}
		if got != "123456789012" {
			t.Fatalf("projectNumber = %q, want 123456789012", got)
		}
		if hits.Load() != 0 {
			t.Fatalf("metadata hits = %d, want 0", hits.Load())
		}
	})

	t.Run("matching project-id returns trimmed numeric-project-id", func(t *testing.T) {
		var gotFlavors []string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotFlavors = append(gotFlavors, r.Header.Get("Metadata-Flavor"))
			switch r.URL.Path {
			case "/project-id":
				_, _ = w.Write([]byte("my-project\n"))
			case "/numeric-project-id":
				_, _ = w.Write([]byte("123456789012\n"))
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		c := &metadataProjectClient{baseURL: srv.URL, httpClient: srv.Client()}
		got, err := c.projectNumber(context.Background(), "my-project")
		if err != nil {
			t.Fatalf("projectNumber: %v", err)
		}
		if got != "123456789012" {
			t.Fatalf("projectNumber = %q, want 123456789012", got)
		}
		if len(gotFlavors) != 2 || gotFlavors[0] != "Google" || gotFlavors[1] != "Google" {
			t.Fatalf("Metadata-Flavor headers = %v, want [Google Google]", gotFlavors)
		}
	})

	t.Run("empty expected project returns numeric-project-id", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/numeric-project-id" {
				http.NotFound(w, r)
				return
			}
			_, _ = w.Write([]byte("987654321098"))
		}))
		defer srv.Close()

		c := &metadataProjectClient{baseURL: srv.URL, httpClient: srv.Client()}
		got, err := c.projectNumber(context.Background(), "")
		if err != nil || got != "987654321098" {
			t.Fatalf("projectNumber = (%q, %v), want (987654321098, nil)", got, err)
		}
	})

	t.Run("mismatched host project-id is rejected", func(t *testing.T) {
		var numericHits atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/project-id":
				_, _ = w.Write([]byte("host-project"))
			case "/numeric-project-id":
				numericHits.Add(1)
				_, _ = w.Write([]byte("111111111111"))
			}
		}))
		defer srv.Close()

		c := &metadataProjectClient{baseURL: srv.URL, httpClient: srv.Client()}
		if _, err := c.projectNumber(context.Background(), "target-project"); err == nil || !strings.Contains(err.Error(), "does not match configured project") {
			t.Fatalf("expected mismatch error, got %v", err)
		}
		if numericHits.Load() != 0 {
			t.Fatalf("numeric-project-id hits = %d, want 0", numericHits.Load())
		}
	})

	t.Run("non-numeric and error responses are rejected", func(t *testing.T) {
		cases := []struct {
			name    string
			handler http.HandlerFunc
			wantErr string
		}{
			{
				name: "project-id HTTP error",
				handler: func(w http.ResponseWriter, _ *http.Request) {
					http.Error(w, "missing", http.StatusNotFound)
				},
				wantErr: "HTTP 404",
			},
			{
				name: "numeric-project-id HTTP error",
				handler: func(w http.ResponseWriter, r *http.Request) {
					if r.URL.Path == "/project-id" {
						_, _ = w.Write([]byte("my-project"))
						return
					}
					http.Error(w, "boom", http.StatusInternalServerError)
				},
				wantErr: "HTTP 500",
			},
			{
				name: "non-numeric value",
				handler: func(w http.ResponseWriter, r *http.Request) {
					if r.URL.Path == "/project-id" {
						_, _ = w.Write([]byte("my-project"))
						return
					}
					_, _ = w.Write([]byte("not-a-number"))
				},
				wantErr: "non-numeric",
			},
			{
				name: "empty numeric value",
				handler: func(w http.ResponseWriter, r *http.Request) {
					if r.URL.Path == "/project-id" {
						_, _ = w.Write([]byte("my-project"))
						return
					}
					w.WriteHeader(http.StatusOK)
				},
				wantErr: "non-numeric",
			},
			{
				name: "oversized response",
				handler: func(w http.ResponseWriter, _ *http.Request) {
					_, _ = w.Write([]byte(strings.Repeat("1", maxMetadataProjectBytes+16)))
				},
				wantErr: "exceeds",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				srv := httptest.NewServer(tc.handler)
				defer srv.Close()
				c := &metadataProjectClient{baseURL: srv.URL, httpClient: srv.Client()}
				if _, err := c.projectNumber(context.Background(), "my-project"); err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("error = %v, want substring %q", err, tc.wantErr)
				}
			})
		}
	})
}
