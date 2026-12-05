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
	"testing"
)

func TestStaticTokenProviderAndHeaders(t *testing.T) {
	tp := StaticTokenProvider("test-token-123")
	tok, err := tp.AccessToken(context.Background())
	if err != nil || tok != "test-token-123" {
		t.Fatalf("AccessToken = (%q, %v), want test-token-123", tok, err)
	}

	req := httptest.NewRequest(http.MethodGet, "https://example.com", nil)
	ApplyAuthHeaders(req, tok, "my-project")
	if got := req.Header.Get("Authorization"); got != "Bearer test-token-123" {
		t.Fatalf("Authorization = %q", got)
	}
	if got := req.Header.Get("x-goog-user-project"); got != "my-project" {
		t.Fatalf("x-goog-user-project = %q", got)
	}
}
