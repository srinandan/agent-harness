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

package auth

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/srinandan/agent-harness/internal/gcpauth"
)

func TestBatch2AuthManagerProviderValidationAndAgentFallbackGuard(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"uriConsentRequired":{"authorizationUri":"https://consent.example/go","consentNonce":"n1","uid":"u1"}}`))
	}))
	defer srv.Close()

	p, err := NewAuthManagerProvider(AuthManagerConfig{
		ProjectID:  "my-proj",
		Location:   "us-central1",
		BaseURL:    srv.URL,
		HTTPClient: srv.Client(),
		Tokens:     gcpauth.StaticTokenProvider("adc-tok"),
	})
	if err != nil {
		t.Fatalf("NewAuthManagerProvider: %v", err)
	}

	// O-1: Malformed, cross-project, cross-location, or traversal auth_provider_id must fail.
	badIDs := []string{
		"projects/other-proj/locations/us-central1/authProviders/foo",
		"projects/my-proj/locations/europe-west1/authProviders/foo",
		"projects/my-proj/locations/us-central1/authProviders/foo/../../bar",
		"projects/my-proj/locations/us-central1/authProviders/foo?x=1",
		"projects/my-proj/locations/us-central1/otherResource/foo",
		"../evil",
		"foo/bar",
	}
	for _, bad := range badIDs {
		if _, err := p.resolveAuthProviderResource(bad); err == nil {
			t.Fatalf("resolveAuthProviderResource(%q) succeeded, want error", bad)
		}
	}
	for _, good := range []string{
		"bq-auth",
		"projects/my-proj/locations/us-central1/authProviders/bq-auth",
		"projects/my-proj/locations/global/authProviders/bq-auth",
	} {
		if _, err := p.resolveAuthProviderResource(good); err != nil {
			t.Fatalf("resolveAuthProviderResource(%q) failed: %v", good, err)
		}
	}

	// O-4: Shared "agent" userId fallback must NEVER issue a 3LO consent challenge.
	_, err = p.Resolve(context.Background(), OBOContext{
		ServerName:             "oauth-mcp",
		AuthProviderID:         "bq-auth",
		AllowAgentUserFallback: true,
	})
	if !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("3LO consent on shared agent fallback = %v, want ErrUnauthenticated", err)
	}
}
