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
	"testing"

	"github.com/srinandan/agent-harness/internal/gcpauth"
)

func TestTrack3_M02_AuthManagerLocationEnforcedWithoutProjectID(t *testing.T) {
	p, err := NewAuthManagerProvider(AuthManagerConfig{
		Location: "us-central1",
		Tokens:   gcpauth.StaticTokenProvider("adc-tok"),
	})
	if err != nil {
		t.Fatalf("NewAuthManagerProvider: %v", err)
	}

	if _, err := p.resolveAuthProviderResource("projects/any-proj/locations/europe-west1/authProviders/foo"); err == nil {
		t.Fatal("expected cross-location auth provider to be rejected even when ProjectID is empty")
	}
	for _, good := range []string{
		"projects/any-proj/locations/us-central1/authProviders/foo",
		"projects/any-proj/locations/global/authProviders/foo",
	} {
		if _, err := p.resolveAuthProviderResource(good); err != nil {
			t.Fatalf("resolveAuthProviderResource(%q) failed: %v", good, err)
		}
	}
}
