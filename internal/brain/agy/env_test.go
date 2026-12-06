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

package agy

import (
	"slices"
	"strings"
	"testing"

	"github.com/srinandan/agent-harness/internal/brain/acp"
)

func TestSanitizedHarnessEnvStripsControlPlaneSecrets(t *testing.T) {
	in := []string{
		"PATH=/usr/local/bin:/usr/bin",
		"HOME=/tmp",
		"GOOGLE_CLOUD_PROJECT=demo-proj",
		"AGY_ADC_AUTH=true",
		"VERTEX_AI_ENDPOINT=https://aiplatform.googleapis.com",
		"OBO_STS_CLIENT_SECRET=super-secret-sts",
		"OBO_STS_CLIENT_ID=client-123",
		"GEAP_AGENT_ENGINE_ID=9999",
		"MODEL_ARMOR_TEMPLATE=projects/p/locations/l/templates/t",
		"UNRELATED_SECRET=must-not-leak",
	}

	got := SanitizedHarnessEnv(in)

	for _, want := range []string{
		"PATH=/usr/local/bin:/usr/bin",
		"HOME=/tmp",
		"GOOGLE_CLOUD_PROJECT=demo-proj",
		"AGY_ADC_AUTH=true",
		"VERTEX_AI_ENDPOINT=https://aiplatform.googleapis.com",
	} {
		if !slices.Contains(got, want) {
			t.Fatalf("SanitizedHarnessEnv missing allowlisted %q; got %v", want, got)
		}
	}
	for _, forbidden := range []string{
		"OBO_STS_CLIENT_SECRET",
		"OBO_STS_CLIENT_ID",
		"GEAP_AGENT_ENGINE_ID",
		"MODEL_ARMOR_TEMPLATE",
		"UNRELATED_SECRET",
	} {
		for _, kv := range got {
			if strings.HasPrefix(kv, forbidden+"=") {
				t.Fatalf("SanitizedHarnessEnv leaked %q in %v", kv, got)
			}
		}
	}
}

func TestInvalidateClientIgnoresStaleClient(t *testing.T) {
	a := NewAdapter(Options{Binary: "agy"})
	stale := &acp.Client{}
	fresh := &acp.Client{}

	a.mu.Lock()
	a.client = fresh
	a.sessions["sess-1"] = &activeSession{acpID: "acp-1"}
	a.mu.Unlock()

	// Invalidating a stale client must NOT wipe the newly restarted healthy client.
	a.invalidateClient(stale)
	a.mu.Lock()
	if a.client != fresh || len(a.sessions) != 1 {
		a.mu.Unlock()
		t.Fatalf("invalidateClient(stale) unexpectedly wiped fresh client/sessions")
	}
	a.mu.Unlock()

	// Invalidating the current client clears it cleanly.
	a.invalidateClient(fresh)
	a.mu.Lock()
	if a.client != nil || len(a.sessions) != 0 {
		a.mu.Unlock()
		t.Fatalf("invalidateClient(fresh) failed to clear client/sessions")
	}
	a.mu.Unlock()
}
