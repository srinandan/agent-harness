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

package acp

import (
	"slices"
	"strings"
	"testing"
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
		"MALFORMED_NO_EQUALS",
		"=empty-key",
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
