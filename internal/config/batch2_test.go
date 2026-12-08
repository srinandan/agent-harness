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

package config

import (
	"strings"
	"testing"
)

func TestBatch2ListenAddrAndCloudRunLocalHandsGuard(t *testing.T) {
	// H-3: Off Cloud Run (K_SERVICE unset), LISTEN_ADDR defaults to 127.0.0.1.
	localCfg, err := LoadFromEnv(func(k string) string { return "" })
	if err != nil {
		t.Fatalf("local LoadFromEnv failed: %v", err)
	}
	if localCfg.ListenAddr != "127.0.0.1" {
		t.Fatalf("local ListenAddr = %q, want 127.0.0.1", localCfg.ListenAddr)
	}

	// H-3: On Cloud Run (K_SERVICE set), HANDS_MODE=local is rejected.
	_, err = LoadFromEnv(func(k string) string {
		if k == "K_SERVICE" {
			return "agent-harness"
		}
		if k == "HANDS_MODE" {
			return "local"
		}
		return ""
	})
	if err == nil || !strings.Contains(err.Error(), "HANDS_MODE=local is disallowed on Cloud Run") {
		t.Fatalf("expected Cloud Run local hands rejection, got %v", err)
	}

	// On Cloud Run with HANDS_MODE=cloudrun, LISTEN_ADDR defaults to "" (all interfaces)
	// and paired BFF assertion settings + ALLOWED_ORIGINS are parsed.
	cloudCfg, err := LoadFromEnv(func(k string) string {
		switch k {
		case "K_SERVICE":
			return "agent-harness"
		case "HANDS_MODE":
			return "cloudrun"
		case "IAP_VERIFY_JWT_AUDIENCE":
			return "/projects/123/locations/us-central1/services/agent-harness"
		case "OBO_TRUSTED_ASSERTION_SUBJECTS":
			return "bff@demo.iam.gserviceaccount.com"
		case "OBO_USER_ASSERTION_JWT_AUDIENCE":
			return "https://bff.example"
		case "ALLOWED_ORIGINS":
			return "https://ui.example/, https://admin.example"
		default:
			return ""
		}
	})
	if err != nil {
		t.Fatalf("cloudrun LoadFromEnv failed: %v", err)
	}
	if cloudCfg.ListenAddr != "" {
		t.Fatalf("cloudrun ListenAddr = %q, want empty", cloudCfg.ListenAddr)
	}
	if cloudCfg.OBOUserAssertionJWTAudience != "https://bff.example" {
		t.Fatalf("OBOUserAssertionJWTAudience = %q, want https://bff.example", cloudCfg.OBOUserAssertionJWTAudience)
	}
	if len(cloudCfg.AllowedOrigins) != 2 || cloudCfg.AllowedOrigins[0] != "https://ui.example" || cloudCfg.AllowedOrigins[1] != "https://admin.example" {
		t.Fatalf("AllowedOrigins = %v", cloudCfg.AllowedOrigins)
	}

	// I-1 & I-2: BFF allowlist and audience must either both be set or both be empty.
	for _, tc := range []struct {
		name string
		env  map[string]string
		want string
	}{
		{
			name: "allowlist without audience rejected",
			env: map[string]string{
				"IAP_VERIFY_JWT_AUDIENCE":        "/projects/123/locations/us-central1/services/agent-harness",
				"OBO_TRUSTED_ASSERTION_SUBJECTS": "bff@demo.iam.gserviceaccount.com",
			},
			want: "both be set or both be empty",
		},
		{
			name: "audience without allowlist rejected",
			env: map[string]string{
				"IAP_VERIFY_JWT_AUDIENCE":         "/projects/123/locations/us-central1/services/agent-harness",
				"OBO_USER_ASSERTION_JWT_AUDIENCE": "https://bff.example",
			},
			want: "both be set or both be empty",
		},
		{
			name: "both set without primary caller verifier rejected",
			env: map[string]string{
				"OBO_TRUSTED_ASSERTION_SUBJECTS":  "bff@demo.iam.gserviceaccount.com",
				"OBO_USER_ASSERTION_JWT_AUDIENCE": "https://bff.example",
			},
			want: "CALLER_VERIFY_JWT_AUDIENCE or IAP_VERIFY_JWT_AUDIENCE is required",
		},
		{
			name: "invalid ALLOWED_ORIGINS rejected",
			env: map[string]string{
				"ALLOWED_ORIGINS": "https://ui.example/with-path",
			},
			want: "invalid ALLOWED_ORIGINS",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := LoadFromEnv(func(k string) string { return tc.env[k] })
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want substring %q", err, tc.want)
			}
		})
	}
}
