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
	// and OBO_USER_ASSERTION_JWT_AUDIENCE is parsed.
	cloudCfg, err := LoadFromEnv(func(k string) string {
		switch k {
		case "K_SERVICE":
			return "agent-harness"
		case "HANDS_MODE":
			return "cloudrun"
		case "OBO_USER_ASSERTION_JWT_AUDIENCE":
			return "https://bff.example"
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
}
