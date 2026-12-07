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

import "strings"

var allowedHarnessEnvKeys = map[string]struct{}{
	"PATH":                           {},
	"HOME":                           {},
	"USER":                           {},
	"LOGNAME":                        {},
	"LANG":                           {},
	"LC_ALL":                         {},
	"TZ":                             {},
	"TMPDIR":                         {},
	"SSL_CERT_FILE":                  {},
	"SSL_CERT_DIR":                   {},
	"NODE_EXTRA_CA_CERTS":            {},
	"AGENT_GATEWAY_ROOT_CERT":        {},
	"HTTP_PROXY":                     {},
	"HTTPS_PROXY":                    {},
	"NO_PROXY":                       {},
	"http_proxy":                     {},
	"https_proxy":                    {},
	"no_proxy":                       {},
	"AGY_ADC_AUTH":                   {},
	"GOOGLE_CLOUD_PROJECT":           {},
	"GOOGLE_CLOUD_LOCATION":          {},
	"GOOGLE_APPLICATION_CREDENTIALS": {},
	"CLOUDSDK_CONFIG":                {},
	"GCE_METADATA_HOST":              {},
	"GCE_METADATA_ROOT":              {},
	"GCE_METADATA_IP":                {},
	"GEMINI_API_KEY":                 {},
	"GOOGLE_API_KEY":                 {},
}

// SanitizedHarnessEnv filters the control-plane environment down to an explicit
// allowlist required by ACP Brain subprocesses (such as agy acp or pi-acp),
// preventing control-plane secrets (such as OBO_STS_CLIENT_SECRET) from leaking
// into the child process.
func SanitizedHarnessEnv(environ []string) []string {
	filtered := make([]string, 0, len(allowedHarnessEnvKeys))
	for _, kv := range environ {
		key, _, ok := strings.Cut(kv, "=")
		if !ok || key == "" {
			continue
		}
		if _, allowed := allowedHarnessEnvKeys[key]; allowed || strings.HasPrefix(key, "VERTEX_AI_") {
			filtered = append(filtered, kv)
		}
	}
	return filtered
}
