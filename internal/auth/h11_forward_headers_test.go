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
	"slices"
	"strings"
	"testing"
)

func TestValidateForwardHeaderAndNormalize(t *testing.T) {
	got, err := ValidateForwardHeader("  x-reviewer-scope-token ")
	if err != nil || got != "X-Reviewer-Scope-Token" {
		t.Fatalf("ValidateForwardHeader valid = (%q, %v), want (X-Reviewer-Scope-Token, nil)", got, err)
	}

	reserved := []string{
		"Authorization",
		"authorization",
		"Proxy-Authorization",
		"X-Serverless-Authorization",
		"X-User-Assertion",
		"X-Goog-IAP-JWT-Assertion",
		"X-Goog-Authenticated-User-Email",
		"X-Goog-Authenticated-User-Id",
		"X-Goog-Api-Key",
		"Metadata-Flavor",
		"Cookie",
		"Set-Cookie",
		"Host",
		"Content-Length",
		"Transfer-Encoding",
		"Connection",
		"Keep-Alive",
		"Proxy-Authenticate",
		"TE",
		"Trailer",
		"Upgrade",
		"Accept-Encoding",
		"X-Agent-Harness-Proxy-Token",
		"X-Harness-Proxy-Token",
		"Mcp-Session-Id",
		"Traceparent",
		"Tracestate",
		"Forwarded",
		"X-Forwarded-For",
		"x-forwarded-proto",
		"X-Forwarded-Host",
	}
	for _, h := range reserved {
		if canon, err := ValidateForwardHeader(h); err == nil {
			t.Errorf("ValidateForwardHeader(%q) = %q, want error", h, canon)
		}
	}

	invalid := []string{
		"",
		"   ",
		"X-Bad Header",
		"X-Bad:Colon",
		"X-Bad\r\n",
		"X-Bad\n",
		"X-Bad\r",
		"X-Bad\x00",
		"X-Bad(Paren)",
		"X-Bad/Slash",
		"X-Bad\tTab",
		"X-NonASCII-\u00e9",
	}
	for _, h := range invalid {
		if canon, err := ValidateForwardHeader(h); err == nil {
			t.Errorf("ValidateForwardHeader(%q) = %q, want error", h, canon)
		}
	}

	norm, err := NormalizeForwardHeaders([]string{
		"x-reviewer-scope-token",
		"X-Reviewer-Scope-Token",
		"x-alpha-context",
	}, "x-custom-assertion")
	if err != nil {
		t.Fatalf("NormalizeForwardHeaders: %v", err)
	}
	want := []string{"X-Alpha-Context", "X-Reviewer-Scope-Token"}
	if !slices.Equal(norm, want) {
		t.Fatalf("NormalizeForwardHeaders = %v, want %v", norm, want)
	}

	if _, err := NormalizeForwardHeaders([]string{"X-Custom-Assertion"}, "x-custom-assertion"); err == nil {
		t.Fatal("NormalizeForwardHeaders allowed extraReserved header, want error")
	}

	if empty, err := NormalizeForwardHeaders(nil); err != nil || empty != nil {
		t.Fatalf("NormalizeForwardHeaders(nil) = (%v, %v), want (nil, nil)", empty, err)
	}
}

func TestValidateForwardHeaderValue(t *testing.T) {
	if err := ValidateForwardHeaderValue(""); err != nil {
		t.Fatalf("empty value rejected: %v", err)
	}
	if err := ValidateForwardHeaderValue(strings.Repeat("a", MaxForwardedHeaderValueBytes)); err != nil {
		t.Fatalf("max-length value rejected: %v", err)
	}
	secretLong := "secret-" + strings.Repeat("b", MaxForwardedHeaderValueBytes)
	if err := ValidateForwardHeaderValue(secretLong); err == nil {
		t.Fatal("oversized value accepted, want error")
	} else if strings.Contains(err.Error(), "secret-") {
		t.Fatalf("error echoed header value: %v", err)
	}
	for _, bad := range []string{"secret\rval", "secret\nval", "secret\r\nval", "secret\x00val", "secret\r\n"} {
		err := ValidateForwardHeaderValue(bad)
		if err == nil {
			t.Errorf("ValidateForwardHeaderValue(%q) = nil, want error", bad)
			continue
		}
		if strings.Contains(err.Error(), "secret") {
			t.Errorf("ValidateForwardHeaderValue(%q) leaked value in error: %v", bad, err)
		}
	}
}
