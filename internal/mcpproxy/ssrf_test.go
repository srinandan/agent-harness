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

package mcpproxy

import (
	"context"
	"net/netip"
	"strings"
	"testing"
)

func TestValidateUpstreamURLAndDialTimeSSRF(t *testing.T) {
	proxy, err := StartProxy(Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = proxy.Close(context.Background()) })

	for _, badURL := range []string{
		"http://example.com/mcp",
		"http://169.254.169.254/computeMetadata/v1/",
		"https://169.254.169.254/mcp",
		"https://metadata.google.internal/mcp",
		"https://metadata.google.internal./computeMetadata/v1/",
		"https://metadata.goog./",
		"https://metadata./",
		"https://0.0.0.0/mcp",
		"https://0.0.0.1/mcp",
		"https://10.0.0.1/mcp",
		"https://100.64.0.1/mcp",
		"https://172.16.0.10/mcp",
		"https://192.168.1.20/mcp",
		"https://240.0.0.1/mcp",
		"https://[fd00::1]/mcp",
		"https://[::ffff:169.254.169.254]/mcp",
		"https://[::ffff:0:127.0.0.1]/mcp",
		"https://[64:ff9b::169.254.169.254]/mcp",
		"https://[64:ff9b:1::10.0.0.1]/mcp",
		"https://user:pass@example.com/mcp",
		"https://user@example.com/mcp",
	} {
		if _, err := validateUpstreamURL(badURL); err == nil {
			t.Fatalf("validateUpstreamURL(%q) = nil, want error", badURL)
		}
		if _, err := proxy.EndpointForSession("sess_url_check1", UpstreamSpec{
			Name: "bad",
			URL:  badURL,
		}); err == nil {
			t.Fatalf("EndpointForSession(%q) = nil, want error", badURL)
		}
	}

	// Dial-time resolved IP checks block DNS names resolving to private,
	// link-local, CGNAT, or loopback IPs.
	for _, tc := range []struct {
		host string
		ip   string
	}{
		{"rebind-private.example.com", "10.0.0.5"},
		{"rebind-metadata.example.com", "169.254.169.254"},
		{"rebind-cgnat.example.com", "100.64.1.2"},
		{"rebind-loopback.example.com", "127.0.0.1"},
		{"rebind-v4mapped.example.com", "::ffff:169.254.169.254"},
	} {
		tr := newSafeProxyTransport(func(_ context.Context, _ string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr(tc.ip)}, nil
		})
		if _, err := tr.DialContext(context.Background(), "tcp", tc.host+":443"); err == nil || !strings.Contains(err.Error(), "denied") {
			t.Fatalf("DialContext(%s -> %s) = %v, want denied", tc.host, tc.ip, err)
		}
	}

	// On Cloud Run (K_SERVICE set), loopback http:// and https:// are rejected.
	t.Setenv("K_SERVICE", "agent-harness")
	for _, loopbackURL := range []string{"http://localhost:8080/mcp", "http://127.0.0.1:8080/mcp", "https://127.0.0.1/mcp"} {
		if _, err := validateUpstreamURL(loopbackURL); err == nil {
			t.Fatalf("validateUpstreamURL(%q) under K_SERVICE = nil, want error", loopbackURL)
		}
	}
}

func TestSSRFAndSafeTransport(t *testing.T) {
	tr := newSafeProxyTransport(nil)
	if tr.Proxy != nil {
		t.Fatal("expected tr.Proxy == nil")
	}
	if tr.ResponseHeaderTimeout <= 0 {
		t.Fatalf("expected bounded ResponseHeaderTimeout, got %v", tr.ResponseHeaderTimeout)
	}

	for _, ip := range []string{
		"0.0.0.1",
		"0.1.2.3",
		"240.0.0.1",
		"255.255.255.254",
		"64:ff9b::169.254.169.254",
		"64:ff9b:1::10.0.0.1",
		"::ffff:0:127.0.0.1",
	} {
		addr := netip.MustParseAddr(ip)
		if !isDisallowedUpstreamIP(addr, true) {
			t.Fatalf("expected IP %s to be disallowed", ip)
		}
	}
}
