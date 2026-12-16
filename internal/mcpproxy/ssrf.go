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
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"time"
)

var disallowedUpstreamPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),       // RFC 1122 "this network"
	netip.MustParsePrefix("100.64.0.0/10"),   // RFC 6598 CGNAT
	netip.MustParsePrefix("198.18.0.0/15"),   // RFC 2544 benchmarking
	netip.MustParsePrefix("240.0.0.0/4"),     // RFC 1112 reserved / future use
	netip.MustParsePrefix("64:ff9b::/96"),    // RFC 6052 NAT64 well-known prefix
	netip.MustParsePrefix("64:ff9b:1::/48"),  // RFC 8215 NAT64 local-use prefix
	netip.MustParsePrefix("::ffff:0:0:0/96"), // RFC 2765 IPv4-translated addresses
}

func isCloudRunRuntime() bool {
	return strings.TrimSpace(os.Getenv("K_SERVICE")) != ""
}

func isDisallowedUpstreamIP(addr netip.Addr, allowLoopback bool) bool {
	if !addr.IsValid() {
		return true
	}
	a := addr.Unmap()
	if a.IsLoopback() {
		return !allowLoopback
	}
	if a.IsUnspecified() || a.IsMulticast() || a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() || a.IsPrivate() {
		return true
	}
	for _, prefix := range disallowedUpstreamPrefixes {
		if prefix.Contains(a) {
			return true
		}
	}
	return false
}

func isExplicitLoopbackHost(host string) bool {
	h := strings.TrimRight(strings.ToLower(strings.TrimSpace(host)), ".")
	if h == "localhost" {
		return true
	}
	addr, err := netip.ParseAddr(h)
	return err == nil && addr.Unmap().IsLoopback()
}

type ipLookupFunc func(ctx context.Context, host string) ([]netip.Addr, error)

func newSafeProxyTransport(lookup ipLookupFunc) *http.Transport {
	var tr *http.Transport
	if dt, ok := http.DefaultTransport.(*http.Transport); ok {
		tr = dt.Clone()
	} else {
		tr = &http.Transport{}
	}
	tr.Proxy = nil
	tr.MaxIdleConns = 100
	tr.MaxIdleConnsPerHost = 32
	tr.IdleConnTimeout = 90 * time.Second
	tr.ResponseHeaderTimeout = 30 * time.Second
	dialer := &net.Dialer{
		Timeout:   30 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	if lookup == nil {
		lookup = func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		}
	}
	tr.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, fmt.Errorf("invalid upstream address %q: %w", address, err)
		}
		normHost := strings.TrimRight(strings.ToLower(strings.TrimSpace(host)), ".")
		if normHost == "metadata.google.internal" || normHost == "metadata.goog" || normHost == "metadata" {
			return nil, errors.New("metadata host denied")
		}
		allowLoopback := !isCloudRunRuntime() && isExplicitLoopbackHost(normHost)

		var addrs []netip.Addr
		if literal, parseErr := netip.ParseAddr(normHost); parseErr == nil {
			addrs = []netip.Addr{literal}
		} else {
			resolved, lookupErr := lookup(ctx, normHost)
			if lookupErr != nil {
				return nil, lookupErr
			}
			if len(resolved) == 0 {
				return nil, fmt.Errorf("no IP addresses resolved for %q", normHost)
			}
			addrs = resolved
		}

		// Reject if any resolved IP falls into a disallowed range, then dial
		// the validated IP literal directly to prevent DNS-rebinding TOCTOU.
		for _, a := range addrs {
			if isDisallowedUpstreamIP(a, allowLoopback) {
				return nil, fmt.Errorf("upstream IP %s denied", a.Unmap().String())
			}
		}
		var lastErr error
		for _, a := range addrs {
			conn, dialErr := dialer.DialContext(ctx, network, net.JoinHostPort(a.Unmap().String(), port))
			if dialErr == nil {
				return conn, nil
			}
			lastErr = dialErr
		}
		return nil, lastErr
	}
	return tr
}

func validateUpstreamURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return nil, errors.New("malformed url")
	}
	if u.User != nil {
		return nil, errors.New("userinfo not allowed in upstream url")
	}
	host := strings.TrimRight(strings.ToLower(strings.TrimSpace(u.Hostname())), ".")
	if host == "" {
		return nil, errors.New("missing host")
	}
	if host == "metadata.google.internal" || host == "metadata.goog" || host == "metadata" {
		return nil, errors.New("metadata host denied")
	}
	isLoopback := isExplicitLoopbackHost(host)
	allowLoopback := !isCloudRunRuntime() && isLoopback
	if addr, parseErr := netip.ParseAddr(host); parseErr == nil {
		if isDisallowedUpstreamIP(addr, allowLoopback) {
			return nil, errors.New("disallowed target IP")
		}
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		if isLoopback && isCloudRunRuntime() {
			return nil, errors.New("loopback upstream denied on Cloud Run")
		}
		return u, nil
	case "http":
		if !allowLoopback {
			return nil, errors.New("remote MCP upstream must use https")
		}
		return u, nil
	default:
		return nil, fmt.Errorf("unsupported scheme %q", u.Scheme)
	}
}

func hasTraversalSegment(rawPath string) bool {
	if rawPath == "" {
		return false
	}
	decoded, err := url.PathUnescape(rawPath)
	if err != nil {
		return true
	}
	for _, candidate := range []string{rawPath, decoded} {
		normalized := strings.ReplaceAll(candidate, "\\", "/")
		for _, seg := range strings.Split(normalized, "/") {
			if seg == ".." {
				return true
			}
		}
	}
	return false
}

func buildUpstreamURL(base *url.URL, rest, rawQuery string) string {
	u := *base
	if rest != "" {
		basePath := strings.TrimRight(u.Path, "/")
		u.Path = basePath + "/" + strings.TrimLeft(rest, "/")
	}
	if rawQuery != "" {
		if u.RawQuery == "" {
			u.RawQuery = rawQuery
		} else {
			u.RawQuery = u.RawQuery + "&" + rawQuery
		}
	}
	return u.String()
}
