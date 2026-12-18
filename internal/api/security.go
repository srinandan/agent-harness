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

package api

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"html/template"
	"mime"
	"net/http"
	"net/url"
	"strings"
)

const authConsentCSRFCookie = "ah_consent_csrf"

var (
	errUntrustedAssertionCaller = errors.New("caller is not authorized to supply delegated user assertions")
	errAmbiguousAssertionCaller = errors.New("caller matches multiple trusted assertion verifier entries")
	errMissingUserAssertion     = errors.New("delegated user assertion header is required for trusted assertion callers")
	errMultipleContinueURI      = errors.New("multiple X-Auth-Continue-URI headers are not allowed")
	errForbiddenContinueURI     = errors.New("caller is not authorized to specify X-Auth-Continue-URI")
	errUnlistedContinueURI      = errors.New("X-Auth-Continue-URI is not in the configured allowlist")
)

const directCallerForbiddenMessage = "direct callers are restricted to auth callback endpoints"

type authCallbackConfirmData struct {
	TargetLabel           string
	CSRFToken             string
	SessionID             string
	UID                   string
	AuthProviderID        string
	UserIDValidationState string
	ConsentNonce          string
}

var authCallbackConfirmTemplate = template.Must(template.New("auth_callback_confirm").Parse(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Confirm Authorization</title>
<style>
body { font-family: system-ui, -apple-system, sans-serif; max-width: 32rem; margin: 4rem auto; padding: 0 1rem; color: #1f2937; }
button { background: #1a73e8; color: #fff; border: 0; border-radius: 6px; padding: 0.65rem 1.25rem; font-size: 1rem; cursor: pointer; }
button:hover { background: #1557b0; }
</style>
</head>
<body>
<h1>Confirm authorization</h1>
<p>Click below to complete sign-in for <strong>{{.TargetLabel}}</strong> and save your credentials.</p>
<form method="POST" action="/v1/auth/finalize">
  <input type="hidden" name="csrf_token" value="{{.CSRFToken}}">
  <input type="hidden" name="session_id" value="{{.SessionID}}">
  <input type="hidden" name="uid" value="{{.UID}}">
  <input type="hidden" name="auth_provider_id" value="{{.AuthProviderID}}">
  <input type="hidden" name="user_id_validation_state" value="{{.UserIDValidationState}}">
  <input type="hidden" name="consent_nonce" value="{{.ConsentNonce}}">
  <button type="submit">Confirm and complete sign-in</button>
</form>
</body>
</html>`))

func (s *Server) isAllowedOrigin(r *http.Request, rawOrigin string) bool {
	originNorm, originURL, ok := normalizeOrigin(rawOrigin)
	if !ok {
		return false
	}
	for _, allowed := range s.deps.AllowedOrigins {
		if norm, _, valid := normalizeOrigin(allowed); valid && norm == originNorm {
			return true
		}
	}
	if pub := strings.TrimSpace(s.deps.PublicBaseURL); pub != "" {
		if pubNorm, _, valid := normalizeOrigin(pub); valid && pubNorm == originNorm {
			return true
		}
	}
	reqHost := strings.TrimSpace(r.Host)
	if reqHost == "" {
		return false
	}
	reqScheme := "http"
	if s.isHTTPSRequest(r) {
		reqScheme = "https"
	}
	if !strings.EqualFold(originURL.Scheme, reqScheme) || !strings.EqualFold(originURL.Host, reqHost) {
		return false
	}
	if !s.hasCallerVerifier() {
		return isLoopbackHost(originURL.Hostname())
	}
	return true
}

func normalizeOrigin(raw string) (string, *url.URL, bool) {
	trimmed := strings.TrimRight(strings.TrimSpace(raw), "/")
	if trimmed == "" || strings.EqualFold(trimmed, "null") {
		return "", nil, false
	}
	u, err := url.Parse(trimmed)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", nil, false
	}
	return strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host), u, true
}

func (s *Server) isHTTPSRequest(r *http.Request) bool {
	if r.TLS != nil || strings.HasPrefix(strings.ToLower(strings.TrimSpace(s.deps.PublicBaseURL)), "https://") {
		return true
	}
	proto, ok := forwardedProto(r)
	return ok && proto == "https"
}

// forwardedProto returns the rightmost comma-separated X-Forwarded-Proto entry
// when it is "http" or "https" (case-insensitive), normalized to lowercase.
func forwardedProto(r *http.Request) (string, bool) {
	vals := r.Header.Values("X-Forwarded-Proto")
	if len(vals) == 0 {
		return "", false
	}
	last := vals[len(vals)-1]
	if i := strings.LastIndexByte(last, ','); i >= 0 {
		last = last[i+1:]
	}
	proto := strings.TrimSpace(last)
	switch {
	case strings.EqualFold(proto, "https"):
		return "https", true
	case strings.EqualFold(proto, "http"):
		return "http", true
	default:
		return "", false
	}
}

func isLoopbackHost(host string) bool {
	return strings.EqualFold(host, "localhost") || host == "127.0.0.1" || host == "::1"
}

func requireJSONContentType(w http.ResponseWriter, r *http.Request, allowEmptyBody bool) bool {
	rawCT := strings.TrimSpace(r.Header.Get("Content-Type"))
	if rawCT == "" {
		if allowEmptyBody && (r.Body == nil || r.ContentLength == 0) {
			return true
		}
		writeError(w, http.StatusUnsupportedMediaType, "unsupported_media_type", "Content-Type must be application/json")
		return false
	}
	mediaType, _, err := mime.ParseMediaType(rawCT)
	if err != nil || !strings.EqualFold(mediaType, "application/json") {
		writeError(w, http.StatusUnsupportedMediaType, "unsupported_media_type", "Content-Type must be application/json")
		return false
	}
	return true
}

func generateCSRFToken() (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}
