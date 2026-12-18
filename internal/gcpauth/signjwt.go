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

package gcpauth

import (
	"bytes"
	"container/list"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	defaultIAMCredentialsBaseURL = "https://iamcredentials.googleapis.com/v1" //nolint:gosec // G101: public GCP IAM Credentials API base URL, not a credential
	DefaultSignJWTTTL            = 60 * time.Second
	MinSignJWTTTL                = 15 * time.Second
	MaxSignJWTTTL                = 5 * time.Minute
	defaultSignJWTRefreshMargin  = 15 * time.Second
	defaultSignJWTCacheSize      = 1024
	maxSignJWTResponseBytes      = 64 << 10 // 64 KiB cap
)

// ServiceAccountJWTSignerConfig configures ServiceAccountJWTSigner.
type ServiceAccountJWTSignerConfig struct {
	// ServiceAccountEmail is the signing service account (JWT iss). When empty,
	// ResolveEmail (defaulting to MetadataServiceAccountEmail) resolves it on first use.
	ServiceAccountEmail string
	ResolveEmail        func(context.Context) (string, error)
	Audience            string
	TTL                 time.Duration // default 60s, clamped to [15s, 5m]
	RefreshMargin       time.Duration // default 15s (capped below TTL)
	MaxCacheEntries     int           // default 1024
	Endpoint            string        // optional override for testing
	Tokens              TokenProvider
	HTTPClient          *http.Client
	Now                 func() time.Time
}

type signedJWTCacheEntry struct {
	key       string
	token     string
	expiresAt time.Time
}

// ServiceAccountJWTSigner mints short-lived RS256 delegated user assertion JWTs
// via IAM Credentials API projects.serviceAccounts.signJwt and caches them per
// user in a bounded in-memory LRU map.
type ServiceAccountJWTSigner struct {
	resolveEmail  func(context.Context) (string, error)
	audience      string
	ttl           time.Duration
	refreshMargin time.Duration
	maxEntries    int
	endpoint      string
	tokens        TokenProvider
	httpClient    *http.Client
	nowFn         func() time.Time

	emailMu sync.Mutex
	email   string

	cacheMu sync.Mutex
	entries map[string]*list.Element
	lru     *list.List // front = most recently used
}

// ClampSignJWTTTL clamps d to [MinSignJWTTTL, MaxSignJWTTTL], defaulting 0 to DefaultSignJWTTTL.
func ClampSignJWTTTL(d time.Duration) time.Duration {
	if d == 0 {
		return DefaultSignJWTTTL
	}
	if d < MinSignJWTTTL {
		return MinSignJWTTTL
	}
	if d > MaxSignJWTTTL {
		return MaxSignJWTTTL
	}
	return d
}

// NewServiceAccountJWTSigner constructs a validated IAM signJwt signer.
func NewServiceAccountJWTSigner(cfg ServiceAccountJWTSignerConfig) (*ServiceAccountJWTSigner, error) {
	aud := strings.TrimSpace(cfg.Audience)
	if aud == "" {
		return nil, errors.New("service account jwt signer: audience is required")
	}
	email := strings.TrimSpace(cfg.ServiceAccountEmail)
	if email != "" && !IsServiceAccountEmail(email) {
		return nil, fmt.Errorf("service account jwt signer: invalid service account email %q", cfg.ServiceAccountEmail)
	}
	endpoint := strings.TrimSpace(cfg.Endpoint)
	if endpoint != "" {
		if err := ValidateEndpointURL(endpoint); err != nil {
			return nil, fmt.Errorf("service account jwt signer: invalid endpoint: %w", err)
		}
	}
	ttl := ClampSignJWTTTL(cfg.TTL)
	margin := cfg.RefreshMargin
	if margin <= 0 {
		margin = defaultSignJWTRefreshMargin
	}
	if margin >= ttl {
		margin = ttl / 4
	}
	maxEntries := cfg.MaxCacheEntries
	if maxEntries <= 0 {
		maxEntries = defaultSignJWTCacheSize
	}
	resolveEmail := cfg.ResolveEmail
	if resolveEmail == nil {
		resolveEmail = MetadataServiceAccountEmail
	}
	tokens := cfg.Tokens
	if tokens == nil {
		tokens = NewADCTokenProvider()
	}
	client := NoRedirectClient(cfg.HTTPClient, 10*time.Second)
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	return &ServiceAccountJWTSigner{
		email:         email,
		resolveEmail:  resolveEmail,
		audience:      aud,
		ttl:           ttl,
		refreshMargin: margin,
		maxEntries:    maxEntries,
		endpoint:      endpoint,
		tokens:        tokens,
		httpClient:    client,
		nowFn:         nowFn,
		entries:       make(map[string]*list.Element),
		lru:           list.New(),
	}, nil
}

// SignUserJWT returns a signed RS256 JWT asserting subject for cacheKey (for
// example Google Chat's "users/<digits>"), reusing a cached token until the
// configured refresh margin before expiry.
func (s *ServiceAccountJWTSigner) SignUserJWT(ctx context.Context, cacheKey, subject string) (string, error) {
	if err := validateDelegatedSubject(subject); err != nil {
		return "", fmt.Errorf("service account jwt signer: %w", err)
	}
	key := strings.TrimSpace(cacheKey)
	if key != "" {
		if tok, ok := s.getCached(key, s.nowFn()); ok {
			return tok, nil
		}
	}

	saEmail, err := s.serviceAccountEmail(ctx)
	if err != nil {
		return "", err
	}
	accessToken, err := s.tokens.AccessToken(ctx)
	if err != nil {
		return "", fmt.Errorf("service account jwt signer: fetch access token: %w", err)
	}
	if strings.TrimSpace(accessToken) == "" {
		return "", errors.New("service account jwt signer: empty access token")
	}

	now := s.nowFn().UTC()
	exp := now.Add(s.ttl)
	claimsJSON, err := json.Marshal(struct {
		Iss string `json:"iss"`
		Sub string `json:"sub"`
		Aud string `json:"aud"`
		Iat int64  `json:"iat"`
		Exp int64  `json:"exp"`
	}{
		Iss: saEmail,
		Sub: subject,
		Aud: s.audience,
		Iat: now.Unix(),
		Exp: exp.Unix(),
	})
	if err != nil {
		return "", fmt.Errorf("service account jwt signer: marshal claims: %w", err)
	}
	reqBody, err := json.Marshal(struct {
		Payload string `json:"payload"`
	}{
		Payload: string(claimsJSON),
	})
	if err != nil {
		return "", fmt.Errorf("service account jwt signer: marshal request: %w", err)
	}

	endpoint := s.endpoint
	if endpoint == "" {
		endpoint = defaultIAMCredentialsBaseURL + "/projects/-/serviceAccounts/" + url.PathEscape(saEmail) + ":signJwt"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(reqBody))
	if err != nil {
		return "", fmt.Errorf("service account jwt signer: build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	ApplyAuthHeaders(req, accessToken, "")

	resp, err := s.httpClient.Do(req) //nolint:gosec // G704: endpoint is constant IAM Credentials API or validated at signer construction
	if err != nil {
		return "", fmt.Errorf("service account jwt signer: signJwt request failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxSignJWTResponseBytes+1))
	if err != nil {
		return "", fmt.Errorf("service account jwt signer: read signJwt response: %w", err)
	}
	if len(raw) > maxSignJWTResponseBytes {
		return "", fmt.Errorf("service account jwt signer: signJwt response exceeds %d bytes", maxSignJWTResponseBytes)
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("service account jwt signer: signJwt returned HTTP %d", resp.StatusCode)
	}

	var parsed struct {
		SignedJWT string `json:"signedJwt"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return "", fmt.Errorf("service account jwt signer: decode signJwt response: %w", err)
	}
	signed := strings.TrimSpace(parsed.SignedJWT)
	if signed == "" {
		return "", errors.New("service account jwt signer: signJwt returned empty token")
	}

	if key != "" {
		s.putCached(key, signed, exp)
	}
	return signed, nil
}

// Evict removes a single user's cached JWT (for example when removed from a DM).
func (s *ServiceAccountJWTSigner) Evict(cacheKey string) {
	if s == nil {
		return
	}
	key := strings.TrimSpace(cacheKey)
	if key == "" {
		return
	}
	s.cacheMu.Lock()
	if elem, ok := s.entries[key]; ok {
		s.lru.Remove(elem)
		delete(s.entries, key)
	}
	s.cacheMu.Unlock()
}

// Clear drops all cached JWTs (for example when removed from a shared space).
func (s *ServiceAccountJWTSigner) Clear() {
	if s == nil {
		return
	}
	s.cacheMu.Lock()
	clear(s.entries)
	s.lru.Init()
	s.cacheMu.Unlock()
}

func (s *ServiceAccountJWTSigner) serviceAccountEmail(ctx context.Context) (string, error) {
	s.emailMu.Lock()
	defer s.emailMu.Unlock()
	if s.email != "" {
		return s.email, nil
	}
	email, err := s.resolveEmail(ctx)
	if err != nil {
		return "", fmt.Errorf("service account jwt signer: resolve service account email: %w", err)
	}
	email = strings.TrimSpace(email)
	if !IsServiceAccountEmail(email) {
		return "", errors.New("service account jwt signer: resolved service account email is invalid")
	}
	s.email = email
	return email, nil
}

func (s *ServiceAccountJWTSigner) getCached(key string, now time.Time) (string, bool) {
	s.cacheMu.Lock()
	defer s.cacheMu.Unlock()
	elem, ok := s.entries[key]
	if !ok {
		return "", false
	}
	entry := elem.Value.(signedJWTCacheEntry)
	if !now.Add(s.refreshMargin).Before(entry.expiresAt) {
		s.lru.Remove(elem)
		delete(s.entries, key)
		return "", false
	}
	s.lru.MoveToFront(elem)
	return entry.token, true
}

func (s *ServiceAccountJWTSigner) putCached(key, token string, expiresAt time.Time) {
	s.cacheMu.Lock()
	defer s.cacheMu.Unlock()
	entry := signedJWTCacheEntry{key: key, token: token, expiresAt: expiresAt}
	if elem, ok := s.entries[key]; ok {
		elem.Value = entry
		s.lru.MoveToFront(elem)
		return
	}
	if s.lru.Len() >= s.maxEntries {
		if oldest := s.lru.Back(); oldest != nil {
			oldEntry := oldest.Value.(signedJWTCacheEntry)
			delete(s.entries, oldEntry.key)
			s.lru.Remove(oldest)
		}
	}
	s.entries[key] = s.lru.PushFront(entry)
}
