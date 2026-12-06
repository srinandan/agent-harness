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
	"context"
	"fmt"
	"sync"
)

// StaticFakeProvider is a deterministic in-memory OBOTokenProvider for local
// development and table-driven unit tests, supporting static tokens, expiry,
// and simulated 3LO ConsentRequiredError flows.
type StaticFakeProvider struct {
	mu           sync.RWMutex
	tokens       map[string]TokenResult // key: "subject|server" or "server"
	errs         map[string]error       // key: "subject|server" or "server"
	resolveFunc  func(ctx context.Context, req OBOContext) (TokenResult, error)
	finalizeFunc func(ctx context.Context, req FinalizeConsentRequest) error
}

// NewStaticFakeProvider constructs an empty deterministic fake OBO provider.
func NewStaticFakeProvider() *StaticFakeProvider {
	return &StaticFakeProvider{
		tokens: make(map[string]TokenResult),
		errs:   make(map[string]error),
	}
}

// Name returns "fake".
func (p *StaticFakeProvider) Name() string { return "fake" }

// SetToken configures a deterministic token for subject (or "" for any caller)
// and serverName.
func (p *StaticFakeProvider) SetToken(subject, serverName string, res TokenResult) {
	p.mu.Lock()
	defer p.mu.Unlock()
	key := fakeKey(subject, serverName)
	delete(p.errs, key)
	p.tokens[key] = res
}

// SetError configures a deterministic error (such as *ConsentRequiredError) for
// subject (or "" for any caller) and serverName.
func (p *StaticFakeProvider) SetError(subject, serverName string, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	key := fakeKey(subject, serverName)
	delete(p.tokens, key)
	p.errs[key] = err
}

// SetResolveFunc overrides resolution with a custom callback for dynamic test
// scenarios (for example, consent required on turn 1 and token issued on turn 2).
func (p *StaticFakeProvider) SetResolveFunc(fn func(ctx context.Context, req OBOContext) (TokenResult, error)) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.resolveFunc = fn
}

// SetFinalizeFunc configures a callback invoked by Finalize during 3LO tests.
func (p *StaticFakeProvider) SetFinalizeFunc(fn func(ctx context.Context, req FinalizeConsentRequest) error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.finalizeFunc = fn
}

// Finalize implements ConsentFinalizer for deterministic 3LO tests.
func (p *StaticFakeProvider) Finalize(ctx context.Context, req FinalizeConsentRequest) error {
	p.mu.RLock()
	fn := p.finalizeFunc
	p.mu.RUnlock()
	if fn != nil {
		return fn(ctx, req)
	}
	return nil
}

// Resolve looks up the configured token or error for (Caller.Subject, ServerName),
// falling back to a server-wide entry when no subject-specific entry exists.
func (p *StaticFakeProvider) Resolve(ctx context.Context, req OBOContext) (TokenResult, error) {
	p.mu.RLock()
	fn := p.resolveFunc
	p.mu.RUnlock()
	if fn != nil {
		return fn(ctx, req)
	}

	p.mu.RLock()
	defer p.mu.RUnlock()

	for _, key := range []string{fakeKey(req.Caller.Subject, req.ServerName), fakeKey("", req.ServerName)} {
		if err, ok := p.errs[key]; ok {
			return TokenResult{}, err
		}
		if tok, ok := p.tokens[key]; ok {
			return tok, nil
		}
	}
	return TokenResult{}, fmt.Errorf("fake obo provider: no credential configured for subject=%q server=%q", req.Caller.Subject, req.ServerName)
}

func fakeKey(subject, serverName string) string {
	return subject + "|" + serverName
}
