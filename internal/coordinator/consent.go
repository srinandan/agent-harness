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

package coordinator

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/srinandan/agent-harness/internal/auth"
	"github.com/srinandan/agent-harness/internal/state"
)

const defaultPendingConsentTTL = 15 * time.Minute

// PendingConsent stores durable 3LO consent handshake metadata persisted on a
// session while awaiting caller finalization.
type PendingConsent struct {
	ServerName     string    `json:"server_name,omitempty"`
	AuthProviderID string    `json:"auth_provider_id,omitempty"`
	ConsentNonce   string    `json:"consent_nonce,omitempty"`
	UID            string    `json:"uid,omitempty"`
	CreatedAt      time.Time `json:"created_at,omitzero"`
	ExpiresAt      time.Time `json:"expires_at,omitzero"`
}

// FinalizeConsentInput carries parameters for completing a 3LO consent flow.
type FinalizeConsentInput struct {
	SessionID             string
	UID                   string
	AuthProviderID        string
	UserIDValidationState string
	ConsentNonce          string
	RequireConsentNonce   bool // true for programmatic POST /v1/auth/finalize; false for browser redirect callback with uid
	RequirePendingConsent bool // true for GET /v1/auth/callback so unsolicited callbacks cannot render arbitrary providers
	Caller                auth.CallerIdentity
}

// PendingConsentFromSession decodes durable 3LO consent metadata stored in
// sess.State["pending_consent"], if present.
func PendingConsentFromSession(sess state.Session) (PendingConsent, bool) {
	if sess.State == nil {
		return PendingConsent{}, false
	}
	raw, ok := sess.State[stateKeyPendingConsent]
	if !ok || raw == nil {
		return PendingConsent{}, false
	}
	data, err := json.Marshal(raw)
	if err != nil {
		return PendingConsent{}, false
	}
	var p PendingConsent
	if err := json.Unmarshal(data, &p); err != nil {
		return PendingConsent{}, false
	}
	if strings.TrimSpace(p.ConsentNonce) == "" && strings.TrimSpace(p.AuthProviderID) == "" {
		return PendingConsent{}, false
	}
	return p, true
}

func (c *Coordinator) savePendingConsent(ctx context.Context, sessionID string, ce auth.ConsentRequiredError) {
	if strings.TrimSpace(ce.ConsentNonce) == "" && strings.TrimSpace(ce.AuthProviderID) == "" {
		return
	}
	now := time.Now().UTC()
	if err := c.deps.Sessions.UpdateSessionState(ctx, sessionID, map[string]any{
		stateKeyPendingConsent: PendingConsent{
			ServerName:     strings.TrimSpace(ce.ServerName),
			AuthProviderID: strings.TrimSpace(ce.AuthProviderID),
			ConsentNonce:   strings.TrimSpace(ce.ConsentNonce),
			UID:            strings.TrimSpace(ce.UID),
			CreatedAt:      now,
			ExpiresAt:      now.Add(defaultPendingConsentTTL),
		},
	}); err != nil {
		c.deps.Logger.WarnContext(ctx, "persist pending consent failed", "session_id", sessionID, "error", err)
	}
}

// ResolvedPendingConsent holds validated consent parameters ready for
// confirmation or finalization without mutating provider or session state.
type ResolvedPendingConsent struct {
	SessionID             string
	ServerName            string
	UID                   string
	AuthProviderID        string
	ConsentNonce          string
	UserIDValidationState string
}

// ResolvePendingConsent validates caller identity, session ownership, and
// pending consent metadata without finalizing credentials or mutating state.
// Used by read-only GET /v1/auth/callback confirmation rendering as well as
// FinalizeConsent.
func (c *Coordinator) ResolvePendingConsent(ctx context.Context, in FinalizeConsentInput) (ResolvedPendingConsent, error) {
	if !c.hasMCPProxy() {
		return ResolvedPendingConsent{}, &Error{Code: "not_implemented", Kind: KindNotImplemented, Message: "OBO consent finalization is not enabled"}
	}
	if strings.TrimSpace(in.Caller.Subject) == "" {
		return ResolvedPendingConsent{}, &Error{Code: "unauthenticated", Kind: KindUnauthorized, Message: "verified caller identity is required to finalize 3LO consent"}
	}

	sessionID := strings.TrimSpace(in.SessionID)
	uid := strings.TrimSpace(in.UID)
	requestedProvider := strings.TrimSpace(in.AuthProviderID)
	authProviderID := requestedProvider
	requestedNonce := strings.TrimSpace(in.ConsentNonce)
	consentNonce := requestedNonce
	validationState := strings.TrimSpace(in.UserIDValidationState)

	var (
		pending    PendingConsent
		hasPending bool
	)
	if sessionID != "" {
		sess, err := c.GetSessionMetadata(ctx, sessionID, in.Caller)
		if err != nil {
			return ResolvedPendingConsent{}, err
		}
		pending, hasPending = PendingConsentFromSession(sess)
	} else if uid != "" {
		if matchedID, matchedPending, ok := c.findPendingConsentByUID(ctx, in.Caller, uid); ok {
			sessionID = matchedID
			pending = matchedPending
			hasPending = true
		}
	}

	if hasPending {
		if !pending.ExpiresAt.IsZero() && time.Now().After(pending.ExpiresAt) {
			return ResolvedPendingConsent{}, &Error{Code: "consent_expired", Kind: KindConflict, Message: "pending consent has expired; retry your request"}
		}
		if strings.TrimSpace(in.SessionID) != "" && uid != "" && pending.UID != "" {
			if subtle.ConstantTimeCompare([]byte(uid), []byte(pending.UID)) != 1 {
				return ResolvedPendingConsent{}, &Error{Code: "invalid_request", Kind: KindInvalidRequest, Message: "uid does not match session pending consent"}
			}
		}
		if pending.AuthProviderID != "" {
			if requestedProvider != "" && !authProviderMatches(requestedProvider, pending.AuthProviderID) {
				return ResolvedPendingConsent{}, &Error{Code: "invalid_request", Kind: KindInvalidRequest, Message: "auth_provider_id does not match session pending consent"}
			}
			authProviderID = pending.AuthProviderID
		}
		if pending.ConsentNonce != "" {
			if requestedNonce != "" {
				if subtle.ConstantTimeCompare([]byte(requestedNonce), []byte(pending.ConsentNonce)) != 1 {
					return ResolvedPendingConsent{}, &Error{Code: "invalid_request", Kind: KindInvalidRequest, Message: "consent_nonce does not match session pending consent"}
				}
			} else if in.RequireConsentNonce {
				return ResolvedPendingConsent{}, &Error{Code: "invalid_request", Kind: KindInvalidRequest, Message: "consent_nonce is required"}
			} else {
				consentNonce = pending.ConsentNonce
			}
		}
	} else if in.RequirePendingConsent {
		return ResolvedPendingConsent{}, &Error{Code: "no_pending_consent", Kind: KindConflict, Message: "no pending consent found for this session or user"}
	}

	if validationState == "" {
		return ResolvedPendingConsent{}, &Error{Code: "invalid_request", Kind: KindInvalidRequest, Message: "user_id_validation_state is required"}
	}
	if consentNonce == "" {
		return ResolvedPendingConsent{}, &Error{Code: "invalid_request", Kind: KindInvalidRequest, Message: "consent_nonce is required"}
	}

	return ResolvedPendingConsent{
		SessionID:             sessionID,
		ServerName:            pending.ServerName,
		UID:                   uid,
		AuthProviderID:        authProviderID,
		ConsentNonce:          consentNonce,
		UserIDValidationState: validationState,
	}, nil
}

// FinalizeConsent completes a 3-legged OAuth handshake with the active
// OBOTokenProvider (e.g., Agent Identity Auth Manager credentials:finalize).
// When SessionID or UID is provided, session ownership is verified and pending
// consent metadata (auth_provider_id, consent_nonce) is resolved and checked
// against persisted session state.
func (c *Coordinator) FinalizeConsent(ctx context.Context, in FinalizeConsentInput) (string, error) {
	if !c.hasMCPProxy() {
		return "", &Error{Code: "not_implemented", Kind: KindNotImplemented, Message: "OBO consent finalization is not enabled"}
	}
	if strings.TrimSpace(in.Caller.Subject) == "" {
		return "", &Error{Code: "unauthenticated", Kind: KindUnauthorized, Message: "verified caller identity is required to finalize 3LO consent"}
	}

	var (
		resolved ResolvedPendingConsent
		err      error
	)
	requestedSessionID := strings.TrimSpace(in.SessionID)
	if requestedSessionID != "" {
		if valErr := state.ValidateSessionID(requestedSessionID); valErr != nil {
			return "", &Error{Code: "invalid_session_id", Kind: KindInvalidRequest, Message: "invalid session_id format", Err: valErr}
		}
		releaseTurn, lockErr := c.AcquireSessionTurn(ctx, requestedSessionID)
		if lockErr != nil {
			return "", &Error{Code: "request_canceled", Kind: KindCanceled, Message: "canceled while waiting for active turn on session", Err: lockErr}
		}
		defer releaseTurn()
		resolved, err = c.ResolvePendingConsent(ctx, in)
		if err != nil {
			return "", err
		}
	} else {
		resolved, err = c.ResolvePendingConsent(ctx, in)
		if err != nil {
			return "", err
		}
		if resolved.SessionID != "" {
			releaseTurn, lockErr := c.AcquireSessionTurn(ctx, resolved.SessionID)
			if lockErr != nil {
				return "", &Error{Code: "request_canceled", Kind: KindCanceled, Message: "canceled while waiting for active turn on session", Err: lockErr}
			}
			defer releaseTurn()
			lockedIn := in
			lockedIn.SessionID = resolved.SessionID
			resolved, err = c.ResolvePendingConsent(ctx, lockedIn)
			if err != nil {
				return "", err
			}
		}
	}
	sessionID := resolved.SessionID
	authProviderID := resolved.AuthProviderID

	err = c.deps.MCPProxy.FinalizeConsent(ctx, auth.FinalizeConsentRequest{
		Caller:                in.Caller,
		AuthProviderID:        authProviderID,
		UserIDValidationState: resolved.UserIDValidationState,
		ConsentNonce:          resolved.ConsentNonce,
	})
	if err != nil {
		switch {
		case errors.Is(err, auth.ErrProviderDisabled):
			return "", &Error{Code: "not_implemented", Kind: KindNotImplemented, Message: "active OBO provider does not support 3LO consent finalization", Err: err}
		case errors.Is(err, auth.ErrUnauthenticated):
			return "", &Error{Code: "unauthenticated", Kind: KindUnauthorized, Message: "verified caller identity is required", Err: err}
		case errors.Is(err, auth.ErrInvalidRequest):
			return "", &Error{Code: "invalid_request", Kind: KindInvalidRequest, Message: err.Error(), Err: err}
		default:
			c.deps.Logger.ErrorContext(ctx, "3lo consent finalize failed",
				"session_id", sessionID,
				"caller_subject_hash", auth.SubjectHash(in.Caller.Subject),
				"error", err,
			)
			return "", &Error{Code: "auth_finalize_failed", Kind: KindBadGateway, Message: "failed to finalize 3LO credentials with auth provider", Err: err}
		}
	}

	if sessionID != "" {
		persistCtx, cancelPersist := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		curSess, loadErr := c.loadSessionMetadata(persistCtx, sessionID)
		if loadErr != nil {
			c.deps.Logger.WarnContext(persistCtx, "reload pending consent before clear failed", "session_id", sessionID, "error", loadErr)
		} else if curPending, hasCur := PendingConsentFromSession(curSess); hasCur &&
			curPending.ConsentNonce != "" &&
			subtle.ConstantTimeCompare([]byte(curPending.ConsentNonce), []byte(resolved.ConsentNonce)) == 1 {
			if clearErr := c.deps.Sessions.UpdateSessionState(persistCtx, sessionID, map[string]any{
				stateKeyPendingConsent: nil,
			}); clearErr != nil {
				c.deps.Logger.WarnContext(persistCtx, "clear pending consent failed", "session_id", sessionID, "error", clearErr)
			}
		}
		cancelPersist()
	}
	c.deps.Logger.InfoContext(ctx, "3lo consent finalized",
		"session_id", sessionID,
		"caller_subject_hash", auth.SubjectHash(in.Caller.Subject),
	)
	return authProviderID, nil
}

func (c *Coordinator) findPendingConsentByUID(ctx context.Context, caller auth.CallerIdentity, uid string) (string, PendingConsent, bool) {
	owner := strings.TrimSpace(caller.Subject)
	if owner == "" || uid == "" {
		return "", PendingConsent{}, false
	}
	pageToken := ""
	for range 5 {
		res, err := c.deps.Sessions.ListSessions(ctx, state.ListSessionsOptions{
			OwnerSubject: owner,
			Limit:        100,
			PageToken:    pageToken,
		})
		if err != nil {
			return "", PendingConsent{}, false
		}
		for _, sess := range res.Sessions {
			if p, ok := PendingConsentFromSession(sess); ok && p.UID != "" && subtle.ConstantTimeCompare([]byte(p.UID), []byte(uid)) == 1 {
				return sess.SessionID, p, true
			}
		}
		if res.NextPageToken == "" {
			break
		}
		pageToken = res.NextPageToken
	}
	return "", PendingConsent{}, false
}

func authProviderMatches(requested, stored string) bool {
	req := strings.TrimSpace(requested)
	st := strings.TrimSpace(stored)
	if req == st {
		return true
	}
	if !strings.Contains(req, "/") && strings.HasSuffix(st, "/authProviders/"+req) {
		return true
	}
	return false
}
