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
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"sort"
	"strings"
	"time"

	"github.com/srinandan/agent-harness/internal/brain"
	"github.com/srinandan/agent-harness/internal/hands"
	"github.com/srinandan/agent-harness/internal/mcpproxy"
	"github.com/srinandan/agent-harness/internal/providers"
	"github.com/srinandan/agent-harness/internal/state"
	"github.com/srinandan/agent-harness/internal/telemetry"
)

const (
	maxSessionSkillsEntries = 512
	sessionSkillsIdleTTL    = 1 * time.Hour
)

type sessionSkillsEntry struct {
	skills     []brain.SkillProvenance
	lastAccess time.Time
}

// CardSkill describes a static skill advertised on the agent's A2A Agent Card.
type CardSkill struct {
	ID          string
	Name        string
	Description string
}

// AgentCardSkills lists deduplicated static skills for the A2A Agent Card so
// transport packages do not need to depend on internal/providers directly.
func (c *Coordinator) AgentCardSkills(ctx context.Context) []CardSkill {
	if c == nil || c.deps.StaticSkills == nil {
		return nil
	}
	listCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	listed, err := c.deps.StaticSkills.ListSkills(listCtx)
	cancel()
	if err != nil {
		c.deps.Logger.WarnContext(ctx, "agent card static skill listing failed", "error", err)
		return nil
	}
	out := make([]CardSkill, 0, len(listed))
	seen := make(map[string]struct{}, len(listed))
	for _, sk := range listed {
		if _, dup := seen[sk.Name]; dup {
			continue
		}
		seen[sk.Name] = struct{}{}
		skName := strings.TrimSpace(sk.DisplayName)
		if skName == "" {
			skName = sk.Name
		}
		skDesc := strings.TrimSpace(sk.Description)
		if skDesc == "" {
			skDesc = extractSkillDescription(sk.Files["SKILL.md"])
		}
		if skDesc == "" {
			skDesc = "Skill " + skName
		}
		out = append(out, CardSkill{
			ID:          sk.Name,
			Name:        skName,
			Description: skDesc,
		})
	}
	return out
}

func extractSkillDescription(skillMD []byte) string {
	if len(skillMD) == 0 {
		return ""
	}
	lines := strings.Split(string(skillMD), "\n")
	if len(lines) < 3 || strings.TrimSpace(lines[0]) != "---" {
		return ""
	}
	for i := 1; i < len(lines); i++ {
		trimmed := strings.TrimSpace(lines[i])
		if trimmed == "---" {
			break
		}
		key, val, ok := strings.Cut(trimmed, ":")
		if !ok || strings.TrimSpace(key) != "description" {
			continue
		}
		val = strings.TrimSpace(val)
		if val != ">" && val != ">-" && val != "|" && val != "|-" {
			return strings.Trim(val, `"'`)
		}
		var parts []string
		for j := i + 1; j < len(lines); j++ {
			next := lines[j]
			if strings.TrimSpace(next) == "---" {
				break
			}
			if len(next) > 0 && (next[0] == ' ' || next[0] == '\t') {
				parts = append(parts, strings.TrimSpace(next))
				continue
			}
			break
		}
		return strings.Join(parts, " ")
	}
	return ""
}

func (c *Coordinator) resolveAndStageProviders(
	ctx context.Context,
	sessionID string,
	requestedSkills []string,
	useRegistry bool,
) ([]string, []string, error) {
	stagedNames, mcpSpecs, err := c.resolveAndStageProvidersWithSpecs(ctx, sessionID, requestedSkills, useRegistry)
	if err != nil {
		return nil, nil, err
	}
	mcpNames := make([]string, 0, len(mcpSpecs))
	for _, spec := range mcpSpecs {
		mcpNames = append(mcpNames, spec.Name)
	}
	return stagedNames, mcpNames, nil
}

func (c *Coordinator) resolveAndStageProvidersWithSpecs(
	ctx context.Context,
	sessionID string,
	requestedSkills []string,
	useRegistry bool,
) ([]string, []brain.MCPServerSpec, error) {
	var selected []providers.Skill
	if len(requestedSkills) > 0 {
		skillProviders := []providers.SkillProvider{c.deps.StaticSkills}
		if useRegistry && c.deps.DynamicSkills != nil {
			skillProviders = append(skillProviders, c.deps.DynamicSkills)
		}
		comp := providers.NewCompositeSkillProvider(c.deps.Logger, skillProviders...)
		for _, id := range requestedSkills {
			sk, err := comp.GetSkill(ctx, id)
			if err != nil {
				if errors.Is(err, providers.ErrSkillNotFound) {
					return nil, nil, &Error{
						Code:    "unknown_skill",
						Kind:    KindInvalidRequest,
						Message: fmt.Sprintf("requested skill %q was not found", id),
						Err:     err,
					}
				}
				return nil, nil, err
			}
			selected = append(selected, sk)
		}
	} else {
		if c.deps.StaticSkills != nil {
			staticList, err := c.deps.StaticSkills.ListSkills(ctx)
			if err != nil {
				return nil, nil, err
			}
			selected = append(selected, staticList...)
		}
		if useRegistry && c.deps.DynamicSkills != nil && c.deps.RegistryMCP == nil {
			dynList, err := c.deps.DynamicSkills.ListSkills(ctx)
			if err != nil {
				return nil, nil, err
			}
			selected = append(selected, dynList...)
		}
	}

	var genAI *telemetry.GenAI
	if c.deps.Telemetry != nil {
		genAI = c.deps.Telemetry.GenAI
	}
	stagedNames := make([]string, 0, len(selected))
	provenances := make([]brain.SkillProvenance, 0, len(selected))
	for _, sk := range selected {
		res, err := providers.StageSkill(ctx, c.deps.Hands, sessionID, sk)
		if err != nil {
			return nil, nil, err
		}
		prov := brainSkillFromStaged(res, "session_init")
		stageCtx, endStage := genAI.StartSkillStage(ctx, sessionID, res.Name, "session_init")
		if screenErr := c.screenStagedSkill(stageCtx, genAI, sessionID, res); screenErr != nil {
			c.deleteStagedSkillDigest(sessionID, res.Name)
			if dir, dirErr := c.deps.Hands.PrepareWorkspace(ctx, sessionID); dirErr == nil && dir != "" {
				_ = hands.RemoveStagedSkill(dir, res.Name)
			}
			endStage(telemetrySkillFromBrain(prov), screenErr)
			return nil, nil, &Error{
				Code:    "guardrail_blocked",
				Kind:    KindForbidden,
				Message: "skill blocked by Model Armor guardrail",
				Err:     screenErr,
			}
		}
		c.recordStagedSkillDigests(sessionID, res.Name, res.FileDigests)
		stagedNames = append(stagedNames, res.Name)
		provenances = append(provenances, prov)

		endStage(telemetrySkillFromBrain(prov), nil)
		c.deps.Logger.InfoContext(stageCtx, "skill_staged",
			"session_id", sessionID,
			"skill", res.Name,
			"skill_uid", res.UID,
			"skill_id", res.SkillID,
			"skill_revision", res.Revision,
			"skill_revision_id", res.RevisionID,
			"skill_source", res.Source,
			"stage_trigger", "session_init",
		)
	}
	c.setSessionSkills(sessionID, provenances)

	mcpSpecs := c.buildSessionMCPSpecs(ctx, sessionID, useRegistry)
	return stagedNames, mcpSpecs, nil
}

type skillRestageRequest struct {
	name             string
	integrityFailure bool
}

// ensureSessionSkillsStaged verifies every skill in sess.LoadedSkills (plus
// any lazily staged skill with recorded digests) under .agents/skills/<name>/
// without following symlinks. On integrity failure it removes the tampered
// directory and re-stages cleanly; on cold start (no recorded digests) it
// fetches from providers, records digests, and re-stages if missing or altered.
func (c *Coordinator) ensureSessionSkillsStaged(ctx context.Context, sess state.Session) {
	if c.deps.Hands == nil {
		return
	}
	names := make([]string, 0, len(sess.LoadedSkills))
	seenNames := make(map[string]struct{}, len(sess.LoadedSkills))
	for _, rawName := range sess.LoadedSkills {
		name := strings.TrimSpace(rawName)
		if name == "" {
			continue
		}
		if _, dup := seenNames[name]; dup {
			continue
		}
		seenNames[name] = struct{}{}
		names = append(names, name)
	}
	for _, name := range c.listStagedSkillDigestNames(sess.SessionID) {
		if _, dup := seenNames[name]; dup {
			continue
		}
		seenNames[name] = struct{}{}
		names = append(names, name)
	}
	if len(names) == 0 {
		return
	}
	sessionDir, err := c.deps.Hands.PrepareWorkspace(ctx, sess.SessionID)
	if err != nil {
		c.deps.Logger.WarnContext(ctx, "prepare workspace for skill integrity check failed", "session_id", sess.SessionID, "error", err)
		return
	}
	if sessionDir == "" {
		return
	}

	var toRestage []skillRestageRequest
	for _, name := range names {
		expected, hasDigests := c.getStagedSkillDigests(sess.SessionID, name)
		if !hasDigests {
			toRestage = append(toRestage, skillRestageRequest{name: name})
			continue
		}
		if verifyErr := hands.VerifyStagedSkill(sessionDir, name, expected); verifyErr != nil {
			c.deps.Logger.WarnContext(ctx, "staged skill integrity check failed; re-staging",
				"session_id", sess.SessionID, "skill", name, "error", verifyErr)
			c.deleteStagedSkillDigest(sess.SessionID, name)
			if rmErr := hands.RemoveStagedSkill(sessionDir, name); rmErr != nil {
				c.deps.Logger.ErrorContext(ctx, "failed to remove tampered staged skill",
					"session_id", sess.SessionID, "skill", name, "error", rmErr)
				continue
			}
			toRestage = append(toRestage, skillRestageRequest{name: name, integrityFailure: true})
		}
	}
	if len(toRestage) == 0 {
		return
	}

	skillProviders := []providers.SkillProvider{c.deps.StaticSkills}
	if sess.UseRegistry && c.deps.DynamicSkills != nil {
		skillProviders = append(skillProviders, c.deps.DynamicSkills)
	}
	comp := providers.NewCompositeSkillProvider(c.deps.Logger, skillProviders...)
	var genAI *telemetry.GenAI
	if c.deps.Telemetry != nil {
		genAI = c.deps.Telemetry.GenAI
	}
	for _, req := range toRestage {
		sk, getErr := comp.GetSkill(ctx, req.name)
		if getErr != nil {
			if req.integrityFailure {
				c.deps.Logger.ErrorContext(ctx, "staged skill re-stage lookup failed after integrity violation; skill left removed",
					"session_id", sess.SessionID, "skill", req.name, "error", getErr)
			} else {
				c.deps.Logger.WarnContext(ctx, "cold-start skill re-stage lookup failed",
					"session_id", sess.SessionID, "skill", req.name, "error", getErr)
			}
			continue
		}
		if !req.integrityFailure {
			if c.deps.Guardrail == nil || !c.deps.Guardrail.Enabled() {
				if expected, digErr := providers.SkillFileDigests(sk); digErr == nil && len(expected) > 0 && hands.VerifyStagedSkill(sessionDir, req.name, expected) == nil {
					c.recordStagedSkillDigests(sess.SessionID, req.name, expected)
					continue
				}
			}
			if rmErr := hands.RemoveStagedSkill(sessionDir, req.name); rmErr != nil {
				c.deps.Logger.WarnContext(ctx, "failed to clean mismatched staged skill before cold-start re-stage",
					"session_id", sess.SessionID, "skill", req.name, "error", rmErr)
				continue
			}
			if sk.Name != "" && sk.Name != req.name {
				if rmErr := hands.RemoveStagedSkill(sessionDir, sk.Name); rmErr != nil {
					c.deps.Logger.WarnContext(ctx, "failed to clean mismatched staged skill before cold-start re-stage",
						"session_id", sess.SessionID, "skill", sk.Name, "error", rmErr)
					continue
				}
			}
		}
		res, stageErr := providers.StageSkill(ctx, c.deps.Hands, sess.SessionID, sk)
		if stageErr != nil {
			_ = hands.RemoveStagedSkill(sessionDir, req.name)
			if sk.Name != "" && sk.Name != req.name {
				_ = hands.RemoveStagedSkill(sessionDir, sk.Name)
			}
			if req.integrityFailure {
				c.deps.Logger.ErrorContext(ctx, "staged skill re-stage failed after integrity violation; skill left removed",
					"session_id", sess.SessionID, "skill", req.name, "error", stageErr)
			} else {
				c.deps.Logger.WarnContext(ctx, "cold-start skill re-stage failed",
					"session_id", sess.SessionID, "skill", req.name, "error", stageErr)
			}
			continue
		}
		trigger := "cold_start_recovery"
		if req.integrityFailure {
			trigger = "integrity_recovery"
		}
		prov := brainSkillFromStaged(res, trigger)
		stageCtx, endStage := genAI.StartSkillStage(ctx, sess.SessionID, res.Name, trigger)
		if screenErr := c.screenStagedSkill(stageCtx, genAI, sess.SessionID, res); screenErr != nil {
			c.deleteStagedSkillDigest(sess.SessionID, req.name)
			_ = hands.RemoveStagedSkill(sessionDir, req.name)
			if res.Name != "" && res.Name != req.name {
				c.deleteStagedSkillDigest(sess.SessionID, res.Name)
				_ = hands.RemoveStagedSkill(sessionDir, res.Name)
			}
			endStage(telemetrySkillFromBrain(prov), screenErr)
			c.deps.Logger.WarnContext(stageCtx, "staged skill blocked by guardrail during recovery; skill left removed",
				"session_id", sess.SessionID, "skill", res.Name, "stage_trigger", trigger, "error", screenErr)
			continue
		}
		c.recordStagedSkillDigests(sess.SessionID, res.Name, res.FileDigests)
		c.appendSessionSkill(sess.SessionID, prov)
		endStage(telemetrySkillFromBrain(prov), nil)
		c.deps.Logger.InfoContext(stageCtx, "skill_staged",
			"session_id", sess.SessionID,
			"skill", res.Name,
			"skill_uid", res.UID,
			"skill_id", res.SkillID,
			"skill_revision", res.Revision,
			"skill_revision_id", res.RevisionID,
			"skill_source", res.Source,
			"stage_trigger", trigger,
		)
	}
}

func (c *Coordinator) invalidateBindingsCache() {
	if inv, ok := c.deps.RegistryMCP.(bindingsCacheInvalidator); ok {
		inv.InvalidateBindingsCache()
	}
	if inv, ok := c.deps.BoundTools.(bindingsCacheInvalidator); ok {
		inv.InvalidateBindingsCache()
	}
}

type sessionTargetPruner interface {
	PruneSessionTargets(sessionID string, keep map[string]struct{})
}

var _ sessionTargetPruner = (*mcpproxy.Proxy)(nil)

func (c *Coordinator) buildSessionMCPSpecs(ctx context.Context, sessionID string, useRegistry bool) []brain.MCPServerSpec {
	specs := []brain.MCPServerSpec{}
	if c.hasHandsMCP() {
		url, headers := c.deps.HandsMCP.EndpointForSession(sessionID)
		specs = append(specs, brain.MCPServerSpec{Name: "hands", URL: url, Headers: headers})
	}

	var remoteConfigs []providers.MCPServerConfig
	if useRegistry && c.deps.RegistryMCP != nil {
		spec, err := c.deps.RegistryMCP.MCPServerSpec(ctx)
		if err != nil {
			c.deps.Logger.WarnContext(ctx, "agent registry MCP spec failed", "session_id", sessionID, "error", err)
		} else {
			remoteConfigs = append(remoteConfigs, spec)
		}
	}
	var staticServers, boundServers []providers.MCPServerConfig
	if c.deps.StaticTools != nil {
		servers, err := c.deps.StaticTools.ListMCPServers(ctx)
		if err != nil {
			c.deps.Logger.WarnContext(ctx, "static tool provider discovery failed", "session_id", sessionID, "error", err)
		} else {
			staticServers = servers
		}
	}
	if useRegistry && c.deps.BoundTools != nil {
		servers, err := c.deps.BoundTools.ListMCPServers(ctx)
		if err != nil {
			c.deps.Logger.WarnContext(ctx, "agent registry bound tool discovery failed", "session_id", sessionID, "error", err)
		} else {
			boundServers = servers
		}
	}
	remoteConfigs = append(remoteConfigs, mergeMCPServerConfigs(c.deps.Logger, staticServers, boundServers)...)

	var keep map[string]struct{}
	if c.hasMCPProxy() {
		keep = make(map[string]struct{}, len(remoteConfigs))
	}
	for _, cfg := range remoteConfigs {
		if !c.hasMCPProxy() {
			specs = append(specs, cfg.ToBrainSpec())
			continue
		}
		rewritten, proxyErr := c.deps.MCPProxy.EndpointForSession(sessionID, mcpproxy.UpstreamSpec{
			Name:                    cfg.Name,
			URL:                     cfg.URL,
			Headers:                 cfg.Headers,
			ForwardHeaders:          cfg.ForwardHeaders,
			AuthMode:                cfg.AuthMode,
			AuthProviderID:          cfg.AuthProviderID,
			HeaderName:              cfg.HeaderName,
			Audience:                cfg.Audience,
			Scopes:                  cfg.Scopes,
			ContinueURI:             cfg.ContinueURI,
			QuotaProject:            cfg.QuotaProject,
			CloudRunIAM:             cfg.CloudRunIAM,
			CloudRunAudience:        cfg.CloudRunAudience,
			RegistryManaged:         cfg.RegistryManaged,
			RegistrySpecSource:      cfg.RegistrySpecSource,
			HasAuthoritativeSchemas: cfg.HasAuthoritativeSchemas,
			RegistryTools:           toProxyRegistryTools(cfg.RegistryTools),
		})
		if proxyErr != nil {
			c.deps.Logger.WarnContext(ctx, "mcp proxy registration failed; skipping server",
				"session_id", sessionID, "server_name", cfg.Name, "error", proxyErr)
			continue
		}
		keep[rewritten.Name] = struct{}{}
		specs = append(specs, rewritten)
	}
	if c.hasMCPProxy() {
		if pruner, ok := c.deps.MCPProxy.(sessionTargetPruner); ok {
			pruner.PruneSessionTargets(sessionID, keep)
		}
	}
	return specs
}

func toProxyRegistryTools(src []providers.RegistryToolSpec) []mcpproxy.RegistryToolSpec {
	if len(src) == 0 {
		return nil
	}
	out := make([]mcpproxy.RegistryToolSpec, len(src))
	for i, t := range src {
		out[i] = mcpproxy.RegistryToolSpec{
			Name:         t.Name,
			Description:  t.Description,
			InputSchema:  t.InputSchema,
			OutputSchema: t.OutputSchema,
			Annotations:  t.Annotations,
			Meta:         t.Meta,
		}
	}
	return out
}

func (c *Coordinator) setSessionSkills(sessionID string, skills []brain.SkillProvenance) {
	now := time.Now()
	c.sessionSkillsMu.Lock()
	defer c.sessionSkillsMu.Unlock()
	c.evictSessionSkillsLocked(now)
	c.sessionSkills[sessionID] = &sessionSkillsEntry{
		skills:     dedupeSkillProvenance(skills),
		lastAccess: now,
	}
	c.touchSessionSkillsOrderLocked(sessionID)
	c.enforceSessionSkillsCapLocked()
}

func (c *Coordinator) appendSessionSkill(sessionID string, prov brain.SkillProvenance) {
	now := time.Now()
	c.sessionSkillsMu.Lock()
	defer c.sessionSkillsMu.Unlock()
	c.evictSessionSkillsLocked(now)
	entry, ok := c.sessionSkills[sessionID]
	if !ok {
		entry = &sessionSkillsEntry{}
		c.sessionSkills[sessionID] = entry
	}
	entry.lastAccess = now
	if !containsSkillProvenance(entry.skills, prov) {
		entry.skills = append(entry.skills, prov)
	}
	c.touchSessionSkillsOrderLocked(sessionID)
	c.enforceSessionSkillsCapLocked()
}

func (c *Coordinator) getSessionSkills(sessionID string) []brain.SkillProvenance {
	now := time.Now()
	c.sessionSkillsMu.Lock()
	defer c.sessionSkillsMu.Unlock()
	entry, ok := c.sessionSkills[sessionID]
	if !ok {
		return nil
	}
	if now.Sub(entry.lastAccess) > sessionSkillsIdleTTL {
		delete(c.sessionSkills, sessionID)
		c.removeSessionSkillsOrderLocked(sessionID)
		c.deleteStagedSkillDigestsLocked(sessionID)
		return nil
	}
	entry.lastAccess = now
	c.touchSessionSkillsOrderLocked(sessionID)
	return append([]brain.SkillProvenance(nil), entry.skills...)
}

func (c *Coordinator) deleteSessionSkills(sessionID string) {
	c.sessionSkillsMu.Lock()
	delete(c.sessionSkills, sessionID)
	c.removeSessionSkillsOrderLocked(sessionID)
	c.deleteStagedSkillDigestsLocked(sessionID)
	c.sessionSkillsMu.Unlock()
}

func (c *Coordinator) evictSessionSkillsLocked(now time.Time) {
	if len(c.sessionSkillsOrder) == 0 {
		return
	}
	kept := c.sessionSkillsOrder[:0]
	for _, id := range c.sessionSkillsOrder {
		entry, ok := c.sessionSkills[id]
		if !ok {
			continue
		}
		if now.Sub(entry.lastAccess) > sessionSkillsIdleTTL {
			delete(c.sessionSkills, id)
			c.deleteStagedSkillDigestsLocked(id)
			continue
		}
		kept = append(kept, id)
	}
	c.sessionSkillsOrder = kept
}

func (c *Coordinator) enforceSessionSkillsCapLocked() {
	for len(c.sessionSkills) > maxSessionSkillsEntries && len(c.sessionSkillsOrder) > 0 {
		evictID := c.sessionSkillsOrder[0]
		c.sessionSkillsOrder = c.sessionSkillsOrder[1:]
		delete(c.sessionSkills, evictID)
		c.deleteStagedSkillDigestsLocked(evictID)
	}
}

func (c *Coordinator) recordStagedSkillDigests(sessionID, skillName string, digests map[string]string) {
	if c == nil || sessionID == "" || skillName == "" || len(digests) == 0 {
		return
	}
	cp := maps.Clone(digests)
	c.sessionSkillsMu.Lock()
	defer c.sessionSkillsMu.Unlock()
	if c.stagedSkillDigests == nil {
		c.stagedSkillDigests = make(map[string]map[string]map[string]string)
	}
	bySkill, ok := c.stagedSkillDigests[sessionID]
	if !ok {
		bySkill = make(map[string]map[string]string)
		c.stagedSkillDigests[sessionID] = bySkill
	}
	bySkill[skillName] = cp
	c.touchStagedSkillDigestsOrderLocked(sessionID)
	c.enforceStagedSkillDigestsCapLocked()
}

func (c *Coordinator) getStagedSkillDigests(sessionID, skillName string) (map[string]string, bool) {
	if c == nil || sessionID == "" || skillName == "" {
		return nil, false
	}
	c.sessionSkillsMu.Lock()
	defer c.sessionSkillsMu.Unlock()
	digests, ok := c.stagedSkillDigests[sessionID][skillName]
	if !ok {
		return nil, false
	}
	return maps.Clone(digests), true
}

func (c *Coordinator) listStagedSkillDigestNames(sessionID string) []string {
	if c == nil || sessionID == "" {
		return nil
	}
	c.sessionSkillsMu.Lock()
	defer c.sessionSkillsMu.Unlock()
	bySkill := c.stagedSkillDigests[sessionID]
	if len(bySkill) == 0 {
		return nil
	}
	names := make([]string, 0, len(bySkill))
	for name := range bySkill {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func (c *Coordinator) deleteStagedSkillDigest(sessionID, skillName string) {
	if c == nil || sessionID == "" || skillName == "" {
		return
	}
	c.sessionSkillsMu.Lock()
	defer c.sessionSkillsMu.Unlock()
	bySkill, ok := c.stagedSkillDigests[sessionID]
	if !ok {
		return
	}
	delete(bySkill, skillName)
	if len(bySkill) == 0 {
		c.deleteStagedSkillDigestsLocked(sessionID)
	}
}

func (c *Coordinator) deleteStagedSkillDigestsLocked(sessionID string) {
	delete(c.stagedSkillDigests, sessionID)
	c.removeStagedSkillDigestsOrderLocked(sessionID)
}

func (c *Coordinator) enforceStagedSkillDigestsCapLocked() {
	for len(c.stagedSkillDigests) > maxSessionSkillsEntries && len(c.stagedSkillDigestsOrder) > 0 {
		evictID := c.stagedSkillDigestsOrder[0]
		c.stagedSkillDigestsOrder = c.stagedSkillDigestsOrder[1:]
		delete(c.stagedSkillDigests, evictID)
	}
}

func (c *Coordinator) touchStagedSkillDigestsOrderLocked(sessionID string) {
	c.removeStagedSkillDigestsOrderLocked(sessionID)
	c.stagedSkillDigestsOrder = append(c.stagedSkillDigestsOrder, sessionID)
}

func (c *Coordinator) removeStagedSkillDigestsOrderLocked(sessionID string) {
	for i, id := range c.stagedSkillDigestsOrder {
		if id == sessionID {
			c.stagedSkillDigestsOrder = append(c.stagedSkillDigestsOrder[:i], c.stagedSkillDigestsOrder[i+1:]...)
			return
		}
	}
}

func (c *Coordinator) touchSessionSkillsOrderLocked(sessionID string) {
	c.removeSessionSkillsOrderLocked(sessionID)
	c.sessionSkillsOrder = append(c.sessionSkillsOrder, sessionID)
}

func (c *Coordinator) removeSessionSkillsOrderLocked(sessionID string) {
	for i, id := range c.sessionSkillsOrder {
		if id == sessionID {
			c.sessionSkillsOrder = append(c.sessionSkillsOrder[:i], c.sessionSkillsOrder[i+1:]...)
			return
		}
	}
}

func containsSkillProvenance(list []brain.SkillProvenance, prov brain.SkillProvenance) bool {
	for _, cur := range list {
		if cur.Name == prov.Name && cur.UID == prov.UID && cur.Revision == prov.Revision && cur.RevisionID == prov.RevisionID {
			return true
		}
	}
	return false
}

func dedupeSkillProvenance(skills []brain.SkillProvenance) []brain.SkillProvenance {
	if len(skills) == 0 {
		return nil
	}
	out := make([]brain.SkillProvenance, 0, len(skills))
	for _, sk := range skills {
		if !containsSkillProvenance(out, sk) {
			out = append(out, sk)
		}
	}
	return out
}

// mergeMCPServerConfigs merges discovered MCP server slices in order so later
// slices (such as Agent Registry bound tools) override earlier ones (static
// tools) on name collision, returning a deterministically sorted slice.
func mergeMCPServerConfigs(logger *slog.Logger, groups ...[]providers.MCPServerConfig) []providers.MCPServerConfig {
	byName := make(map[string]providers.MCPServerConfig)
	for _, group := range groups {
		for _, srv := range group {
			key := strings.ReplaceAll(strings.ToLower(strings.TrimSpace(srv.Name)), "-", "_")
			if key == "hands" || key == "agentregistry" {
				if logger != nil {
					logger.Warn("skipping MCP server with reserved name", "server", srv.Name, "normalized", key)
				}
				continue
			}
			if prev, exists := byName[key]; exists && logger != nil {
				logger.Info("mcp_server_override", "server", srv.Name, "previous_server", prev.Name, "url", srv.URL)
			}
			byName[key] = srv
		}
	}
	if len(byName) == 0 {
		return nil
	}
	names := make([]string, 0, len(byName))
	for name := range byName {
		names = append(names, name)
	}
	sort.Strings(names)
	out := make([]providers.MCPServerConfig, 0, len(names))
	for _, name := range names {
		out = append(out, byName[name])
	}
	return out
}
