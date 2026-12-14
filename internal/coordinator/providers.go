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
	"sort"
	"strings"

	"github.com/srinandan/agent-harness/internal/brain"
	"github.com/srinandan/agent-harness/internal/mcpproxy"
	"github.com/srinandan/agent-harness/internal/providers"
	"github.com/srinandan/agent-harness/internal/state"
	"github.com/srinandan/agent-harness/internal/telemetry"
)

func (c *Coordinator) resolveAndStageProviders(
	ctx context.Context,
	sessionID string,
	requestedSkills []string,
	useRegistry bool,
) ([]string, []string, error) {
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

	stagedDetailed, err := providers.StageSkillsDetailed(ctx, c.deps.Hands, sessionID, selected)
	if err != nil {
		return nil, nil, err
	}
	var genAI *telemetry.GenAI
	if c.deps.Telemetry != nil {
		genAI = c.deps.Telemetry.GenAI
	}
	stagedNames := make([]string, 0, len(stagedDetailed))
	provenances := make([]brain.SkillProvenance, 0, len(stagedDetailed))
	for _, res := range stagedDetailed {
		stagedNames = append(stagedNames, res.Name)
		prov := brainSkillFromStaged(res, "session_init")
		provenances = append(provenances, prov)

		stageCtx, endStage := genAI.StartSkillStage(ctx, sessionID, res.Name, "session_init")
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
	mcpNames := make([]string, 0, len(mcpSpecs))
	for _, spec := range mcpSpecs {
		mcpNames = append(mcpNames, spec.Name)
	}
	return stagedNames, mcpNames, nil
}

// ensureSessionSkillsStaged verifies that every skill listed in
// sess.LoadedSkills exists under .agents/skills/<name>/SKILL.md inside the
// session workspace and automatically re-stages any missing skill after a
// Cloud Run cold start or scale-to-zero workspace reset (P-2).
func (c *Coordinator) ensureSessionSkillsStaged(ctx context.Context, sess state.Session) {
	if len(sess.LoadedSkills) == 0 || c.deps.Hands == nil {
		return
	}
	var missing []string
	for _, rawName := range sess.LoadedSkills {
		name := strings.TrimSpace(rawName)
		if name == "" {
			continue
		}
		if _, err := c.deps.Hands.ReadFile(ctx, sess.SessionID, ".agents/skills/"+name+"/SKILL.md"); err != nil {
			missing = append(missing, name)
		}
	}
	if len(missing) == 0 {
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
	for _, name := range missing {
		sk, err := comp.GetSkill(ctx, name)
		if err != nil {
			c.deps.Logger.WarnContext(ctx, "cold-start skill re-stage lookup failed", "session_id", sess.SessionID, "skill", name, "error", err)
			continue
		}
		res, err := providers.StageSkill(ctx, c.deps.Hands, sess.SessionID, sk)
		if err != nil {
			c.deps.Logger.WarnContext(ctx, "cold-start skill re-stage failed", "session_id", sess.SessionID, "skill", name, "error", err)
			continue
		}
		prov := brainSkillFromStaged(res, "cold_start_recovery")
		c.appendSessionSkill(sess.SessionID, prov)
		stageCtx, endStage := genAI.StartSkillStage(ctx, sess.SessionID, res.Name, "cold_start_recovery")
		endStage(telemetrySkillFromBrain(prov), nil)
		c.deps.Logger.InfoContext(stageCtx, "skill_staged",
			"session_id", sess.SessionID,
			"skill", res.Name,
			"skill_uid", res.UID,
			"skill_id", res.SkillID,
			"skill_revision", res.Revision,
			"skill_revision_id", res.RevisionID,
			"skill_source", res.Source,
			"stage_trigger", "cold_start_recovery",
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

	for _, cfg := range remoteConfigs {
		if !c.hasMCPProxy() {
			specs = append(specs, cfg.ToBrainSpec())
			continue
		}
		rewritten, proxyErr := c.deps.MCPProxy.EndpointForSession(sessionID, mcpproxy.UpstreamSpec{
			Name:                    cfg.Name,
			URL:                     cfg.URL,
			Headers:                 cfg.Headers,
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
		specs = append(specs, rewritten)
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
	c.sessionSkillsMu.Lock()
	c.sessionSkills[sessionID] = append([]brain.SkillProvenance(nil), skills...)
	c.sessionSkillsMu.Unlock()
}

func (c *Coordinator) appendSessionSkill(sessionID string, prov brain.SkillProvenance) {
	c.sessionSkillsMu.Lock()
	c.sessionSkills[sessionID] = append(c.sessionSkills[sessionID], prov)
	c.sessionSkillsMu.Unlock()
}

func (c *Coordinator) getSessionSkills(sessionID string) []brain.SkillProvenance {
	c.sessionSkillsMu.RLock()
	out := append([]brain.SkillProvenance(nil), c.sessionSkills[sessionID]...)
	c.sessionSkillsMu.RUnlock()
	return out
}

func (c *Coordinator) deleteSessionSkills(sessionID string) {
	c.sessionSkillsMu.Lock()
	delete(c.sessionSkills, sessionID)
	c.sessionSkillsMu.Unlock()
}

// mergeMCPServerConfigs merges discovered MCP server slices in order so later
// slices (such as Agent Registry bound tools) override earlier ones (static
// tools) on name collision, returning a deterministically sorted slice.
func mergeMCPServerConfigs(logger *slog.Logger, groups ...[]providers.MCPServerConfig) []providers.MCPServerConfig {
	byName := make(map[string]providers.MCPServerConfig)
	for _, group := range groups {
		for _, srv := range group {
			if _, exists := byName[srv.Name]; exists && logger != nil {
				logger.Info("mcp_server_override", "server", srv.Name, "url", srv.URL)
			}
			byName[srv.Name] = srv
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
