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

package agy

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/srinandan/agent-harness/internal/brain"
	"github.com/srinandan/agent-harness/internal/brain/acp"
)

// Options configures the agy ACP Brain adapter (defaults to `agy acp`).
type Options struct {
	Binary            string
	Args              []string
	AllowUnsandboxed  bool
	AuthMethod        string
	DefaultModel      string
	AgentProfile      *brain.AgentProfile
	MaxActiveSessions int           // defaults to 2 when --process-per-session is enabled
	SessionMaxAge     time.Duration // defaults to 45m; negative disables automatic TTL refresh
	PermissionConfig  acp.PermissionPolicyConfig
	EagerMCPServers   []string // optional additional MCP server names opted into eager loading (hands is always eager)
	CaptureContent    bool
	Now               func() time.Time
	Env               []string
	Logger            *slog.Logger
}

// Adapter wraps the generic acp.Adapter with agy-specific CLI flags and
// declarative Markdown agent profile staging (~/.gemini/config/agents/<name>.md).
type Adapter struct {
	*acp.Adapter
	opts Options
}

// NewAdapter constructs an agy ACP Brain adapter backed by acp.Adapter.
func NewAdapter(opts Options) *Adapter {
	if opts.Binary == "" {
		opts.Binary = "agy"
	}
	rawArgs := append([]string(nil), opts.Args...)
	resolvedArgs := resolveAgyArgs(opts.Args, opts.AgentProfile, opts.AllowUnsandboxed)
	opts.Args = resolvedArgs

	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}

	beforeStart := func(_ context.Context) error {
		if !opts.AllowUnsandboxed && HasSandboxDisableFlag(rawArgs) {
			return fmt.Errorf("HARNESS_ARGS disables --sandbox; set HARNESS_ALLOW_UNSANDBOXED=true to opt out explicitly")
		}
		if opts.AgentProfile != nil && !agentNamePattern.MatchString(opts.AgentProfile.Name) {
			return fmt.Errorf("invalid agent profile name")
		}
		return nil
	}
	var prepareHome func(context.Context, string) error
	if opts.AgentProfile != nil {
		profile := opts.AgentProfile
		prepareHome = func(ctx context.Context, homeDir string) error {
			stagedPath, err := stageAgentProfileInHome(homeDir, profile)
			if err != nil {
				return fmt.Errorf("stage agent profile: %w", err)
			}
			logger.InfoContext(ctx, "staged agy agent profile", "agent", profile.Name, "path", stagedPath)
			return nil
		}
	} else {
		logger.Warn("agy adapter starting without agent profile; built-in host tools may be advertised unless HARNESS_AGENT_FILE is configured")
	}

	sessionMetaBuilder := newSessionMetaBuilder(opts.PermissionConfig.HandsServerName, opts.EagerMCPServers)

	base := acp.NewAdapter(acp.AdapterOptions{
		Binary:             opts.Binary,
		Args:               resolvedArgs,
		AuthMethod:         opts.AuthMethod,
		DefaultModel:       opts.DefaultModel,
		BeforeStart:        beforeStart,
		IsolateSessionHome: true,
		PrepareSessionHome: prepareHome,
		ProcessPerSession:  slices.Contains(resolvedArgs, "--process-per-session"),
		MaxActiveSessions:  opts.MaxActiveSessions,
		SessionMaxAge:      opts.SessionMaxAge,
		SessionMetaBuilder: sessionMetaBuilder,
		PermissionConfig:   opts.PermissionConfig,
		CaptureContent:     opts.CaptureContent,
		Now:                opts.Now,
		Env:                opts.Env,
		Logger:             logger,
	})
	return &Adapter{Adapter: base, opts: opts}
}

func newSessionMetaBuilder(handsServerName string, eagerServers []string) func([]acp.MCPServer) map[string]any {
	handsName := strings.TrimSpace(handsServerName)
	if handsName == "" {
		handsName = "hands"
	}
	eagerSet := map[string]struct{}{
		normalizeServerName(handsName): {},
	}
	for _, srv := range eagerServers {
		if norm := normalizeServerName(srv); norm != "" {
			eagerSet[norm] = struct{}{}
		}
	}
	systemPromptHint := fmt.Sprintf(
		"To inspect a lazy MCP tool's schema before calling call_mcp_tool, call get_mcp_tool_schema on the %s MCP server with server_name and tool_name (host file reads are disabled).",
		handsName,
	)
	return func(mcpServers []acp.MCPServer) map[string]any {
		eagerNames := make([]string, 0, len(eagerSet))
		for _, srv := range mcpServers {
			if _, ok := eagerSet[normalizeServerName(srv.Name)]; ok {
				eagerNames = append(eagerNames, srv.Name)
			}
		}
		agMeta := map[string]any{
			"systemPrompt": map[string]any{
				"append": systemPromptHint,
			},
		}
		if len(eagerNames) > 0 {
			agMeta["eagerMcpServers"] = eagerNames
		}
		return map[string]any{"antigravity": agMeta}
	}
}

func normalizeServerName(name string) string {
	return strings.ReplaceAll(strings.ToLower(strings.TrimSpace(name)), "-", "_")
}

func resolveAgyArgs(baseArgs []string, profile *brain.AgentProfile, allowUnsandboxed bool) []string {
	args := append([]string(nil), baseArgs...)
	if len(args) == 0 {
		if allowUnsandboxed {
			args = []string{"acp", "--disable-telemetry"}
		} else {
			args = []string{"acp", "--disable-telemetry", "--sandbox"}
		}
	}
	if !allowUnsandboxed && !hasSandboxFlag(args) {
		args = append(args, "--sandbox")
	}
	if !slices.Contains(args, "--process-per-session") {
		args = append(args, "--process-per-session")
	}
	if profile == nil {
		return args
	}
	if !hasAgentFlag(args) {
		args = append(args, "--agent", profile.Name)
	}
	return args
}

func hasSandboxFlag(args []string) bool {
	for _, a := range args {
		if a == "--sandbox" {
			return true
		}
		if val, ok := strings.CutPrefix(a, "--sandbox="); ok && !isFalseFlagValue(val) {
			return true
		}
	}
	return false
}

// HasSandboxDisableFlag reports whether args explicitly disables agy's --sandbox
// flag (for example via --no-sandbox or --sandbox=false).
func HasSandboxDisableFlag(args []string) bool {
	for _, a := range args {
		if a == "--no-sandbox" {
			return true
		}
		if val, ok := strings.CutPrefix(a, "--sandbox="); ok && isFalseFlagValue(val) {
			return true
		}
	}
	return false
}

func isFalseFlagValue(raw string) bool {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "false", "0", "no", "off":
		return true
	default:
		return false
	}
}

func hasAgentFlag(args []string) bool {
	for _, a := range args {
		if a == "--agent" || strings.HasPrefix(a, "--agent=") {
			return true
		}
	}
	return false
}

var agentNamePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

func stageAgentProfile(profile *brain.AgentProfile) (string, error) {
	homeDir, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve user home dir: %w", err)
	}
	return stageAgentProfileInHome(homeDir, profile)
}

func stageAgentProfileInHome(homeDir string, profile *brain.AgentProfile) (string, error) {
	if profile == nil || !agentNamePattern.MatchString(profile.Name) {
		return "", fmt.Errorf("invalid agent profile name")
	}
	if strings.TrimSpace(homeDir) == "" {
		return "", fmt.Errorf("resolve user home dir: empty home directory")
	}
	agentsDir := filepath.Join(homeDir, ".gemini", "config", "agents")
	if info, lstatErr := os.Lstat(agentsDir); lstatErr == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return "", fmt.Errorf("agents dir %q must not be a symlink", agentsDir)
		}
		if info.IsDir() {
			if err := os.Chmod(agentsDir, 0o700); err != nil { //nolint:gosec // Owner-only rwx temporarily restored to replace staged profile.
				return "", fmt.Errorf("unlock agents dir %q: %w", agentsDir, err)
			}
		}
	}
	if err := os.MkdirAll(agentsDir, 0o700); err != nil {
		return "", fmt.Errorf("create agents dir %q: %w", agentsDir, err)
	}
	rfs, err := os.OpenRoot(agentsDir)
	if err != nil {
		return "", fmt.Errorf("open agents dir %q: %w", agentsDir, err)
	}
	defer func() { _ = rfs.Close() }()

	fileName := profile.Name + ".md"
	if info, lstatErr := rfs.Lstat(fileName); lstatErr == nil && info.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("agent profile target %q must not be a symlink", fileName)
	}

	var suffix [8]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		return "", fmt.Errorf("generate temp profile name: %w", err)
	}
	tmpName := ".ah-tmp-" + hex.EncodeToString(suffix[:])
	f, err := rfs.OpenFile(tmpName, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", fmt.Errorf("create temp agent profile %q: %w", tmpName, err)
	}
	_, writeErr := f.Write(profile.StagedRaw())
	closeErr := f.Close()
	if writeErr != nil {
		_ = rfs.Remove(tmpName)
		return "", fmt.Errorf("write agent profile %q: %w", profile.Name, writeErr)
	}
	if closeErr != nil {
		_ = rfs.Remove(tmpName)
		return "", fmt.Errorf("close agent profile %q: %w", profile.Name, closeErr)
	}
	if err := rfs.Rename(tmpName, fileName); err != nil {
		_ = rfs.Remove(tmpName)
		return "", fmt.Errorf("rename agent profile %q: %w", profile.Name, err)
	}
	if err := rfs.Chmod(fileName, 0o400); err != nil {
		return "", fmt.Errorf("lock agent profile %q read-only: %w", profile.Name, err)
	}
	if err := os.Chmod(agentsDir, 0o500); err != nil { //nolint:gosec // Read-only directory requires owner traverse bit.
		return "", fmt.Errorf("lock agents dir %q read-only: %w", agentsDir, err)
	}
	return filepath.Join(agentsDir, fileName), nil
}
