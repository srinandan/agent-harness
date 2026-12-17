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
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"mime"
	"net/http"
	"path"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/srinandan/agent-harness/internal/auth"
	"github.com/srinandan/agent-harness/internal/coordinator"
	"github.com/srinandan/agent-harness/internal/state"
)

const (
	a2aRoleAgent = "ROLE_AGENT"

	a2aStateWorking       = "TASK_STATE_WORKING"
	a2aStateCompleted     = "TASK_STATE_COMPLETED"
	a2aStateFailed        = "TASK_STATE_FAILED"
	a2aStateCanceled      = "TASK_STATE_CANCELED"
	a2aStateInputRequired = "TASK_STATE_INPUT_REQUIRED"
	a2aStateRejected      = "TASK_STATE_REJECTED"
	a2aStateAuthRequired  = "TASK_STATE_AUTH_REQUIRED"
)

type a2aSendMessageParams struct {
	Tenant   string         `json:"tenant,omitempty"`
	Message  a2aMessage     `json:"message"`
	Metadata map[string]any `json:"metadata,omitempty"`
}

type a2aSendMessageResponse struct {
	Task    *a2aTask    `json:"task,omitempty"`
	Message *a2aMessage `json:"message,omitempty"`
}

type a2aStreamResponse struct {
	Task           *a2aTask                    `json:"task,omitempty"`
	Message        *a2aMessage                 `json:"message,omitempty"`
	StatusUpdate   *a2aTaskStatusUpdateEvent   `json:"statusUpdate,omitempty"`
	ArtifactUpdate *a2aTaskArtifactUpdateEvent `json:"artifactUpdate,omitempty"`
}

type a2aMessage struct {
	MessageID string         `json:"messageId"`
	ContextID string         `json:"contextId,omitempty"`
	TaskID    string         `json:"taskId,omitempty"`
	Role      string         `json:"role"`
	Parts     []a2aPart      `json:"parts"`
	Metadata  map[string]any `json:"metadata,omitempty"`
}

type a2aPart struct {
	Text      string         `json:"text,omitempty"`
	Raw       string         `json:"raw,omitempty"`
	URL       string         `json:"url,omitempty"`
	Data      any            `json:"data,omitempty"`
	Metadata  map[string]any `json:"metadata,omitempty"`
	Filename  string         `json:"filename,omitempty"`
	MediaType string         `json:"mediaType,omitempty"`
}

type a2aTask struct {
	ID        string         `json:"id"`
	ContextID string         `json:"contextId"`
	Status    a2aTaskStatus  `json:"status"`
	Artifacts []a2aArtifact  `json:"artifacts,omitempty"`
	History   []a2aMessage   `json:"history,omitempty"`
	Metadata  map[string]any `json:"metadata,omitempty"`
}

type a2aTaskStatus struct {
	State     string      `json:"state"`
	Message   *a2aMessage `json:"message,omitempty"`
	Timestamp string      `json:"timestamp,omitempty"`
}

type a2aArtifact struct {
	ArtifactID  string         `json:"artifactId"`
	Name        string         `json:"name,omitempty"`
	Description string         `json:"description,omitempty"`
	Parts       []a2aPart      `json:"parts"`
	Metadata    map[string]any `json:"metadata,omitempty"`
}

type a2aTaskStatusUpdateEvent struct {
	TaskID    string         `json:"taskId"`
	ContextID string         `json:"contextId"`
	Status    a2aTaskStatus  `json:"status"`
	Metadata  map[string]any `json:"metadata,omitempty"`
}

type a2aTaskArtifactUpdateEvent struct {
	TaskID    string         `json:"taskId"`
	ContextID string         `json:"contextId"`
	Artifact  a2aArtifact    `json:"artifact"`
	Append    bool           `json:"append,omitempty"`
	LastChunk bool           `json:"lastChunk,omitempty"`
	Metadata  map[string]any `json:"metadata,omitempty"`
}

// sanitizeA2ATaskForStorage strips raw/base64 file bytes (keeping workspace_path
// metadata references), strips single-use auth_required consent secrets, and
// bounds serialized task size to maxPersistedA2ATaskBytes for durable storage.
func sanitizeA2ATaskForStorage(task a2aTask) a2aTask {
	sanitized, _ := sanitizeA2ATask(task, true)
	return sanitized
}

// sanitizeA2ATaskForCache applies the same inline-byte stripping and 64 KiB
// bound as sanitizeA2ATaskForStorage while retaining auth_required recovery
// metadata (consent_url, consent_nonce, uid) for warm owner-scoped GetTask
// lookups. It returns the sanitized task and its serialized JSON byte size.
func sanitizeA2ATaskForCache(task a2aTask) (a2aTask, int) {
	return sanitizeA2ATask(task, false)
}

func sanitizeA2ATask(task a2aTask, stripAuthSecrets bool) (a2aTask, int) {
	out := task
	var preservedAuth map[string]any
	if len(task.Metadata) > 0 {
		out.Metadata, preservedAuth = cloneA2ATaskMetadata(task.Metadata, stripAuthSecrets)
	}
	out.Status.Message = stripA2AMessageRaw(task.Status.Message)
	out.History = stripA2AHistoryRaw(task.History)
	if len(task.Artifacts) > 0 {
		out.Artifacts = make([]a2aArtifact, len(task.Artifacts))
		for i, art := range task.Artifacts {
			artCopy := art
			if len(art.Parts) > 0 {
				artCopy.Parts = make([]a2aPart, len(art.Parts))
				for j, p := range art.Parts {
					p.Raw = ""
					artCopy.Parts[j] = p
				}
			}
			out.Artifacts[i] = artCopy
		}
	}
	return out, enforceA2ATaskBudget(&out, preservedAuth)
}

func cloneA2ATaskMetadata(meta map[string]any, stripAuthSecrets bool) (map[string]any, map[string]any) {
	metaCopy := make(map[string]any, len(meta))
	var preservedAuth map[string]any
	for k, v := range meta {
		if k == "auth_required" {
			if ar, ok := v.(map[string]any); ok {
				arCopy := make(map[string]any, len(ar))
				for ak, av := range ar {
					if stripAuthSecrets && (ak == "consent_url" || ak == "consent_nonce" || ak == "uid") {
						continue
					}
					arCopy[ak] = av
				}
				metaCopy[k] = arCopy
				if !stripAuthSecrets {
					preservedAuth = arCopy
				}
				continue
			}
		}
		metaCopy[k] = v
	}
	return metaCopy, preservedAuth
}

func stripA2AMessageRaw(msg *a2aMessage) *a2aMessage {
	if msg == nil {
		return nil
	}
	hasRaw := false
	for _, p := range msg.Parts {
		if p.Raw != "" {
			hasRaw = true
			break
		}
	}
	if !hasRaw {
		return msg
	}
	cp := *msg
	cp.Parts = make([]a2aPart, len(msg.Parts))
	for i, p := range msg.Parts {
		p.Raw = ""
		cp.Parts[i] = p
	}
	return &cp
}

func stripA2AHistoryRaw(history []a2aMessage) []a2aMessage {
	if len(history) == 0 {
		return history
	}
	out := make([]a2aMessage, len(history))
	for i := range history {
		out[i] = *stripA2AMessageRaw(&history[i])
	}
	return out
}

func exceedsA2ATaskBudget(task a2aTask) (int, bool) {
	encoded, err := json.Marshal(task)
	if err != nil {
		return 0, true
	}
	return len(encoded), len(encoded) > maxPersistedA2ATaskBytes
}

func enforceA2ATaskBudget(out *a2aTask, preservedAuth map[string]any) int {
	if n, over := exceedsA2ATaskBudget(*out); !over {
		return n
	}
	truncateA2ATaskText(out, 16*1024)
	if n, over := exceedsA2ATaskBudget(*out); !over {
		return n
	}
	if out.Metadata != nil {
		trimmedMeta := map[string]any{}
		for k, v := range out.Metadata {
			if k == "plan" || k == "review" {
				trimmedMeta[k+"_truncated"] = true
				continue
			}
			trimmedMeta[k] = v
		}
		out.Metadata = trimmedMeta
		if n, over := exceedsA2ATaskBudget(*out); !over {
			return n
		}
	}
	truncateA2ATaskText(out, 4*1024)
	if n, over := exceedsA2ATaskBudget(*out); !over {
		return n
	}
	out.Metadata = map[string]any{"truncated": true}
	if preservedAuth != nil {
		out.Metadata["auth_required"] = preservedAuth
	}
	truncateA2ATaskText(out, 1024)
	if n, over := exceedsA2ATaskBudget(*out); !over {
		return n
	}
	truncateA2ATaskData(out)
	out.History = nil
	if n, over := exceedsA2ATaskBudget(*out); !over {
		return n
	}
	if preservedAuth != nil {
		delete(out.Metadata, "auth_required")
		if n, over := exceedsA2ATaskBudget(*out); !over {
			return n
		}
	}
	*out = a2aTask{
		ID:        out.ID,
		ContextID: out.ContextID,
		Status: a2aTaskStatus{
			State:     out.Status.State,
			Timestamp: out.Status.Timestamp,
		},
		Metadata: map[string]any{"truncated": true},
	}
	if n, over := exceedsA2ATaskBudget(*out); !over {
		return n
	}
	return maxPersistedA2ATaskBytes + 1
}

func truncateA2ATaskData(task *a2aTask) {
	for i := range task.Artifacts {
		truncated := false
		for j := range task.Artifacts[i].Parts {
			if task.Artifacts[i].Parts[j].Data != nil {
				task.Artifacts[i].Parts[j].Data = nil
				truncated = true
			}
		}
		if truncated {
			if task.Artifacts[i].Metadata == nil {
				task.Artifacts[i].Metadata = map[string]any{}
			}
			task.Artifacts[i].Metadata["structured_output_truncated"] = true
		}
	}
	if task.Status.Message != nil {
		msgCopy := *task.Status.Message
		msgCopy.Parts = append([]a2aPart(nil), task.Status.Message.Parts...)
		for i := range msgCopy.Parts {
			if msgCopy.Parts[i].Data != nil {
				msgCopy.Parts[i].Data = nil
				if msgCopy.Parts[i].Text == "" {
					msgCopy.Parts[i].Text = "[structured output omitted from persisted task state]"
				}
			}
		}
		task.Status.Message = &msgCopy
	}
}

func truncateA2ATaskText(task *a2aTask, maxTextBytes int) {
	for i := range task.Artifacts {
		for j := range task.Artifacts[i].Parts {
			if len(task.Artifacts[i].Parts[j].Text) > maxTextBytes {
				task.Artifacts[i].Parts[j].Text = truncateUTF8String(task.Artifacts[i].Parts[j].Text, maxTextBytes)
			}
		}
	}
	if task.Status.Message != nil {
		msgCopy := *task.Status.Message
		msgCopy.Parts = append([]a2aPart(nil), task.Status.Message.Parts...)
		for i := range msgCopy.Parts {
			if len(msgCopy.Parts[i].Text) > maxTextBytes {
				msgCopy.Parts[i].Text = truncateUTF8String(msgCopy.Parts[i].Text, maxTextBytes)
			}
		}
		task.Status.Message = &msgCopy
	}
}

func truncateUTF8String(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	if maxBytes <= 0 {
		return "...[truncated]"
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "...[truncated]"
}

// hydrateA2ATaskArtifacts re-reads workspace output files referenced by stored
// artifact metadata when serving GetTask, without storing file bytes in state.
// Flags missing or digest-changed files in artifact metadata (D-1).
func (s *Server) hydrateA2ATaskArtifacts(ctx context.Context, task a2aTask, caller auth.CallerIdentity) a2aTask {
	if len(task.Artifacts) == 0 || strings.TrimSpace(task.ContextID) == "" {
		return task
	}
	out := task
	out.Artifacts = make([]a2aArtifact, len(task.Artifacts))
	for i, art := range task.Artifacts {
		artCopy := art
		if len(art.Metadata) > 0 {
			metaCopy := make(map[string]any, len(art.Metadata)+2)
			for k, v := range art.Metadata {
				metaCopy[k] = v
			}
			artCopy.Metadata = metaCopy
		}
		relPath, _ := art.Metadata[artifactMetaWorkspacePath].(string)
		expectedSHA, _ := art.Metadata[artifactMetaSHA256].(string)
		if relPath != "" && len(art.Parts) > 0 {
			artCopy.Parts = make([]a2aPart, len(art.Parts))
			copy(artCopy.Parts, art.Parts)
			for j, p := range artCopy.Parts {
				if p.Raw == "" && p.Text == "" && p.Data == nil {
					data, _, err := s.coord.ReadSessionFile(ctx, task.ContextID, relPath, caller)
					if err != nil {
						if artCopy.Metadata == nil {
							artCopy.Metadata = map[string]any{}
						}
						artCopy.Metadata["workspace_file_status"] = "missing"
						continue
					}
					if len(data) <= maxA2AFilePartBytes {
						sum := sha256.Sum256(data)
						actualSHA := hex.EncodeToString(sum[:])
						if expectedSHA != "" && actualSHA != expectedSHA {
							if artCopy.Metadata == nil {
								artCopy.Metadata = map[string]any{}
							}
							artCopy.Metadata["workspace_file_status"] = "modified"
							artCopy.Metadata["actual_sha256"] = actualSHA
						}
						artCopy.Parts[j].Raw = base64.StdEncoding.EncodeToString(data)
					}
				}
			}
		}
		out.Artifacts[i] = artCopy
	}
	return out
}

func tasksFromSession(sess state.Session) []a2aTask {
	if sess.State == nil {
		return nil
	}
	raw, ok := sess.State[stateKeyA2ATasks]
	if !ok || raw == nil {
		return nil
	}
	data, err := json.Marshal(raw)
	if err != nil {
		return nil
	}
	var tasks []a2aTask
	if err := json.Unmarshal(data, &tasks); err != nil {
		return nil
	}
	return tasks
}

func newA2ATaskID(sessionID string) string {
	return "task_" + sessionID + "_" + coordinator.NewPrefixedID("")
}

func sessionIDFromTaskID(taskID string) (string, bool) {
	if !strings.HasPrefix(taskID, "task_") {
		return "", false
	}
	rest := strings.TrimPrefix(taskID, "task_")
	idx := strings.LastIndex(rest, "_")
	if idx <= 0 || idx >= len(rest)-1 {
		return "", false
	}
	sessionID := rest[:idx]
	suffix := rest[idx+1:]
	if len(suffix) != 16 {
		return "", false
	}
	if _, err := hex.DecodeString(suffix); err != nil {
		return "", false
	}
	if err := state.ValidateSessionID(sessionID); err != nil {
		return "", false
	}
	return sessionID, true
}

func isTerminalA2AState(st string) bool {
	switch st {
	case a2aStateCompleted, a2aStateFailed, a2aStateRejected, a2aStateCanceled:
		return true
	default:
		return false
	}
}

func newCanceledA2ATask(taskID, sessionID string) a2aTask {
	return a2aTask{
		ID:        taskID,
		ContextID: sessionID,
		Status: a2aTaskStatus{
			State:     a2aStateCanceled,
			Timestamp: time.Now().UTC().Format(time.RFC3339),
			Message: &a2aMessage{
				MessageID: coordinator.NewPrefixedID("msg-"),
				Role:      a2aRoleAgent,
				ContextID: sessionID,
				TaskID:    taskID,
				Parts:     []a2aPart{{Text: "Task canceled by caller."}},
			},
		},
	}
}

func parseA2APlanDecision(meta map[string]any) (*coordinator.PlanDecision, error) {
	if meta == nil {
		return nil, nil
	}
	raw, ok := meta["plan_decision"]
	if !ok || raw == nil {
		return nil, nil
	}
	data, err := json.Marshal(raw)
	if err != nil {
		return nil, errors.New("invalid metadata.plan_decision")
	}
	var pd coordinator.PlanDecision
	if err := json.Unmarshal(data, &pd); err != nil {
		return nil, errors.New("invalid metadata.plan_decision")
	}
	return coordinator.NormalizePlanDecision(&pd)
}

func buildA2ATask(taskID string, outcome coordinator.TurnOutcome, canceled bool) a2aTask {
	now := time.Now().UTC().Format(time.RFC3339)
	meta := map[string]any{}
	if outcome.Model != "" {
		meta["model"] = outcome.Model
	}
	if !outcome.Usage.IsZero() {
		meta["usage"] = outcome.Usage
	}
	if outcome.ReviewSummary != nil {
		meta["review"] = outcome.ReviewSummary
	}

	if canceled {
		task := newCanceledA2ATask(taskID, outcome.SessionID)
		task.Metadata = meta
		return task
	}

	if outcome.GuardrailBlocked {
		meta["guardrail"] = map[string]any{
			"stage":           string(outcome.BlockStage),
			"reason":          outcome.BlockReason,
			"matched_filters": outcome.BlockFilters,
		}
		return a2aTask{
			ID:        taskID,
			ContextID: outcome.SessionID,
			Status: a2aTaskStatus{
				State:     a2aStateRejected,
				Timestamp: now,
				Message: &a2aMessage{
					MessageID: coordinator.NewPrefixedID("msg-"),
					Role:      a2aRoleAgent,
					ContextID: outcome.SessionID,
					TaskID:    taskID,
					Parts:     []a2aPart{{Text: outcome.BlockMessage}},
				},
			},
			Metadata: meta,
		}
	}

	if outcome.PlanPendingApproval && outcome.PendingPlan != nil {
		meta["plan"] = outcome.PendingPlan
		return a2aTask{
			ID:        taskID,
			ContextID: outcome.SessionID,
			Status: a2aTaskStatus{
				State:     a2aStateInputRequired,
				Timestamp: now,
				Message: &a2aMessage{
					MessageID: coordinator.NewPrefixedID("msg-"),
					Role:      a2aRoleAgent,
					ContextID: outcome.SessionID,
					TaskID:    taskID,
					Parts:     []a2aPart{{Text: outcome.FinalText}},
				},
			},
			Metadata: meta,
		}
	}

	if outcome.AuthRequired != nil {
		authMeta := map[string]any{
			"server_name": outcome.AuthRequired.ServerName,
			"consent_url": outcome.AuthRequired.ConsentURL,
		}
		if outcome.AuthRequired.AuthProviderID != "" {
			authMeta["auth_provider_id"] = outcome.AuthRequired.AuthProviderID
		}
		if outcome.AuthRequired.ConsentNonce != "" {
			authMeta["consent_nonce"] = outcome.AuthRequired.ConsentNonce
		}
		if outcome.AuthRequired.UID != "" {
			authMeta["uid"] = outcome.AuthRequired.UID
		}
		meta["auth_required"] = authMeta
		return a2aTask{
			ID:        taskID,
			ContextID: outcome.SessionID,
			Status: a2aTaskStatus{
				State:     a2aStateAuthRequired,
				Timestamp: now,
				Message: &a2aMessage{
					MessageID: coordinator.NewPrefixedID("msg-"),
					Role:      a2aRoleAgent,
					ContextID: outcome.SessionID,
					TaskID:    taskID,
					Parts:     []a2aPart{{Text: outcome.AuthRequired.Error()}},
				},
			},
			Metadata: meta,
		}
	}

	if outcome.Err != nil {
		if outcome.ErrCode != "" {
			meta["error_code"] = outcome.ErrCode
		}
		return a2aTask{
			ID:        taskID,
			ContextID: outcome.SessionID,
			Status: a2aTaskStatus{
				State:     a2aStateFailed,
				Timestamp: now,
				Message: &a2aMessage{
					MessageID: coordinator.NewPrefixedID("msg-"),
					Role:      a2aRoleAgent,
					ContextID: outcome.SessionID,
					TaskID:    taskID,
					Parts:     []a2aPart{{Text: publicTurnErrorMessage(outcome)}},
				},
			},
			Metadata: meta,
		}
	}

	statusParts := []a2aPart{{Text: outcome.FinalText}}
	var artifacts []a2aArtifact
	if outcome.StructuredOutput == nil {
		artifacts = []a2aArtifact{
			{
				ArtifactID: coordinator.NewPrefixedID("art-"),
				Name:       "response",
				Parts:      []a2aPart{{Text: outcome.FinalText}},
			},
		}
	} else {
		if strings.TrimSpace(outcome.FinalText) != "" {
			artifacts = append(artifacts, a2aArtifact{
				ArtifactID: coordinator.NewPrefixedID("art-"),
				Name:       "response",
				Parts:      []a2aPart{{Text: outcome.FinalText}},
			})
		} else {
			statusParts = []a2aPart{{
				Data:      outcome.StructuredOutput.Data,
				MediaType: "application/json",
			}}
		}
		artMeta := map[string]any{}
		if outcome.StructuredOutput.SchemaID != "" {
			artMeta["schema_id"] = outcome.StructuredOutput.SchemaID
		}
		if outcome.StructuredOutput.SchemaSHA256 != "" {
			artMeta["schema_sha256"] = outcome.StructuredOutput.SchemaSHA256
		}
		if len(artMeta) == 0 {
			artMeta = nil
		}
		artifacts = append(artifacts, a2aArtifact{
			ArtifactID: coordinator.NewPrefixedID("art-"),
			Name:       outcome.StructuredOutput.ArtifactName,
			Parts: []a2aPart{{
				Data:      outcome.StructuredOutput.Data,
				MediaType: "application/json",
			}},
			Metadata: artMeta,
		})
	}

	return a2aTask{
		ID:        taskID,
		ContextID: outcome.SessionID,
		Status: a2aTaskStatus{
			State:     a2aStateCompleted,
			Timestamp: now,
			Message: &a2aMessage{
				MessageID: coordinator.NewPrefixedID("msg-"),
				Role:      a2aRoleAgent,
				ContextID: outcome.SessionID,
				TaskID:    taskID,
				Parts:     statusParts,
			},
		},
		Artifacts: artifacts,
		Metadata:  meta,
	}
}

func extractA2AText(parts []a2aPart) string {
	var texts []string
	for _, p := range parts {
		if t := strings.TrimSpace(p.Text); t != "" {
			texts = append(texts, t)
		}
	}
	return strings.Join(texts, "\n")
}

type decodedA2AFile struct {
	name string
	data []byte
}

func extractA2AFileParts(parts []a2aPart) ([]decodedA2AFile, error) {
	var out []decodedA2AFile
	for i, p := range parts {
		if strings.TrimSpace(p.URL) != "" {
			return nil, errors.New("file part must include inline base64 raw bytes (remote URLs are not fetched)")
		}
		rawB64 := strings.TrimSpace(p.Raw)
		if rawB64 == "" {
			if strings.TrimSpace(p.Text) == "" && p.Data == nil && (strings.TrimSpace(p.Filename) != "" || strings.TrimSpace(p.MediaType) != "") {
				return nil, errors.New("file part must include inline base64 raw bytes")
			}
			continue
		}
		if len(out) >= maxA2AFileParts {
			return nil, fmt.Errorf("too many file parts: maximum %d per message", maxA2AFileParts)
		}
		// Quick pre-decode upper bound check to avoid allocating huge buffers.
		if base64.StdEncoding.DecodedLen(len(rawB64)) > maxA2AFilePartBytes+3 {
			return nil, fmt.Errorf("file part exceeds maximum size of %d bytes", maxA2AFilePartBytes)
		}
		decoded, err := base64.StdEncoding.DecodeString(rawB64)
		if err != nil {
			return nil, fmt.Errorf("invalid base64 in file part %d", i)
		}
		if len(decoded) > maxA2AFilePartBytes {
			return nil, fmt.Errorf("file part exceeds maximum size of %d bytes", maxA2AFilePartBytes)
		}
		safeName := sanitizeA2AFilename(strings.TrimSpace(p.Filename), i)
		out = append(out, decodedA2AFile{name: safeName, data: decoded})
	}
	return out, nil
}

func sanitizeA2AFilename(raw string, idx int) string {
	base := path.Base(strings.ReplaceAll(strings.TrimSpace(raw), "\\", "/"))
	if base == "" || base == "." || base == ".." || base == "/" {
		return fmt.Sprintf("attachment-%d.bin", idx+1)
	}
	var b strings.Builder
	for _, r := range base {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteRune('_')
		}
	}
	cleaned := strings.TrimLeft(b.String(), ".")
	if cleaned == "" {
		return fmt.Sprintf("attachment-%d.bin", idx+1)
	}
	return cleaned
}

func (s *Server) stageA2AInputFiles(ctx context.Context, sessionID string, files []decodedA2AFile, caller auth.CallerIdentity) ([]string, error) {
	staged := make([]string, 0, len(files))
	for _, f := range files {
		relPath, err := s.coord.WriteSessionFileLocked(ctx, sessionID, "uploads/"+f.name, f.data, caller)
		if err != nil {
			return nil, err
		}
		staged = append(staged, relPath)
	}
	return staged, nil
}

func parseA2AOutputFiles(meta map[string]any) []string {
	if meta == nil {
		return nil
	}
	raw, ok := meta["output_files"]
	if !ok || raw == nil {
		return nil
	}
	slice, ok := raw.([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, min(len(slice), maxA2AFileParts))
	seen := make(map[string]struct{}, min(len(slice), maxA2AFileParts))
	for _, item := range slice {
		if len(out) >= maxA2AFileParts {
			break
		}
		s, ok := item.(string)
		if !ok {
			continue
		}
		trimmed := strings.TrimSpace(s)
		if trimmed == "" {
			continue
		}
		if _, dup := seen[trimmed]; dup {
			continue
		}
		seen[trimmed] = struct{}{}
		out = append(out, trimmed)
	}
	return out
}

func (s *Server) loadA2AOutputArtifacts(ctx context.Context, sessionID string, paths []string, caller auth.CallerIdentity) []a2aArtifact {
	var artifacts []a2aArtifact
	seen := make(map[string]struct{}, len(paths))
	for _, relPath := range paths {
		// S5(a): loadA2AOutputArtifacts runs inside RunTurn's AfterExecute hook
		// while the per-session turn lock is already held.
		data, cleanRel, err := s.coord.ReadSessionFileLocked(ctx, sessionID, relPath, caller)
		if err != nil || len(data) > maxA2AFilePartBytes {
			continue
		}
		if _, dup := seen[cleanRel]; dup {
			continue
		}
		seen[cleanRel] = struct{}{}
		ct := mime.TypeByExtension(path.Ext(cleanRel))
		if ct == "" {
			ct = http.DetectContentType(data)
		}
		sum := sha256.Sum256(data)
		artifacts = append(artifacts, a2aArtifact{
			ArtifactID: coordinator.NewPrefixedID("art-"),
			Name:       path.Base(cleanRel),
			Parts: []a2aPart{{
				Raw:       base64.StdEncoding.EncodeToString(data),
				Filename:  path.Base(cleanRel),
				MediaType: ct,
			}},
			Metadata: map[string]any{
				artifactMetaWorkspacePath: cleanRel,
				artifactMetaSizeBytes:     len(data),
				artifactMetaSHA256:        hex.EncodeToString(sum[:]),
			},
		})
	}
	return artifacts
}
