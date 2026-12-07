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

	"github.com/srinandan/agent-harness/internal/auth"
	"github.com/srinandan/agent-harness/internal/coordinator"
	"github.com/srinandan/agent-harness/internal/hands"
	"github.com/srinandan/agent-harness/internal/state"
)

type a2aSendMessageParams struct {
	Message  a2aMessage     `json:"message"`
	Metadata map[string]any `json:"metadata,omitempty"`
}

type a2aMessage struct {
	Kind      string         `json:"kind,omitempty"`
	MessageID string         `json:"messageId,omitempty"`
	Role      string         `json:"role"`
	ContextID string         `json:"contextId,omitempty"`
	TaskID    string         `json:"taskId,omitempty"`
	Parts     []a2aPart      `json:"parts"`
	Metadata  map[string]any `json:"metadata,omitempty"`
}

type a2aFile struct {
	Name     string `json:"name,omitempty"`
	MimeType string `json:"mimeType,omitempty"`
	Bytes    string `json:"bytes,omitempty"`
	URI      string `json:"uri,omitempty"`
}

type a2aPart struct {
	Kind      string   `json:"kind,omitempty"`
	Type      string   `json:"type,omitempty"`
	Text      string   `json:"text,omitempty"`
	File      *a2aFile `json:"file,omitempty"`
	Raw       string   `json:"raw,omitempty"`
	Filename  string   `json:"filename,omitempty"`
	MediaType string   `json:"mediaType,omitempty"`
}

type a2aTask struct {
	Kind      string         `json:"kind"`
	ID        string         `json:"id"`
	ContextID string         `json:"contextId"`
	Status    a2aTaskStatus  `json:"status"`
	Artifacts []a2aArtifact  `json:"artifacts,omitempty"`
	Metadata  map[string]any `json:"metadata,omitempty"`
}

type a2aTaskStatus struct {
	State     string      `json:"state"`
	Message   *a2aMessage `json:"message,omitempty"`
	Timestamp string      `json:"timestamp"`
}

type a2aArtifact struct {
	ArtifactID string         `json:"artifactId"`
	Name       string         `json:"name,omitempty"`
	Parts      []a2aPart      `json:"parts"`
	Metadata   map[string]any `json:"metadata,omitempty"`
}

type a2aTaskStatusUpdateEvent struct {
	Kind      string         `json:"kind"`
	TaskID    string         `json:"taskId"`
	ContextID string         `json:"contextId"`
	Status    a2aTaskStatus  `json:"status"`
	Final     bool           `json:"final"`
	Metadata  map[string]any `json:"metadata,omitempty"`
}

type a2aTaskArtifactUpdateEvent struct {
	Kind      string      `json:"kind"`
	TaskID    string      `json:"taskId"`
	ContextID string      `json:"contextId"`
	Artifact  a2aArtifact `json:"artifact"`
	LastChunk bool        `json:"lastChunk"`
}

// sanitizeA2ATaskForStorage strips raw/base64 file bytes (keeping workspace_path
// metadata references) and bounds serialized task size so durable sessionState
// and the in-memory task cache never accumulate multi-megabyte file blobs.
func sanitizeA2ATaskForStorage(task a2aTask) a2aTask {
	out := task
	if len(task.Metadata) > 0 {
		metaCopy := make(map[string]any, len(task.Metadata))
		for k, v := range task.Metadata {
			if k == "auth_required" {
				if ar, ok := v.(map[string]any); ok {
					arCopy := make(map[string]any, len(ar))
					for ak, av := range ar {
						switch ak {
						case "consent_url", "consent_nonce", "uid":
							continue
						default:
							arCopy[ak] = av
						}
					}
					metaCopy[k] = arCopy
					continue
				}
			}
			metaCopy[k] = v
		}
		out.Metadata = metaCopy
	}
	if len(task.Artifacts) > 0 {
		out.Artifacts = make([]a2aArtifact, len(task.Artifacts))
		for i, art := range task.Artifacts {
			artCopy := art
			if len(art.Parts) > 0 {
				artCopy.Parts = make([]a2aPart, len(art.Parts))
				for j, p := range art.Parts {
					pCopy := p
					pCopy.Raw = ""
					if p.File != nil {
						fCopy := *p.File
						fCopy.Bytes = ""
						pCopy.File = &fCopy
					}
					artCopy.Parts[j] = pCopy
				}
			}
			out.Artifacts[i] = artCopy
		}
	}
	if encoded, err := json.Marshal(out); err == nil && len(encoded) > maxPersistedA2ATaskBytes {
		const maxTextBytes = 16 * 1024
		for i := range out.Artifacts {
			for j := range out.Artifacts[i].Parts {
				if len(out.Artifacts[i].Parts[j].Text) > maxTextBytes {
					out.Artifacts[i].Parts[j].Text = out.Artifacts[i].Parts[j].Text[:maxTextBytes] + "...[truncated]"
				}
			}
		}
		if out.Status.Message != nil {
			msgCopy := *out.Status.Message
			msgCopy.Parts = append([]a2aPart(nil), out.Status.Message.Parts...)
			for i := range msgCopy.Parts {
				if len(msgCopy.Parts[i].Text) > maxTextBytes {
					msgCopy.Parts[i].Text = msgCopy.Parts[i].Text[:maxTextBytes] + "...[truncated]"
				}
			}
			out.Status.Message = &msgCopy
		}
	}
	return out
}

// hydrateA2ATaskArtifacts re-reads workspace output files referenced by stored
// artifact metadata when serving tasks/get, without storing file bytes in state.
func (s *Server) hydrateA2ATaskArtifacts(ctx context.Context, task a2aTask, caller auth.CallerIdentity) a2aTask {
	if len(task.Artifacts) == 0 || strings.TrimSpace(task.ContextID) == "" {
		return task
	}
	out := task
	out.Artifacts = make([]a2aArtifact, len(task.Artifacts))
	for i, art := range task.Artifacts {
		artCopy := art
		relPath, _ := art.Metadata[artifactMetaWorkspacePath].(string)
		if relPath != "" && len(art.Parts) > 0 {
			artCopy.Parts = make([]a2aPart, len(art.Parts))
			copy(artCopy.Parts, art.Parts)
			for j, p := range artCopy.Parts {
				if p.File != nil && p.File.Bytes == "" {
					data, _, err := s.coord.ReadSessionFile(ctx, task.ContextID, relPath, caller)
					if err == nil && len(data) <= maxA2AFilePartBytes {
						fCopy := *p.File
						fCopy.Bytes = base64.StdEncoding.EncodeToString(data)
						artCopy.Parts[j].File = &fCopy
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
	if err := hands.ValidateSessionID(sessionID); err != nil {
		return "", false
	}
	return sessionID, true
}

func isTerminalA2AState(st string) bool {
	switch st {
	case "completed", "failed", "rejected", "canceled":
		return true
	default:
		return false
	}
}

func newCanceledA2ATask(taskID, sessionID string) a2aTask {
	return a2aTask{
		Kind:      "task",
		ID:        taskID,
		ContextID: sessionID,
		Status: a2aTaskStatus{
			State:     "canceled",
			Timestamp: time.Now().UTC().Format(time.RFC3339),
			Message: &a2aMessage{
				Kind:      "message",
				MessageID: coordinator.NewPrefixedID("msg-"),
				Role:      "agent",
				ContextID: sessionID,
				TaskID:    taskID,
				Parts:     []a2aPart{{Kind: "text", Text: "Task canceled by caller."}},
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
			Kind:      "task",
			ID:        taskID,
			ContextID: outcome.SessionID,
			Status: a2aTaskStatus{
				State:     "rejected",
				Timestamp: now,
				Message: &a2aMessage{
					Kind:      "message",
					MessageID: coordinator.NewPrefixedID("msg-"),
					Role:      "agent",
					ContextID: outcome.SessionID,
					TaskID:    taskID,
					Parts:     []a2aPart{{Kind: "text", Text: outcome.BlockMessage}},
				},
			},
			Metadata: meta,
		}
	}

	if outcome.PlanPendingApproval && outcome.PendingPlan != nil {
		meta["plan"] = outcome.PendingPlan
		return a2aTask{
			Kind:      "task",
			ID:        taskID,
			ContextID: outcome.SessionID,
			Status: a2aTaskStatus{
				State:     "input-required",
				Timestamp: now,
				Message: &a2aMessage{
					Kind:      "message",
					MessageID: coordinator.NewPrefixedID("msg-"),
					Role:      "agent",
					ContextID: outcome.SessionID,
					TaskID:    taskID,
					Parts:     []a2aPart{{Kind: "text", Text: outcome.FinalText}},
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
			Kind:      "task",
			ID:        taskID,
			ContextID: outcome.SessionID,
			Status: a2aTaskStatus{
				State:     "input-required",
				Timestamp: now,
				Message: &a2aMessage{
					Kind:      "message",
					MessageID: coordinator.NewPrefixedID("msg-"),
					Role:      "agent",
					ContextID: outcome.SessionID,
					TaskID:    taskID,
					Parts:     []a2aPart{{Kind: "text", Text: outcome.AuthRequired.Error()}},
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
			Kind:      "task",
			ID:        taskID,
			ContextID: outcome.SessionID,
			Status: a2aTaskStatus{
				State:     "failed",
				Timestamp: now,
				Message: &a2aMessage{
					Kind:      "message",
					MessageID: coordinator.NewPrefixedID("msg-"),
					Role:      "agent",
					ContextID: outcome.SessionID,
					TaskID:    taskID,
					Parts:     []a2aPart{{Kind: "text", Text: outcome.Err.Error()}},
				},
			},
			Metadata: meta,
		}
	}

	return a2aTask{
		Kind:      "task",
		ID:        taskID,
		ContextID: outcome.SessionID,
		Status: a2aTaskStatus{
			State:     "completed",
			Timestamp: now,
			Message: &a2aMessage{
				Kind:      "message",
				MessageID: coordinator.NewPrefixedID("msg-"),
				Role:      "agent",
				ContextID: outcome.SessionID,
				TaskID:    taskID,
				Parts:     []a2aPart{{Kind: "text", Text: outcome.FinalText}},
			},
		},
		Artifacts: []a2aArtifact{
			{
				ArtifactID: coordinator.NewPrefixedID("art-"),
				Name:       "response",
				Parts:      []a2aPart{{Kind: "text", Text: outcome.FinalText}},
			},
		},
		Metadata: meta,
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
		var (
			rawB64 string
			name   string
		)
		if p.File != nil {
			rawB64 = strings.TrimSpace(p.File.Bytes)
			name = strings.TrimSpace(p.File.Name)
		} else if strings.TrimSpace(p.Raw) != "" {
			rawB64 = strings.TrimSpace(p.Raw)
			name = strings.TrimSpace(p.Filename)
		} else if strings.EqualFold(p.Kind, "file") || strings.EqualFold(p.Type, "file") {
			return nil, errors.New("file part must include inline base64 bytes")
		} else {
			continue
		}
		if len(out) >= maxA2AFileParts {
			return nil, fmt.Errorf("too many file parts: maximum %d per message", maxA2AFileParts)
		}
		if rawB64 == "" {
			return nil, errors.New("file part must include inline base64 bytes (remote URIs are not fetched)")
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
		safeName := sanitizeA2AFilename(name, i)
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
	for _, item := range slice {
		if len(out) >= maxA2AFileParts {
			break
		}
		if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
			out = append(out, strings.TrimSpace(s))
		}
	}
	return out
}

func (s *Server) loadA2AOutputArtifacts(ctx context.Context, sessionID string, paths []string, caller auth.CallerIdentity) []a2aArtifact {
	var artifacts []a2aArtifact
	for _, relPath := range paths {
		data, cleanRel, err := s.coord.ReadSessionFile(ctx, sessionID, relPath, caller)
		if err != nil || len(data) > maxA2AFilePartBytes {
			continue
		}
		ct := mime.TypeByExtension(path.Ext(cleanRel))
		if ct == "" {
			ct = http.DetectContentType(data)
		}
		sum := sha256.Sum256(data)
		artifacts = append(artifacts, a2aArtifact{
			ArtifactID: coordinator.NewPrefixedID("art-"),
			Name:       path.Base(cleanRel),
			Parts: []a2aPart{{
				Kind: "file",
				File: &a2aFile{
					Name:     path.Base(cleanRel),
					MimeType: ct,
					Bytes:    base64.StdEncoding.EncodeToString(data),
				},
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
