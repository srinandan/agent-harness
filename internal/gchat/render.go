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

package gchat

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"regexp"
	"strings"
	"time"
)

const (
	actionRefresh     = "refresh"
	actionPlanApprove = "plan_approve"
	actionPlanReject  = "plan_reject"
	actionAuthResume  = "auth_resume"

	maxCardTextRunes       = 3500
	maxStructuredJSONRunes = 4000
	maxFilePreviewBytes    = 2048
	maxSanitizePasses      = 16

	authDisabledText = "External sign-in (3LO OAuth) is disabled in Google Chat because this adapter runs under a shared service account. Complete this request in the web UI, or ask an administrator to enable single-user mode if this deployment is dedicated to one user."
)

var (
	chatUserTagRe   = regexp.MustCompile(`(?i)<\s*/?\s*chat-user\b[^>]*>`)
	legacyMentionRe = regexp.MustCompile(`(?i)<\s*users/[^>]+>`)

	markdownInlineEscaper = strings.NewReplacer(
		`\`, `\\`,
		"`", "\\`",
		"[", `\[`,
		"]", `\]`,
		"(", `\(`,
		")", `\)`,
		"*", `\*`,
		"_", `\_`,
		"~", `\~`,
		"\r", " ",
		"\n", " ",
	)
	// markdownCodeEscaper sanitizes values interpolated inside single-backtick
	// inline code spans without escaping '_' so identifiers like error codes
	// (e.g. output_schema_violation) and session IDs remain intact.
	markdownCodeEscaper = strings.NewReplacer(
		`\`, `\\`,
		"`", "'",
		"[", `\[`,
		"]", `\]`,
		"(", `\(`,
		")", `\)`,
		"*", `\*`,
		"~", `\~`,
		"\r", " ",
		"\n", " ",
	)
)

// SanitizeMarkdownEcho neutralizes Google Chat mention tags (<chat-user ...>
// and <users/...>) so echoed user input cannot trigger @all or spoof mentions.
func SanitizeMarkdownEcho(s string) string {
	out := s
	for range maxSanitizePasses {
		next := chatUserTagRe.ReplaceAllString(out, "")
		next = legacyMentionRe.ReplaceAllString(next, "")
		if next == out {
			break
		}
		out = next
	}
	if chatUserTagRe.MatchString(out) || legacyMentionRe.MatchString(out) {
		out = strings.NewReplacer("<", "", ">", "").Replace(out)
	}
	return strings.TrimSpace(out)
}

func escapeMarkdownInline(s string) string {
	return strings.TrimSpace(markdownInlineEscaper.Replace(SanitizeMarkdownEcho(s)))
}

func escapeMarkdownCode(s string) string {
	return strings.TrimSpace(markdownCodeEscaper.Replace(SanitizeMarkdownEcho(s)))
}

// EscapeCardHTML escapes untrusted values before interpolating into Card v2 widgets.
func EscapeCardHTML(s string) string {
	return html.EscapeString(strings.TrimSpace(s))
}

// BuildSyncCreate wraps msg in a synchronous Workspace Add-on createMessageAction.
func BuildSyncCreate(msg OutgoingMessage) SyncResponse {
	return SyncResponse{
		HostAppDataAction: &HostAppDataAction{
			ChatDataAction: &ChatDataAction{
				CreateMessageAction: &MessageAction{Message: msg},
			},
		},
	}
}

// BuildSyncUpdate wraps msg in a synchronous Workspace Add-on updateMessageAction.
func BuildSyncUpdate(msg OutgoingMessage) SyncResponse {
	return SyncResponse{
		HostAppDataAction: &HostAppDataAction{
			ChatDataAction: &ChatDataAction{
				UpdateMessageAction: &MessageAction{Message: msg},
			},
		},
	}
}

func resolveCardTitle(card AgentCard, override string) string {
	if t := strings.TrimSpace(override); t != "" {
		return t
	}
	if t := strings.TrimSpace(card.Name); t != "" {
		return t
	}
	return "Agent Harness"
}

func threadRef(threadName string) *Thread {
	if t := strings.TrimSpace(threadName); t != "" {
		return &Thread{Name: t}
	}
	return nil
}

// RenderWelcome builds the onboarding message using Agent Card metadata.
func RenderWelcome(card AgentCard, cfg Config, user *User, threadName string) OutgoingMessage {
	title := resolveCardTitle(card, cfg.CardTitle)
	if cfg.WelcomeMessage != "" {
		return OutgoingMessage{
			Text:         cfg.WelcomeMessage,
			MarkupSyntax: MarkupSyntaxMarkdown,
			Thread:       threadRef(threadName),
		}
	}

	greeting := "Hi"
	if user != nil {
		if name := escapeMarkdownInline(user.DisplayName); name != "" {
			greeting = "Hi " + name
		}
	}

	var b strings.Builder
	fmt.Fprintf(&b, "%s! I am **%s**.", greeting, SanitizeMarkdownEcho(title))
	if desc := SanitizeMarkdownEcho(card.Description); desc != "" {
		fmt.Fprintf(&b, "\n\n%s", desc)
	}
	b.WriteString("\n\nSend a message to start, or use `/help` to see available commands and skills.")
	return OutgoingMessage{
		Text:         b.String(),
		MarkupSyntax: MarkupSyntaxMarkdown,
		Thread:       threadRef(threadName),
	}
}

// RenderHelp builds the /help response from the Brain's A2A Agent Card.
func RenderHelp(card AgentCard, cfg Config, threadName string) OutgoingMessage {
	title := resolveCardTitle(card, cfg.CardTitle)
	var b strings.Builder
	fmt.Fprintf(&b, "**%s**", SanitizeMarkdownEcho(title))
	if card.Version != "" {
		fmt.Fprintf(&b, " (`%s`)", SanitizeMarkdownEcho(card.Version))
	}
	if desc := SanitizeMarkdownEcho(card.Description); desc != "" {
		fmt.Fprintf(&b, "\n\n%s", desc)
	}
	if len(card.Skills) > 0 {
		b.WriteString("\n\n**Skills:**\n")
		for _, sk := range card.Skills {
			name := SanitizeMarkdownEcho(sk.Name)
			if name == "" {
				name = SanitizeMarkdownEcho(sk.ID)
			}
			desc := SanitizeMarkdownEcho(sk.Description)
			if desc != "" {
				fmt.Fprintf(&b, "- **%s**: %s\n", name, truncateRunes(desc, 160))
			} else {
				fmt.Fprintf(&b, "- **%s**\n", name)
			}
		}
	}
	b.WriteString("\n**Commands:**\n- `/new` - start a fresh conversation session\n- `/help` - show agent description, skills, and commands\n- `/status` - show active session status")
	return OutgoingMessage{
		Text:         b.String(),
		MarkupSyntax: MarkupSyntaxMarkdown,
		Thread:       threadRef(threadName),
	}
}

// RenderStatus builds the /status response showing active session routing.
func RenderStatus(card AgentCard, cfg Config, contextID string, space *Space, threadName string) OutgoingMessage {
	title := resolveCardTitle(card, cfg.CardTitle)
	sessionLabel := "`none (new session on next message)`"
	if id := escapeMarkdownCode(contextID); id != "" {
		sessionLabel = "`" + id + "`"
	}
	historyNote := "enabled"
	if space != nil && strings.EqualFold(strings.TrimSpace(space.SpaceHistoryState), HistoryStateOff) {
		historyNote = "off (ephemeral turns)"
	}
	text := fmt.Sprintf("**%s status**\n- Active session: %s\n- Delivery mode: `%s`\n- Space history: %s",
		SanitizeMarkdownEcho(title), sessionLabel, cfg.AsyncMode, historyNote)
	return OutgoingMessage{
		Text:         text,
		MarkupSyntax: MarkupSyntaxMarkdown,
		Thread:       threadRef(threadName),
	}
}

// RenderWorkingCard returns a Card v2 status message with elapsed time and a
// Check result button when an A2A turn exceeds the synchronous webhook budget
// in card_refresh mode.
func RenderWorkingCard(actionURL, cardTitle, localTaskID, threadName string, elapsed time.Duration) OutgoingMessage {
	title := EscapeCardHTML(cardTitle)
	if title == "" {
		title = "Agent Harness"
	}
	secs := int(elapsed.Round(time.Second).Seconds())
	subtitle := "In progress"
	bodyText := "Still working on your request. Click <b>Check result</b> in a few seconds to load the response."
	fallback := "Still working on your request. Click Check result to load the response."
	if secs > 0 {
		subtitle = fmt.Sprintf("In progress (%ds elapsed)", secs)
		bodyText = fmt.Sprintf("Still working on your request (<b>%ds elapsed</b>). Click <b>Check result</b> again in a few seconds to load the response.", secs)
		fallback = fmt.Sprintf("Still working on your request (%ds elapsed). Click Check result to load the response.", secs)
	}
	widgets := []Widget{
		{
			TextParagraph: &TextParagraph{
				Text: bodyText,
			},
		},
	}
	if actionURL != "" {
		widgets = append(widgets, Widget{
			ButtonList: &ButtonList{
				Buttons: []Button{
					{
						Text: "Check result",
						OnClick: OnClick{
							Action: &Action{
								Function: actionURL,
								Parameters: []ActionParameter{
									{Key: "action", Value: actionRefresh},
									{Key: "task_id", Value: localTaskID},
								},
							},
						},
					},
				},
			},
		})
	}
	return OutgoingMessage{
		FallbackText: fallback,
		MarkupSyntax: MarkupSyntaxMarkdown,
		Thread:       threadRef(threadName),
		CardsV2: []CardV2{
			{
				CardID: "working-" + localTaskID,
				Card: Card{
					Header: &CardHeader{
						Title:    title,
						Subtitle: subtitle,
					},
					Sections: []CardSection{{Widgets: widgets}},
				},
			},
		},
	}
}

// RenderTaskOutcome renders an A2A v1.0 Task into a Google Chat OutgoingMessage
// with Markdown text and optional Card v2 widgets for plans, data, or files.
// TASK_STATE_AUTH_REQUIRED fails closed unless 3LO is enabled via
// GCHAT_ALLOW_SHARED_SA_3LO or delegated user assertions.
func RenderTaskOutcome(task A2ATask, actionURL, cardTitle, localTaskID, threadName string) OutgoingMessage {
	return renderTaskOutcome(task, actionURL, cardTitle, localTaskID, threadName, false)
}

func renderTaskOutcome(task A2ATask, actionURL, cardTitle, localTaskID, threadName string, allow3LO bool) OutgoingMessage {
	title := cardTitle
	if strings.TrimSpace(title) == "" {
		title = "Agent Harness"
	}
	switch task.Status.State {
	case TaskStateAuthRequired:
		if !allow3LO {
			return renderAuthDisabledMessage(threadName)
		}
		return renderAuthRequiredCard(task, actionURL, title, localTaskID, threadName)
	case TaskStateInputRequired:
		return renderPlanApprovalCard(task, actionURL, title, localTaskID, threadName)
	case TaskStateRejected:
		msg := SanitizeMarkdownEcho(extractTaskText(task))
		if msg == "" {
			msg = "Request blocked by safety guardrails."
		}
		return OutgoingMessage{
			Text:         msg,
			MarkupSyntax: MarkupSyntaxMarkdown,
			Thread:       threadRef(threadName),
		}
	case TaskStateCanceled:
		return OutgoingMessage{
			Text:         "Task canceled.",
			MarkupSyntax: MarkupSyntaxMarkdown,
			Thread:       threadRef(threadName),
		}
	case TaskStateFailed:
		return renderFailedTask(task, threadName)
	default:
		return renderCompletedTask(task, title, localTaskID, threadName)
	}
}

func renderAuthDisabledMessage(threadName string) OutgoingMessage {
	return OutgoingMessage{
		Text:         authDisabledText,
		MarkupSyntax: MarkupSyntaxMarkdown,
		Thread:       threadRef(threadName),
	}
}

// renderAuthRequiredCard renders a Card v2 3LO consent prompt. Callers must
// ensure 3LO is enabled (delegated user assertions or AllowSharedSA3LO) first.
func renderAuthRequiredCard(task A2ATask, actionURL, cardTitle, localTaskID, threadName string) OutgoingMessage {
	consentURL := extractConsentURL(task.Metadata)
	statusText := extractTaskText(task)
	if statusText == "" {
		statusText = "Additional authorization is required before the agent can access a tool on your behalf."
	}

	var buttons []Button
	if consentURL != "" && ValidateHTTPSURL(consentURL) == nil {
		buttons = append(buttons, Button{
			Text: "Authorize access",
			OnClick: OnClick{
				OpenLink: &OpenLink{URL: consentURL},
			},
		})
	}
	if actionURL != "" && localTaskID != "" {
		buttons = append(buttons, Button{
			Text: "Continue after sign-in",
			OnClick: OnClick{
				Action: &Action{
					Function: actionURL,
					Parameters: []ActionParameter{
						{Key: "action", Value: actionAuthResume},
						{Key: "task_id", Value: localTaskID},
					},
				},
			},
		})
	}

	widgets := []Widget{
		{TextParagraph: &TextParagraph{Text: EscapeCardHTML(truncateRunes(statusText, maxCardTextRunes))}},
	}
	if len(buttons) > 0 {
		widgets = append(widgets, Widget{ButtonList: &ButtonList{Buttons: buttons}})
	} else {
		widgets = append(widgets, Widget{
			TextParagraph: &TextParagraph{Text: "No valid authorization link was provided by the agent."},
		})
	}

	return OutgoingMessage{
		FallbackText: "Authorization required to continue.",
		MarkupSyntax: MarkupSyntaxMarkdown,
		Thread:       threadRef(threadName),
		CardsV2: []CardV2{
			{
				CardID: "auth-" + localTaskID,
				Card: Card{
					Header: &CardHeader{
						Title:    EscapeCardHTML(cardTitle),
						Subtitle: "Authorization required",
					},
					Sections: []CardSection{{Widgets: widgets}},
				},
			},
		},
	}
}

func renderPlanApprovalCard(task A2ATask, actionURL, cardTitle, localTaskID, threadName string) OutgoingMessage {
	planText := extractTaskText(task)
	if planText == "" {
		planText = "The agent proposed an execution plan and is waiting for your approval."
	}

	widgets := []Widget{
		{TextParagraph: &TextParagraph{Text: EscapeCardHTML(truncateRunes(planText, maxCardTextRunes))}},
	}
	if actionURL != "" && localTaskID != "" {
		widgets = append(widgets, Widget{
			ButtonList: &ButtonList{
				Buttons: []Button{
					{
						Text: "Approve",
						OnClick: OnClick{
							Action: &Action{
								Function: actionURL,
								Parameters: []ActionParameter{
									{Key: "action", Value: actionPlanApprove},
									{Key: "task_id", Value: localTaskID},
								},
							},
						},
					},
					{
						Text: "Reject",
						OnClick: OnClick{
							Action: &Action{
								Function: actionURL,
								Parameters: []ActionParameter{
									{Key: "action", Value: actionPlanReject},
									{Key: "task_id", Value: localTaskID},
								},
							},
						},
					},
				},
			},
		})
	}

	return OutgoingMessage{
		FallbackText: "Plan approval required: " + truncateRunes(SanitizeMarkdownEcho(planText), 200),
		MarkupSyntax: MarkupSyntaxMarkdown,
		Thread:       threadRef(threadName),
		CardsV2: []CardV2{
			{
				CardID: "plan-" + localTaskID,
				Card: Card{
					Header: &CardHeader{
						Title:    EscapeCardHTML(cardTitle),
						Subtitle: "Plan approval required",
					},
					Sections: []CardSection{{Widgets: widgets}},
				},
			},
		},
	}
}

func renderFailedTask(task A2ATask, threadName string) OutgoingMessage {
	errCode := ""
	if task.Metadata != nil {
		if v, ok := task.Metadata["error_code"].(string); ok {
			errCode = strings.TrimSpace(v)
		}
	}
	msg := SanitizeMarkdownEcho(extractTaskText(task))
	if msg == "" {
		msg = "The agent could not complete your request."
	}
	if code := escapeMarkdownCode(errCode); code != "" {
		msg = fmt.Sprintf("%s (`%s`)", msg, code)
	}
	return OutgoingMessage{
		Text:         msg,
		MarkupSyntax: MarkupSyntaxMarkdown,
		Thread:       threadRef(threadName),
	}
}

func renderCompletedTask(task A2ATask, cardTitle, localTaskID, threadName string) OutgoingMessage {
	text := SanitizeMarkdownEcho(extractTaskText(task))
	var sections []CardSection

	for _, art := range task.Artifacts {
		for _, part := range art.Parts {
			if part.Data != nil {
				if rawJSON, err := json.MarshalIndent(part.Data, "", "  "); err == nil {
					header := EscapeCardHTML(art.Name)
					if header == "" {
						header = "Structured output"
					}
					sections = append(sections, CardSection{
						Header: header,
						Widgets: []Widget{
							{TextParagraph: &TextParagraph{Text: EscapeCardHTML(truncateRunes(string(rawJSON), maxStructuredJSONRunes))}},
						},
					})
				}
			}
			if part.Raw != "" {
				preview := renderFilePreview(part)
				header := EscapeCardHTML(part.Filename)
				if header == "" {
					header = "File artifact"
				}
				sections = append(sections, CardSection{
					Header: header,
					Widgets: []Widget{
						{TextParagraph: &TextParagraph{Text: EscapeCardHTML(preview)}},
					},
				})
			}
		}
	}

	out := OutgoingMessage{
		Text:         text,
		MarkupSyntax: MarkupSyntaxMarkdown,
		Thread:       threadRef(threadName),
	}
	if len(sections) > 0 {
		out.FallbackText = truncateRunes(text, 200)
		if out.FallbackText == "" {
			out.FallbackText = "Agent returned structured output."
		}
		out.CardsV2 = []CardV2{
			{
				CardID: "result-" + localTaskID,
				Card: Card{
					Header: &CardHeader{
						Title:    EscapeCardHTML(cardTitle),
						Subtitle: "Artifacts",
					},
					Sections: sections,
				},
			},
		}
	}
	if out.Text == "" && len(out.CardsV2) == 0 {
		out.Text = "Done."
	}
	return out
}

func renderFilePreview(part A2APart) string {
	dec := base64.NewDecoder(base64.StdEncoding, strings.NewReader(part.Raw))
	if strings.HasPrefix(part.MediaType, "text/") || strings.Contains(part.MediaType, "json") {
		decoded, err := io.ReadAll(io.LimitReader(dec, maxFilePreviewBytes+1))
		if err != nil {
			return fmt.Sprintf("Attachment %s (%s)", part.Filename, part.MediaType)
		}
		if len(decoded) > maxFilePreviewBytes {
			return string(decoded[:maxFilePreviewBytes]) + "\n...(truncated)"
		}
		return string(decoded)
	}
	n, err := io.Copy(io.Discard, dec)
	if err != nil {
		return fmt.Sprintf("Attachment %s (%s)", part.Filename, part.MediaType)
	}
	return fmt.Sprintf("Binary file %s (%s, %d bytes)", part.Filename, part.MediaType, n)
}

func extractTaskText(task A2ATask) string {
	var parts []string
	for _, art := range task.Artifacts {
		for _, p := range art.Parts {
			if t := strings.TrimSpace(p.Text); t != "" {
				parts = append(parts, t)
			}
		}
	}
	if len(parts) > 0 {
		return strings.Join(parts, "\n\n")
	}
	if task.Status.Message != nil {
		for _, p := range task.Status.Message.Parts {
			if t := strings.TrimSpace(p.Text); t != "" {
				parts = append(parts, t)
			}
		}
	}
	return strings.Join(parts, "\n\n")
}

func extractConsentURL(meta map[string]any) string {
	if meta == nil {
		return ""
	}
	authMeta, ok := meta["auth_required"].(map[string]any)
	if !ok {
		return ""
	}
	for _, key := range []string{"consent_url", "authorization_url"} {
		if raw, ok := authMeta[key].(string); ok && strings.TrimSpace(raw) != "" {
			return strings.TrimSpace(raw)
		}
	}
	return ""
}

func truncateRunes(s string, max int) string {
	if max <= 0 {
		return ""
	}
	runes := []rune(s)
	if len(runes) <= max {
		return s
	}
	return string(runes[:max]) + "..."
}
