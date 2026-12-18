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
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"strconv"
	"strings"
)

// Slash command IDs configured in deploy/chat_app_config.yaml.tmpl.
const (
	CommandIDNew    int64 = 1
	CommandIDHelp   int64 = 2
	CommandIDStatus int64 = 3
)

const (
	MarkupSyntaxMarkdown = "MARKUP_SYNTAX_MARKDOWN"
	HistoryStateOff      = "HISTORY_OFF"
	ThreadingThreaded    = "THREADED_MESSAGES"
	ThreadingUnthreaded  = "UNTHREADED_MESSAGES"
)

// Event represents the incoming Google Workspace Add-on HTTP payload for Chat.
// Never log raw Event or AuthorizationEventObject values.
type Event struct {
	CommonEventObject        *CommonEventObject        `json:"commonEventObject,omitempty"`
	AuthorizationEventObject *AuthorizationEventObject `json:"authorizationEventObject,omitempty"`
	Chat                     *ChatEvent                `json:"chat,omitempty"`
}

// AuthorizationEventObject carries optional Workspace Add-on OAuth/OIDC tokens.
// Never log values of this struct.
type AuthorizationEventObject struct {
	UserIDToken string `json:"userIdToken,omitempty"`
}

// CommonEventObject carries Add-on metadata and button action parameters.
type CommonEventObject struct {
	HostApp    string            `json:"hostApp,omitempty"`
	Platform   string            `json:"platform,omitempty"`
	Parameters map[string]string `json:"parameters,omitempty"`
}

// ChatEvent holds the union payload indicating which Chat interaction occurred.
type ChatEvent struct {
	User                    *User                    `json:"user,omitempty"`
	MessagePayload          *MessagePayload          `json:"messagePayload,omitempty"`
	AddedToSpacePayload     *AddedToSpacePayload     `json:"addedToSpacePayload,omitempty"`
	RemovedFromSpacePayload *RemovedFromSpacePayload `json:"removedFromSpacePayload,omitempty"`
	ButtonClickedPayload    *ButtonClickedPayload    `json:"buttonClickedPayload,omitempty"`
	AppCommandPayload       *AppCommandPayload       `json:"appCommandPayload,omitempty"`
}

// User identifies the human Google Chat user triggering an event.
type User struct {
	Name        string `json:"name,omitempty"`
	DisplayName string `json:"displayName,omitempty"`
	Email       string `json:"email,omitempty"`
	DomainID    string `json:"domainId,omitempty"`
	Type        string `json:"type,omitempty"`
}

// Space describes the DM or multi-user Chat space.
type Space struct {
	Name                string `json:"name,omitempty"`
	Type                string `json:"type,omitempty"`
	SpaceType           string `json:"spaceType,omitempty"`
	SingleUserBotDm     bool   `json:"singleUserBotDm,omitempty"`
	SpaceThreadingState string `json:"spaceThreadingState,omitempty"`
	SpaceHistoryState   string `json:"spaceHistoryState,omitempty"`
	Customer            string `json:"customer,omitempty"`
}

// Thread identifies a thread within a Chat space.
type Thread struct {
	Name string `json:"name,omitempty"`
}

// IncomingMessage captures text fields on an inbound Chat message.
type IncomingMessage struct {
	Name         string  `json:"name,omitempty"`
	Text         string  `json:"text,omitempty"`
	ArgumentText string  `json:"argumentText,omitempty"`
	Thread       *Thread `json:"thread,omitempty"`
	Sender       *User   `json:"sender,omitempty"`
}

// MessagePayload arrives when a user sends a DM or @mentions the app in a space.
type MessagePayload struct {
	Space   *Space           `json:"space,omitempty"`
	Message *IncomingMessage `json:"message,omitempty"`
}

// AddedToSpacePayload arrives when the app is added to a DM or space.
type AddedToSpacePayload struct {
	Space          *Space `json:"space,omitempty"`
	InteractionAdd bool   `json:"interactionAdd,omitempty"`
}

// RemovedFromSpacePayload arrives when the app is removed from a DM or space.
type RemovedFromSpacePayload struct {
	Space *Space `json:"space,omitempty"`
}

// ButtonClickedPayload arrives when a user clicks an interactive Card v2 button.
type ButtonClickedPayload struct {
	Space   *Space           `json:"space,omitempty"`
	Message *IncomingMessage `json:"message,omitempty"`
}

// AppCommandMetadata identifies which registered slash command was invoked.
// Google Workspace Add-on events carry appCommandId as a JSON number with a
// zero fraction (for example 3.0). Other clients send a JSON string ("3") or a
// JSON integer (3). UnmarshalJSON accepts all three forms.
type AppCommandMetadata struct {
	AppCommandID   int64  `json:"appCommandId,omitempty"`
	AppCommandType string `json:"appCommandType,omitempty"`
}

// UnmarshalJSON decodes AppCommandMetadata. It accepts appCommandId as a JSON
// string ("1"), a JSON integer (1) or a whole JSON number (1.0), and rejects a
// number with a fractional part.
func (m *AppCommandMetadata) UnmarshalJSON(data []byte) error {
	var raw struct {
		AppCommandID   json.RawMessage `json:"appCommandId,omitempty"`
		AppCommandType string          `json:"appCommandType,omitempty"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	m.AppCommandType = raw.AppCommandType
	m.AppCommandID = 0

	trimmed := bytes.TrimSpace(raw.AppCommandID)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil
	}

	var idStr string
	if trimmed[0] == '"' {
		if err := json.Unmarshal(trimmed, &idStr); err != nil {
			return fmt.Errorf("invalid appCommandId string: %w", err)
		}
		idStr = strings.TrimSpace(idStr)
		if idStr == "" {
			return nil
		}
	} else {
		var num json.Number
		dec := json.NewDecoder(bytes.NewReader(trimmed))
		dec.UseNumber()
		if err := dec.Decode(&num); err != nil {
			return fmt.Errorf("invalid appCommandId: %w", err)
		}
		idStr = strings.TrimSpace(num.String())
	}

	id, err := parseWholeNumber(idStr)
	if err != nil {
		return fmt.Errorf("invalid appCommandId: must be a whole number")
	}
	m.AppCommandID = id
	return nil
}

// maxExactFloatInt is 2^53, the largest magnitude below which every integer
// has an exact float64 representation.
const maxExactFloatInt = 1 << 53

// parseWholeNumber parses s as a base-10 integer ("3") or as a decimal number
// with a zero fraction ("3.0"). It returns an error for any other value,
// including "1.5" and a whole number at or above 2^53 in decimal form.
func parseWholeNumber(s string) (int64, error) {
	if id, err := strconv.ParseInt(s, 10, 64); err == nil {
		return id, nil
	}
	if strings.ContainsAny(s, "_xXpP") {
		return 0, fmt.Errorf("%q is not a base-10 whole number", s)
	}
	f, err := strconv.ParseFloat(s, 64)
	if err != nil {
		return 0, err
	}
	if math.IsNaN(f) || math.IsInf(f, 0) || f != math.Trunc(f) || math.Abs(f) >= maxExactFloatInt {
		return 0, fmt.Errorf("%q is not a whole number", s)
	}
	return int64(f), nil
}

// AppCommandPayload arrives when a user invokes a registered slash command.
type AppCommandPayload struct {
	AppCommandMetadata *AppCommandMetadata `json:"appCommandMetadata,omitempty"`
	Space              *Space              `json:"space,omitempty"`
	Message            *IncomingMessage    `json:"message,omitempty"`
}

// --- Outgoing synchronous Workspace Add-on envelopes & Chat Message resources ---

// SyncResponse wraps synchronous replies in the required hostAppDataAction envelope.
type SyncResponse struct {
	HostAppDataAction *HostAppDataAction `json:"hostAppDataAction,omitempty"`
}

// HostAppDataAction selects the Chat host action.
type HostAppDataAction struct {
	ChatDataAction *ChatDataAction `json:"chatDataAction,omitempty"`
}

// ChatDataAction holds either a createMessageAction or updateMessageAction.
type ChatDataAction struct {
	CreateMessageAction *MessageAction `json:"createMessageAction,omitempty"`
	UpdateMessageAction *MessageAction `json:"updateMessageAction,omitempty"`
}

// MessageAction wraps a Chat Message resource for synchronous replies.
type MessageAction struct {
	Message OutgoingMessage `json:"message"`
}

// OutgoingMessage is the Google Chat REST Message resource.
// Used directly for async REST API calls and wrapped inside SyncResponse for sync replies.
type OutgoingMessage struct {
	Name                 string   `json:"name,omitempty"`
	Text                 string   `json:"text,omitempty"`
	FallbackText         string   `json:"fallbackText,omitempty"`
	MarkupSyntax         string   `json:"markupSyntax,omitempty"`
	Thread               *Thread  `json:"thread,omitempty"`
	PrivateMessageViewer *User    `json:"privateMessageViewer,omitempty"`
	CardsV2              []CardV2 `json:"cardsV2,omitempty"`
}

// CardV2 represents a Google Chat Card v2 attachment.
type CardV2 struct {
	CardID string `json:"cardId"`
	Card   Card   `json:"card"`
}

// Card defines the header and sections of a Card v2 message.
type Card struct {
	Header   *CardHeader   `json:"header,omitempty"`
	Sections []CardSection `json:"sections,omitempty"`
}

// CardHeader renders the top title and subtitle of a card.
type CardHeader struct {
	Title    string `json:"title"`
	Subtitle string `json:"subtitle,omitempty"`
}

// CardSection groups widgets under an optional header.
type CardSection struct {
	Header  string   `json:"header,omitempty"`
	Widgets []Widget `json:"widgets"`
}

// Widget represents a single Card v2 UI element.
type Widget struct {
	TextParagraph *TextParagraph `json:"textParagraph,omitempty"`
	DecoratedText *DecoratedText `json:"decoratedText,omitempty"`
	ButtonList    *ButtonList    `json:"buttonList,omitempty"`
}

// TextParagraph renders simple HTML text inside a Card v2 section.
type TextParagraph struct {
	Text string `json:"text"`
}

// DecoratedText renders a labeled row inside a Card v2 section.
type DecoratedText struct {
	TopLabel string `json:"topLabel,omitempty"`
	Text     string `json:"text"`
	WrapText bool   `json:"wrapText,omitempty"`
}

// ButtonList holds one or more Card v2 buttons.
type ButtonList struct {
	Buttons []Button `json:"buttons"`
}

// Button renders an interactive link or action button.
type Button struct {
	Text    string  `json:"text"`
	OnClick OnClick `json:"onClick"`
}

// OnClick defines either an openLink navigation or an HTTP action callback.
type OnClick struct {
	OpenLink *OpenLink `json:"openLink,omitempty"`
	Action   *Action   `json:"action,omitempty"`
}

// OpenLink opens an https:// URL in the user's browser.
type OpenLink struct {
	URL string `json:"url"`
}

// Action invokes the configured full https:// endpoint URL with compact parameters.
type Action struct {
	Function   string            `json:"function"`
	Parameters []ActionParameter `json:"parameters,omitempty"`
}

// ActionParameter passes a compact non-sensitive key/value pair back in commonEventObject.parameters.
type ActionParameter struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}
