// Copyright 2026 The Rampart Authors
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

// Package notify sends webhook notifications for policy decisions.
package notify

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// NotifyEvent contains the data for a webhook notification.
// Breaking change: JSON field names are now snake_case for all fields.
type NotifyEvent struct {
	Action    string `json:"action"`    // "deny", "watch" or "ask"; delivered "require_approval" becomes "ask"
	Tool      string `json:"tool"`      // e.g. "exec", "read", "write"
	Command   string `json:"command"`   // the command or path
	Policy    string `json:"policy"`    // policy name that matched
	Message   string `json:"message"`   // human-readable reason
	Agent     string `json:"agent"`     // agent identifier
	Timestamp string `json:"timestamp"` // ISO 8601

	ApprovalID string `json:"approval_id,omitempty"` // pending approval ID
	ExpiresAt  string `json:"expires_at,omitempty"`  // approval expiry timestamp (ISO 8601)
	ResolveURL string `json:"resolve_url,omitempty"` // direct URL to resolve the approval

	// Text and Content carry the same one-line summary so Slack/Mattermost
	// ("text") and Discord ("content") incoming webhooks render the event
	// without per-service payloads. Send fills them in.
	Text    string `json:"text"`
	Content string `json:"content"`
}

// maxSummaryCommand bounds the command in the summary so it stays one line
// and well under Discord's 2000-character content limit.
const maxSummaryCommand = 300

// summary returns the one-line text for chat webhooks.
func summary(event NotifyEvent) string {
	command := strings.Join(strings.Fields(event.Command), " ")
	if r := []rune(command); len(r) > maxSummaryCommand {
		command = string(r[:maxSummaryCommand]) + "..."
	}
	var b strings.Builder
	if event.Action == "ask" {
		b.WriteString("Rampart: approval needed")
	} else {
		fmt.Fprintf(&b, "Rampart %s", event.Action)
	}
	fmt.Fprintf(&b, ": %s", event.Tool)
	if command != "" {
		fmt.Fprintf(&b, " `%s`", command)
	}
	if event.Policy != "" {
		fmt.Fprintf(&b, " (policy %s)", event.Policy)
	}
	if event.ResolveURL != "" {
		fmt.Fprintf(&b, " - resolve: %s", event.ResolveURL)
	}
	return b.String()
}

// GenericNotifier sends notifications to any webhook URL by POSTing the event as JSON.
type GenericNotifier struct {
	url    string
	client *http.Client
}

func newNotifyHTTPClient() *http.Client {
	return &http.Client{
		Timeout: 5 * time.Second,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			// Notification payloads can contain command data and a signed approval
			// URL. Never let a webhook endpoint redirect those capabilities to a
			// different destination.
			return http.ErrUseLastResponse
		},
	}
}

// NewGenericNotifier creates a webhook notifier. A positive timeout
// overrides the default 5s HTTP timeout.
func NewGenericNotifier(url string, timeout time.Duration) *GenericNotifier {
	client := newNotifyHTTPClient()
	if timeout > 0 {
		client.Timeout = timeout
	}
	return &GenericNotifier{url: url, client: client}
}

// Send posts the event as JSON to the webhook URL.
func (n *GenericNotifier) Send(event NotifyEvent) error {
	event = prepareEvent(event)
	event.Text = summary(event)
	event.Content = event.Text
	data, err := json.Marshal(event)
	if err != nil {
		return fmt.Errorf("marshal event: %w", err)
	}

	resp, err := n.client.Post(n.url, "application/json", bytes.NewBuffer(data))
	if err != nil {
		return notificationTransportError("post webhook", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("webhook returned status %d", resp.StatusCode)
	}

	return nil
}

func notificationTransportError(operation string, err error) error {
	var urlErr *url.Error
	if errors.As(err, &urlErr) && urlErr.Err != nil {
		return fmt.Errorf("%s: %w", operation, urlErr.Err)
	}
	return fmt.Errorf("%s failed (%T)", operation, err)
}
