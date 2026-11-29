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

package notify

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestSanitizeCommand(t *testing.T) {
	command := `curl -H 'authorization: Bearer secret-value' https://example.test?token=short-query --password=hunter2 --api-key short-flag sk-abcdefghijklmnopqrstuvwxyz`
	sanitized := SanitizeCommand(command)
	for _, secret := range []string{"secret-value", "short-query", "hunter2", "short-flag", "sk-abcdefghijklmnopqrstuvwxyz"} {
		if strings.Contains(sanitized, secret) {
			t.Fatalf("sanitized command retained %q: %s", secret, sanitized)
		}
	}
}

func TestSanitizeCommandShortCredentialForms(t *testing.T) {
	tests := []struct {
		name    string
		command string
		secret  string
	}{
		{name: "double quoted authorization", command: `curl -H "AUTHORIZATION: Basic short-basic" example.test`, secret: "short-basic"},
		{name: "unquoted authorization", command: "curl -H authorization: Bearer short-bearer example.test", secret: "short-bearer"},
		{name: "CLI flag equals", command: "tool --auth-token=short-auth", secret: "short-auth"},
		{name: "CLI flag space", command: "tool --access_token short-access", secret: "short-access"},
		{name: "environment assignment", command: "API_KEY=short-key tool", secret: "short-key"},
		{name: "password assignment", command: "PASSWORD=short-password tool", secret: "short-password"},
		{name: "URL query", command: "curl https://example.test?token=short-query&mode=test", secret: "short-query"},
	}
	// Fake values are assembled at runtime so secret scanners do not flag the source.
	fake := strings.Repeat("A1b2C3d4", 6)
	tests = append(tests, []struct {
		name    string
		command string
		secret  string
	}{
		{name: "GitHub classic token", command: "echo ghp_" + fake[:36], secret: fake[:36]},
		{name: "GitHub fine-grained token", command: "echo github_pat_11AB_" + fake, secret: fake},
		{name: "GitLab token", command: "echo glpat-" + fake[:20], secret: fake[:20]},
		{name: "Anthropic key", command: "echo sk-ant-api03-" + fake, secret: fake},
		{name: "OpenAI project key", command: "echo sk-proj-" + fake, secret: fake},
		{name: "Stripe key", command: "echo sk_live_" + fake[:24], secret: fake[:24]},
		{name: "AWS session key id", command: "echo ASIA" + strings.ToUpper(fake[:16]), secret: strings.ToUpper(fake[:16])},
		{name: "Google API key", command: "echo AIza" + fake[:35], secret: fake[:35]},
		{name: "Slack app token", command: "echo xoxa-" + fake, secret: fake},
		{name: "JWT", command: "curl -d eyJ" + fake[:12] + "." + fake[:14] + "." + fake[:16], secret: fake[:14] + "." + fake[:16]},
		{name: "underscored secret name", command: "AWS_SECRET_ACCESS_KEY=" + fake + " aws s3 ls", secret: fake},
		{name: "prefixed token name", command: "export GITHUB_TOKEN='" + fake + "'", secret: fake},
		{name: "secret-first name", command: "SECRET_KEY=" + fake + " ./manage.py", secret: fake},
		{name: "URL userinfo", command: "psql postgres://admin:" + fake + "@db.example.test/app", secret: fake},
		{name: "URL token without user", command: "git clone https://:" + fake + "@example.test/repo.git", secret: fake},
		{name: "token after an identifier", command: "echo id_AKIA" + strings.ToUpper(fake[:16]), secret: strings.ToUpper(fake[:16])},
		{name: "URL-encoded sk- key", command: "curl 'https://example.test/?k=%3Dsk-" + fake + "'", secret: fake},
		{name: "URL-encoded GitHub token", command: "curl 'https://example.test/?t=%3Dghp_" + fake + "'", secret: fake},
		{name: "underscored GitHub token", command: "echo VAR_gho_" + fake, secret: fake},
		{name: "PEM private key", command: "printf '-----BEGIN OPENSSH PRIVATE KEY-----\n" + fake + "\n-----END OPENSSH PRIVATE KEY-----'", secret: fake},
	}...)

	for _, command := range []string{"MAX_TOKENS=4096 ./run", "./scripts/task-runner-configuration-check", "git push origin sk-feature"} {
		if got := SanitizeCommand(command); got != command {
			t.Errorf("SanitizeCommand(%q) = %q, want unchanged", command, got)
		}
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			sanitized := SanitizeCommand(test.command)
			if strings.Contains(sanitized, test.secret) || !strings.Contains(sanitized, "[REDACTED]") {
				t.Fatalf("SanitizeCommand(%q) = %q", test.command, sanitized)
			}
		})
	}
}

func TestSanitizeSuggestionsPreservesOnlyUnchangedGuidance(t *testing.T) {
	suggestions := []string{
		`rampart allow "echo marker"`,
		`rampart allow "echo token=synthetic-value"`,
		`rampart allow "echo token=[REDACTED]"`,
	}
	got := SanitizeSuggestions(suggestions)
	if len(got) != 1 || got[0] != suggestions[0] {
		t.Fatalf("expected only the unchanged allowance, got %q", got)
	}
	got[0] = "changed display copy"
	if suggestions[0] != `rampart allow "echo marker"` || !strings.Contains(suggestions[1], "synthetic-value") {
		t.Fatal("presentation filtering changed the source suggestions")
	}
	if SanitizeSuggestions(nil) != nil {
		t.Fatal("nil suggestions should remain nil")
	}
}

func TestNotificationTransportErrorOmitsCredentialBearingURL(t *testing.T) {
	err := notificationTransportError("post webhook", &url.Error{
		Op:  "Post",
		URL: "https://hooks.example.test/services/plaintext-secret",
		Err: errors.New("connection refused"),
	})
	if strings.Contains(err.Error(), "plaintext-secret") || !strings.Contains(err.Error(), "connection refused") {
		t.Fatalf("transport error was not safely reduced: %v", err)
	}
}

func TestGenericNotifier_Send(t *testing.T) {
	// Create test event
	event := NotifyEvent{
		Action:    "deny",
		Tool:      "exec",
		Command:   "rm -rf /",
		Policy:    "dangerous-commands",
		Message:   "Destructive command not allowed",
		Agent:     "test-agent",
		Timestamp: "2026-02-11T08:30:00Z",
	}

	// Create test server
	var receivedPayload map[string]any
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" {
			t.Errorf("Expected POST request, got %s", r.Method)
		}
		if r.Header.Get("Content-Type") != "application/json" {
			t.Errorf("Expected Content-Type application/json, got %s", r.Header.Get("Content-Type"))
		}
		if err := json.NewDecoder(r.Body).Decode(&receivedPayload); err != nil {
			t.Errorf("Failed to decode request body: %v", err)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	// Test notifier
	notifier := NewGenericNotifier(server.URL, 0)
	if err := notifier.Send(event); err != nil {
		t.Errorf("Send() error = %v", err)
	}

	if got := receivedPayload["action"]; got != event.Action {
		t.Fatalf("action = %v, want %s", got, event.Action)
	}
	if got := receivedPayload["tool"]; got != event.Tool {
		t.Fatalf("tool = %v, want %s", got, event.Tool)
	}
	if got := receivedPayload["command"]; got != event.Command {
		t.Fatalf("command = %v, want %s", got, event.Command)
	}
	if got := receivedPayload["policy"]; got != event.Policy {
		t.Fatalf("policy = %v, want %s", got, event.Policy)
	}
	if got := receivedPayload["message"]; got != event.Message {
		t.Fatalf("message = %v, want %s", got, event.Message)
	}
	if got := receivedPayload["agent"]; got != event.Agent {
		t.Fatalf("agent = %v, want %s", got, event.Agent)
	}
	if got := receivedPayload["timestamp"]; got != event.Timestamp {
		t.Fatalf("timestamp = %v, want %s", got, event.Timestamp)
	}
}

func TestNotifierRefusesCrossOriginRedirect(t *testing.T) {
	destinationHit := make(chan struct{}, 1)
	destination := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		destinationHit <- struct{}{}
		w.WriteHeader(http.StatusOK)
	}))
	defer destination.Close()

	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Location", destination.URL)
		w.WriteHeader(http.StatusTemporaryRedirect)
	}))
	defer redirector.Close()

	event := NotifyEvent{
		Action:     "ask",
		Command:    "sensitive command",
		ResolveURL: "http://localhost:9090/v1/approvals/example/resolve?sig=secret",
	}
	if err := NewGenericNotifier(redirector.URL, 0).Send(event); err == nil {
		t.Fatal("redirecting notification endpoint unexpectedly succeeded")
	}
	select {
	case <-destinationHit:
		t.Fatal("notification request followed redirect to a different origin")
	default:
	}
}

func TestNotifierErrorHandling(t *testing.T) {
	// Test server that returns an error
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
	}))
	defer server.Close()

	event := NotifyEvent{
		Action: "deny",
		Tool:   "exec",
	}

	if err := NewGenericNotifier(server.URL, 0).Send(event); err == nil {
		t.Error("Expected error for bad request, got nil")
	}
}

func TestGenericNotifier_SendRequireApproval(t *testing.T) {
	event := NotifyEvent{
		Action:     "require_approval",
		Tool:       "exec",
		Command:    "kubectl delete pod x",
		Policy:     "prod-guardrails",
		Message:    "Approval needed for production changes",
		Agent:      "test-agent",
		Timestamp:  "2026-02-11T08:30:00Z",
		ApprovalID: "01JKV8PY8NJWQ2Y0C4YQ4JQ9M8",
		ExpiresAt:  "2026-02-11T08:35:00Z",
		ResolveURL: "http://localhost:9090/v1/approvals/01JKV8PY8NJWQ2Y0C4YQ4JQ9M8/resolve",
	}

	var receivedPayload map[string]any
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := json.NewDecoder(r.Body).Decode(&receivedPayload); err != nil {
			t.Errorf("Failed to decode request body: %v", err)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	notifier := NewGenericNotifier(server.URL, 0)
	if err := notifier.Send(event); err != nil {
		t.Fatalf("Send() error = %v", err)
	}

	// Receivers see one spelling for approvals, whichever path queued them.
	if got := receivedPayload["action"]; got != "ask" {
		t.Fatalf("action = %v, want ask", got)
	}
	if got := receivedPayload["approval_id"]; got != event.ApprovalID {
		t.Fatalf("approval_id = %v, want %s", got, event.ApprovalID)
	}
	if got := receivedPayload["expires_at"]; got != event.ExpiresAt {
		t.Fatalf("expires_at = %v, want %s", got, event.ExpiresAt)
	}
	if got := receivedPayload["resolve_url"]; got != event.ResolveURL {
		t.Fatalf("resolve_url = %v, want %s", got, event.ResolveURL)
	}
	want := "Rampart: approval needed: exec `kubectl delete pod x` (policy prod-guardrails) - resolve: " + event.ResolveURL
	if receivedPayload["text"] != want || receivedPayload["content"] != want {
		t.Fatalf("text = %v, content = %v, want %q", receivedPayload["text"], receivedPayload["content"], want)
	}
}

func TestGenericNotifierSummaryIsRedactedOneLineAndBounded(t *testing.T) {
	long := strings.Repeat("x", 2*maxSummaryCommand)
	got := summary(prepareEvent(NotifyEvent{
		Action:  "deny",
		Tool:    "exec",
		Command: "curl -H 'Authorization: Bearer abc123'\n" + long,
		Policy:  "p",
	}))
	if strings.Contains(got, "abc123") || strings.ContainsAny(got, "\r\n") {
		t.Fatalf("summary leaked a credential or a line break: %q", got)
	}
	if !strings.HasPrefix(got, "Rampart deny: exec `curl") || !strings.HasSuffix(got, "...` (policy p)") {
		t.Fatalf("summary = %q", got)
	}
	if strings.Contains(got, "resolve:") {
		t.Fatalf("summary without a resolve URL names one: %q", got)
	}
}

func TestNewGenericNotifierTimeout(t *testing.T) {
	if got := NewGenericNotifier("https://example.com/hook", 0).client.Timeout; got != 5*time.Second {
		t.Fatalf("default timeout = %s, want 5s", got)
	}
	if got := NewGenericNotifier("https://example.com/hook", 123*time.Millisecond).client.Timeout; got != 123*time.Millisecond {
		t.Fatalf("timeout = %s, want 123ms", got)
	}
}
