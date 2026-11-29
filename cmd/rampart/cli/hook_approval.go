// Copyright 2026 The Rampart Authors
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/peg/rampart/internal/approval"
	"github.com/peg/rampart/internal/engine"
)

// hookApprovalClient delegates require_approval decisions to a running
// rampart serve instance. It creates an approval via the API, then polls
// until the approval is resolved or times out.
type hookApprovalClient struct {
	serveURL       string
	token          string
	logger         *slog.Logger
	autoDiscovered bool // true when serve URL was auto-discovered, not explicitly set
	errWriter      io.Writer
	// onQueued, when set, is called once serve has queued the approval, before
	// the wait for its resolution. serveNotified reports whether serve said it
	// dispatched a reviewer notification; a serve that does not say is treated
	// as not having notified.
	onQueued func(serveNotified bool)
}

func newHookApprovalClient(serveURL, token string, autoDiscovered bool, logger *slog.Logger, errWriter io.Writer) *hookApprovalClient {
	return &hookApprovalClient{
		serveURL:       strings.TrimRight(serveURL, "/"),
		token:          token,
		logger:         logger,
		autoDiscovered: autoDiscovered,
		errWriter:      errWriter,
	}
}

// createApprovalResponse is the JSON returned from POST /v1/approvals.
type createApprovalResponse struct {
	ActionVersion int    `json:"action_version"`
	ID            string `json:"id"`
	Status        string `json:"status"`
	ExpiresAt     string `json:"expires_at"`
	Notified      bool   `json:"notified"`
}

// pollApprovalResponse is the JSON returned from GET /v1/approvals/{id}.
type pollApprovalResponse struct {
	ID     string `json:"id"`
	Status string `json:"status"`
}

func decodeApprovalResponse(body io.Reader, target any) error {
	const maxBytes = 1 << 20
	data, err := io.ReadAll(io.LimitReader(body, maxBytes+1))
	if err != nil {
		return err
	}
	if len(data) > maxBytes {
		return fmt.Errorf("approval response exceeds size limit")
	}
	return json.Unmarshal(data, target)
}

// requestApprovalCtx creates an approval and polls until resolved. The context
// allows cancellation (for example, when the user presses Ctrl-C).
func (c *hookApprovalClient) requestApprovalCtx(ctx context.Context, call engine.ToolCall, message string, timeout time.Duration) hookDecisionType {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	message = enrichApprovalMessage(message, call.Command())
	body := approval.NewExternalRequest(call, message)

	data, err := json.Marshal(body)
	if err != nil {
		c.logger.Error("hook: marshal approval request", "error", err)
		return hookAsk
	}

	req, err := http.NewRequestWithContext(ctx, "POST", c.serveURL+"/v1/approvals", bytes.NewReader(data))
	if err != nil {
		c.logger.Error("hook: create approval request", "error", err)
		return hookAsk
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+c.token)

	client := newRampartHTTPClient(5 * time.Second)
	resp, err := client.Do(req)
	if err != nil {
		// If the context was cancelled (e.g. user Ctrl-C), deny rather than
		// falling back to Claude Code's native prompt — Rampart should fail closed.
		if ctx.Err() != nil {
			c.logger.Debug("hook: context cancelled during approval create, denying", "error", err)
			fmt.Fprintf(c.stderrWriter(), "⚠ Approval cancelled — denying\n")
			return hookDeny
		}
		fmt.Fprintf(c.stderrWriter(), "WARNING: rampart serve unreachable at %s — cannot request approval\n", c.serveURL)
		if c.autoDiscovered {
			c.logger.Debug("hook: auto-discovered serve unreachable, falling back to hookAsk", "url", c.serveURL, "error", err)
		} else {
			c.logger.Warn("hook: serve unreachable, falling back to hookAsk", "url", c.serveURL, "error", err)
		}
		return hookAsk
	}
	defer resp.Body.Close()

	// 200 means the approval was already resolved (auto-approve or bulk-resolve).
	// Status field determines the outcome — don't assume approved.
	if resp.StatusCode == http.StatusOK {
		var autoResp createApprovalResponse
		if err := decodeApprovalResponse(resp.Body, &autoResp); err == nil && autoResp.ActionVersion == approval.ExternalActionVersion && ctx.Err() == nil {
			switch autoResp.Status {
			case "approved":
				c.logger.Debug("hook: run auto-approved by bulk-resolve, skipping queue")
				return hookAllow
			case "denied":
				c.logger.Debug("hook: run auto-denied by bulk-resolve, skipping queue")
				fmt.Fprintf(c.stderrWriter(), "❌ Auto-denied (run was bulk-denied)\n")
				return hookDeny
			}
		}
		c.logger.Error("hook: unexpected 200 from approval create", "url", c.serveURL)
		return hookDeny
	}

	if resp.StatusCode != http.StatusCreated {
		c.logger.Error("hook: create approval failed", "status", resp.StatusCode)
		fmt.Fprintf(c.stderrWriter(), "⚠ Rampart serve returned %d — cannot request approval\n", resp.StatusCode)
		return hookAsk
	}

	var created createApprovalResponse
	if err := decodeApprovalResponse(resp.Body, &created); err != nil {
		c.logger.Error("hook: decode approval response", "error", err)
		return hookAsk
	}

	if created.ActionVersion != approval.ExternalActionVersion {
		fmt.Fprintln(c.stderrWriter(), "Approval service cannot preserve the complete action; upgrade and restart rampart serve")
		return hookDeny
	}

	// Guard against a serve bug returning 201 with an empty ID — polling
	// /v1/approvals/ (no ID) would spin silently for the full timeout.
	if created.ID == "" {
		c.logger.Error("hook: server returned 201 with empty approval ID")
		fmt.Fprintf(c.stderrWriter(), "⚠ Rampart serve returned empty approval ID — cannot request approval\n")
		return hookAsk
	}

	if c.onQueued != nil {
		c.onQueued(created.Notified)
	}

	// Print waiting message
	fmt.Fprintf(c.stderrWriter(), "⏳ Approval required — approve at %s/approvals or with `rampart approve`\n", c.serveURL)
	fmt.Fprintf(c.stderrWriter(), "   Approval ID: %s\n", created.ID)

	// Poll until resolved
	return c.pollApprovalCtx(ctx, created.ID, timeout)
}

// pollApprovalCtx polls GET /v1/approvals/{id} every 500ms until resolved.
func (c *hookApprovalClient) pollApprovalCtx(ctx context.Context, id string, timeout time.Duration) hookDecisionType {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	client := newRampartHTTPClient(5 * time.Second)
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			fmt.Fprintf(c.stderrWriter(), "⚠ Approval cancelled or timed out\n")
			return hookDeny
		case <-ticker.C:
			req, err := http.NewRequestWithContext(ctx, "GET", fmt.Sprintf("%s/v1/approvals/%s", c.serveURL, url.PathEscape(id)), nil)
			if err != nil {
				continue
			}
			req.Header.Set("Authorization", "Bearer "+c.token)

			resp, err := client.Do(req)
			if err != nil {
				c.logger.Debug("hook: poll error", "error", err)
				continue
			}

			// Non-2xx status codes (404, 500, etc.) mean the approval is
			// gone or the server is broken — don't spin silently until timeout.
			if resp.StatusCode == http.StatusGone || resp.StatusCode == http.StatusNotFound {
				resp.Body.Close()
				fmt.Fprintf(c.stderrWriter(), "⚠ Approval %s no longer exists (status %d) — denying\n", id, resp.StatusCode)
				c.logger.Warn("hook: approval gone during poll, denying", "id", id, "status", resp.StatusCode)
				return hookDeny
			}
			if resp.StatusCode >= 500 {
				resp.Body.Close()
				c.logger.Warn("hook: server error during poll, retrying", "id", id, "status", resp.StatusCode)
				continue
			}

			var status pollApprovalResponse
			err = decodeApprovalResponse(resp.Body, &status)
			resp.Body.Close()
			if ctx.Err() != nil {
				return hookDeny
			}
			if resp.StatusCode != http.StatusOK {
				return hookDeny
			}
			if err != nil || status.ID != id {
				return hookDeny
			}

			switch status.Status {
			case "approved":
				fmt.Fprintf(c.stderrWriter(), "✅ Approved\n")
				return hookAllow
			case "denied":
				fmt.Fprintf(c.stderrWriter(), "❌ Denied\n")
				return hookDeny
			case "expired":
				fmt.Fprintf(c.stderrWriter(), "⏰ Expired\n")
				return hookDeny
			}
			// still pending, continue polling
		}
	}
}

func (c *hookApprovalClient) stderrWriter() io.Writer {
	if c.errWriter != nil {
		return c.errWriter
	}
	return os.Stderr
}

// registerAskAuditCtx creates a pending approval in serve for ask+audit
// visibility, but does not wait for human resolution.
func (c *hookApprovalClient) registerAskAuditCtx(ctx context.Context, call engine.ToolCall, message string) (string, error) {
	body := approval.NewExternalRequest(call, enrichApprovalMessage(message, call.Command()))
	data, err := json.Marshal(body)
	if err != nil {
		return "", err
	}

	req, err := http.NewRequestWithContext(ctx, "POST", c.serveURL+"/v1/approvals", bytes.NewReader(data))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+c.token)

	client := newRampartHTTPClient(400 * time.Millisecond)
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("create approval returned status %d", resp.StatusCode)
	}

	var created createApprovalResponse
	if err := decodeApprovalResponse(resp.Body, &created); err != nil {
		return "", err
	}
	if created.ActionVersion != approval.ExternalActionVersion || created.ID == "" {
		return "", fmt.Errorf("approval service did not acknowledge the complete action")
	}
	return created.ID, nil
}

// resolveAskAuditCtx marks a previously registered ask+audit approval as
// approved or denied. Best-effort callers should ignore returned errors.
func (c *hookApprovalClient) resolveAskAuditCtx(ctx context.Context, approvalID string, approved bool, resolvedBy string) error {
	if strings.TrimSpace(approvalID) == "" {
		return nil
	}
	if resolvedBy == "" {
		resolvedBy = "hook"
	}
	body, err := json.Marshal(map[string]any{
		"approved":    approved,
		"resolved_by": resolvedBy,
	})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, "POST", c.serveURL+"/v1/approvals/"+url.PathEscape(approvalID)+"/resolve", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+c.token)

	client := newRampartHTTPClient(400 * time.Millisecond)
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return nil
	}
	return fmt.Errorf("resolve approval returned status %d", resp.StatusCode)
}

func enrichApprovalMessage(message, toolInput string) string {
	registryURL := detectPackageRegistryURL(toolInput)
	if registryURL == "" {
		return message
	}
	return message + "\nPackage info: " + registryURL
}

func detectPackageRegistryURL(toolInput string) string {
	tokens := splitCommandTokens(toolInput)
	if len(tokens) == 0 {
		return ""
	}

	for len(tokens) > 0 {
		tok := tokens[0]
		if tok == "sudo" || strings.HasPrefix(tok, "sudo=") || isEnvAssignment(tok) {
			tokens = tokens[1:]
			continue
		}
		break
	}
	if len(tokens) < 2 {
		return ""
	}

	switch tokens[0] {
	case "npm":
		if tokens[1] != "install" && tokens[1] != "i" {
			return ""
		}
		name := extractInstallTarget(tokens[2:], map[string]bool{
			"--tag":        true,
			"--registry":   true,
			"--prefix":     true,
			"--workspace":  true,
			"-w":           true,
			"--userconfig": true,
			"--cache":      true,
		})
		name = stripNPMVersion(name)
		if name == "" {
			return ""
		}
		return "https://www.npmjs.com/package/" + url.PathEscape(name)
	case "pip":
		if tokens[1] != "install" {
			return ""
		}
		name := extractInstallTarget(tokens[2:], map[string]bool{
			"-r":                true,
			"--requirement":     true,
			"-c":                true,
			"--constraint":      true,
			"-i":                true,
			"--index-url":       true,
			"--extra-index-url": true,
			"--trusted-host":    true,
			"-f":                true,
			"--find-links":      true,
		})
		name = stripPipVersion(name)
		if name == "" {
			return ""
		}
		return "https://pypi.org/project/" + url.PathEscape(name) + "/"
	case "cargo":
		if tokens[1] != "add" {
			return ""
		}
		name := extractInstallTarget(tokens[2:], map[string]bool{
			"--features": true,
			"-F":         true,
			"--registry": true,
		})
		name = stripAtVersion(name)
		if name == "" {
			return ""
		}
		return "https://crates.io/crates/" + url.PathEscape(name)
	case "go":
		if tokens[1] != "get" {
			return ""
		}
		path := extractInstallTarget(tokens[2:], nil)
		path = stripAtVersion(path)
		if path == "" {
			return ""
		}
		return "https://pkg.go.dev/" + path
	case "gem":
		if tokens[1] != "install" {
			return ""
		}
		name := extractInstallTarget(tokens[2:], map[string]bool{
			"-v":        true,
			"--version": true,
			"-s":        true,
			"--source":  true,
		})
		name = stripAtVersion(name)
		if name == "" {
			return ""
		}
		return "https://rubygems.org/gems/" + url.PathEscape(name)
	case "brew":
		if tokens[1] != "install" {
			return ""
		}
		name := extractInstallTarget(tokens[2:], nil)
		name = stripAtVersion(name)
		if name == "" {
			return ""
		}
		return "https://formulae.brew.sh/formula/" + url.PathEscape(name)
	default:
		return ""
	}
}

func splitCommandTokens(s string) []string {
	var tokens []string
	var cur strings.Builder
	inSingle := false
	inDouble := false
	escaped := false

	flush := func() {
		if cur.Len() == 0 {
			return
		}
		tokens = append(tokens, cur.String())
		cur.Reset()
	}

	for _, r := range s {
		switch {
		case escaped:
			cur.WriteRune(r)
			escaped = false
		case r == '\\' && !inSingle:
			escaped = true
		case r == '\'' && !inDouble:
			inSingle = !inSingle
		case r == '"' && !inSingle:
			inDouble = !inDouble
		case (r == ' ' || r == '\t' || r == '\n') && !inSingle && !inDouble:
			flush()
		default:
			cur.WriteRune(r)
		}
	}
	flush()
	return tokens
}

func isEnvAssignment(tok string) bool {
	if strings.HasPrefix(tok, "-") {
		return false
	}
	eq := strings.IndexByte(tok, '=')
	return eq > 0
}

func extractInstallTarget(tokens []string, flagsWithValue map[string]bool) string {
	for i := 0; i < len(tokens); i++ {
		tok := strings.TrimSpace(tokens[i])
		if tok == "" {
			continue
		}
		if strings.HasPrefix(tok, "-") {
			if flagsWithValue != nil && flagsWithValue[tok] && !strings.Contains(tok, "=") && i+1 < len(tokens) {
				i++
			}
			continue
		}
		return tok
	}
	return ""
}

func stripNPMVersion(name string) string {
	if name == "" {
		return ""
	}
	if strings.HasPrefix(name, "@") {
		slash := strings.IndexByte(name, '/')
		if slash == -1 {
			return name
		}
		if at := strings.LastIndexByte(name, '@'); at > slash {
			return name[:at]
		}
		return name
	}
	if at := strings.IndexByte(name, '@'); at > 0 {
		return name[:at]
	}
	return name
}

func stripPipVersion(name string) string {
	if name == "" {
		return ""
	}
	for i, r := range name {
		switch r {
		case '=', '<', '>', '!', '~':
			return name[:i]
		}
	}
	return name
}

func stripAtVersion(name string) string {
	if name == "" {
		return ""
	}
	if at := strings.IndexByte(name, '@'); at > 0 {
		return name[:at]
	}
	return name
}
