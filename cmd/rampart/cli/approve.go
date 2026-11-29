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

package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"
	"unicode"

	"github.com/spf13/cobra"
)

func newApproveCmd(_ *rootOptions) *cobra.Command {
	var proxyAddr string
	var proxyToken string

	cmd := &cobra.Command{
		Use:   "approve [approval-id]",
		Short: "Approve a pending tool call",
		Long: `Approve a pending tool call that matched an ask policy rule.

The approval ID is displayed in the proxy logs, the watch TUI, and
the 'rampart pending' command output. A unique prefix of the ID is
enough; with no ID, the only pending approval is approved.

Example:
  rampart pending                    # list pending approvals
  rampart approve 01HGW1...         # approve a specific request
  rampart deny 01HGW1...            # deny a specific request`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return resolveApproval(cmd, proxyAddr, proxyToken, args, true)
		},
	}

	addServeURLFlag(cmd, &proxyAddr, "Rampart service URL override (default: auto-discover via url/config/state)", "api")
	cmd.Flags().StringVar(&proxyToken, "token", "", "Proxy auth token (or set RAMPART_TOKEN)")

	return cmd
}

func newDenyCmd(_ *rootOptions) *cobra.Command {
	var proxyAddr string
	var proxyToken string

	cmd := &cobra.Command{
		Use:   "deny [approval-id]",
		Short: "Deny a pending tool call",
		Long:  `Deny a pending tool call that matched an ask policy rule.`,
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return resolveApproval(cmd, proxyAddr, proxyToken, args, false)
		},
	}

	addServeURLFlag(cmd, &proxyAddr, "Rampart service URL override (default: auto-discover via url/config/state)", "api")
	cmd.Flags().StringVar(&proxyToken, "token", "", "Proxy auth token (or set RAMPART_TOKEN)")

	return cmd
}

func newPendingCmd(_ *rootOptions) *cobra.Command {
	var details bool
	var proxyAddr string
	var proxyToken string

	cmd := &cobra.Command{
		Use:   "pending",
		Short: "List pending approval requests",
		Long: `Show all tool calls waiting for human approval.

These are tool calls that matched an ask policy rule and
are blocked until someone approves or denies them (or they expire).`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return listPendingDetails(cmd, proxyAddr, proxyToken, details)
		},
	}

	addServeURLFlag(cmd, &proxyAddr, "Rampart service URL override (default: auto-discover via url/config/state)", "api")
	cmd.Flags().StringVar(&proxyToken, "token", "", "Proxy auth token (or set RAMPART_TOKEN)")

	cmd.Flags().BoolVar(&details, "details", false, "Show the complete redacted action and full approval IDs")

	return cmd
}

func resolveAddr(addr string) (string, error) {
	if addr == "" {
		if env := strings.TrimSpace(os.Getenv("RAMPART_API")); env != "" {
			return strings.TrimRight(env, "/"), nil
		}
		if cfg, err := loadUserConfig(); err == nil && cfg.APIAddr != "" {
			return cfg.APIAddr, nil
		} else if err != nil {
			return "", err
		}
	}
	return resolveServeURLStrict(addr, fmt.Sprintf("http://localhost:%d", defaultServePort))
}

// errProxyTokenRequired is worded so the CLI error sanitizer leaves it intact:
// "--token or ..." reads as a flag followed by its value and was redacted.
var errProxyTokenRequired = errors.New("proxy auth token required: set RAMPART_TOKEN or pass --token")

func resolveApproval(cmd *cobra.Command, addr, token string, args []string, approved bool) error {
	if len(args) == 1 && strings.TrimSpace(args[0]) == "" {
		return fmt.Errorf("approval ID is empty (run 'rampart pending' to list IDs)")
	}
	resolvedAddr, token, pending, err := fetchPendingApprovals(cmd, addr, token)
	if err != nil {
		return err
	}
	id, err := matchPendingApproval(pending, args)
	if err != nil {
		return err
	}

	body, _ := json.Marshal(map[string]any{
		"approved":    approved,
		"resolved_by": "cli",
	})

	endpoint := fmt.Sprintf("%s/v1/approvals/%s/resolve", strings.TrimRight(resolvedAddr, "/"), url.PathEscape(id))
	req, err := http.NewRequestWithContext(cmd.Context(), http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")

	resp, err := rampartHTTPClient.Do(req)
	if err != nil {
		return fmt.Errorf("failed to connect to proxy at %s: %w", resolvedAddr, err)
	}
	defer resp.Body.Close()

	respBody, _ := io.ReadAll(resp.Body)

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("proxy returned %d: %s", resp.StatusCode, string(respBody))
	}

	action := "approved"
	if !approved {
		action = "denied"
	}
	fmt.Fprintf(cmd.OutOrStdout(), "✓ Approval %s %s\n", safeApprovalTerminal(id), action)
	return nil
}

type pendingApproval struct {
	Action    json.RawMessage `json:"action"`
	ID        string          `json:"id"`
	Tool      string          `json:"tool"`
	Command   string          `json:"command"`
	Agent     string          `json:"agent"`
	Message   string          `json:"message"`
	Status    string          `json:"status"`
	CreatedAt string          `json:"created_at"`
	ExpiresAt string          `json:"expires_at"`
}

// fetchPendingApprovals returns the resolved address and token alongside the
// pending list so callers can reuse them for follow-up requests.
func fetchPendingApprovals(cmd *cobra.Command, addr, token string) (string, string, []pendingApproval, error) {
	resolvedAddr, err := resolveAddr(addr)
	if err != nil {
		return "", "", nil, fmt.Errorf("resolve approval API address: %w", err)
	}
	token, _, err = resolveTokenForEndpoint(resolvedAddr, token)
	if err != nil {
		return "", "", nil, fmt.Errorf("resolve approval API credentials: %w", err)
	}
	if token == "" {
		return "", "", nil, errProxyTokenRequired
	}

	endpoint := fmt.Sprintf("%s/v1/approvals", strings.TrimRight(resolvedAddr, "/"))
	req, err := http.NewRequestWithContext(cmd.Context(), http.MethodGet, endpoint, nil)
	if err != nil {
		return "", "", nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)

	resp, err := rampartHTTPClient.Do(req)
	if err != nil {
		return "", "", nil, fmt.Errorf("failed to connect to proxy at %s: %w", resolvedAddr, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		respBody, _ := io.ReadAll(resp.Body)
		return "", "", nil, fmt.Errorf("proxy returned %d: %s", resp.StatusCode, string(respBody))
	}

	var result struct {
		Approvals []pendingApproval `json:"approvals"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return "", "", nil, fmt.Errorf("failed to parse response: %w", err)
	}
	return resolvedAddr, token, result.Approvals, nil
}

// matchPendingApproval picks the full approval ID for the user's argument:
// the only pending approval when no ID is given, otherwise an exact match or
// a unique case-insensitive prefix (the short IDs 'rampart pending' prints).
func matchPendingApproval(pending []pendingApproval, args []string) (string, error) {
	var matches []pendingApproval
	if len(args) == 0 {
		matches = pending
	} else {
		want := strings.ToUpper(strings.TrimSpace(args[0]))
		for _, a := range pending {
			if strings.ToUpper(a.ID) == want {
				return a.ID, nil
			}
			if strings.HasPrefix(strings.ToUpper(a.ID), want) {
				matches = append(matches, a)
			}
		}
	}
	if len(matches) == 1 {
		return matches[0].ID, nil
	}
	if len(matches) == 0 {
		if len(args) == 0 {
			return "", fmt.Errorf("no pending approvals")
		}
		return "", fmt.Errorf("no pending approval matches %q (run 'rampart pending')", safeApprovalTerminal(args[0]))
	}
	var list strings.Builder
	for _, a := range matches {
		fmt.Fprintf(&list, "\n  %s  %s  %s", safeApprovalTerminal(a.ID), safeApprovalTerminal(a.Tool), safeApprovalTerminal(truncate(a.Command, 40)))
	}
	if len(args) == 0 {
		return "", fmt.Errorf("%d approvals pending; specify an approval ID:%s", len(matches), list.String())
	}
	return "", fmt.Errorf("approval ID %q is ambiguous; use more characters:%s", safeApprovalTerminal(args[0]), list.String())
}

func listPendingDetails(cmd *cobra.Command, addr, token string, details bool) error {
	_, _, approvals, err := fetchPendingApprovals(cmd, addr, token)
	if err != nil {
		return err
	}
	if len(approvals) == 0 {
		fmt.Fprintln(cmd.OutOrStdout(), "No pending approvals.")
		return nil
	}

	if details {
		for _, a := range approvals {
			fmt.Fprintf(cmd.OutOrStdout(), "Approval %s\n", safeApprovalTerminal(a.ID))
			if len(a.Action) == 0 {
				fmt.Fprintln(cmd.OutOrStdout(), "Complete action unavailable: update the Rampart service before approving.")
				continue
			}
			var formatted bytes.Buffer
			if err := json.Indent(&formatted, a.Action, "", "  "); err != nil {
				return fmt.Errorf("invalid action review: %w", err)
			}
			fmt.Fprintln(cmd.OutOrStdout(), safeApprovalJSONTerminal(formatted.String()))
		}
		return nil
	}
	w := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 4, 2, ' ', 0)
	fmt.Fprintf(w, "ID\tTOOL\tCOMMAND\tAGENT\tEXPIRES\tMESSAGE\n")

	for _, a := range approvals {
		short := a.ID
		if len(short) > 8 {
			short = short[:8]
		}
		expires, _ := time.Parse(time.RFC3339, a.ExpiresAt)
		remaining := time.Until(expires).Truncate(time.Second)
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n",
			safeApprovalTerminal(short), safeApprovalTerminal(a.Tool), safeApprovalTerminal(truncate(a.Command, 40)), safeApprovalTerminal(a.Agent), remaining, safeApprovalTerminal(firstLine(a.Message)))
	}

	if err := w.Flush(); err != nil {
		return err
	}
	fmt.Fprintln(cmd.OutOrStdout(), "Review complete actions before approval: rampart pending --details")
	return nil
}

func firstLine(s string) string {
	line, _, _ := strings.Cut(s, "\n")
	return strings.TrimSpace(line)
}

func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max-3] + "..."
}

// Terminal control characters and invisible direction controls are represented
// literally, so an action cannot erase its suffix or impersonate another row.
func safeApprovalTerminal(text string) string {
	quoted := strconv.QuoteToGraphic(sanitizeCommand(text))
	return quoted[1 : len(quoted)-1]
}

func safeApprovalJSONTerminal(text string) string {
	var out strings.Builder
	for _, r := range text {
		if (unicode.IsControl(r) && r != '\n' && r != '\t') || unicode.Is(unicode.Cf, r) {
			fmt.Fprintf(&out, "\\u%04x", r)
		} else {
			out.WriteRune(r)
		}
	}
	return out.String()
}
