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
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/peg/rampart/internal/audit"
	"github.com/spf13/cobra"
)

func newLogCmd(_ *rootOptions) *cobra.Command {
	var (
		count    int
		denyOnly bool
		today    bool
		jsonOut  bool
		follow   bool
		auditDir string
		noColorF bool
	)

	cmd := &cobra.Command{
		Use:   "log [search]",
		Short: "Show, search, follow or verify the audit log",
		Long: `Display recent audit events from the Rampart audit trail.

With a search term, every audit file is searched for events whose tool,
agent, message or request contains it (case-insensitive).

Examples:
  rampart log              # Last 20 events
  rampart log -n 50        # Last 50 events
  rampart log --deny       # Only deny events
  rampart log --today      # Today's events only
  rampart log kubectl      # Events mentioning kubectl
  rampart log --follow     # Keep printing new events
  rampart log --json       # Raw JSON output (for piping)
  rampart log verify       # Check the audit hash chain`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			resolvedDir, err := expandHome(auditDir)
			if err != nil {
				return err
			}
			resolvedDir = filepath.Clean(resolvedDir)

			disableColor := noColorF || !writerSupportsColor(cmd.OutOrStdout())
			query := ""
			if len(args) == 1 {
				query = strings.ToLower(args[0])
			}
			keep := func(e audit.Event) bool {
				if denyOnly && (!strings.EqualFold(e.Decision.Action, "deny") || isLogNoise(e)) {
					return false
				}
				return eventMatchesQuery(e, query)
			}

			events, err := loadLogEvents(resolvedDir, today, denyOnly || query != "")
			if err != nil {
				return err
			}

			filtered := events[:0]
			for _, e := range events {
				if keep(e) {
					filtered = append(filtered, e)
				}
			}
			events = filtered

			// Tail to last N
			if count > 0 && len(events) > count {
				events = events[len(events)-count:]
			}

			out := cmd.OutOrStdout()
			write := func(events []audit.Event) error {
				if jsonOut {
					return writeJSONEvents(out, events)
				}
				return writePrettyEvents(out, events, disableColor)
			}
			if len(events) == 0 && !follow {
				fmt.Fprintln(out, "No events found.")
				return nil
			}
			if err := write(events); err != nil {
				return err
			}
			if !follow {
				return nil
			}
			return followAuditDir(cmd, resolvedDir, func(e audit.Event) error {
				if !keep(e) {
					return nil
				}
				return write([]audit.Event{e})
			})
		},
	}

	cmd.Flags().IntVarP(&count, "number", "n", 20, "Number of events to display")
	cmd.Flags().IntVar(&count, "lines", 20, "Number of events to display")
	_ = cmd.Flags().MarkHidden("lines") // spelling used by the old 'rampart audit tail'
	cmd.Flags().BoolVar(&denyOnly, "deny", false, "Show only deny events")
	cmd.Flags().BoolVar(&today, "today", false, "Show only today's events")
	cmd.Flags().BoolVar(&jsonOut, "json", false, "Output raw JSON lines")
	cmd.Flags().BoolVarP(&follow, "follow", "f", false, "Keep printing new events as they are written")
	cmd.Flags().StringVar(&auditDir, "audit-dir", "~/.rampart/audit", "Directory containing audit JSONL files")
	cmd.Flags().BoolVar(&noColorF, "no-color", false, "Disable colored output")

	cmd.AddCommand(newLogVerifyCmd())
	return cmd
}

// loadLogEvents reads events from audit files. If today is true, only
// reads files matching today's date pattern. If allFiles is true, reads all
// audit files instead of only the latest file so filtered views such as --deny
// do not miss events when a sidecar file sorts after the primary audit log.
func loadLogEvents(auditDir string, todayOnly bool, allFiles bool) ([]audit.Event, error) {
	if todayOnly {
		todayStr := time.Now().UTC().Format("2006-01-02")
		matches, err := filepath.Glob(filepath.Join(auditDir, "*"+todayStr+"*.jsonl"))
		if err != nil {
			return nil, fmt.Errorf("log: glob today's files: %w", err)
		}
		if len(matches) == 0 {
			return nil, nil
		}
		var events []audit.Event
		for _, f := range matches {
			fe, err := readAuditEvents(f)
			if err != nil {
				return nil, err
			}
			events = append(events, fe...)
		}
		sortAuditEvents(events)
		return events, nil
	}

	if allFiles {
		events, err := readAllAuditEvents(auditDir)
		if err != nil {
			if os.IsNotExist(err) || strings.Contains(err.Error(), "no .jsonl files") {
				return nil, nil
			}
			return nil, err
		}
		sortAuditEvents(events)
		return events, nil
	}

	// Default: read latest file only
	latest, err := findLatestAuditFile(auditDir)
	if err != nil {
		if os.IsNotExist(err) || strings.Contains(err.Error(), "no .jsonl files") {
			return nil, nil
		}
		return nil, err
	}
	return readAuditEvents(latest)
}

func sortAuditEvents(events []audit.Event) {
	sort.SliceStable(events, func(i, j int) bool {
		return events[i].Timestamp.Before(events[j].Timestamp)
	})
}

func writeJSONEvents(w io.Writer, events []audit.Event) error {
	enc := json.NewEncoder(w)
	for _, e := range events {
		if err := enc.Encode(e); err != nil {
			return fmt.Errorf("log: encode event: %w", err)
		}
	}
	return nil
}

func writePrettyEvents(w io.Writer, events []audit.Event, disableColor bool) error {
	for _, e := range events {
		line := formatLogLine(e, disableColor)
		if _, err := fmt.Fprintln(w, line); err != nil {
			return err
		}
	}
	return nil
}

// isLogNoise returns true for events that are hook process restarts, not real policy
// decisions. These show as tool=="unknown" with EOF or parse failure messages.
func isLogNoise(e audit.Event) bool {
	if !strings.EqualFold(strings.TrimSpace(e.Tool), "unknown") {
		return false
	}
	msg := strings.ToLower(e.Decision.Message)
	detail := strings.ToLower(extractPrimaryRequestValue(e.Request))
	combined := msg + " " + detail
	return strings.Contains(combined, "eof") ||
		strings.Contains(combined, "parse failure") ||
		strings.Contains(combined, "parse error") ||
		strings.Contains(combined, "unexpected end")
}

// formatLogLine produces a single pretty-printed line for a log event.
// Format: HH:MM:SS  ICON  TOOL:DECISION  COMMAND/PATH              POLICY
func formatLogLine(e audit.Event, disableColor bool) string {
	ts := e.Timestamp.Format("15:04:05")
	tool := strings.TrimSpace(e.Tool)
	if tool == "" {
		tool = "unknown"
	}
	detail := extractPrimaryRequestValue(e.Request)
	decision := strings.ToLower(strings.TrimSpace(e.Decision.Action))

	policy := "(no match)"
	if len(e.Decision.MatchedPolicies) > 0 {
		policy = e.Decision.MatchedPolicies[0]
	}

	// Truncate detail to 48 chars
	if len([]rune(detail)) > 48 {
		runes := []rune(detail)
		detail = string(runes[:45]) + "..."
	}

	// toolDecision: "exec:deny", "read:allow", etc.
	toolDecision := tool + ":" + decision

	var icon string
	switch decision {
	case "allow", "approved", "always_allowed":
		icon = "✓"
	case "deny", "denied":
		icon = "🛡"
	case "ask", "require_approval":
		icon = "⏸"
	case "log", "watch":
		icon = "👁"
	default:
		icon = "•"
	}

	line := fmt.Sprintf("%s  %s  %-22s  %-48s  %s", ts, icon, toolDecision, detail, policy)

	if disableColor {
		return line
	}

	switch decision {
	case "allow", "approved", "always_allowed":
		// Dim/faint for allow — not noise, just not alarming
		return "\033[2m" + line + "\033[0m"
	case "deny", "denied":
		return "\033[1;31m" + line + "\033[0m"
	case "ask", "require_approval":
		return "\033[1;33m" + line + "\033[0m"
	case "log", "watch":
		return "\033[33m" + line + "\033[0m"
	}
	return line
}
