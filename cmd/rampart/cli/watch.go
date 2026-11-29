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

// Package cli contains rampart command-line subcommands.
package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"
)

// newWatchCmd is the hidden stub left where the 'rampart watch' TUI was.
// It accepts any old flags and points at the commands that replaced it.
func newWatchCmd(_ *rootOptions) *cobra.Command {
	return &cobra.Command{
		Use:                "watch",
		Short:              "Removed: use 'rampart log --follow' and 'rampart approve'",
		Hidden:             true,
		DisableFlagParsing: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			fallback := fmt.Sprintf("http://localhost:%d", defaultServePort)
			serveURL, err := resolveServeURLStrict("", fallback)
			if err != nil {
				serveURL = fallback
			}
			fmt.Fprintf(cmd.OutOrStdout(), "rampart watch was removed: use 'rampart log --follow' for live decisions and 'rampart approve' or %s/approvals for pending approvals.\n", strings.TrimRight(serveURL, "/"))
			return nil
		},
	}
}

func expandHome(path string) (string, error) {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return "", fmt.Errorf("audit directory path is empty")
	}
	if !strings.HasPrefix(trimmed, "~/") && !strings.HasPrefix(trimmed, `~\`) && trimmed != "~" {
		return trimmed, nil
	}

	home, err := homeDir()
	if err != nil {
		return "", err
	}
	if trimmed == "~" {
		return home, nil
	}
	return filepath.Join(home, trimmed[2:]), nil
}

func homeDir() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve home directory: %w", err)
	}
	if strings.TrimSpace(home) == "" {
		return "", fmt.Errorf("home directory is empty")
	}
	return home, nil
}
