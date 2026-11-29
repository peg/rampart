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
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/peg/rampart/policies"
	"github.com/spf13/cobra"
)

const projectPolicyTemplate = `# Rampart project policy
# Commit this file to enforce these rules for all team members.
# Rules here are applied on top of your global policy (~/.rampart/policies/).
# Global default_action always takes precedence; project rules can only ADD restrictions.
#
# Set RAMPART_NO_PROJECT_POLICY=1 to skip loading this file.
# Docs: https://docs.rampart.sh/features/policy-engine/#project-policies
version: "1"

policies:
  # Example: block destructive commands in this repo
  # - name: myproject-no-destructive
  #   match:
  #     tool: exec
  #   rules:
  #     - action: deny
  #       when:
  #         command_matches:
  #           - "rm -rf *"
  #           - "DROP TABLE *"
  #       message: "Destructive commands blocked by project policy"

  # Example: protect production secrets
  # - name: myproject-secrets-readonly
  #   match:
  #     tool: write
  #   rules:
  #     - action: deny
  #       when:
  #         path_matches:
  #           - "*.env.production"
  #           - "*/secrets/**"
  #       message: "Production secrets are read-only for AI agents"
`

func runInitProject(cmd *cobra.Command, dryRun bool) error {
	dir := ".rampart"
	if dryRun {
		_, err := fmt.Fprintf(cmd.OutOrStdout(), "Dry run: would create %s\n", filepath.Join(dir, "policy.yaml"))
		return err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("cli: create %s directory: %w", dir, err)
	}

	dest := filepath.Join(dir, "policy.yaml")
	if _, err := os.Stat(dest); err == nil {
		return fmt.Errorf("cli: %s already exists — delete it first if you want to regenerate", dest)
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("cli: check %s: %w", dest, err)
	}

	if err := os.WriteFile(dest, []byte(projectPolicyTemplate), 0o600); err != nil {
		return fmt.Errorf("cli: write %s: %w", dest, err)
	}

	_, err := fmt.Fprintln(cmd.OutOrStdout(), "Created .rampart/policy.yaml — commit this file to share rules with your team.")
	return err
}

func newInitCmd(opts *rootOptions) *cobra.Command {
	var force bool
	var profile string
	var project bool
	var dryRun bool

	cmd := &cobra.Command{
		Use:   "init",
		Short: "Initialize Rampart configuration and default policies",
		RunE: func(cmd *cobra.Command, _ []string) error {
			if project {
				return runInitProject(cmd, dryRun)
			}
			// Always ensure directories exist first (except in dry-run, which writes nothing).
			if !dryRun {
				if _, err := ensureRampartDirs(); err != nil {
					return err
				}
			}
			writeFile := func(p string, data []byte) error {
				if dryRun {
					_, err := fmt.Fprintf(cmd.OutOrStdout(), "Dry run: would write %s (%d bytes)\n", p, len(data))
					return err
				}
				return os.WriteFile(p, data, 0o600)
			}
			created := "Created"
			if dryRun {
				created = "Dry run: would create"
			}

			path := opts.configPath
			if path == "" {
				path = "rampart.yaml"
			}

			// Check if config exists - we'll skip writing it but continue with policies
			configExists := false
			if _, err := os.Stat(path); err == nil {
				configExists = true
			} else if !os.IsNotExist(err) {
				return fmt.Errorf("cli: check config file %s: %w", path, err)
			}

			// Use selected built-in profile.
			selectedProfile := strings.TrimSpace(strings.ToLower(profile))
			if to, notice := policies.Alias(selectedProfile); notice != "" {
				fmt.Fprintln(cmd.ErrOrStderr(), notice)
				selectedProfile = to
			}
			if !isSupportedProfile(selectedProfile) {
				return fmt.Errorf("cli: unknown profile %q — not a built-in profile. Run 'rampart policy list' to see available profiles", selectedProfile)
			}
			content, err := policies.Standalone(selectedProfile)
			if err != nil {
				return fmt.Errorf("cli: read embedded profile %s: %w", selectedProfile, err)
			}

			// Write config file (skip if exists and no --force)
			configWritten := false
			if !configExists || force {
				if err := writeFile(path, content); err != nil {
					return fmt.Errorf("cli: write config file %s: %w", path, err)
				}
				configWritten = true
			}

			// Built-in profiles load from the binary; policy-mode.yaml records
			// which one is the mode, or which pack is added.
			mode, isMode := modeForProfile(selectedProfile)
			var packs []string
			if !isMode {
				packs = []string{selectedProfile}
			}
			if dryRun {
				if _, err := fmt.Fprintf(cmd.OutOrStdout(), "Dry run: would enable built-in profile %s in %s\n", selectedProfile, policySelectionDisplayPath()); err != nil {
					return fmt.Errorf("cli: write init output: %w", err)
				}
			} else {
				if err := moveAsideBuiltInCopies(cmd.OutOrStdout(), false); err != nil {
					return fmt.Errorf("cli: %w", err)
				}
				if err := recordBuiltInPolicy(mode, packs...); err != nil {
					return fmt.Errorf("cli: record profile %s: %w", selectedProfile, err)
				}
			}

			if configWritten {
				if _, err := fmt.Fprintf(cmd.OutOrStdout(), "%s %s\n", created, path); err != nil {
					return fmt.Errorf("cli: write init output: %w", err)
				}
			} else if _, err := fmt.Fprintf(cmd.OutOrStdout(), "%s already exists (use --force to overwrite it)\n", path); err != nil {
				return fmt.Errorf("cli: write init output: %w", err)
			}
			if !dryRun {
				if _, err := fmt.Fprintf(cmd.OutOrStdout(), "Policy: %s\n", describeBuiltInPolicy()); err != nil {
					return fmt.Errorf("cli: write init output: %w", err)
				}
			}

			if dryRun {
				return nil
			}
			printFirstRunTest(cmd.OutOrStdout())
			printNextStep(cmd.OutOrStdout(), "rampart protect")
			return nil
		},
	}

	cmd.Flags().BoolVar(&force, "force", false, "Overwrite an existing config file")
	cmd.Flags().BoolVar(&force, "defaults", false, "Use default settings and overwrite existing files (alias for --force)")
	cmd.Flags().StringVar(&profile, "profile", "standard", "Policy profile (built-in: standard, paranoid, monitor, openclaw, guard)")
	cmd.Flags().BoolVar(&project, "project", false, "Create .rampart/policy.yaml in the current directory for team-shared project rules")
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "Print what would be written without writing any files")

	return cmd
}

func ensureRampartDirs() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("cli: resolve home directory: %w", err)
	}

	rampartHome := filepath.Join(home, ".rampart")
	for _, dir := range []string{"config", "audit", "policies"} {
		fullPath := filepath.Join(rampartHome, dir)
		if err := os.MkdirAll(fullPath, 0o755); err != nil {
			return "", fmt.Errorf("cli: create directory %s: %w", fullPath, err)
		}
	}

	return rampartHome, nil
}

func isSupportedProfile(profile string) bool {
	for _, name := range policies.ProfileNames {
		if name == profile {
			return true
		}
	}
	return false
}
