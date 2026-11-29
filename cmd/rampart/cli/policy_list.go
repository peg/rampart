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
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"text/tabwriter"

	"github.com/peg/rampart/policies"
	"github.com/spf13/cobra"
)

// builtInProfileDescriptions provides human-readable descriptions for each
// built-in policy profile, replacing the generic "Built-in profile" label
// in the policy list output.
var builtInProfileDescriptions = map[string]string{
	"standard": "Balanced default policy for everyday use",
	"strict":   "Maximum restriction — blocks all unrecognized commands",
	"monitor":  "Watch only — logs every action, blocks nothing",
}

// policyListEntry is an internal type for the unified list command output.
type policyListEntry struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Tags        string `json:"tags"`
	Source      string `json:"source,omitempty"`    // "built-in" (shown in --extended mode)
	Installed   bool   `json:"installed,omitempty"` // shown in --extended mode
}

func newPolicyListCmd(_ *rootOptions) *cobra.Command {
	var jsonOut bool
	var extended bool

	cmd := &cobra.Command{
		Use:   "list",
		Short: "List built-in policy profiles and packs",
		RunE: func(cmd *cobra.Command, _ []string) error {
			// Installed means policy-mode.yaml makes it active (mode or pack).
			var active []string
			if sel, err := loadPolicySelection(); err == nil {
				active, _ = builtInProfileNames(sel)
			}

			// Collect built-in profiles.
			var entries []policyListEntry
			for _, name := range policies.ProfileNames {
				installed := containsString(active, name)
				desc := builtInProfileDescriptions[name]
				if desc == "" {
					desc = "Built-in profile"
				}
				entries = append(entries, policyListEntry{
					Name:        name,
					Description: desc,
					Source:      "built-in",
					Installed:   installed,
				})
			}

			for _, name := range policies.PackNames {
				data, _ := policies.Profile(name)
				entries = append(entries, policyListEntry{
					Name:        name,
					Description: packHeader(data, "description"),
					Tags:        packHeader(data, "tags"),
					Source:      "pack",
					Installed:   containsString(active, name),
				})
			}

			sort.Slice(entries, func(i, j int) bool {
				return entries[i].Name < entries[j].Name
			})

			if jsonOut {
				enc := json.NewEncoder(cmd.OutOrStdout())
				enc.SetIndent("", "  ")
				return enc.Encode(entries)
			}

			tw := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 0, 2, ' ', 0)
			if extended {
				// Extended format: NAME | DESCRIPTION | SOURCE | INSTALLED
				if _, err := fmt.Fprintln(tw, "NAME\tDESCRIPTION\tSOURCE\tINSTALLED"); err != nil {
					return fmt.Errorf("policy: write list header: %w", err)
				}
				for _, e := range entries {
					inst := ""
					if e.Installed {
						inst = "✓"
					}
					if _, err := fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", e.Name, e.Description, e.Source, inst); err != nil {
						return fmt.Errorf("policy: write list row: %w", err)
					}
				}
			} else {
				// Default format: NAME | DESCRIPTION | TAGS (backward-compatible)
				if _, err := fmt.Fprintln(tw, "NAME\tDESCRIPTION\tTAGS"); err != nil {
					return fmt.Errorf("policy: write list header: %w", err)
				}
				for _, e := range entries {
					if _, err := fmt.Fprintf(tw, "%s\t%s\t%s\n", e.Name, e.Description, e.Tags); err != nil {
						return fmt.Errorf("policy: write list row: %w", err)
					}
				}
			}
			if err := tw.Flush(); err != nil {
				return fmt.Errorf("policy: flush list output: %w", err)
			}
			return nil
		},
	}

	cmd.Flags().BoolVar(&jsonOut, "json", false, "Output as JSON")
	cmd.Flags().BoolVar(&extended, "extended", false, "Show extended columns (SOURCE, INSTALLED)")
	return cmd
}

func newPolicyShowCmd(_ *rootOptions) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "show <name>",
		Short: "Print full YAML of a built-in policy profile or pack (no side effects)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			name := strings.TrimSpace(args[0])

			if !isSupportedProfile(name) && !slices.Contains(policies.PackNames, name) {
				return fmt.Errorf("policy: %q is not a built-in profile or pack. Run 'rampart policy list' to see them", name)
			}
			content, err := policies.Standalone(name)
			if err != nil {
				return fmt.Errorf("policy: read built-in profile %q: %w", name, err)
			}
			_, err = cmd.OutOrStdout().Write(content)
			return err
		},
	}

	return cmd
}

// packHeader returns the value of a "# @key:" header line in a pack.
func packHeader(data []byte, key string) string {
	for _, line := range strings.Split(string(data), "\n") {
		if value, ok := strings.CutPrefix(line, "# @"+key+":"); ok {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

// builtInPack returns the built-in pack name refers to: one in policies/packs
// or a built-in overlay profile (openclaw, guard).
func builtInPack(name string) (string, error) {
	pack, _ := policies.Alias(strings.ToLower(strings.TrimSpace(name)))
	if _, isMode := modeForProfile(pack); isMode {
		return "", fmt.Errorf("policy: %q is a mode, not a pack; set it with 'rampart init --profile %s'", name, pack)
	}
	if !slices.Contains(policies.PackNames, pack) && !isSupportedProfile(pack) {
		return "", fmt.Errorf("policy: %q is not a built-in pack. Run 'rampart policy list' to see them", name)
	}
	return pack, nil
}

func newPolicyAddCmd(_ *rootOptions) *cobra.Command {
	return &cobra.Command{
		Use:   "add <pack>",
		Short: "Add a built-in pack to your policy",
		Long: `Add a built-in pack on top of your mode. The pack is recorded in
~/.rampart/policy-mode.yaml and loads from the binary; no file is copied.
Run 'rampart policy list' to see the packs.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			pack, err := builtInPack(args[0])
			if err != nil {
				return err
			}
			if err := recordBuiltInPolicy("", pack); err != nil {
				return fmt.Errorf("policy: %w", err)
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "Added %s. Policy: %s\n", pack, describeBuiltInPolicy())
			return err
		},
	}
}

func newPolicyRemoveCmd(_ *rootOptions) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "remove <name>",
		Short: "Remove a pack, or a policy file from ~/.rampart/policies",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			name := strings.TrimSpace(args[0])
			if err := sanitizePolicyName(name); err != nil {
				return err
			}
			removedPack := false
			pack, packErr := builtInPack(name)
			if packErr == nil {
				var err error
				if removedPack, err = removeBuiltInPack(pack); err != nil {
					return fmt.Errorf("policy: %w", err)
				}
				if removedPack {
					if _, err := fmt.Fprintf(cmd.OutOrStdout(), "Removed %s. Policy: %s\n", pack, describeBuiltInPolicy()); err != nil {
						return err
					}
				}
			} else if isSupportedProfile(name) {
				return fmt.Errorf("policy: %q is a built-in profile and cannot be removed", name)
			}

			// A file of that name: the user's own, or a pack copied before packs
			// were built in.
			home, err := os.UserHomeDir()
			if err != nil {
				return fmt.Errorf("policy: resolve home directory: %w", err)
			}
			path := filepath.Join(home, ".rampart", "policies", name+".yaml")

			if err := os.Remove(path); err != nil {
				if os.IsNotExist(err) {
					if removedPack {
						return nil
					}
					if packErr == nil {
						return fmt.Errorf("policy: pack %q is not added; see %s", pack, policySelectionDisplayPath())
					}
					return fmt.Errorf("policy: %q is not installed at %s", name, path)
				}
				return fmt.Errorf("policy: remove %s: %w", path, err)
			}

			if _, err := fmt.Fprintf(cmd.OutOrStdout(), "Removed %s\n", path); err != nil {
				return fmt.Errorf("policy: write remove output: %w", err)
			}
			return nil
		},
	}

	return cmd
}

// sanitizePolicyName rejects names containing path separators or traversal
// sequences that could escape the ~/.rampart/policies/ directory.
func sanitizePolicyName(name string) error {
	if name == "" || name == "." || name == ".." {
		return fmt.Errorf("policy: invalid policy name %q", name)
	}
	if strings.ContainsAny(name, "/\\") || strings.Contains(name, "..") {
		return fmt.Errorf("policy: invalid policy name %q: must not contain path separators or '..'", name)
	}
	// Ensure filepath.Base agrees — catches any edge cases filepath.Join might resolve
	if filepath.Base(name) != name {
		return fmt.Errorf("policy: invalid policy name %q", name)
	}
	return nil
}
