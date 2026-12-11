// Copyright 2026 The Rampart Authors
// Licensed under the Apache License, Version 2.0

package cli

import (
	"fmt"
	"os"
	"path/filepath"

	piextension "github.com/peg/rampart/internal/plugin/pi"
	"github.com/spf13/cobra"
)

func newSetupPiCmd() *cobra.Command {
	var remove bool
	cmd := &cobra.Command{
		Use:   "pi",
		Short: "Install Rampart's Pi coding agent extension",
		Long: `Installs the dependency-free Rampart extension as extensions/rampart.js in
$PI_CODING_AGENT_DIR (normally ~/.pi/agent). Pi loads global extensions on
startup; restart Pi, or run /reload, after installing or removing it.

Every tool call is checked before it runs. Denied calls are blocked with
Rampart's reason; calls a rule marks for approval are also blocked, because
Rampart adds no prompts to Pi. Pi started with --no-extensions skips it.

Existing extensions and settings are left alone. A same-name file without
Rampart's ownership header is never replaced.`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			home, err := os.UserHomeDir()
			if err != nil {
				return fmt.Errorf("setup pi: resolve home: %w", err)
			}
			path := piExtensionPath(home)
			out := cmd.OutOrStdout()
			if remove {
				removed, err := removeManagedPlugin(piextension.Extension, path)
				if err != nil {
					return err
				}
				if !removed {
					fmt.Fprintln(out, "No Rampart Pi extension found. Nothing to remove.")
					return nil
				}
				fmt.Fprintf(out, "Removed Rampart Pi extension from %s\nRestart Pi to unload it.\n", path)
				return nil
			}
			if err := installManagedPlugin(piextension.Extension, path, resolveRampartHookBinary()); err != nil {
				return err
			}
			fmt.Fprintf(out, "Installed Rampart Pi extension at %s\n", path)
			fmt.Fprintln(out, "Restart Pi (or run /reload) to load it.")
			fmt.Fprintln(out, "Uninstall: rampart setup pi --remove")
			return nil
		},
	}
	cmd.Flags().BoolVar(&remove, "remove", false, "Remove only the Rampart-owned Pi extension file")
	return cmd
}

// piAgentDir is Pi's config directory. Pi reads PI_CODING_AGENT_DIR as given.
func piAgentDir(home string) string {
	if configured := os.Getenv("PI_CODING_AGENT_DIR"); filepath.IsAbs(configured) {
		return filepath.Clean(configured)
	}
	return filepath.Join(home, ".pi", "agent")
}

func piExtensionPath(home string) string {
	return filepath.Join(piAgentDir(home), "extensions", "rampart.js")
}

func piExtensionConfiguredForHome(home string) bool {
	return managedPluginCurrent(piextension.Extension, piExtensionPath(home))
}

func verifyPiExtensionInstalled() verificationCheck {
	check := verificationCheck{
		ID: "pi-extension-installation", Name: "Pi extension is installed",
		Expected: "current Rampart extension",
		Hint:     "Run `rampart setup pi`, restart Pi, then rerun verification",
	}
	home, err := os.UserHomeDir()
	switch {
	case err != nil || home == "":
		check.Status, check.Actual, check.Message = verificationUnverified, "home unavailable", "Could not locate Pi's configuration"
	case !piExtensionConfiguredForHome(home):
		check.Status, check.Actual, check.Message = verificationFail, "missing or stale", "Pi's extension directory has no current Rampart extension"
	default:
		check.Status, check.Actual = verificationPass, "configured"
		check.Message = "The current Rampart extension is installed. Whether Pi loaded it is not checked"
	}
	return check
}
