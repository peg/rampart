// Copyright 2026 The Rampart Authors
// Licensed under the Apache License, Version 2.0

package cli

import "github.com/spf13/cobra"

// addServeURLFlag registers --serve-url, the one spelling for the Rampart
// service URL. Old spellings stay as hidden aliases bound to the same
// variable so scripts and installed hooks keep working.
func addServeURLFlag(cmd *cobra.Command, p *string, usage string, oldNames ...string) {
	cmd.Flags().StringVar(p, "serve-url", "", usage)
	for _, name := range oldNames {
		cmd.Flags().StringVar(p, name, "", "Deprecated alias for --serve-url")
		_ = cmd.Flags().MarkHidden(name)
	}
}

// addYesFlag registers --yes/-y, the one spelling for "skip confirmation".
// Old spellings stay as hidden aliases bound to the same variable.
func addYesFlag(cmd *cobra.Command, p *bool, usage string, oldNames ...string) {
	cmd.Flags().BoolVarP(p, "yes", "y", false, usage)
	for _, name := range oldNames {
		cmd.Flags().BoolVar(p, name, false, "Deprecated alias for --yes")
		_ = cmd.Flags().MarkHidden(name)
	}
}
