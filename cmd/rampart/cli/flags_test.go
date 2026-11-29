// Copyright 2026 The Rampart Authors
// Licensed under the Apache License, Version 2.0

package cli

import (
	"context"
	"io"
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

// TestCanonicalServeURLAndYesFlags checks that old spellings still work as
// hidden aliases that set the same value as --serve-url or --yes.
func TestCanonicalServeURLAndYesFlags(t *testing.T) {
	for _, tc := range []struct {
		args      []string // command path
		canonical string
		value     string
		old       []string
	}{
		{[]string{"approve"}, "serve-url", "http://127.0.0.1:1", []string{"api"}},
		{[]string{"deny"}, "serve-url", "http://127.0.0.1:1", []string{"api"}},
		{[]string{"pending"}, "serve-url", "http://127.0.0.1:1", []string{"api"}},
		{[]string{"allow"}, "serve-url", "http://127.0.0.1:1", []string{"api"}},
		{[]string{"block"}, "serve-url", "http://127.0.0.1:1", []string{"api"}},
		{[]string{"rules", "remove"}, "serve-url", "http://127.0.0.1:1", []string{"api"}},
		{[]string{"rules", "reset"}, "serve-url", "http://127.0.0.1:1", []string{"api"}},
		{[]string{"rules", "remove"}, "yes", "true", []string{"y", "force"}},
		{[]string{"rules", "reset"}, "yes", "true", []string{"y", "force"}},
		{[]string{"token", "rotate"}, "yes", "true", []string{"y", "force"}},
		{[]string{"allow"}, "yes", "true", []string{"y"}},
		{[]string{"block"}, "yes", "true", []string{"y"}},
		{[]string{"uninstall"}, "yes", "true", []string{"y"}},
	} {
		for _, spelling := range append([]string{tc.canonical}, tc.old...) {
			name := strings.Join(tc.args, " ") + " " + spelling
			t.Run(name, func(t *testing.T) {
				cmd := findTestCommand(t, tc.args)
				arg := "--" + spelling
				if len(spelling) == 1 {
					arg = "-" + spelling
				}
				flagArgs := []string{arg}
				if tc.value != "true" {
					flagArgs = append(flagArgs, tc.value)
				}
				if err := cmd.ParseFlags(flagArgs); err != nil {
					t.Fatal(err)
				}
				if got := cmd.Flags().Lookup(tc.canonical).Value.String(); got != tc.value {
					t.Fatalf("--%s = %q after %v, want %q", tc.canonical, got, flagArgs, tc.value)
				}
				if spelling != tc.canonical && len(spelling) > 1 && !cmd.Flags().Lookup(spelling).Hidden {
					t.Fatalf("--%s should be hidden", spelling)
				}
			})
		}
	}
}

// TestNoVisibleOldServeURLSpellings keeps help output to one spelling.
func TestNoVisibleOldServeURLSpellings(t *testing.T) {
	root := NewRootCmd(context.Background(), io.Discard, io.Discard)
	var walk func(*cobra.Command)
	walk = func(c *cobra.Command) {
		for _, name := range []string{"api", "url", "server", "no-prompt", "non-interactive"} {
			if f := c.Flags().Lookup(name); f != nil && !f.Hidden {
				t.Errorf("%s: visible --%s; use --serve-url or --yes with a hidden alias", c.CommandPath(), name)
			}
		}
		for _, sub := range c.Commands() {
			walk(sub)
		}
	}
	walk(root)
}

func findTestCommand(t *testing.T, args []string) *cobra.Command {
	t.Helper()
	root := NewRootCmd(context.Background(), io.Discard, io.Discard)
	cmd, _, err := root.Find(args)
	if err != nil {
		t.Fatal(err)
	}
	return cmd
}
