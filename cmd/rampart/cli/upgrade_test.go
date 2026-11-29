// Copyright 2026 The Rampart Authors
// Licensed under the Apache License, Version 2.0

package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/peg/rampart/policies"
)

func TestUpgradeInstruction(t *testing.T) {
	tests := []struct{ goos, exe, want string }{
		{"darwin", "/opt/homebrew/Cellar/rampart/1.11.1/bin/rampart", "brew upgrade peg/tap/rampart"},
		{"linux", "/home/linuxbrew/.linuxbrew/bin/rampart", "brew upgrade peg/tap/rampart"},
		{"windows", `C:\Users\me\.rampart\bin\rampart.exe`, "irm https://rampart.sh/install.ps1 | iex"},
		{"linux", "/usr/local/bin/rampart", "curl -fsSL https://rampart.sh/install | sh"},
	}
	for _, tt := range tests {
		if got := upgradeInstruction(tt.goos, tt.exe); got != tt.want {
			t.Errorf("upgradeInstruction(%q, %q) = %q, want %q", tt.goos, tt.exe, got, tt.want)
		}
	}
}

func TestUpgradePrintsInstructionWithoutWriting(t *testing.T) {
	dir := t.TempDir()
	testSetHome(t, dir)
	var out bytes.Buffer
	cmd := newUpgradeCmd(&rootOptions{})
	cmd.SetOut(&out)
	cmd.SetArgs([]string{})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("Execute returned error: %v", err)
	}
	if !strings.Contains(out.String(), "To upgrade Rampart, run:") {
		t.Fatalf("missing upgrade instruction: %q", out.String())
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Fatalf("upgrade wrote files: %v", entries)
	}
}

func TestUpgradeNoBinaryMovesAsideStockCopies(t *testing.T) {
	home := t.TempDir()
	testSetHome(t, home)
	policyDir := filepath.Join(home, ".rampart", "policies")
	if err := os.MkdirAll(policyDir, 0o700); err != nil {
		t.Fatal(err)
	}
	stock, err := policies.Profile("standard")
	if err != nil {
		t.Fatal(err)
	}
	stale := filepath.Join(policyDir, "standard.yaml")
	if err := os.WriteFile(stale, stampManagedPolicy(stock, "0.9.0"), 0o600); err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer
	cmd := newUpgradeCmd(&rootOptions{})
	cmd.SetOut(&out)
	cmd.SetArgs([]string{"--no-binary", "--dry-run"})
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(stale); err != nil {
		t.Fatalf("dry run moved the copy: %v", err)
	}
	if !strings.Contains(out.String(), "Would move built-in copy") {
		t.Fatalf("dry run output = %q", out.String())
	}

	out.Reset()
	cmd = newUpgradeCmd(&rootOptions{})
	cmd.SetOut(&out)
	cmd.SetArgs([]string{"--no-binary"})
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Fatalf("stock copy still in place: %v", err)
	}
	if _, err := os.Stat(filepath.Join(policyDir, ".old", "standard.yaml")); err != nil {
		t.Fatalf("stock copy not in .old: %v", err)
	}
	if !strings.Contains(out.String(), "Policy: built-in standard (embedded)") {
		t.Fatalf("output = %q", out.String())
	}
}
