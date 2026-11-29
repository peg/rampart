// Copyright 2026 The Rampart Authors
// Licensed under the Apache License, Version 2.0

package cli

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestGenerateShimContent(t *testing.T) {
	shim := generateShimContent("/bin/bash", 19090, "rampart_test123")

	if !strings.Contains(shim, `REAL_SHELL="/bin/bash"`) {
		t.Error("shim should contain REAL_SHELL")
	}
	if !strings.Contains(shim, `RAMPART_URL="http://127.0.0.1:19090"`) {
		t.Error("shim should contain RAMPART_URL with correct port")
	}
	if !strings.Contains(shim, `RAMPART_TOKEN="rampart_test123"`) {
		t.Error("shim should contain RAMPART_TOKEN")
	}
	if !strings.Contains(shim, "#!/usr/bin/env bash") {
		t.Error("shim should start with shebang")
	}
}

func TestSetupOpenClaw_ShimOnlyFlag(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("not supported on Windows")
	}
	if runtime.GOOS == "darwin" {
		t.Skip("macOS launchd setup requires OpenClaw to be installed — skip in CI")
	}

	// Create a temp home directory
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("SHELL", "/bin/bash")

	// Create required dirs
	os.MkdirAll(filepath.Join(home, ".local", "bin"), 0o700)
	os.MkdirAll(filepath.Join(home, ".rampart", "policies"), 0o700)
	os.MkdirAll(filepath.Join(home, ".config", "systemd", "user"), 0o700)

	root := newTestRoot()
	cmd := newSetupOpenClawCmd(root)
	cmd.SetArgs([]string{"--shim-only", "--force"})

	var buf strings.Builder
	cmd.SetOut(&buf)
	cmd.SetErr(&buf)

	_ = cmd.Execute()
	output := buf.String()

	// Shim should exist
	shimPath := filepath.Join(home, ".local", "bin", "rampart-shim")
	if _, err := os.Stat(shimPath); os.IsNotExist(err) {
		t.Error("shim should be created with --shim-only")
	}

	// Drop-in should NOT exist
	dropinPath := filepath.Join(home, ".config", "systemd", "user", "openclaw-gateway.service.d", "rampart.conf")
	if _, err := os.Stat(dropinPath); err == nil {
		t.Error("drop-in should NOT be created with --shim-only")
	}

	// Output should mention SHELL config
	if !strings.Contains(output, "SHELL=") {
		t.Error("shim-only output should mention SHELL config")
	}
}

func TestSetupOpenClaw_RemoveDropin(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("systemd drop-in only on Linux")
	}

	home := t.TempDir()
	t.Setenv("HOME", home)
	openclawBin := filepath.Join(home, "bin", "openclaw")
	if err := os.MkdirAll(filepath.Dir(openclawBin), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(openclawBin, []byte("#!/bin/sh\nexit 0\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("RAMPART_OPENCLAW_BIN", openclawBin)

	// Create drop-in
	dropinDir := filepath.Join(home, ".config", "systemd", "user", "openclaw-gateway.service.d")
	os.MkdirAll(dropinDir, 0o700)
	os.WriteFile(filepath.Join(dropinDir, "rampart.conf"), []byte("[Service]\n"), 0o600)

	// Create shim
	shimDir := filepath.Join(home, ".local", "bin")
	os.MkdirAll(shimDir, 0o700)
	os.WriteFile(filepath.Join(shimDir, "rampart-shim"), []byte("#!/bin/bash\n"), 0o700)

	root := newTestRoot()
	cmd := newSetupOpenClawCmd(root)
	var buf strings.Builder
	cmd.SetOut(&buf)
	cmd.SetErr(&buf)

	err := removeOpenClaw(cmd)
	if err != nil {
		t.Fatalf("removeOpenClaw failed: %v", err)
	}
	output := buf.String()

	// Drop-in should be removed
	if _, err := os.Stat(filepath.Join(dropinDir, "rampart.conf")); err == nil {
		t.Error("drop-in should be removed")
	}

	// Empty drop-in dir should be removed
	if _, err := os.Stat(dropinDir); err == nil {
		t.Error("empty drop-in dir should be removed")
	}

	// Shim should be removed
	if _, err := os.Stat(filepath.Join(shimDir, "rampart-shim")); err == nil {
		t.Error("shim should be removed")
	}

	if !strings.Contains(output, "Removed") {
		t.Error("output should list removed files")
	}
}

func newTestRoot() *rootOptions {
	return &rootOptions{}
}
