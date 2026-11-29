// Copyright 2026 The Rampart Authors
// Licensed under the Apache License, Version 2.0

package cli

import (
	"os"
	"path/filepath"
	"testing"
)

func TestIntegrationDriversAreConsistent(t *testing.T) {
	for _, driver := range supportedIntegrationDrivers() {
		if (driver.VerifyTarget != "") != (driver.VerifyChecks != nil) {
			t.Errorf("driver %q verify target/checks = %q/%t", driver.ID, driver.VerifyTarget, driver.VerifyChecks != nil)
		}
		if integrationDriverVerificationCommand(driver) == "" {
			t.Errorf("driver %q has no verification command", driver.ID)
		}
		if len(driver.Executables) == 0 {
			t.Errorf("driver %q has no executable identity for receipt invalidation", driver.ID)
		}
		if wantHost := driver.ID == "openclaw"; driver.VerifyChecks != nil && (driver.ProofLevel == assuranceHostVerified) != wantHost {
			t.Errorf("driver %q proof level = %q", driver.ID, driver.ProofLevel)
		}
	}
}

func TestFindIntegrationDriverResolvesCanonicalIDsAndAliases(t *testing.T) {
	for input, want := range map[string]string{
		"openclaw":       "openclaw",
		"claude":         "claude-code",
		"codex":          "codex",
		"gemini":         "gemini",
		"gemini-cli":     "gemini",
		"antigravity":    "antigravity",
		"agy":            "antigravity",
		"copilot":        "copilot",
		"copilot-cli":    "copilot",
		"github-copilot": "copilot",
		"cursor":         "cursor",
		"cline":          "cline",
	} {
		driver, ok := findIntegrationDriver(input)
		if !ok || driver.ID != want || driver.VerifyTarget == "" || driver.Installed == nil || driver.VerifyChecks == nil {
			t.Fatalf("findIntegrationDriver(%q) = %#v, %v; want %q", input, driver, ok, want)
		}
	}
	gemini, ok := findIntegrationDriver("gemini")
	if !ok || gemini.AutoProtect {
		t.Fatal("experimental Gemini CLI must remain explicit setup/verification, not zero-configuration protection")
	}
	hermes, ok := findIntegrationDriver("hermes")
	if !ok || hermes.AutoProtect || hermes.VerifyTarget != "" || hermes.VerifyChecks != nil || integrationDriverVerificationCommand(hermes) != "rampart doctor" {
		t.Fatal("experimental Hermes must use explicit setup and static verification without entering verify --all")
	}
	opencode, ok := findIntegrationDriver("opencode")
	if !ok || opencode.AutoProtect || opencode.ServiceRequired || opencode.VerifyTarget != "opencode" || opencode.VerifyChecks == nil || opencode.SetupCommand == nil {
		t.Fatal("experimental OpenCode must use explicit setup with active adapter verification")
	}
}

func TestDetectInstalledIntegrationDriversUsesIsolatedHome(t *testing.T) {
	home := t.TempDir()
	testSetHome(t, home)
	t.Setenv("PATH", t.TempDir())
	t.Setenv("CODEX_HOME", "")
	// findOpenClawBinary also checks common system-wide install paths. Point its
	// explicit override at a missing fixture so this test depends only on the
	// isolated home, even when the host running the suite has OpenClaw installed.
	t.Setenv("RAMPART_OPENCLAW_BIN", filepath.Join(home, "missing-openclaw"))
	for _, dir := range []string{filepath.Join(home, ".claude"), filepath.Join(home, ".gemini"), filepath.Join(home, ".copilot")} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	drivers, err := detectInstalledIntegrationDrivers()
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, driver := range drivers {
		ids = append(ids, driver.ID)
	}
	if len(ids) != 2 || ids[0] != "claude-code" || ids[1] != "copilot" {
		t.Fatalf("detected IDs = %#v, want claude-code and copilot only", ids)
	}
}

func TestIntegrationDriverPlatformEligibility(t *testing.T) {
	drivers := supportedIntegrationDrivers()
	find := func(id string) integrationDriver {
		t.Helper()
		for _, driver := range drivers {
			if driver.ID == id {
				return driver
			}
		}
		t.Fatalf("driver %q not found", id)
		return integrationDriver{}
	}

	if !integrationDriverSupportsPlatform(find("cline"), "windows") {
		t.Fatal("Cline should install its current PowerShell hook artifacts on Windows")
	}
	if integrationDriverSupportsPlatform(find("openclaw"), "windows") {
		t.Fatal("OpenClaw must not be auto-protected on Windows")
	}
	if integrationDriverSupportsPlatform(find("opencode"), "windows") {
		t.Fatal("experimental OpenCode must not advertise Windows support")
	}
	for _, id := range []string{"claude-code", "codex", "antigravity", "copilot", "cursor", "cline"} {
		if !integrationDriverSupportsPlatform(find(id), "windows") {
			t.Fatalf("%s should support Windows", id)
		}
	}
}

func TestClineIntegrationDriverDetectsCurrentVSCodeExtension(t *testing.T) {
	home := t.TempDir()
	extension := filepath.Join(home, ".vscode", "extensions", "saoudrizwan.claude-dev-4.19.0")
	if err := os.MkdirAll(extension, 0o755); err != nil {
		t.Fatal(err)
	}
	driver, ok := findIntegrationDriver("cline")
	if !ok || driver.Installed == nil || !driver.Installed(home) {
		t.Fatal("Cline driver did not detect the current VS Code extension")
	}
}

func TestAntigravityIntegrationDriverDetectsIDEStateWithoutCLIOnPath(t *testing.T) {
	home := t.TempDir()
	t.Setenv("PATH", t.TempDir())
	if err := os.MkdirAll(filepath.Join(home, ".gemini", "antigravity"), 0o700); err != nil {
		t.Fatal(err)
	}
	driver, ok := findIntegrationDriver("antigravity")
	if !ok || driver.Installed == nil || !driver.Installed(home) {
		t.Fatal("Antigravity driver did not detect the IDE state directory")
	}
}
