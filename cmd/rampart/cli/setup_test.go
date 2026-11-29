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
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestHasInstalledPolicy(t *testing.T) {
	home := t.TempDir()
	testSetHome(t, home)

	if hasInstalledPolicy() {
		t.Fatal("expected no policy to be detected in empty home")
	}

	policyDir := filepath.Join(home, ".rampart", "policies")
	if err := os.MkdirAll(policyDir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"custom.yaml", "guard.yaml"} {
		if err := os.WriteFile(filepath.Join(policyDir, name), []byte("version: \"1\"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if hasInstalledPolicy() {
		t.Fatal("supplemental custom and Guard files must not suppress base profile initialization")
	}
	if err := os.WriteFile(filepath.Join(policyDir, "standard.yaml"), []byte("version: \"1\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if !hasInstalledPolicy() {
		t.Fatal("expected policy to be detected")
	}
}

func TestRemoveClaudeCodeHooks_WithHooks(t *testing.T) {
	// Set up a temp home with settings containing rampart hooks
	tmpHome := t.TempDir()
	testSetHome(t, tmpHome)

	claudeDir := filepath.Join(tmpHome, ".claude")
	if err := os.MkdirAll(claudeDir, 0o755); err != nil {
		t.Fatal(err)
	}

	settings := map[string]any{
		"permissions": map[string]any{"allow": []any{"Bash"}},
		"hooks": map[string]any{
			"PreToolUse": []any{
				map[string]any{
					"matcher": "Bash",
					"hooks":   []any{map[string]any{"type": "command", "command": "rampart hook"}},
				},
				map[string]any{
					"matcher": "Read",
					"hooks":   []any{map[string]any{"type": "command", "command": "rampart hook"}},
				},
				map[string]any{
					"matcher": "Write|Edit",
					"hooks":   []any{map[string]any{"type": "command", "command": "rampart hook"}},
				},
			},
		},
	}
	data, _ := json.MarshalIndent(settings, "", "  ")
	settingsPath := filepath.Join(claudeDir, "settings.json")
	os.WriteFile(settingsPath, data, 0o644)

	opts := &rootOptions{}
	cmd := newSetupClaudeCodeCmd(opts)
	cmd.SetArgs([]string{"--remove"})
	var out strings.Builder
	cmd.SetOut(&out)

	if err := cmd.Execute(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if !strings.Contains(out.String(), "Removed 3 Rampart hook(s)") {
		t.Errorf("expected removal message, got: %s", out.String())
	}

	// Verify hooks key was cleaned up
	result, _ := os.ReadFile(settingsPath)
	var parsed map[string]any
	json.Unmarshal(result, &parsed)

	if _, ok := parsed["hooks"]; ok {
		t.Error("expected hooks key to be removed when empty")
	}
	// Verify other settings preserved
	if _, ok := parsed["permissions"]; !ok {
		t.Error("expected permissions to be preserved")
	}
}

func TestRemoveClaudeCodeHooks_NoHooks(t *testing.T) {
	tmpHome := t.TempDir()
	testSetHome(t, tmpHome)

	opts := &rootOptions{}
	cmd := newSetupClaudeCodeCmd(opts)
	cmd.SetArgs([]string{"--remove"})
	var out strings.Builder
	cmd.SetOut(&out)

	if err := cmd.Execute(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if !strings.Contains(out.String(), "Nothing to remove") {
		t.Errorf("expected nothing-to-remove message, got: %s", out.String())
	}
}

func TestRemoveClaudeCodeHooks_PreservesNonRampart(t *testing.T) {
	tmpHome := t.TempDir()
	testSetHome(t, tmpHome)

	claudeDir := filepath.Join(tmpHome, ".claude")
	os.MkdirAll(claudeDir, 0o755)

	settings := map[string]any{
		"hooks": map[string]any{
			"PreToolUse": []any{
				map[string]any{
					"matcher": "Bash",
					"hooks":   []any{map[string]any{"type": "command", "command": "other-tool check"}},
				},
				map[string]any{
					"matcher": "Bash",
					"hooks":   []any{map[string]any{"type": "command", "command": "rampart hook"}},
				},
			},
		},
	}
	data, _ := json.MarshalIndent(settings, "", "  ")
	settingsPath := filepath.Join(claudeDir, "settings.json")
	os.WriteFile(settingsPath, data, 0o644)

	opts := &rootOptions{}
	cmd := newSetupClaudeCodeCmd(opts)
	cmd.SetArgs([]string{"--remove"})
	var out strings.Builder
	cmd.SetOut(&out)

	if err := cmd.Execute(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	result, _ := os.ReadFile(settingsPath)
	var parsed map[string]any
	json.Unmarshal(result, &parsed)

	hooks := parsed["hooks"].(map[string]any)
	preToolUse := hooks["PreToolUse"].([]any)
	if len(preToolUse) != 1 {
		t.Errorf("expected 1 remaining hook, got %d", len(preToolUse))
	}
}

func TestRemoveClaudeCodeHooks_PreservesCommandsSharingMatcher(t *testing.T) {
	home := t.TempDir()
	testSetHome(t, home)
	settingsPath := filepath.Join(home, ".claude", "settings.json")
	if err := os.MkdirAll(filepath.Dir(settingsPath), 0o700); err != nil {
		t.Fatal(err)
	}
	settings := map[string]any{"hooks": map[string]any{
		"PreToolUse": []any{map[string]any{
			"matcher": ".*",
			"hooks": []any{
				map[string]any{"type": "command", "command": "other-tool check"},
				map[string]any{"type": "command", "command": "rampart hook --format claude-code"},
			},
		}},
	}}
	data, err := json.Marshal(settings)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(settingsPath, data, 0o600); err != nil {
		t.Fatal(err)
	}

	cmd := newSetupClaudeCodeCmd(&rootOptions{})
	cmd.SetArgs([]string{"--remove"})
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}

	updated, err := os.ReadFile(settingsPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(updated), "hook --format claude-code") || !strings.Contains(string(updated), "other-tool check") {
		t.Fatalf("shared matcher was not narrowed safely: %s", updated)
	}
}

func TestRemoveClineHooks_WithHooks(t *testing.T) {
	tmpHome := t.TempDir()
	testSetHome(t, tmpHome)

	hookDir := filepath.Join(tmpHome, "Documents", "Cline", "Hooks")
	preDir := filepath.Join(hookDir, "PreToolUse")
	postDir := filepath.Join(hookDir, "PostToolUse")
	os.MkdirAll(preDir, 0o755)
	os.MkdirAll(postDir, 0o755)
	os.WriteFile(filepath.Join(preDir, "rampart-policy"), []byte(createLegacyClineHookForTest("PreToolUse")), 0o755)
	os.WriteFile(filepath.Join(postDir, "rampart-audit"), []byte(createLegacyClineHookForTest("PostToolUse")), 0o755)

	opts := &rootOptions{}
	cmd := newSetupClineCmd(opts)
	cmd.SetArgs([]string{"--remove"})
	var out strings.Builder
	cmd.SetOut(&out)

	if err := cmd.Execute(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if !strings.Contains(out.String(), "Removed 2 Rampart Cline hook(s)") {
		t.Errorf("expected removal message, got: %s", out.String())
	}
}

func TestRemoveClineHooks_NoHooks(t *testing.T) {
	tmpHome := t.TempDir()
	testSetHome(t, tmpHome)

	opts := &rootOptions{}
	cmd := newSetupClineCmd(opts)
	cmd.SetArgs([]string{"--remove"})
	var out strings.Builder
	cmd.SetOut(&out)

	if err := cmd.Execute(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if !strings.Contains(out.String(), "Nothing to remove") {
		t.Errorf("expected nothing-to-remove message, got: %s", out.String())
	}
}

func TestRemoveClineHooks_Workspace(t *testing.T) {
	testSetHome(t, t.TempDir())
	tmpDir := t.TempDir()
	origDir, _ := os.Getwd()
	os.Chdir(tmpDir)
	defer os.Chdir(origDir)
	// The user-level install's record must survive removing a workspace install.
	if err := recordIntegrationSetup("cline"); err != nil {
		t.Fatal(err)
	}

	hookDir := filepath.Join(tmpDir, ".clinerules", "hooks")
	preDir := filepath.Join(hookDir, "PreToolUse")
	os.MkdirAll(preDir, 0o755)
	os.WriteFile(filepath.Join(preDir, "rampart-policy"), []byte(createLegacyClineHookForTest("PreToolUse")), 0o755)

	opts := &rootOptions{}
	cmd := newSetupClineCmd(opts)
	cmd.SetArgs([]string{"--remove", "--workspace"})
	var out strings.Builder
	cmd.SetOut(&out)

	if err := cmd.Execute(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if !strings.Contains(out.String(), "Removed 1 Rampart Cline hook(s)") {
		t.Errorf("expected removal message, got: %s", out.String())
	}
	if !integrationProtectionRecorded("cline") {
		t.Error("removing a workspace install cleared the user-level setup record")
	}
}

func TestToGitBashPath(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected string
	}{
		{
			name:     "windows path with backslashes",
			input:    `C:\Users\alice\.rampart\bin\rampart.exe`,
			expected: "/c/Users/alice/.rampart/bin/rampart.exe",
		},
		{
			name:     "windows path uppercase drive",
			input:    `D:\Program Files\rampart\rampart.exe`,
			expected: "/d/Program Files/rampart/rampart.exe",
		},
		{
			name:     "unix path unchanged",
			input:    "/usr/local/bin/rampart",
			expected: "/usr/local/bin/rampart",
		},
		{
			name:     "relative path unchanged",
			input:    "./rampart",
			expected: "./rampart",
		},
	}

	// Only run Windows-specific tests on Windows
	if runtime.GOOS != "windows" {
		t.Skip("toGitBashPath only transforms on Windows")
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			result := toGitBashPath(tc.input)
			if result != tc.expected {
				t.Errorf("toGitBashPath(%q) = %q, want %q", tc.input, result, tc.expected)
			}
		})
	}
}

func TestBareSetupPointsToProtect(t *testing.T) {
	testSetHome(t, t.TempDir())
	var out bytes.Buffer
	root := NewRootCmd(context.Background(), &out, &bytes.Buffer{})
	root.SetArgs([]string{"setup"})
	if err := root.Execute(); err != nil {
		t.Fatalf("bare setup: %v", err)
	}
	if got := strings.TrimSpace(out.String()); got != setupBarePointer {
		t.Fatalf("bare setup output = %q, want %q", got, setupBarePointer)
	}
}
