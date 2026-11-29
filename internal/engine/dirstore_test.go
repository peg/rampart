// Copyright 2026 The Rampart Authors
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package engine

import (
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/peg/rampart/internal/policy"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMultiStoreDir_LoadMultipleFiles(t *testing.T) {
	dir := t.TempDir()

	// Write two policy files.
	writeTestFile(t, filepath.Join(dir, "01-base.yaml"), `
version: "1"
default_action: deny
policies:
  - name: base-policy
    match:
      tool: exec
    rules:
      - action: deny
        when:
          command_matches: ["rm *"]
        message: "no rm"
`)
	writeTestFile(t, filepath.Join(dir, "02-extra.yaml"), `
version: "1"
policies:
  - name: extra-policy
    match:
      tool: read
    rules:
      - action: allow
        when:
          default: true
`)

	store := NewMultiStore("", dir, nil)
	cfg, err := store.Load()
	require.NoError(t, err)
	assert.Equal(t, "deny", cfg.DefaultAction)
	assert.Len(t, cfg.Policies, 2)
	assert.Equal(t, "base-policy", cfg.Policies[0].Name)
	assert.Equal(t, "extra-policy", cfg.Policies[1].Name)
}

func TestPolicyStoresRejectUnknownFields(t *testing.T) {
	tests := []struct {
		name string
		yaml string
		want string
	}{
		{
			name: "condition typo cannot broaden allow",
			yaml: `
version: "1"
default_action: deny
policies:
  - name: typo-allow
    match: {tool: exec}
    rules:
      - action: allow
        when:
          command_match: ["git *"]
`,
			want: "command_match",
		},
		{
			name: "scope typo cannot broaden policy",
			yaml: `
version: "1"
default_action: deny
policies:
  - name: typo-scope
    match:
      agentt: trusted-agent
      tool: exec
    rules:
      - action: allow
        when: {default: true}
`,
			want: "agentt",
		},
		{
			name: "top level typo is rejected",
			yaml: `
version: "1"
default_action: deny
policiez: []
`,
			want: "policiez",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := NewMemoryStore([]byte(test.yaml), "test").Load()
			require.Error(t, err)
			assert.Contains(t, err.Error(), test.want)
		})
	}
}

func TestStrictPolicyDecodeAcceptsDescriptionAndInlineTests(t *testing.T) {
	cfg, err := NewMemoryStore([]byte(`
version: "1"
default_action: deny
policies:
  - name: documented-policy
    description: "Explains why this policy exists"
    match: {tool: exec}
    rules:
      - action: deny
        when: {command_matches: ["rm *"]}
tests:
  - name: blocks removal
    tool: exec
    params: {command: "rm file"}
    expect: deny
`), "test").Load()
	require.NoError(t, err)
	require.Len(t, cfg.Policies, 1)
	assert.Equal(t, "Explains why this policy exists", cfg.Policies[0].Description)
	require.Len(t, cfg.Tests, 1)
	assert.Equal(t, "blocks removal", cfg.Tests[0].Name)
}

func TestMultiStoreDir_SortedOrder(t *testing.T) {
	dir := t.TempDir()

	// Write files in reverse order — should still load alphabetically.
	writeTestFile(t, filepath.Join(dir, "z-last.yaml"), `
version: "1"
policies:
  - name: z-policy
    match: {tool: exec}
    rules: [{action: allow, when: {default: true}}]
`)
	writeTestFile(t, filepath.Join(dir, "a-first.yaml"), `
version: "1"
policies:
  - name: a-policy
    match: {tool: exec}
    rules: [{action: allow, when: {default: true}}]
`)
	writeTestFile(t, filepath.Join(dir, "m-middle.yaml"), `
version: "1"
policies:
  - name: m-policy
    match: {tool: exec}
    rules: [{action: allow, when: {default: true}}]
`)

	store := NewMultiStore("", dir, nil)
	cfg, err := store.Load()
	require.NoError(t, err)
	require.Len(t, cfg.Policies, 3)
	assert.Equal(t, "a-policy", cfg.Policies[0].Name)
	assert.Equal(t, "m-policy", cfg.Policies[1].Name)
	assert.Equal(t, "z-policy", cfg.Policies[2].Name)
}

func TestMultiStoreDir_InvalidYAMLFailsClosed(t *testing.T) {
	dir := t.TempDir()

	writeTestFile(t, filepath.Join(dir, "01-good.yaml"), `
version: "1"
default_action: allow
policies:
  - name: good-policy
    match: {tool: exec}
    rules: [{action: allow, when: {default: true}}]
`)
	writeTestFile(t, filepath.Join(dir, "02-bad.yaml"), `
this is not valid yaml: [[[
`)
	writeTestFile(t, filepath.Join(dir, "03-also-good.yaml"), `
version: "1"
policies:
  - name: also-good
    match: {tool: read}
    rules: [{action: allow, when: {default: true}}]
`)

	store := NewMultiStore("", dir, nil)
	_, err := store.Load()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "02-bad.yaml")
}

func TestMultiStoreDir_DuplicatePolicyNamesFailClosed(t *testing.T) {
	dir := t.TempDir()

	writeTestFile(t, filepath.Join(dir, "01-first.yaml"), `
version: "1"
policies:
  - name: dupe-policy
    match: {tool: exec}
    rules: [{action: deny, when: {default: true}}]
`)
	writeTestFile(t, filepath.Join(dir, "02-second.yaml"), `
version: "1"
policies:
  - name: dupe-policy
    match: {tool: read}
    rules: [{action: allow, when: {default: true}}]
`)

	store := NewMultiStore("", dir, nil)
	_, err := store.Load()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "duplicate policy name")
}

func TestMultiStoreDir_AllowsOnlyLegacyManagedOpenClawCollision(t *testing.T) {
	dir := t.TempDir()

	writeTestFile(t, filepath.Join(dir, "openclaw.yaml"), `
version: "1"
policies:
  - name: block-self-modification
    match: {tool: exec}
    rules: [{action: deny, when: {command_matches: ["rampart *"]}}]
`)
	writeTestFile(t, filepath.Join(dir, "standard.yaml"), `
version: "1"
policies:
  - name: block-self-modification
    match: {tool: exec}
    rules: [{action: deny, when: {default: true}}]
`)

	cfg, err := NewMultiStore("", dir, nil).Load()
	require.NoError(t, err)
	require.Len(t, cfg.Policies, 1)
	assert.Equal(t, filepath.Join(dir, "openclaw.yaml"), cfg.Policies[0].FilePath)
}

func TestMultiStoreDir_LegacyProfileNamesDoNotExcuseOtherDuplicates(t *testing.T) {
	dir := t.TempDir()

	for _, name := range []string{"openclaw.yaml", "standard.yaml"} {
		writeTestFile(t, filepath.Join(dir, name), `
version: "1"
policies:
  - name: unexpected-duplicate
    match: {tool: exec}
    rules: [{action: deny, when: {default: true}}]
`)
	}

	_, err := NewMultiStore("", dir, nil).Load()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "duplicate policy name")
}

func TestMultiStore_FileAndDir(t *testing.T) {
	dir := t.TempDir()
	policyDir := filepath.Join(dir, "policies")
	require.NoError(t, os.MkdirAll(policyDir, 0o755))

	mainFile := filepath.Join(dir, "rampart.yaml")
	writeTestFile(t, mainFile, `
version: "1"
default_action: deny
policies:
  - name: main-policy
    match: {tool: exec}
    rules:
      - action: deny
        when: {command_matches: ["rm *"]}
        message: "blocked"
`)
	writeTestFile(t, filepath.Join(policyDir, "auto-allowed.yaml"), `
version: "1"
policies:
  - name: auto-allow-git
    match: {tool: exec}
    rules:
      - action: allow
        when: {command_matches: ["git *"]}
`)

	store := NewMultiStore(mainFile, policyDir, nil)
	cfg, err := store.Load()
	require.NoError(t, err)
	assert.Equal(t, "deny", cfg.DefaultAction)
	assert.Len(t, cfg.Policies, 2)
	assert.Equal(t, "main-policy", cfg.Policies[0].Name)
	assert.Equal(t, "auto-allow-git", cfg.Policies[1].Name)
}

func TestMultiStore_PrimaryPolicyWinsCrossLayerDuplicate(t *testing.T) {
	dir := t.TempDir()
	policyDir := filepath.Join(dir, "policies")
	require.NoError(t, os.MkdirAll(policyDir, 0o755))

	primaryPath := filepath.Join(dir, "rampart.yaml")
	writeTestFile(t, primaryPath, `
version: "1"
default_action: deny
policies:
  - name: shared-policy
    match: {tool: exec}
    rules: [{action: deny, when: {default: true}}]
`)
	writeTestFile(t, filepath.Join(policyDir, "openclaw.yaml"), `
version: "1"
default_action: ask
policies:
  - name: shared-policy
    match: {tool: exec}
    rules: [{action: allow, when: {default: true}}]
  - name: directory-only
    match: {tool: read}
    rules: [{action: ask, when: {default: true}}]
`)

	cfg, err := NewMultiStore(primaryPath, policyDir, nil).Load()
	require.NoError(t, err)
	assert.Equal(t, "deny", cfg.DefaultAction)
	require.Len(t, cfg.Policies, 2)
	assert.Equal(t, "shared-policy", cfg.Policies[0].Name)
	assert.Equal(t, primaryPath, cfg.Policies[0].FilePath)
	assert.Equal(t, "directory-only", cfg.Policies[1].Name)
}

func TestMultiStore_DirectoryDuplicatesStillFailClosed(t *testing.T) {
	dir := t.TempDir()
	policyDir := filepath.Join(dir, "policies")
	require.NoError(t, os.MkdirAll(policyDir, 0o755))

	primaryPath := filepath.Join(dir, "rampart.yaml")
	writeTestFile(t, primaryPath, `version: "1"
policies: []
`)
	for _, name := range []string{"a.yaml", "b.yaml"} {
		writeTestFile(t, filepath.Join(policyDir, name), `
version: "1"
policies:
  - name: directory-duplicate
    match: {tool: exec}
    rules: [{action: deny, when: {default: true}}]
`)
	}

	_, err := NewMultiStore(primaryPath, policyDir, nil).Load()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "duplicate policy name")
}

func TestMultiStore_DirOnly(t *testing.T) {
	dir := t.TempDir()
	writeTestFile(t, filepath.Join(dir, "policy.yaml"), `
version: "1"
default_action: allow
policies:
  - name: only-policy
    match: {tool: exec}
    rules: [{action: allow, when: {default: true}}]
`)

	store := NewMultiStore("", dir, nil)
	cfg, err := store.Load()
	require.NoError(t, err)
	assert.Len(t, cfg.Policies, 1)
}

func TestEngine_ReloadPicksUpNewRules(t *testing.T) {
	dir := t.TempDir()
	policyDir := filepath.Join(dir, "policies")
	require.NoError(t, os.MkdirAll(policyDir, 0o755))

	// No explicit exec policy — falls through to default deny.
	mainFile := filepath.Join(dir, "rampart.yaml")
	writeTestFile(t, mainFile, `
version: "1"
default_action: deny
policies:
  - name: base
    match: {tool: read}
    rules:
      - action: allow
        when: {default: true}
`)

	store := NewMultiStore(mainFile, policyDir, nil)
	eng, err := New(store, nil)
	require.NoError(t, err)

	// Should deny git commands (no exec policy, default deny).
	call := execCall("test", "git status")
	d := eng.Evaluate(call)
	assert.Equal(t, ActionDeny, d.Action)

	// Write auto-allowed rule.
	writeTestFile(t, filepath.Join(policyDir, "auto-allowed.yaml"), `
version: "1"
policies:
  - name: auto-allow-git
    match: {tool: exec}
    rules:
      - action: allow
        when: {command_matches: ["git *"]}
`)

	// Reload and verify.
	require.NoError(t, eng.Reload())
	d = eng.Evaluate(call)
	assert.Equal(t, ActionAllow, d.Action)
}

func TestEngine_PeriodicReload(t *testing.T) {
	dir := t.TempDir()
	policyDir := filepath.Join(dir, "policies")
	require.NoError(t, os.MkdirAll(policyDir, 0o755))

	// Use default_action: deny with NO explicit deny rules.
	// Tool calls with no matching rule fall through to default deny.
	// After reload, the auto-allow rule will match and allow.
	mainFile := filepath.Join(dir, "rampart.yaml")
	writeTestFile(t, mainFile, `
version: "1"
default_action: deny
policies:
  - name: base
    match: {tool: read}
    rules:
      - action: allow
        when: {default: true}
`)

	store := NewMultiStore(mainFile, policyDir, nil)
	eng, err := New(store, nil)
	require.NoError(t, err)

	// ls should be denied (no matching policy for exec, default deny).
	d := eng.Evaluate(execCall("test", "ls -la"))
	assert.Equal(t, ActionDeny, d.Action)

	// Start periodic reload with short interval.
	eng.StartPeriodicReload(100 * time.Millisecond)

	// Write auto-allowed rule.
	writeTestFile(t, filepath.Join(policyDir, "auto-allowed.yaml"), `
version: "1"
policies:
  - name: auto-allow-ls
    match: {tool: exec}
    rules:
      - action: allow
        when: {command_matches: ["ls *"]}
`)

	// Wait for reload to pick it up.
	assert.Eventually(t, func() bool {
		d := eng.Evaluate(execCall("test", "ls -la"))
		return d.Action == ActionAllow
	}, 2*time.Second, 50*time.Millisecond)

	eng.Stop()
}

func writeTestFile(t *testing.T, path, content string) {
	t.Helper()
	require.NoError(t, os.WriteFile(path, []byte(content), 0o644))
}

func TestMemoryStore_Load(t *testing.T) {
	t.Run("valid yaml", func(t *testing.T) {
		data := []byte(`
version: "1"
default_action: allow
policies:
  - name: test-policy
    match:
      tool: exec
    rules:
      - action: deny
        when:
          command_matches: ["rm -rf *"]
        message: "no rm -rf"
`)
		store := NewMemoryStore(data, "test:inline")
		cfg, err := store.Load()
		require.NoError(t, err)
		require.NotNil(t, cfg)
		assert.Equal(t, "allow", cfg.DefaultAction)
		assert.Len(t, cfg.Policies, 1)
		assert.Equal(t, "test-policy", cfg.Policies[0].Name)
		assert.Equal(t, "test:inline", store.Path())
	})

	t.Run("invalid yaml returns error", func(t *testing.T) {
		store := NewMemoryStore([]byte("not: valid: yaml: :::"), "bad:yaml")
		_, err := store.Load()
		assert.Error(t, err)
	})

	t.Run("empty data returns empty config", func(t *testing.T) {
		store := NewMemoryStore([]byte(`version: "1"`), "empty")
		cfg, err := store.Load()
		require.NoError(t, err)
		assert.Empty(t, cfg.Policies)
	})
}

func TestMixedStore_Load(t *testing.T) {
	primaryYAML := []byte(`
version: "1"
default_action: deny
policies:
  - name: primary-policy
    match:
      tool: exec
    rules:
      - action: deny
        when:
          command_matches: ["rm *"]
        message: "no rm"
`)

	t.Run("merges primary with directory files", func(t *testing.T) {
		dir := t.TempDir()
		writeTestFile(t, filepath.Join(dir, "extra.yaml"), `
version: "1"
policies:
  - name: extra-policy
    match:
      tool: read
    rules:
      - action: allow
        when:
          command_matches: ["*"]
        message: "allow all reads"
`)
		primary := NewMemoryStore(primaryYAML, "primary")
		store := NewMixedStore(primary, dir, nil)
		cfg, err := store.Load()
		require.NoError(t, err)
		assert.Equal(t, "deny", cfg.DefaultAction)
		assert.Len(t, cfg.Policies, 2)
		names := []string{cfg.Policies[0].Name, cfg.Policies[1].Name}
		assert.Contains(t, names, "primary-policy")
		assert.Contains(t, names, "extra-policy")
		assert.Contains(t, store.Path(), "primary")
	})

	t.Run("empty directory returns primary only", func(t *testing.T) {
		dir := t.TempDir()
		primary := NewMemoryStore(primaryYAML, "primary")
		store := NewMixedStore(primary, dir, nil)
		cfg, err := store.Load()
		require.NoError(t, err)
		assert.Len(t, cfg.Policies, 1)
		assert.Equal(t, "primary-policy", cfg.Policies[0].Name)
	})

	t.Run("nonexistent directory returns primary only", func(t *testing.T) {
		primary := NewMemoryStore(primaryYAML, "primary")
		store := NewMixedStore(primary, "/nonexistent/path/xyz", nil)
		cfg, err := store.Load()
		require.NoError(t, err)
		assert.Len(t, cfg.Policies, 1)
	})

	t.Run("on-disk overrides embedded for same policy name", func(t *testing.T) {
		dir := t.TempDir()
		writeTestFile(t, filepath.Join(dir, "override.yaml"), `
version: "1"
policies:
  - name: primary-policy
    match:
      tool: exec
    rules:
      - action: allow
        when:
          command_matches: ["*"]
        message: "allow all (disk override)"
`)
		primary := NewMemoryStore(primaryYAML, "primary")
		store := NewMixedStore(primary, dir, nil)
		cfg, err := store.Load()
		require.NoError(t, err)
		// On-disk version should replace embedded — still 1 policy.
		assert.Len(t, cfg.Policies, 1)
		assert.Equal(t, "primary-policy", cfg.Policies[0].Name)
		// The on-disk version has "allow all" not "no rm".
		assert.Equal(t, "allow", cfg.Policies[0].Rules[0].Action)
		assert.Equal(t, "allow all (disk override)", cfg.Policies[0].Rules[0].Message)
	})

	t.Run("empty dir path returns primary only", func(t *testing.T) {
		primary := NewMemoryStore(primaryYAML, "primary")
		store := NewMixedStore(primary, "", nil)
		cfg, err := store.Load()
		require.NoError(t, err)
		assert.Len(t, cfg.Policies, 1)
	})

	t.Run("primary load error propagates", func(t *testing.T) {
		primary := NewMemoryStore([]byte("not: valid: yaml: :::"), "bad")
		store := NewMixedStore(primary, t.TempDir(), nil)
		_, err := store.Load()
		assert.Error(t, err)
	})
}

func TestLayeredStore_ProjectPolicyMerged(t *testing.T) {
	dir := t.TempDir()

	// Write base policy
	base := filepath.Join(dir, "base.yaml")
	os.WriteFile(base, []byte(`version: "1"
default_action: allow
policies:
  - name: base-deny-rm
    match: {tool: exec}
    rules:
      - action: deny
        when: {command_matches: ["rm -rf *"]}
        message: "base blocked"
`), 0644)

	// Write project policy
	proj := filepath.Join(dir, "project.yaml")
	os.WriteFile(proj, []byte(`version: "1"
policies:
  - name: proj-deny-curl
    match: {tool: exec}
    rules:
      - action: deny
        when: {command_matches: ["curl ** | bash"]}
        message: "project blocked"
`), 0644)

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	store := NewLayeredStore(NewFileStore(base), proj, logger)
	cfg, err := store.Load()
	require.NoError(t, err)
	assert.Len(t, cfg.Policies, 2, "should have base + project policies")
	assert.Equal(t, "allow", cfg.DefaultAction, "base default_action should win")
}

func TestLayeredStore_InvalidProjectPolicyFailsClosed(t *testing.T) {
	dir := t.TempDir()
	base := filepath.Join(dir, "base.yaml")
	os.WriteFile(base, []byte("version: \"1\"\ndefault_action: allow\n"), 0644)

	proj := filepath.Join(dir, "bad.yaml")
	os.WriteFile(proj, []byte("not: valid: yaml: [[["), 0644)

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	store := NewLayeredStore(NewFileStore(base), proj, logger)
	_, err := store.Load()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "parse project policy")
}

func TestMultiStoreDir_RejectsPolicyWithExcessiveDoubleStar(t *testing.T) {
	dir := t.TempDir()
	writeTestFile(t, filepath.Join(dir, "policy.yaml"), `
version: "1"
default_action: deny
policies:
  - name: invalid-glob
    match:
      tool: exec
    rules:
      - action: deny
        when:
          command_matches: ["curl **-d @**/.ssh/**"]
`)
	store := NewMultiStore("", dir, slog.New(slog.NewTextHandler(io.Discard, nil)))
	_, err := store.Load()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "invalid policy")
}

func TestLayeredStore_RejectsProjectPolicyWithExcessiveDoubleStar(t *testing.T) {
	dir := t.TempDir()
	base := filepath.Join(dir, "base.yaml")
	project := filepath.Join(dir, "project.yaml")
	writeTestFile(t, base, `
version: "1"
default_action: deny
policies:
  - name: base
    match:
      tool: exec
    rules:
      - action: allow
        when: {default: true}
`)
	writeTestFile(t, project, `
version: "1"
policies:
  - name: invalid-project-glob
    match:
      tool: exec
    rules:
      - action: deny
        when:
          command_matches: ["curl **-d @**/.ssh/**"]
`)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	_, err := NewLayeredStore(NewFileStore(base), project, logger).Load()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "validate project policy")
}

func TestLayeredStore_DuplicatePolicyNameSkipped(t *testing.T) {
	dir := t.TempDir()
	base := filepath.Join(dir, "base.yaml")
	os.WriteFile(base, []byte(`version: "1"
policies:
  - name: shared-rule
    match: {tool: exec}
    rules:
      - action: deny
        when: {command_matches: ["bad-cmd"]}
`), 0644)
	proj := filepath.Join(dir, "proj.yaml")
	os.WriteFile(proj, []byte(`version: "1"
policies:
  - name: shared-rule
    match: {tool: exec}
    rules:
      - action: allow
        when: {default: true}
`), 0644)

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	store := NewLayeredStore(NewFileStore(base), proj, logger)
	cfg, err := store.Load()
	require.NoError(t, err)
	assert.Len(t, cfg.Policies, 1, "duplicate should be skipped")
}

func TestLayeredStore_NoExtraFile(t *testing.T) {
	dir := t.TempDir()
	base := filepath.Join(dir, "base.yaml")
	os.WriteFile(base, []byte("version: \"1\"\ndefault_action: deny\n"), 0644)

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	store := NewLayeredStore(NewFileStore(base), "", logger)
	cfg, err := store.Load()
	require.NoError(t, err)
	assert.Equal(t, "deny", cfg.DefaultAction)
}

func TestLayeredStore_MissingConfiguredProjectFileFailsClosed(t *testing.T) {
	dir := t.TempDir()
	base := filepath.Join(dir, "base.yaml")
	writeTestFile(t, base, "version: \"1\"\ndefault_action: deny\n")

	store := NewLayeredStore(NewFileStore(base), filepath.Join(dir, "missing-project.yaml"), nil)
	_, err := store.Load()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "inspect project policy")
}

func TestLayeredStore_PresentUnreadableProjectPathFailsClosed(t *testing.T) {
	dir := t.TempDir()
	base := filepath.Join(dir, "base.yaml")
	projectDir := filepath.Join(dir, "project-policy-directory")
	writeTestFile(t, base, "version: \"1\"\ndefault_action: allow\n")
	require.NoError(t, os.Mkdir(projectDir, 0o755))

	_, err := NewLayeredStore(NewFileStore(base), projectDir, nil).Load()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "read project policy")
}

func TestLayeredStore_OversizedProjectPolicyFailsClosed(t *testing.T) {
	dir := t.TempDir()
	base := filepath.Join(dir, "base.yaml")
	project := filepath.Join(dir, "project.yaml")
	writeTestFile(t, base, "version: \"1\"\ndefault_action: allow\n")
	require.NoError(t, os.WriteFile(project, make([]byte, maxPolicyFileSize+1), 0o644))

	_, err := NewLayeredStore(NewFileStore(base), project, nil).Load()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "too large")
}

// TestLayeredStore_ResponseRegexCacheDeepCopy verifies that the deep-copy fix for
// responseRegexCache in mergeProjectPolicy prevents aliasing between base and result.
// Without the fix, modifying the result's cache would corrupt the base config's cache.
func TestLayeredStore_ResponseRegexCacheDeepCopy(t *testing.T) {
	dir := t.TempDir()

	// Base has a response_matches rule — this populates responseRegexCache.
	base := filepath.Join(dir, "base.yaml")
	os.WriteFile(base, []byte(`version: "1"
default_action: allow
policies:
  - name: block-aws-keys
    match: {tool: exec}
    rules:
      - action: deny
        when:
          response_matches: ["AKIA[0-9A-Z]{16}"]
        message: "AWS key in response"
`), 0644)

	// Project adds another response rule.
	proj := filepath.Join(dir, "project.yaml")
	os.WriteFile(proj, []byte(`version: "1"
policies:
  - name: block-gh-tokens
    match: {tool: exec}
    rules:
      - action: deny
        when:
          response_matches: ["ghp_[a-zA-Z0-9]{36}"]
        message: "GitHub token in response"
`), 0644)

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	store := NewLayeredStore(NewFileStore(base), proj, logger)

	// Load twice — both loads should be independent.
	cfg1, err := store.Load()
	require.NoError(t, err)
	cfg2, err := store.Load()
	require.NoError(t, err)

	// Both configs should have 2 policies.
	assert.Len(t, cfg1.Policies, 2)
	assert.Len(t, cfg2.Policies, 2)

	// The responseRegexCache on cfg1 and cfg2 must be distinct maps
	// (deep-copy ensures no aliasing between separate Load() calls).
	require.NotNil(t, cfg1.responseRegexCache)
	require.NotNil(t, cfg2.responseRegexCache)

	// Adding an entry to cfg1's cache must not affect cfg2's.
	cfg1.responseRegexCache["__test_sentinel__"] = nil
	_, poisoned := cfg2.responseRegexCache["__test_sentinel__"]
	assert.False(t, poisoned, "cfg2 cache should not be aliased to cfg1 cache after deep-copy fix")
}

func TestLayeredStore_ProjectResponseRuleIsCompiledAndEnforced(t *testing.T) {
	dir := t.TempDir()
	base := filepath.Join(dir, "base.yaml")
	project := filepath.Join(dir, "project.yaml")
	writeTestFile(t, base, `
version: "1"
default_action: allow
policies: []
`)
	writeTestFile(t, project, `
version: "1"
policies:
  - name: project-response-deny
    match: {tool: exec}
    rules:
      - action: deny
        when:
          response_matches: ["secret-[0-9]+"]
        message: "project response blocked"
`)

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	eng, err := New(NewLayeredStore(NewFileStore(base), project, logger), logger)
	require.NoError(t, err)

	decision := eng.EvaluateResponse(ToolCall{Tool: "exec"}, "output contains secret-42")
	assert.Equal(t, ActionDeny, decision.Action)
	assert.Equal(t, "project response blocked", decision.Message)
}

func TestLayeredStore_ProjectUsesCompleteRuleValidation(t *testing.T) {
	tests := []struct {
		name       string
		projectYML string
	}{
		{
			name: "removed webhook action",
			projectYML: `
version: "1"
policies:
  - name: invalid-webhook
    match: {tool: exec}
    rules:
      - action: webhook
        when: {default: true}
`,
		},
		{
			name: "call count requires valid window",
			projectYML: `
version: "1"
policies:
  - name: invalid-call-count
    match: {tool: exec}
    rules:
      - action: deny
        when:
          call_count: {gte: 2, window: "not-a-duration"}
`,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			base := filepath.Join(dir, "base.yaml")
			project := filepath.Join(dir, "project.yaml")
			writeTestFile(t, base, `
version: "1"
default_action: deny
policies:
  - name: base-only
    match: {tool: exec}
    rules:
      - action: deny
        when: {command_matches: ["base-command"]}
`)
			writeTestFile(t, project, test.projectYML)

			logger := slog.New(slog.NewTextHandler(io.Discard, nil))
			_, err := NewLayeredStore(NewFileStore(base), project, logger).Load()
			require.Error(t, err)
			assert.Contains(t, err.Error(), "validate project policy")
		})
	}
}

func TestSafeUnmarshal_OversizedRejected(t *testing.T) {
	// Anything over maxPolicyFileSize (1MiB) must be rejected before parsing.
	big := make([]byte, maxPolicyFileSize+1)
	err := safeUnmarshal(big, &struct{}{})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "too large")
}

func TestSafeUnmarshal_PanicRecovered(t *testing.T) {
	// A deeply nested YAML anchor structure is the classic billion-laughs payload.
	// go-yaml v3 may panic or return an error — either is acceptable; what's NOT
	// acceptable is a crash. Verify the panic is caught and returned as an error.
	//
	// We use a moderate depth (not truly exponential) to keep the test fast.
	payload := []byte(`
a: &a {x: 1}
b: &b {a: *a, b: *a, c: *a, d: *a}
c: &c {a: *b, b: *b, c: *b, d: *b}
d: &d {a: *c, b: *c, c: *c, d: *c}
e: {a: *d, b: *d, c: *d, d: *d}
`)
	// Must not panic — either parse ok or return error, both are fine.
	var out interface{}
	_ = safeUnmarshal(payload, &out)
	// The real test is that we got here without panicking.
}

func TestMultiStoreDir_OversizedFileFailsClosed(t *testing.T) {
	dir := t.TempDir()

	// Write one valid file and one oversized file.
	writeTestFile(t, filepath.Join(dir, "01-good.yaml"), `
version: "1"
default_action: allow
policies:
  - name: good-policy
    match: {tool: exec}
    rules: [{action: allow, when: {default: true}}]
`)
	// Create a file that exceeds maxPolicyFileSize.
	bigPath := filepath.Join(dir, "02-big.yaml")
	f, err := os.Create(bigPath)
	require.NoError(t, err)
	require.NoError(t, f.Truncate(maxPolicyFileSize+1))
	f.Close()

	store := NewMultiStore("", dir, nil)
	_, err = store.Load()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "too large")
}

func TestMultiStoreDir_RejectsInvalidTopLevelConfiguration(t *testing.T) {
	tests := []struct {
		name    string
		content string
		wantErr string
	}{
		{
			name:    "unknown schema version",
			content: "version: \"2\"\ndefault_action: deny\n",
			wantErr: "unsupported policy version",
		},
		{
			name:    "unknown default action",
			content: "version: \"1\"\ndefault_action: dney\n",
			wantErr: "invalid default_action",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			writeTestFile(t, filepath.Join(dir, "policy.yaml"), test.content)

			_, err := NewMultiStore("", dir, nil).Load()
			require.Error(t, err)
			assert.Contains(t, err.Error(), test.wantErr)
		})
	}
}

func TestMultiStoreDir_LoadsPolicyWrittenByCustomPolicyWriter(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "custom.yaml")

	custom := &policy.CustomPolicy{Version: "1"}
	require.NoError(t, custom.AddRule("deny", "rm *", "blocked by user rule", "exec"))
	require.NoError(t, policy.SaveCustomPolicy(path, custom))

	cfg, err := NewMultiStore("", dir, nil).Load()
	require.NoError(t, err)
	require.Len(t, cfg.Policies, 1)
	require.Len(t, cfg.Policies[0].Rules, 1)
	assert.False(t, cfg.Policies[0].Rules[0].Added.IsZero())
}

// standardLikePrimary mirrors the standard profile's shape: default_action deny
// masked by a lowest-priority allow-unmatched catch-all.
const standardLikePrimary = `version: "1"
default_action: deny
policies:
  - name: block-rm
    match:
      tool: exec
    rules:
      - action: deny
        when:
          command_matches: ["rm -rf *"]
  - name: allow-unmatched
    priority: 10000
    rules:
      - action: allow
        when:
          default: true
        message: "No matching standard policy rule"
`

// A stricter profile in the policy directory must decide unmatched calls; the
// primary's allow-unmatched catch-all used to turn its deny or ask into allow.
func TestStores_StrictestUnmatchedDefaultWins(t *testing.T) {
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	cases := []struct {
		name, dirDefault string
		want             Action
	}{
		{"paranoid", "deny", ActionDeny},
		{"openclaw", "ask", ActionAsk},
		{"no-default", "", ActionAllow},
		{"allow", "allow", ActionAllow},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			primary := filepath.Join(root, "standard.yaml")
			require.NoError(t, os.WriteFile(primary, []byte(standardLikePrimary), 0o644))
			dir := filepath.Join(root, "policies")
			require.NoError(t, os.MkdirAll(dir, 0o755))
			body := "version: \"1\"\n"
			if tc.dirDefault != "" {
				body += "default_action: " + tc.dirDefault + "\n"
			}
			body += "policies:\n  - name: allow-ls\n    match:\n      tool: exec\n    rules:\n      - action: allow\n        when:\n          command_matches: [\"ls\"]\n"
			require.NoError(t, os.WriteFile(filepath.Join(dir, tc.name+".yaml"), []byte(body), 0o644))

			stores := map[string]PolicyStore{
				"multi":   NewMultiStore(primary, dir, quiet),
				"mixed":   NewMixedStore(NewMemoryStore([]byte(standardLikePrimary), "embedded:standard"), dir, quiet),
				"layered": NewLayeredStore(NewMultiStore(primary, dir, quiet), "", quiet),
			}
			for kind, store := range stores {
				eng, err := New(store, quiet)
				require.NoError(t, err, kind)
				assert.Equal(t, tc.want, eng.Evaluate(execCall("claude-code", "frobnicate --x")).Action, kind+": unmatched")
				assert.Equal(t, ActionDeny, eng.Evaluate(execCall("claude-code", "rm -rf /")).Action, kind+": primary deny rule")
				assert.Equal(t, ActionAllow, eng.Evaluate(execCall("claude-code", "ls")).Action, kind+": directory allow rule")
			}
		})
	}
}

// standard.yaml and openclaw.yaml side by side in one directory (the layout
// doctor used to warn about): openclaw's ask applies to unmatched calls.
func TestMultiStoreDir_CatchAllYieldsToStricterFileInSameDir(t *testing.T) {
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "openclaw.yaml"), []byte("version: \"1\"\ndefault_action: ask\npolicies: []\n"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "standard.yaml"), []byte(standardLikePrimary), 0o644))
	eng, err := New(NewMultiStore("", dir, quiet), quiet)
	require.NoError(t, err)
	assert.Equal(t, ActionAsk, eng.Evaluate(execCall("claude-code", "frobnicate --x")).Action)
}

func TestEmbeddedStoreMergesDocsAndRereadsThem(t *testing.T) {
	base := []byte("version: \"1\"\ndefault_action: deny\npolicies:\n  - name: allow-unmatched\n    priority: 1000\n    rules:\n      - action: allow\n        when:\n          default: true\n")
	strict := []byte("version: \"1\"\ndefault_action: ask\npolicies:\n  - name: extra\n    rules:\n      - action: deny\n        when:\n          command_matches: [\"curl*\"]\n")
	docs := []EmbeddedDoc{{Name: "base", Data: base}}
	store := NewEmbeddedStore(func() ([]EmbeddedDoc, error) { return docs, nil }, nil)

	cfg, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Policies) != 1 || cfg.Policies[0].FilePath != "embedded:base" || store.Path() != "embedded:base" {
		t.Fatalf("single doc: policies=%+v path=%q", cfg.Policies, store.Path())
	}

	docs = append(docs, EmbeddedDoc{Name: "pack", Data: strict})
	cfg, err = store.Load()
	if err != nil {
		t.Fatal(err)
	}
	// The pack's stricter default wins over the base's catch-all.
	if cfg.DefaultAction != "ask" || len(cfg.Policies) != 1 || cfg.Policies[0].Name != "extra" {
		t.Fatalf("merged: default=%q policies=%+v", cfg.DefaultAction, cfg.Policies)
	}
	if store.Path() != "embedded:base+pack" {
		t.Fatalf("path = %q", store.Path())
	}
}
