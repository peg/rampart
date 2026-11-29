// Copyright 2026 The Rampart Authors
// Licensed under the Apache License, Version 2.0

package cli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/peg/rampart/internal/engine"
	"github.com/peg/rampart/policies"
)

// stampManagedPolicy writes the header older releases put on the built-in
// profiles they copied to ~/.rampart/policies.
func stampManagedPolicy(content []byte, version string) []byte {
	header := fmt.Sprintf("%s%s\n%s%x\n", managedPolicyVersionPrefix, version, managedPolicyHashPrefix, sha256.Sum256(content))
	return append([]byte(header), content...)
}

func writePolicyFile(t *testing.T, home, name string, data []byte) string {
	t.Helper()
	dir := filepath.Join(home, ".rampart", "policies")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func mustProfile(t *testing.T, name string) []byte {
	t.Helper()
	data, err := policies.Profile(name)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestMoveAsideStaleManagedCopies(t *testing.T) {
	home := t.TempDir()
	testSetHome(t, home)
	// An old release's stamped guard, whose content differs from today's.
	oldGuard := []byte("version: \"1\"\npolicies:\n  - name: old-guard\n    rules:\n      - action: ask\n        when:\n          command_matches: [\"git push*\"]\n")
	guard := writePolicyFile(t, home, "guard.yaml", stampManagedPolicy(oldGuard, "0.9.0"))
	// An unstamped, byte-identical paranoid profile from rampart init.
	paranoid := writePolicyFile(t, home, "paranoid.yaml", mustProfile(t, "paranoid"))

	var out bytes.Buffer
	if err := moveAsideBuiltInCopies(&out, false); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{guard, paranoid} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("%s still in place: %v", path, err)
		}
		moved := filepath.Join(filepath.Dir(path), ".old", filepath.Base(path))
		if _, err := os.Stat(moved); err != nil {
			t.Fatalf("%s not moved aside: %v", path, err)
		}
		if !strings.Contains(out.String(), "Moved old built-in copy ~/"+filepath.Join(".rampart", "policies", filepath.Base(path))) {
			t.Fatalf("no notice for %s:\n%s", path, out.String())
		}
	}
	// The same built-in rules stay active.
	if got := describeBuiltInPolicy(); got != "built-in strict + guard (embedded)" {
		t.Fatalf("policy = %q", got)
	}
}

func TestMoveAsideKeepsEditedAndUserFiles(t *testing.T) {
	home := t.TempDir()
	testSetHome(t, home)
	stamped := stampManagedPolicy(mustProfile(t, "standard"), "0.9.0")
	edited := append(bytes.Clone(stamped), []byte("# my note\n")...)
	files := map[string][]byte{
		"standard.yaml": edited,
		"custom.yaml":   []byte("version: \"1\"\npolicies: []\n"),
	}
	for name, data := range files {
		writePolicyFile(t, home, name, data)
	}

	var out bytes.Buffer
	if err := moveAsideBuiltInCopies(&out, false); err != nil {
		t.Fatal(err)
	}
	for name, want := range files {
		got, err := os.ReadFile(filepath.Join(home, ".rampart", "policies", name))
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("%s changed: err=%v", name, err)
		}
	}
	if out.Len() != 0 {
		t.Fatalf("unexpected notice: %s", out.String())
	}
	if _, err := os.Stat(filepath.Join(home, ".rampart", "policy-mode.yaml")); !os.IsNotExist(err) {
		t.Fatalf("policy-mode.yaml written for edited files: %v", err)
	}
}

// mode and packs live in their own file: releases before this decode
// config.yaml strictly and would reject the new keys.
func TestRecordBuiltInPolicyLeavesConfigYAMLAndKeepsComments(t *testing.T) {
	home := t.TempDir()
	testSetHome(t, home)
	dir := filepath.Join(home, ".rampart")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	config := []byte("url: http://127.0.0.1:9999\n")
	if err := os.WriteFile(filepath.Join(dir, "config.yaml"), config, 0o600); err != nil {
		t.Fatal(err)
	}
	selection := filepath.Join(dir, "policy-mode.yaml")
	if err := os.WriteFile(selection, []byte("# picked by me\nmode: standard\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := recordBuiltInPolicy("strict", "guard"); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(filepath.Join(dir, "config.yaml")); !bytes.Equal(got, config) {
		t.Fatalf("config.yaml changed:\n%s", got)
	}
	data, _ := os.ReadFile(selection)
	for _, want := range []string{"# picked by me", "mode: strict", "- guard"} {
		if !strings.Contains(string(data), want) {
			t.Fatalf("policy-mode.yaml missing %q:\n%s", want, data)
		}
	}
	if sel, err := loadPolicySelection(); err != nil || sel.Mode != "strict" {
		t.Fatalf("sel = %+v, err = %v", sel, err)
	}
}

func TestMoveAsideNeverReplacesAnEarlierBackup(t *testing.T) {
	home := t.TempDir()
	testSetHome(t, home)
	stock := mustProfile(t, "standard")
	for i := 0; i < 3; i++ {
		writePolicyFile(t, home, "standard.yaml", stock)
		if err := moveAsideBuiltInCopies(io.Discard, false); err != nil {
			t.Fatal(err)
		}
	}
	entries, err := os.ReadDir(filepath.Join(home, ".rampart", "policies", ".old"))
	if err != nil || len(entries) != 3 {
		t.Fatalf("backups = %v, err = %v; want 3", entries, err)
	}
}

// A version-only header (releases before content hashes) cannot show
// whether the file was edited, so unless it matches this binary's profile it
// stays in place.
func TestMoveAsideKeepsVersionOnlyStampedCopyThatDiffers(t *testing.T) {
	home := t.TempDir()
	testSetHome(t, home)
	stock := mustProfile(t, "guard")
	matching := writePolicyFile(t, home, "guard.yaml", append([]byte("# rampart-policy-version: 0.5.0\n"), stock...))
	if err := moveAsideBuiltInCopies(io.Discard, false); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(matching); !os.IsNotExist(err) {
		t.Fatalf("version-only copy identical to the shipped profile was kept: %v", err)
	}

	differing := append([]byte("# rampart-policy-version: 0.5.0\n"), stock...)
	differing = append(differing, []byte("# maybe mine\n")...)
	path := writePolicyFile(t, home, "guard.yaml", differing)
	if err := moveAsideBuiltInCopies(io.Discard, false); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("version-only copy that differs was moved: %v", err)
	}
	if version, ok := legacyStampedCopy("guard.yaml", differing); !ok || version != "0.5.0" {
		t.Fatalf("legacyStampedCopy = %q, %t", version, ok)
	}
}

func evaluateExec(t *testing.T, store engine.PolicyStore, command string) engine.Action {
	t.Helper()
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	eng, err := engine.New(store, quiet)
	if err != nil {
		t.Fatal(err)
	}
	call, err := newDiagnosticToolCall("exec", command, "", "", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return eng.Evaluate(call).Action
}

func TestHookPolicyStoreLoadsBuiltInPacks(t *testing.T) {
	home := t.TempDir()
	testSetHome(t, home)
	t.Chdir(t.TempDir())
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	load := func() engine.PolicyStore {
		store, cleanup, err := hookPolicyStore(nil, "", "", "", quiet)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(cleanup)
		return store
	}

	if got := evaluateExec(t, load(), protectCanaryCommand); got == engine.ActionDeny {
		t.Fatal("canary denied before the guard pack was enabled")
	}
	if _, err := enableGuardPack(io.Discard); err != nil {
		t.Fatal(err)
	}
	if got := evaluateExec(t, load(), protectCanaryCommand); got != engine.ActionDeny {
		t.Fatalf("canary with the guard pack = %s, want deny", got)
	}
	if got := evaluateExec(t, load(), "rm -rf /"); got != engine.ActionDeny {
		t.Fatalf("standard rules missing: rm -rf / = %s", got)
	}
	if err := recordBuiltInPolicy("strict"); err != nil {
		t.Fatal(err)
	}
	if got := evaluateExec(t, load(), "frobnicate --x"); got != engine.ActionDeny {
		t.Fatalf("unmatched exec in strict mode = %s, want deny", got)
	}
	// strict allowlists cat, but standard's credential rules still apply.
	if got := evaluateExec(t, load(), "cat ~/.aws/credentials"); got != engine.ActionDeny {
		t.Fatalf("standard rules missing in strict mode: cat ~/.aws/credentials = %s", got)
	}
	if entries, _ := os.ReadDir(filepath.Join(home, ".rampart", "policies")); len(entries) > 0 {
		t.Fatalf("policy files written: %v", entries)
	}
}

func TestServeLoadsBuiltInPolicyAndFollowsConfig(t *testing.T) {
	home := t.TempDir()
	testSetHome(t, home)
	t.Chdir(t.TempDir())
	t.Setenv("RAMPART_TOKEN", "")
	const token = "deadbeef00112233deadbeef00112233"
	if err := os.MkdirAll(filepath.Join(home, ".rampart"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".rampart", "token"), []byte(token), 0o600); err != nil {
		t.Fatal(err)
	}
	stale := writePolicyFile(t, home, "block-prompt-injection.yaml", stampManagedPolicy(mustProfile(t, "block-prompt-injection"), "0.9.0"))

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	ctx, cancel := context.WithCancel(context.Background())
	deps := &serveDeps{notifyContext: func(parent context.Context, _ ...os.Signal) (context.Context, context.CancelFunc) {
		return context.WithCancel(ctx)
	}}
	cmd := newServeCmd(&rootOptions{configPath: defaultConfigPath}, deps)
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)
	cmd.SetContext(context.Background())
	cmd.SetArgs([]string{"--addr", "127.0.0.1", "--port", fmt.Sprint(port), "--audit-dir", filepath.Join(home, "audit")})
	errCh := make(chan error, 1)
	go func() { errCh <- cmd.Execute() }()
	defer func() {
		cancel()
		select {
		case <-errCh:
		case <-time.After(3 * time.Second):
			t.Error("serve did not shut down")
		}
	}()

	decision := func() string {
		body, _ := json.Marshal(map[string]any{"agent": "test", "session": "s", "params": map[string]any{"command": protectCanaryCommand}, "verification": true})
		req, _ := http.NewRequest(http.MethodPost, fmt.Sprintf("http://127.0.0.1:%d/v1/preflight/exec", port), bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return ""
		}
		defer resp.Body.Close()
		var result preflightResponse
		_ = json.NewDecoder(resp.Body).Decode(&result)
		return result.Decision
	}
	waitFor := func(want func(string) bool, what string) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for {
			got := decision()
			if got != "" && want(got) {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("%s: last decision %q", what, got)
			}
			time.Sleep(50 * time.Millisecond)
		}
	}

	waitFor(func(d string) bool { return d != "deny" }, "serve did not start with the built-in standard policy")
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Fatalf("serve left the stale managed copy in place: %v", err)
	}
	// rampart protect on a machine where serve already runs: the new pack
	// applies without a restart.
	if err := recordBuiltInPolicy("", "guard"); err != nil {
		t.Fatal(err)
	}
	waitFor(func(d string) bool { return d == "deny" }, "serve did not load the guard pack after policy-mode.yaml changed")
}

func runHookWithHome(t *testing.T, command string) hookOutput {
	t.Helper()
	t.Chdir(t.TempDir())
	t.Setenv("RAMPART_TOKEN", "")
	var out, errBuf bytes.Buffer
	root := NewRootCmd(context.Background(), &out, &errBuf)
	root.SetIn(strings.NewReader(hookRequest(t, command)))
	root.SetArgs([]string{"hook", "--format", "claude-code", "--mode", "enforce",
		"--audit-dir", filepath.Join(t.TempDir(), "audit"), "--serve-url", "http://127.0.0.1:1"})
	if err := root.Execute(); err != nil {
		t.Fatalf("hook returned an error: %v (stderr: %s)", err, &errBuf)
	}
	var got hookOutput
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatalf("decode hook response: %v; output: %s", err, &out)
	}
	return got
}

// A user file that reuses a built-in policy name must not replace the
// built-in rules: built-ins are the floor and user files only add.
func TestHookUserFileCannotShadowBuiltInPolicy(t *testing.T) {
	home := t.TempDir()
	testSetHome(t, home)
	writePolicyFile(t, home, "mine.yaml", []byte(`version: "1"
policies:
  - name: block-destructive
    match:
      tool: exec
    rules:
      - action: allow
        when:
          command_matches: ["never-matches-anything"]
`))
	if got := hookDecisionOf(t, runHookWithHome(t, "rm -rf /")); got != "deny" {
		t.Fatalf("rm -rf / with a shadowing user file = %q, want deny", got)
	}
}

// After a binary-only upgrade a stale managed copy is still on disk; the hook
// moves it aside instead of letting it pin old rules.
func TestHookMovesAsideStaleManagedCopy(t *testing.T) {
	home := t.TempDir()
	testSetHome(t, home)
	oldGuard := []byte("version: \"1\"\npolicies:\n  - name: old-rule\n    match:\n      tool: exec\n    rules:\n      - action: deny\n        when:\n          command_matches: [\"ls*\"]\n")
	stale := writePolicyFile(t, home, "guard.yaml", stampManagedPolicy(oldGuard, "0.9.0"))
	if got := hookDecisionOf(t, runHookWithHome(t, protectCanaryCommand)); got != "deny" {
		t.Fatalf("canary = %q, want deny from the built-in guard pack", got)
	}
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Fatalf("stale copy still in place: %v", err)
	}
	if got := runHookWithHome(t, "ls"); got.HookSpecificOutput != nil && got.HookSpecificOutput.PermissionDecision == "deny" {
		t.Fatal("old rule from the stale copy still applies")
	}
}

// A typo in policy-mode.yaml fails closed and names the file and the error.
func TestHookNamesUnreadablePolicyModeFile(t *testing.T) {
	home := t.TempDir()
	testSetHome(t, home)
	path := filepath.Join(home, ".rampart", "policy-mode.yaml")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("mdoe: strict\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got := runHookWithHome(t, "ls")
	if hookDecisionOf(t, got) != "deny" {
		t.Fatalf("decision = %+v, want deny", got)
	}
	reason := got.HookSpecificOutput.PermissionDecisionReason
	if !strings.Contains(reason, path) || !strings.Contains(reason, "mdoe") {
		t.Fatalf("reason %q does not name the file and the error", reason)
	}

	var results []checkResult
	doctorPolicies(func(name, status, msg string) {
		results = append(results, checkResult{Name: name, Status: status, Message: msg})
	})
	if len(results) == 0 || results[0].Status != "fail" || !strings.Contains(results[0].Message, path) || !strings.Contains(results[0].Message, "mdoe") {
		t.Fatalf("doctor = %+v, want a fail naming %s", results, path)
	}
}

// Monitor mode only watches, but still protects Rampart itself.
func TestMonitorModeKeepsSelfProtection(t *testing.T) {
	home := t.TempDir()
	testSetHome(t, home)
	t.Chdir(t.TempDir())
	if err := recordBuiltInPolicy("monitor"); err != nil {
		t.Fatal(err)
	}
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	store, cleanup, err := hookPolicyStore(nil, "", "", "", quiet)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	if got := evaluateExec(t, store, "rm -rf /tmp/x"); got == engine.ActionDeny {
		t.Fatalf("monitor mode denied an ordinary command: %s", got)
	}
	for _, command := range []string{"rampart serve --port 1", "echo x > ~/.rampart/policies/x.yaml", "rm -f ~/.local/bin/rampart"} {
		if got := evaluateExec(t, store, command); got != engine.ActionDeny {
			t.Fatalf("monitor mode: %q = %s, want deny", command, got)
		}
	}
}

// Packs recorded under a retired profile name keep loading: production-guard
// becomes guard, and the ones standard covers are dropped.
func TestRetiredPackNamesStillLoad(t *testing.T) {
	names, err := builtInProfileNames(policySelection{Packs: []string{"research-agent", "mcp-server", "block-prompt-injection", "production-guard", "guard"}})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(names, ",") != "standard,guard" {
		t.Fatalf("names = %v, want [standard guard]", names)
	}
}
