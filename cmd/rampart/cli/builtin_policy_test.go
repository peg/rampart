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
	if _, err := os.Stat(filepath.Join(home, ".rampart", "config.yaml")); !os.IsNotExist(err) {
		t.Fatalf("config.yaml written for edited files: %v", err)
	}
}

func TestRecordBuiltInPolicyKeepsOtherConfig(t *testing.T) {
	home := t.TempDir()
	testSetHome(t, home)
	path := filepath.Join(home, ".rampart", "config.yaml")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("# my server\nurl: http://127.0.0.1:9999\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := recordBuiltInPolicy("strict", "guard"); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(path)
	for _, want := range []string{"# my server", "url: http://127.0.0.1:9999", "mode: strict", "- guard"} {
		if !strings.Contains(string(data), want) {
			t.Fatalf("config.yaml missing %q:\n%s", want, data)
		}
	}
	cfg, err := loadUserConfig()
	if err != nil || cfg.Mode != "strict" || cfg.URL != "http://127.0.0.1:9999" {
		t.Fatalf("cfg = %+v, err = %v", cfg, err)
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
	waitFor(func(d string) bool { return d == "deny" }, "serve did not load the guard pack after config.yaml changed")
}
