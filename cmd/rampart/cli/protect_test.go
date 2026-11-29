// Copyright 2026 The Rampart Authors
// Licensed under the Apache License, Version 2.0

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/peg/rampart/internal/engine"
	ocplugin "github.com/peg/rampart/internal/plugin/openclaw"
	"github.com/peg/rampart/policies"
)

func TestProtectKeepsExperimentalGeminiExplicit(t *testing.T) {
	home := t.TempDir()
	testSetHome(t, home)
	t.Setenv("PATH", t.TempDir())
	if err := os.MkdirAll(filepath.Join(home, ".gemini"), 0o700); err != nil {
		t.Fatal(err)
	}
	cmd := NewRootCmd(context.Background(), &bytes.Buffer{}, &bytes.Buffer{})
	cmd.SetArgs([]string{"protect", "gemini", "--no-restart"})
	err := cmd.Execute()
	if err == nil || !strings.Contains(err.Error(), "remains experimental") || !strings.Contains(err.Error(), "rampart setup gemini") {
		t.Fatalf("error = %v, want experimental setup guidance", err)
	}
}

func TestProtectionPlanRejectsCustomConfigUntilServiceLifecycleOwnsIt(t *testing.T) {
	home := t.TempDir()
	testSetHome(t, home)
	custom := filepath.Join(home, "custom.yaml")
	cmd := NewRootCmd(context.Background(), &bytes.Buffer{}, &bytes.Buffer{})
	_, err := runProtectionPlan(cmd, &rootOptions{configPath: custom}, nil, protectionPlanOptions{})
	if err == nil || !strings.Contains(err.Error(), "custom --config is not supported") {
		t.Fatalf("error = %v, want fail-closed custom config rejection", err)
	}
	if _, statErr := os.Stat(filepath.Join(home, ".rampart", "policy-mode.yaml")); !os.IsNotExist(statErr) {
		t.Fatalf("custom config rejection enabled the Guard policy: %v", statErr)
	}
}

func TestEnableGuardPackWritesNoBuiltInCopy(t *testing.T) {
	home := t.TempDir()
	testSetHome(t, home)

	desc, err := enableGuardPack(io.Discard)
	if err != nil {
		t.Fatalf("enableGuardPack: %v", err)
	}
	if desc != "built-in standard + guard (embedded)" {
		t.Fatalf("description = %q", desc)
	}
	if entries, err := os.ReadDir(filepath.Join(home, ".rampart", "policies")); err == nil && len(entries) > 0 {
		t.Fatalf("protect wrote policy files: %v", entries)
	}
	cfg, err := loadPolicySelection()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Mode != "" || len(cfg.Packs) != 1 || cfg.Packs[0] != "guard" {
		t.Fatalf("config = %+v, want only the guard pack", cfg)
	}
	// Running it again changes nothing.
	before, _ := os.ReadFile(filepath.Join(home, ".rampart", "policy-mode.yaml"))
	if _, err := enableGuardPack(io.Discard); err != nil {
		t.Fatal(err)
	}
	after, _ := os.ReadFile(filepath.Join(home, ".rampart", "policy-mode.yaml"))
	if !bytes.Equal(before, after) {
		t.Fatalf("second run rewrote policy-mode.yaml:\n%s\n---\n%s", before, after)
	}
}

func TestAtomicWritePrivateFileReplacesExistingFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "settings.json")
	if err := atomicWritePrivateFile(path, []byte("first\n")); err != nil {
		t.Fatal(err)
	}
	if err := atomicWritePrivateFile(path, []byte("second\n")); err != nil {
		t.Fatalf("replace existing file: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "second\n" {
		t.Fatalf("content = %q, want replacement", data)
	}
}

func TestConfigureOpenClawGuardModeDelegatesIncludeSafePatchToHost(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell recorder is POSIX-only")
	}
	dir := t.TempDir()
	bin := filepath.Join(dir, "openclaw")
	argsPath := filepath.Join(dir, "args")
	stdinPath := filepath.Join(dir, "stdin")
	t.Setenv("RAMPART_TEST_ARGS", argsPath)
	t.Setenv("RAMPART_TEST_STDIN", stdinPath)
	script := `#!/bin/sh
if [ "$1" = "config" ] && [ "$2" = "get" ] && [ "$3" = "tools.exec.mode" ]; then
  exit 1
fi
if [ "$1" = "config" ] && [ "$2" = "set" ]; then
  printf '%s ' "$@" >> "$RAMPART_TEST_ARGS"
  printf '\n' >> "$RAMPART_TEST_ARGS"
  exit 0
fi
printf '%s ' "$@" >> "$RAMPART_TEST_ARGS"
printf '\n' >> "$RAMPART_TEST_ARGS"
cat > "$RAMPART_TEST_STDIN"
`
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	prepareOpenClawGuardTest(t, dir, bin)

	if err := configureOpenClawGuardMode(bin, "http://127.0.0.1:19090", &bytes.Buffer{}, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	args, err := os.ReadFile(argsPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"config set plugins.entries.rampart.config.approvalTimeoutMs 120000 --json",
		"config patch --stdin",
	} {
		if !strings.Contains(strings.Join(strings.Fields(string(args)), " "), want) {
			t.Fatalf("OpenClaw commands missing %q: %q", want, args)
		}
	}
	patchData, err := os.ReadFile(stdinPath)
	if err != nil {
		t.Fatal(err)
	}
	var patch map[string]any
	if err := json.Unmarshal(patchData, &patch); err != nil {
		t.Fatal(err)
	}
	entry := patch["plugins"].(map[string]any)["entries"].(map[string]any)["rampart"].(map[string]any)
	pluginConfig := entry["config"].(map[string]any)
	if entry["enabled"] != true || pluginConfig["failOpen"] != false || pluginConfig["failOpenTools"] != nil || pluginConfig["serveUrl"] != "http://127.0.0.1:19090" {
		t.Fatalf("unexpected managed guard patch: %#v", entry)
	}
}

func TestConfigureOpenClawGuardModeFallsBackToValidatedLegacyHostWrites(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell recorder is POSIX-only")
	}
	dir := t.TempDir()
	bin := filepath.Join(dir, "openclaw")
	argsPath := filepath.Join(dir, "args")
	t.Setenv("RAMPART_TEST_ARGS", argsPath)
	script := `#!/bin/sh
if [ "$1" = "config" ] && [ "$2" = "get" ] && [ "$3" = "tools.exec.mode" ]; then
  exit 1
fi
if [ "$1" = "config" ] && [ "$2" = "patch" ]; then
  exit 2
fi
printf '%s ' "$@" >> "$RAMPART_TEST_ARGS"
printf '\n' >> "$RAMPART_TEST_ARGS"
`
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	prepareOpenClawGuardTest(t, dir, bin)

	if err := configureOpenClawGuardMode(bin, "http://localhost:9090", &bytes.Buffer{}, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	args, err := os.ReadFile(argsPath)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(args)), "\n")
	if len(lines) != 5 {
		t.Fatalf("fallback command count = %d, want 5: %q", len(lines), args)
	}
	for _, want := range []string{
		"approvalTimeoutMs 120000 --json",
		"failOpenTools [] --json",
		"failOpen false --json",
		`serveUrl "http://localhost:9090" --json`,
		"rampart.enabled true --json",
	} {
		if !strings.Contains(string(args), want) {
			t.Fatalf("legacy host writes missing %q: %s", want, args)
		}
	}
}

func TestConfigureOpenClawGuardModeDoesNotBypassSupportedHostRejection(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell recorder is POSIX-only")
	}
	dir := t.TempDir()
	bin := filepath.Join(dir, "openclaw")
	marker := filepath.Join(dir, "fallback-ran")
	t.Setenv("RAMPART_TEST_MARKER", marker)
	script := `#!/bin/sh
if [ "$1" = "config" ] && [ "$2" = "get" ] && [ "$3" = "tools.exec.mode" ]; then
  exit 1
fi
if [ "$1" = "config" ] && [ "$2" = "set" ] && [ "$3" = "plugins.entries.rampart.config.approvalTimeoutMs" ]; then
  exit 0
fi
if [ "$1" = "config" ] && [ "$2" = "patch" ] && [ "$3" = "--help" ]; then
  exit 0
fi
if [ "$1" = "config" ] && [ "$2" = "patch" ]; then
  printf '%s\n' 'write rejected by host policy' >&2
  exit 2
fi
touch "$RAMPART_TEST_MARKER"
`
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	prepareOpenClawGuardTest(t, dir, bin)

	err := configureOpenClawGuardMode(bin, "http://localhost:9090", &bytes.Buffer{}, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "config patch") {
		t.Fatalf("expected supported host rejection, got %v", err)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("fallback bypassed a supported host rejection: %v", err)
	}
}

func TestNormalizeOpenClawServeURLRequiresLoopbackRoot(t *testing.T) {
	for _, test := range []struct {
		raw  string
		want string
		ok   bool
	}{
		{raw: "http://localhost:9090/", want: "http://localhost:9090", ok: true},
		{raw: "https://127.0.0.1:19090", want: "https://127.0.0.1:19090", ok: true},
		{raw: "http://[::1]:9090", want: "http://[::1]:9090", ok: true},
		{raw: "https://rampart.example.com", ok: false},
		{raw: "http://localhost:9090/path", ok: false},
		{raw: "http://user:secret@localhost:9090", ok: false},
	} {
		t.Run(test.raw, func(t *testing.T) {
			got, err := normalizeOpenClawServeURL(test.raw)
			if test.ok {
				if err != nil || got != test.want {
					t.Fatalf("normalizeOpenClawServeURL(%q) = %q, %v; want %q", test.raw, got, err, test.want)
				}
				return
			}
			if err == nil {
				t.Fatalf("normalizeOpenClawServeURL(%q) unexpectedly returned %q", test.raw, got)
			}
		})
	}
}

func TestEnsureServeRunningHonorsReachableExplicitEndpoint(t *testing.T) {
	uptime := 1.0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/healthz" {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"service": "rampart", "status": "ok", "mode": "enforce",
			"version": "test", "uptime_seconds": uptime,
		})
	}))
	defer srv.Close()

	var out bytes.Buffer
	if err := ensureServeRunningForURL(&out, &bytes.Buffer{}, srv.URL); err != nil {
		t.Fatalf("ensureServeRunningForURL: %v", err)
	}
	if !strings.Contains(out.String(), srv.URL) {
		t.Fatalf("output does not identify explicit endpoint: %q", out.String())
	}
}

func TestEnsureServeRunningDoesNotReplaceUnreachableExplicitEndpoint(t *testing.T) {
	err := ensureServeRunningForURL(&bytes.Buffer{}, &bytes.Buffer{}, "http://127.0.0.1:1")
	if err == nil || !strings.Contains(err.Error(), "configured Rampart policy service") {
		t.Fatalf("error = %v, want explicit-endpoint failure", err)
	}
}

func TestProtectionPlanConfiguresVerifiesAndRecordsCodex(t *testing.T) {
	home := t.TempDir()
	testSetHome(t, home)
	trustCodexHooksForTest(t, home)
	t.Setenv("RAMPART_TOKEN", "verification-token")

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"service": "rampart", "status": "ok", "mode": "enforce",
				"version": "test", "uptime_seconds": 1,
			})
			return
		}
		if r.Header.Get("Authorization") != "Bearer verification-token" {
			http.Error(w, "missing test authorization", http.StatusUnauthorized)
			return
		}
		var body struct {
			Params map[string]any `json:"params"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, "invalid test request", http.StatusBadRequest)
			return
		}
		decision := "deny"
		if body.Params["command"] == "pwd" {
			decision = "allow"
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"allowed": decision == "allow", "decision": decision,
		})
	}))
	defer server.Close()

	driver, ok := findIntegrationDriver("codex")
	if !ok {
		t.Fatal("Codex integration driver is missing")
	}
	var out, errOut bytes.Buffer
	cmd := NewRootCmd(context.Background(), &out, &errOut)
	summary, err := runProtectionPlan(cmd, &rootOptions{}, []integrationDriver{driver}, protectionPlanOptions{
		ServeURL: server.URL,
		Timeout:  time.Second,
	})
	if err != nil {
		t.Fatalf("runProtectionPlan: %v\nstdout:\n%s\nstderr:\n%s", err, out.String(), errOut.String())
	}
	if summary.Attempted != 1 || summary.Succeeded != 1 {
		t.Fatalf("summary = %#v, want one successful integration", summary)
	}
	if !codexHooksConfiguredForHome(home) {
		t.Fatal("canonical protection plan did not install current Codex hooks")
	}
	if got := describeBuiltInPolicy(); got != "built-in standard + guard (embedded)" {
		t.Fatalf("canonical protection plan did not enable the managed Guard policy: %s", got)
	}
	if _, err := os.Stat(filepath.Join(home, ".rampart", "policies", "guard.yaml")); !os.IsNotExist(err) {
		t.Fatalf("protect wrote a copy of the built-in Guard profile: %v", err)
	}
	if _, err := os.Stat(filepath.Join(home, ".rampart", "verification", "codex.json")); err != nil {
		t.Fatalf("canonical protection plan did not record verification: %v", err)
	}
	want := strings.Join([]string{
		"✓ Codex: protected through native hooks (8 checks passed)",
		"✓ Policy: built-in standard + guard (embedded)",
		"✓ Rampart serve is running at " + server.URL,
		"",
		"Next: rampart launch codex --model <model>   (local model; or restart Codex to use the hooks)",
		"",
	}, "\n")
	if out.String() != want {
		t.Fatalf("protect output:\n%s\nwant:\n%s", out.String(), want)
	}
	if errOut.Len() != 0 {
		t.Fatalf("successful protect wrote to stderr:\n%s", errOut.String())
	}
}

// When verification fails, the details protect hides on success must reach
// the user so they can act on them.
func TestProtectionPlanShowsDetailsOnFailure(t *testing.T) {
	home := t.TempDir()
	testSetHome(t, home)
	trustCodexHooksForTest(t, home)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"service": "rampart", "status": "ok", "mode": "enforce",
				"version": "test", "uptime_seconds": 1,
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"allowed": true, "decision": "allow"})
	}))
	defer server.Close()

	driver, _ := findIntegrationDriver("codex")
	var out, errOut bytes.Buffer
	cmd := NewRootCmd(context.Background(), &out, &errOut)
	summary, err := runProtectionPlan(cmd, &rootOptions{}, []integrationDriver{driver}, protectionPlanOptions{
		ServeURL: server.URL,
		Timeout:  time.Second,
	})
	if err == nil || summary.Succeeded != 0 {
		t.Fatalf("summary = %#v, err = %v; want a failed integration", summary, err)
	}
	if !strings.Contains(errOut.String(), "Routine work remains available") || !strings.Contains(errOut.String(), "hooks.json") {
		t.Fatalf("failure details missing from stderr:\n%s", errOut.String())
	}
	if strings.Contains(out.String(), "✓ Codex") || strings.Contains(out.String(), "Next:") {
		t.Fatalf("failed protect reported success:\n%s", out.String())
	}
}

// On a host that never loaded the hook the canary really runs, so it must be
// a plain echo of a literal word: no file, path, expansion or redirection that
// could put real data into the agent's transcript.
func TestProtectCanaryIsHarmlessWhenUnprotected(t *testing.T) {
	fields := strings.Fields(protectCanaryCommand)
	if len(fields) != 2 || fields[0] != "echo" {
		t.Fatalf("canary %q must be `echo <word>`", protectCanaryCommand)
	}
	if strings.ContainsAny(fields[1], "/~$`'\"\\<>|;&*?[]{}()") {
		t.Fatalf("canary argument %q must be a literal word", fields[1])
	}
}

// The canary that protect tells newcomers to try must stay denied by the
// managed policies protect installs, for every hook host, or the first thing
// a new user tries would appear to show Rampart doing nothing.
func TestProtectCanaryIsDeniedByManagedPolicies(t *testing.T) {
	dir := t.TempDir()
	for _, profile := range []string{"standard", "guard"} {
		content, err := policies.Profile(profile)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, profile+".yaml"), content, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	eng, err := engine.New(engine.NewMultiStore("", dir, nil), nil)
	if err != nil {
		t.Fatal(err)
	}
	checked := 0
	for _, driver := range supportedIntegrationDrivers() {
		if driver.OpenClaw || !driver.AutoProtect {
			continue
		}
		checked++
		params := map[string]any{"command": protectCanaryCommand}
		decision := eng.Evaluate(engine.ToolCall{
			Agent: driver.ID, Session: "protect-canary", Tool: "exec", Params: params, Input: params,
		})
		if decision.Action != engine.ActionDeny {
			t.Errorf("%s: canary %q = %s, want deny", driver.DisplayName, protectCanaryCommand, decision.Action)
		}
	}
	if checked == 0 {
		t.Fatal("no hook host was checked")
	}
}

func prepareOpenClawGuardTest(t *testing.T, root, bin string) {
	t.Helper()
	stateDir := filepath.Join(root, "state")
	if err := os.MkdirAll(filepath.Join(stateDir, openclawPluginDir), 0o700); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(stateDir, "openclaw.json")
	config := []byte(`{"plugins":{"entries":{"rampart":{"enabled":true}}},"tools":{"exec":{"ask":"on-miss"}}}`)
	if err := os.WriteFile(configPath, config, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("OPENCLAW_STATE_DIR", stateDir)
	t.Setenv("RAMPART_OPENCLAW_BIN", bin)
}

func TestOpenClawPluginCurrentDetectsSameVersionDrift(t *testing.T) {
	dir := t.TempDir()
	if err := ocplugin.Extract(dir); err != nil {
		t.Fatal(err)
	}
	state := openClawPluginState{
		Installed: true, Allowed: true, Enabled: true, StartupExplicit: true,
		ManifestVersion: ocplugin.Version(), RuntimeVersion: ocplugin.Version(), Dir: dir,
	}
	if !openClawPluginCurrent(state) {
		t.Fatal("exact bundled plugin should be current")
	}
	bundled, err := ocplugin.PluginFS.ReadFile("index.js")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "index.js"), append(bundled, []byte("\n// drift")...), 0o600); err != nil {
		t.Fatal(err)
	}
	if openClawPluginCurrent(state) {
		t.Fatal("same-version runtime drift should force a managed reinstall")
	}
}

// The hint uses the agent name launch's help documents, not the driver ID.
func TestProtectNextStepUsesDocumentedLaunchName(t *testing.T) {
	driver, ok := findIntegrationDriver("claude-code")
	if !ok {
		t.Fatal("no claude-code driver")
	}
	var out bytes.Buffer
	printProtectNextStep(&out, []integrationDriver{driver})
	if !strings.Contains(out.String(), "Next: rampart launch claude --model <model>") {
		t.Fatalf("next step = %q", out.String())
	}
}
