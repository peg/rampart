package cli

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNormalizeAgent(t *testing.T) {
	tests := []struct{ input, want string }{
		{"", "*"},
		{"  ", "*"},
		{"claude", "claude"},
	}
	for _, tt := range tests {
		if got := normalizeAgent(tt.input); got != tt.want {
			t.Errorf("normalizeAgent(%q) = %q, want %q", tt.input, got, tt.want)
		}
	}
}

func TestNormalizeSession(t *testing.T) {
	tests := []struct{ input, want string }{
		{"", "*"},
		{"  ", "*"},
		{"discord/direct/test", "discord/direct/test"},
	}
	for _, tt := range tests {
		if got := normalizeSession(tt.input); got != tt.want {
			t.Errorf("normalizeSession(%q) = %q, want %q", tt.input, got, tt.want)
		}
	}
}

func TestPolicyExplainDeny(t *testing.T) {
	dir := t.TempDir()
	policyFile := filepath.Join(dir, "rampart.yaml")
	os.WriteFile(policyFile, []byte(`
version: "1"
default_action: allow
policies:
  - name: block-rm
    match:
      tool: ["exec"]
    rules:
      - action: deny
        message: blocked
        when:
          command_matches:
            - "rm -rf *"
`), 0o644)

	opts := &rootOptions{configPath: policyFile}
	cmd := newPolicyExplainCmd(opts)
	var out strings.Builder
	cmd.SetOut(&out)
	cmd.SetArgs([]string{"rm -rf /"})

	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}

	got := out.String()
	for _, want := range []string{
		"DENY",
		"block-rm",
		"[WINNER]",
		"Source:",
		"Agent: * | Session: * | Tool: exec",
		"Scope: agent=* session=* tool=exec",
		"Why it won: deny wins immediately",
		"Winning policy: block-rm",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("expected %q in output: %s", want, got)
		}
	}
}

func TestPolicyExplainUserOverride(t *testing.T) {
	dir := t.TempDir()
	policyFile := filepath.Join(dir, "user-overrides.yaml")
	os.WriteFile(policyFile, []byte(`
version: "1"
default_action: deny
policies:
  - name: user-allow-echo
    priority: 1
    match:
      tool: ["exec"]
    rules:
      - action: allow
        message: learned allow
        when:
          command_matches:
            - "echo *"
`), 0o644)

	opts := &rootOptions{configPath: policyFile}
	cmd := newPolicyExplainCmd(opts)
	var out strings.Builder
	cmd.SetOut(&out)
	cmd.SetArgs([]string{"echo hi"})

	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}

	got := out.String()
	for _, want := range []string{
		"ALLOW",
		"Override: durable user override",
		"Override source: durable user override",
		"user-overrides.yaml",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("expected %q in output: %s", want, got)
		}
	}
}

func TestPolicyCheck(t *testing.T) {
	dir := t.TempDir()
	policyFile := filepath.Join(dir, "rampart.yaml")
	os.WriteFile(policyFile, []byte(`version: "1"
default_action: allow
policies: []
`), 0o644)

	opts := &rootOptions{configPath: policyFile}
	cmd := newPolicyCheckCmd(opts)
	var out strings.Builder
	cmd.SetOut(&out)

	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}

	if !strings.Contains(out.String(), "valid") {
		t.Errorf("expected valid message: %s", out.String())
	}
}

func TestPolicyCmd_HasSingleTestSubcommand(t *testing.T) {
	cmd := newPolicyCmd(&rootOptions{})
	count := 0
	for _, sub := range cmd.Commands() {
		if sub.Name() == "test" {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("expected exactly 1 test subcommand, got %d", count)
	}
}

func TestResolveExplainPolicyPath_ExplicitConfig(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "custom.yaml")
	if err := os.WriteFile(p, []byte("version: \"1\"\npolicies: []\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	root := NewRootCmd(context.Background(), &strings.Builder{}, &strings.Builder{})
	root.SetArgs([]string{"policy", "explain", "echo hi", "--config", p})
	if err := root.Execute(); err != nil {
		t.Fatalf("expected explain to load explicit config, got: %v", err)
	}
}

// freshPolicyEnv gives the test an empty home and an empty, non-repository
// working directory, i.e. a machine where Rampart has only been installed.
func freshPolicyEnv(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	testSetHome(t, home)
	oldWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(oldWD) })
	return home
}

func runPolicyCmd(t *testing.T, args ...string) (string, error) {
	t.Helper()
	var out strings.Builder
	root := NewRootCmd(context.Background(), &out, &strings.Builder{})
	root.SetArgs(args)
	err := root.Execute()
	return out.String(), err
}

func writeUserPolicy(t *testing.T, home, name, body string) {
	t.Helper()
	dir := filepath.Join(home, ".rampart", "policies")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

const frobnicateDenyPolicy = `version: "1"
policies:
  - name: deny-frobnicate
    match:
      tool: exec
    rules:
      - action: deny
        when:
          command_matches: ["frobnicate *"]
        message: "frobnicate is blocked"
`

// A fresh install has no policy file on disk; explain must still describe the
// embedded standard the hook enforces instead of failing with "no config found".
func TestPolicyExplain_FreshInstallUsesHookPolicy(t *testing.T) {
	freshPolicyEnv(t)
	out, err := runPolicyCmd(t, "policy", "explain", "rm -rf /")
	if err != nil {
		t.Fatalf("explain on fresh install: %v", err)
	}
	if !strings.Contains(out, "Final decision: DENY") {
		t.Fatalf("expected DENY from embedded standard, got:\n%s", out)
	}
}

// explain, check and bench must see ~/.rampart/policies, as the hook does.
func TestPolicyCommands_IncludeUserPolicyDir(t *testing.T) {
	home := freshPolicyEnv(t)
	writeUserPolicy(t, home, "custom.yaml", frobnicateDenyPolicy)

	out, err := runPolicyCmd(t, "policy", "explain", "frobnicate --x")
	if err != nil {
		t.Fatalf("explain: %v", err)
	}
	if !strings.Contains(out, "Final decision: DENY") || !strings.Contains(out, "deny-frobnicate") {
		t.Fatalf("explain did not use ~/.rampart/policies, got:\n%s", out)
	}

	out, err = runPolicyCmd(t, "policy", "check")
	if err != nil {
		t.Fatalf("check: %v", err)
	}
	if !strings.Contains(out, "Policy valid") {
		t.Fatalf("unexpected check output:\n%s", out)
	}

	corpus := filepath.Join(t.TempDir(), "corpus.yaml")
	if err := os.WriteFile(corpus, []byte(`version: "2"
name: t
description: t
cases:
  - id: "C-1"
    name: frob
    category: custom
    severity: critical
    os: "*"
    tool: exec
    input:
      command: "frobnicate --x"
    expected: deny
`), 0o644); err != nil {
		t.Fatal(err)
	}
	summary, err := runBench(benchRunOptions{CorpusPath: corpus, OSFilter: "*", Severity: "medium"})
	if err != nil {
		t.Fatalf("bench: %v", err)
	}
	if summary.Coverage != 100 {
		t.Fatalf("bench coverage = %.1f, want 100 (hook policy not used)", summary.Coverage)
	}
}

// An explicitly named policy file that does not exist is an error, not a
// silent fallback to the built-in standard.
func TestPolicyExplain_MissingExplicitConfigFails(t *testing.T) {
	freshPolicyEnv(t)
	_, err := runPolicyCmd(t, "policy", "explain", "echo hi", "--config", filepath.Join(t.TempDir(), "missing.yaml"))
	if err == nil {
		t.Fatal("expected error for missing --config file")
	}
}
