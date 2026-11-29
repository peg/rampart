// Copyright 2026 The Rampart Authors
// Licensed under the Apache License, Version 2.0

package engine

import (
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

const protectedBase = `version: "1"
default_action: allow
protected_targets:
  secret:
    - paths: ["**/.ssh/id_*"]
      except: ["**/*.pub"]
    - paths: ["**/keys/**"]
policies:
  - name: protect-secret
    match:
      tool: ["read", "write"]
    rules:
      - action: deny
        when:
          protected_target: secret
        message: secret
`

func TestProtectedTargetClasses(t *testing.T) {
	dir := t.TempDir()
	write := func(name, data string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// Another file extends the class; its except applies only to its paths.
	write("b.yaml", "version: \"1\"\nprotected_targets:\n  secret:\n    - paths: [\"**/vault/*\"]\n      except: [\"**/vault/README*\"]\n")
	eng, err := New(NewMixedStore(NewMemoryStore([]byte(protectedBase), "a.yaml"), dir, nil), nil)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		tool, arg string
		want      Action
	}{
		{"read", "/home/u/.ssh/id_rsa", ActionDeny},
		{"read", "/home/u/.ssh/id_rsa.pub", ActionAllow},
		{"read", "/home/u/keys/a.pub", ActionDeny}, // another group's except does not apply
		{"write", "/srv/vault/token", ActionDeny},
		{"read", "/srv/vault/README.md", ActionAllow},
		{"exec", "cat ~/.ssh/id_ed25519", ActionDeny},
		{"exec", "cp x /srv/vault/token", ActionDeny}, // a write, checked against write rules
		{"exec", "touch /srv/vault/README.md", ActionAllow},
		{"exec", "ls /tmp", ActionAllow},
	}
	for _, tc := range cases {
		params := map[string]any{"path": tc.arg}
		if tc.tool == "exec" {
			params = map[string]any{"command": tc.arg}
		}
		if got := eng.Evaluate(ToolCall{Tool: tc.tool, Params: params}); got.Action != tc.want {
			t.Errorf("%s %s = %s (%v), want %s", tc.tool, tc.arg, got.Action, got.MatchedPolicies, tc.want)
		}
	}
}

func TestProtectedTargetValidation(t *testing.T) {
	for name, tc := range map[string]struct{ yaml, err string }{
		"unknown class": {strings.Replace(protectedBase, "protected_target: secret", "protected_target: secrets", 1), `unknown protected_target class "secrets"`},
		"allow":         {strings.Replace(protectedBase, "action: deny", "action: allow", 1), "cannot be used with action allow"},
		"empty group":   {strings.Replace(protectedBase, `    - paths: ["**/keys/**"]`, `    - except: ["x"]`, 1), "has no paths"},
	} {
		_, err := New(NewMemoryStore([]byte(tc.yaml), "t.yaml"), nil)
		if err == nil || !strings.Contains(err.Error(), tc.err) {
			t.Errorf("%s: err = %v, want %q", name, err, tc.err)
		}
	}
}

// A command that writes a file the write tool asks about asks too, unless a
// rule denies the command.
func TestShellWriteGetsWriteToolAsk(t *testing.T) {
	const policy = `version: "1"
default_action: allow
policies:
  - name: ask-config-writes
    match:
      tool: ["write"]
    rules:
      - action: ask
        when:
          path_matches: ["/etc/app.d/**"]
  - name: deny-wipe
    match:
      tool: ["exec"]
    rules:
      - action: deny
        when:
          command_matches: ["rm -rf **"]
`
	eng, err := New(NewMemoryStore([]byte(policy), "a.yaml"), nil)
	if err != nil {
		t.Fatal(err)
	}
	for command, want := range map[string]Action{
		"echo x > /etc/app.d/conf":      ActionAsk,
		"sed -i s/a/b/ /etc/app.d/conf": ActionAsk,
		"rm -rf /etc/app.d":             ActionDeny,
		"cat /etc/app.d/conf":           ActionAllow, // a read, not a write
		"echo x > /tmp/conf":            ActionAllow,
	} {
		if got := eng.Evaluate(ToolCall{Tool: "exec", Params: map[string]any{"command": command}}); got.Action != want {
			t.Errorf("%s = %s (%v), want %s", command, got.Action, got.MatchedPolicies, want)
		}
	}
	// The ask raises a looser decision; it never lowers a default deny.
	strict, err := New(NewMemoryStore([]byte(strings.Replace(policy, "default_action: allow", "default_action: deny", 1)), "b.yaml"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := strict.Evaluate(ToolCall{Tool: "exec", Params: map[string]any{"command": "echo x > /etc/app.d/conf"}}); got.Action != ActionDeny {
		t.Errorf("default deny: got %s, want deny", got.Action)
	}
}

// PowerShell cmdlets and Windows redirects name the files they write.
func TestCommandWritesReadsWindowsForms(t *testing.T) {
	const file = `C:\a\b.txt`
	for command, writes := range map[string]bool{
		`Set-Content -Path C:\a\b.txt -Value x`:           true,
		`Add-Content C:\a\b.txt x`:                        true,
		`Out-File -Append -FilePath C:\a\b.txt`:           true,
		`New-Item -ItemType File C:\a\b.txt`:              true,
		`Copy-Item C:\src.txt -Destination:C:\a\b.txt`:    true,
		`Move-Item -Force C:\src.txt C:\a\b.txt`:          true,
		`echo x >> C:\a\b.txt`:                            true,
		`Copy-Item C:\a\b.txt backup.txt`:                 false,
		`Get-Content C:\a\b.txt`:                          false,
		`Set-Content -Path notes.txt -Value "C:\a\b.txt"`: false,
	} {
		got := commandWrites(ToolCall{Tool: "exec", Params: map[string]any{"command": command}})
		if slices.Contains(got, file) != writes {
			t.Errorf("%s: writes %q, want %s written: %v", command, got, file, writes)
		}
	}
}

// Under WSL, where the Windows rules load, deny command rules match Windows
// names and switches in any case. Ask rules keep Linux matching.
func TestWSLMatchesDenyCommandsInAnyCase(t *testing.T) {
	const policy = `version: "1"
default_action: allow
policies:
  - name: deny-defender-off
    match:
      tool: ["exec"]
    rules:
      - action: deny
        when:
          command_matches: ["set-mppreference -disablerealtimemonitoring *"]
  - name: ask-tasks
    match:
      tool: ["exec"]
    rules:
      - action: ask
        when:
          command_matches: ["schtasks /create*"]
`
	eng, err := New(NewMemoryStore([]byte(policy), "w.yaml"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func(was bool) { wslHost = was }(wslHost)
	wslHost = true
	for command, want := range map[string]Action{
		"Set-MpPreference -DisableRealtimeMonitoring $true": ActionDeny,
		"SET-MPPREFERENCE -disablerealtimemonitoring 1":     ActionDeny,
		"schtasks /create /TN x":                            ActionAsk,
		"schtasks /Create /TN x":                            ActionAllow,
	} {
		if runtime.GOOS != "linux" && want == ActionAllow {
			continue // Windows and macOS hosts fold every restrictive rule
		}
		if got := eng.Evaluate(ToolCall{Tool: "exec", Params: map[string]any{"command": command}}).Action; got != want {
			t.Errorf("%s = %s, want %s", command, got, want)
		}
	}
}

// A command an ask rule covers asks in a function body or a later case arm
// too. Like a shell write's ask, it raises a looser decision and never lowers
// a deny or a default deny.
func TestDefinitionBodyGetsAsk(t *testing.T) {
	const policy = `version: "1"
default_action: allow
policies:
  - name: ask-install
    match:
      tool: ["exec"]
    rules:
      - action: ask
        when:
          command_matches: ["sudo apt-get install **"]
  - name: watch-apt
    match:
      tool: ["exec"]
    rules:
      - action: watch
        when:
          command_contains: ["apt-get"]
  - name: deny-wipe
    match:
      tool: ["exec"]
    rules:
      - action: deny
        when:
          command_matches: ["rm -rf /"]
`
	eng, err := New(NewMemoryStore([]byte(policy), "a.yaml"), nil)
	if err != nil {
		t.Fatal(err)
	}
	for command, want := range map[string]Action{
		"case x in a) :;; x) sudo apt-get install -y jq ;; esac": ActionAsk,
		"f() { sudo apt-get install -y jq; }; f":                 ActionAsk, // raises the watch
		"function f { sudo apt-get install -y jq; }; f":          ActionAsk,
		"f() { sudo apt-get install -y jq; }; rm -rf /":          ActionDeny,
		"case x in a) :;; x) go build ./... ;; esac":             ActionAllow,
		"f() { go test ./...; }; f":                              ActionAllow,
	} {
		if got := eng.Evaluate(ToolCall{Tool: "exec", Params: map[string]any{"command": command}}); got.Action != want {
			t.Errorf("%s = %s (%v), want %s", command, got.Action, got.MatchedPolicies, want)
		}
	}
	strict, err := New(NewMemoryStore([]byte(strings.Replace(policy, "default_action: allow", "default_action: deny", 1)), "b.yaml"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := strict.Evaluate(ToolCall{Tool: "exec", Params: map[string]any{"command": "case x in a) frob ;; x) sudo apt-get install -y jq ;; esac"}}); got.Action != ActionDeny {
		t.Errorf("default deny: got %s, want deny", got.Action)
	}
}
