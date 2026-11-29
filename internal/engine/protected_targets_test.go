// Copyright 2026 The Rampart Authors
// Licensed under the Apache License, Version 2.0

package engine

import (
	"os"
	"path/filepath"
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
