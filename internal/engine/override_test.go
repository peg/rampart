package engine

import (
	"os"
	"path/filepath"
	"testing"
)

func TestExactAllowLiftsOnlyOverridableDenies(t *testing.T) {
	dir := t.TempDir()
	write := func(name, text string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("base.yaml", `
version: "1"
default_action: allow
policies:
  - name: soft
    allow_override: true
    match: {tool: ["exec"]}
    rules:
      - {action: deny, when: {command_matches: ["tool *", "grep *", "rm -rf /**", "bash *"]}, message: soft}
  - name: hard
    match: {tool: ["exec"]}
    rules:
      - {action: deny, when: {command_matches: ["tool hard*"]}, message: hard}
`)
	write("user-overrides.yaml", `
version: "1"
policies:
  - name: user
    match: {tool: ["exec"]}
    rules:
      - {action: allow, when: {command_matches: ["tool one", "tool wild*", "tool hard", "grep '*.x'", "rm -rf /etc", "rm -r /etc", "tool rampart"]}}
`)
	engine, err := New(NewMultiStore("", dir, nil), nil)
	if err != nil {
		t.Fatal(err)
	}
	for command, want := range map[string]Action{
		"tool one":             ActionAllow,
		"grep '*.x'":           ActionAllow,
		"tool two":             ActionDeny,
		"tool wild card":       ActionDeny, // a wildcard allow does not lift a deny
		"tool one && tool two": ActionDeny,
		"tool hard":            ActionDeny,
		"rm -rf /etc":          ActionDeny,
		"rm -r /etc":           ActionDeny,
		"tool rampart":         ActionDeny,
	} {
		if got := engine.Evaluate(ToolCall{Tool: "exec", Params: map[string]any{"command": command}}); got.Action != want {
			t.Errorf("%s = %s (%s), want %s", command, got.Action, got.Message, want)
		}
	}
}
