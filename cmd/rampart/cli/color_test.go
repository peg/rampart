package cli

import (
	"os"
	"strings"
	"testing"

	"github.com/peg/rampart/internal/audit"
)

func TestFormatDenyMessage_NoColor(t *testing.T) {
	t.Setenv("NO_COLOR", "1")

	msg := formatDenyMessage("rm -rf /", "destructive command", nil)
	if !strings.Contains(msg, "Rampart blocked: rm -rf /") {
		t.Fatalf("missing command in deny message: %q", msg)
	}
	if !strings.Contains(msg, "Reason: destructive command") {
		t.Fatalf("missing reason in deny message: %q", msg)
	}
	if strings.Contains(msg, "\033[") {
		t.Fatalf("expected no ANSI color escapes with NO_COLOR set: %q", msg)
	}
}

func TestFormatDenyMessage_WithSuggestions(t *testing.T) {
	t.Setenv("NO_COLOR", "1")

	suggestions := []string{
		`rampart allow "npm install lodash"`,
		`rampart allow "npm install *"`,
	}
	msg := formatDenyMessage("npm install lodash", "package installation blocked", suggestions)
	if !strings.Contains(msg, "Rampart blocked: npm install lodash") {
		t.Fatalf("missing command in deny message: %q", msg)
	}
	if !strings.Contains(msg, "To allow:") {
		t.Fatalf("missing 'To allow:' section: %q", msg)
	}
	if !strings.Contains(msg, `rampart allow "npm install lodash"`) {
		t.Fatalf("missing exact suggestion: %q", msg)
	}
	if !strings.Contains(msg, `rampart allow "npm install *"`) {
		t.Fatalf("missing wildcard suggestion: %q", msg)
	}
}

func TestFormatDenyMessage_NoSuggestions(t *testing.T) {
	t.Setenv("NO_COLOR", "1")

	msg := formatDenyMessage("cat /etc/shadow", "sensitive file access blocked", []string{})
	if !strings.Contains(msg, "Rampart blocked:") {
		t.Fatalf("missing blocked line: %q", msg)
	}
	if strings.Contains(msg, "To allow:") {
		t.Fatalf("should not show 'To allow:' with empty suggestions: %q", msg)
	}
}

func TestFormatDenyMessageRedactsPresentationAndOmitsAlteredAllowances(t *testing.T) {
	t.Setenv("NO_COLOR", "1")
	suggestions := []string{`rampart allow "echo token=synthetic-command"`}
	msg := formatDenyMessage("echo token=synthetic-command", "token=synthetic-reason", suggestions)
	for _, secret := range []string{"synthetic-command", "synthetic-reason"} {
		if strings.Contains(msg, secret) {
			t.Fatalf("deny presentation retained synthetic sensitive text: %q", msg)
		}
	}
	if !strings.Contains(msg, "[REDACTED]") || strings.Contains(msg, "To allow:") {
		t.Fatalf("expected redacted denial without an altered allowance: %q", msg)
	}
	if !strings.Contains(suggestions[0], "synthetic-command") {
		t.Fatal("deny presentation changed its caller's suggestions")
	}
}

func TestTestAndAuditStatsOmitColorWhenPiped(t *testing.T) {
	dir := t.TempDir()
	testSetHome(t, dir)
	t.Chdir(dir)
	createTestAuditFile(t, dir, []audit.Event{
		makeEvent("exec", "git push", "main", "allow", "allowed"),
		makeEvent("exec", "rm -rf /", "main", "deny", "blocked"),
	})

	for _, args := range [][]string{
		{"test", "rm -rf /"},
		{"test", "git status"},
		{"audit", "stats", "--audit-dir", dir},
	} {
		stdout, _, _ := runCLI(t, args...)
		if stdout == "" {
			t.Fatalf("%v: no output", args)
		}
		if strings.Contains(stdout, "\033[") {
			t.Fatalf("%v: ANSI escapes written to a non-terminal: %q", args, stdout)
		}
	}
}

func TestWriterSupportsColor(t *testing.T) {
	if writerSupportsColor(&strings.Builder{}) {
		t.Fatal("non-file writer must not get color")
	}
	t.Setenv("NO_COLOR", "1")
	if writerSupportsColor(os.Stdout) {
		t.Fatal("NO_COLOR must disable color")
	}
}
