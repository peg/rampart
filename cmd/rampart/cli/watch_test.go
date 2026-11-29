package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestExpandHome(t *testing.T) {
	home, _ := os.UserHomeDir()
	tests := []struct {
		input string
		want  string
		err   bool
	}{
		{"~/foo", filepath.Join(home, "foo"), false},
		{`~\foo`, filepath.Join(home, "foo"), false},
		{"~", home, false},
		{"/absolute/path", "/absolute/path", false},
		{"relative/path", "relative/path", false},
		{"", "", true},
		{"  ", "", true},
	}
	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			got, err := expandHome(tt.input)
			if (err != nil) != tt.err {
				t.Fatalf("expandHome(%q) err=%v, wantErr=%v", tt.input, err, tt.err)
			}
			if !tt.err && got != tt.want {
				t.Errorf("expandHome(%q) = %q, want %q", tt.input, got, tt.want)
			}
		})
	}
}

func TestWatchStubPointsAtReplacements(t *testing.T) {
	testSetHome(t, t.TempDir())
	stdout, _, err := runCLI(t, "watch", "--quiet", "--serve-url", "http://x")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stdout, "rampart approve") || !strings.Contains(stdout, "/approvals") || strings.Contains(strings.TrimSpace(stdout), "\n") {
		t.Fatalf("watch stub output = %q", stdout)
	}
}
