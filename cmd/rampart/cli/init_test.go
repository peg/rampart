package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestInitDryRunWritesNothing(t *testing.T) {
	for _, extra := range [][]string{nil, {"--force"}, {"--project"}} {
		t.Run(strings.Join(append([]string{"init"}, extra...), " "), func(t *testing.T) {
			dir := t.TempDir()
			testSetHome(t, dir)
			t.Chdir(dir)
			configPath := filepath.Join(dir, "rampart.yaml")

			args := append([]string{"--config", configPath, "init", "--dry-run"}, extra...)
			stdout, _, err := runCLI(t, args...)
			if err != nil {
				t.Fatalf("init --dry-run: %v", err)
			}
			if !strings.Contains(stdout, "Dry run: would") {
				t.Fatalf("expected dry-run preview, got:\n%s", stdout)
			}
			entries, err := os.ReadDir(dir)
			if err != nil {
				t.Fatal(err)
			}
			if len(entries) != 0 {
				t.Fatalf("dry run wrote files: %v", entries)
			}
		})
	}
}

func TestInitNextStepPointsToProtect(t *testing.T) {
	dir := t.TempDir()
	testSetHome(t, dir)
	stdout, _, err := runCLI(t, "--config", filepath.Join(dir, "rampart.yaml"), "init")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stdout, "Next: rampart protect") || strings.Contains(stdout, "setup claude-code") {
		t.Fatalf("unexpected next-step hint:\n%s", stdout)
	}
}
