package cli

import (
	"os"
	"path/filepath"
	"testing"
)

// Go reports mode 0666 for every writable file on Windows, so doctor must not
// call audit files world-readable there.
func TestDoctorAuditSkipsModeBitsOnWindows(t *testing.T) {
	home := t.TempDir()
	testSetHome(t, home)
	dir := filepath.Join(home, ".rampart", "audit")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "2026-01-01.jsonl"), []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	issues, warnings := doctorAudit(func(name, status, msg string) {
		if status != "ok" {
			t.Errorf("%s: %s %s", name, status, msg)
		}
	})
	if issues != 0 || warnings != 0 {
		t.Fatalf("issues=%d warnings=%d", issues, warnings)
	}
}
