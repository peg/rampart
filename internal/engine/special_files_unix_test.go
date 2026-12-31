//go:build !windows

package engine

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/stretchr/testify/require"
)

// A policy or script that is a link to a device, or a pipe, must not stall the
// check that reads it.
func TestSpecialFilesDoNotStallEvaluation(t *testing.T) {
	dir := t.TempDir()
	base := filepath.Join(dir, "base.yaml")
	require.NoError(t, os.WriteFile(base, []byte("version: \"1\"\ndefault_action: allow\npolicies: []\n"), 0o600))
	project := filepath.Join(dir, "policy.yaml")
	require.NoError(t, os.Symlink("/dev/zero", project))
	_, err := NewLayeredStore(NewFileStore(base), project, nil).Load()
	require.ErrorContains(t, err, "not a regular file")

	require.NoError(t, syscall.Mkfifo(filepath.Join(dir, "x.sh"), 0o600))
	require.Empty(t, readScript("x.sh", dir))
}
