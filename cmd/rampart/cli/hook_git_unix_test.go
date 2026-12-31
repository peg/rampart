//go:build !windows

package cli

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestGitRepoAtRefusesDeviceFiles(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.Mkdir(filepath.Join(dir, ".git"), 0o700))
	require.NoError(t, os.Symlink("/dev/zero", filepath.Join(dir, ".git", "HEAD")))
	root, branch := gitRepoAt(dir)
	require.Empty(t, root)
	require.Empty(t, branch)
}
