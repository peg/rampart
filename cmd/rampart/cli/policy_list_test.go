package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/peg/rampart/internal/engine"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPolicyShow_BuiltIn(t *testing.T) {
	stdout, _, err := runCLI(t, "policy", "show", "standard")
	require.NoError(t, err)
	assert.Contains(t, stdout, "version:")
}

func TestPolicyShow_UnknownPolicy(t *testing.T) {
	_, _, err := runCLI(t, "policy", "show", "nonexistent-policy")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not a built-in profile")
}

func TestPolicyList_ShowsInstalledState(t *testing.T) {
	home := t.TempDir()
	testSetHome(t, home)

	// The default mode, standard, is active without any file on disk.

	// Default format: backward-compatible NAME | DESCRIPTION | TAGS
	stdout, _, err := runCLI(t, "policy", "list")
	require.NoError(t, err)
	assert.Contains(t, stdout, "NAME")
	assert.Contains(t, stdout, "DESCRIPTION")
	assert.Contains(t, stdout, "TAGS")

	// Extended format: NAME | DESCRIPTION | SOURCE | INSTALLED
	stdout2, _, err := runCLI(t, "policy", "list", "--extended")
	require.NoError(t, err)
	assert.Contains(t, stdout2, "built-in")
	assert.Contains(t, stdout2, "INSTALLED")
	assert.Contains(t, stdout2, "✓")
}

func TestPolicyList_BuiltInDescriptions(t *testing.T) {
	home := t.TempDir()
	testSetHome(t, home)

	stdout, _, err := runCLI(t, "policy", "list")
	require.NoError(t, err)

	// Each built-in should have its differentiated description, not generic "Built-in profile".
	assert.Contains(t, stdout, "Balanced default policy")
	assert.Contains(t, stdout, "Maximum restriction")
	assert.Contains(t, stdout, "Watch only")
}

func TestPolicyRemove_RefusesBuiltIn(t *testing.T) {
	_, _, err := runCLI(t, "policy", "remove", "standard")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "built-in profile")
}

func TestPolicyRemove_RemovesInstalledPolicy(t *testing.T) {
	home := t.TempDir()
	testSetHome(t, home)
	path := filepath.Join(home, ".rampart", "policies", "custom.yaml")
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
	require.NoError(t, os.WriteFile(path, []byte("version: \"1\"\n"), 0o644))

	stdout, _, err := runCLI(t, "policy", "remove", "custom")
	require.NoError(t, err)
	assert.Contains(t, stdout, "Removed")
	if strings.Contains(stdout, "standard") {
		t.Fatalf("unexpected output: %s", stdout)
	}

	_, statErr := os.Stat(path)
	assert.True(t, os.IsNotExist(statErr))
}

func TestSanitizePolicyName_RejectsPathTraversal(t *testing.T) {
	// sanitizePolicyName must reject names that would escape ~/.rampart/policies/.
	cases := []struct {
		name    string
		wantErr bool
	}{
		{"research-agent", false},
		{"my-policy", false},
		{"../../etc/shadow", true},
		{"../evil", true},
		{"foo/bar", true},
		{"..", true},
		{".", true},
		{"", true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := sanitizePolicyName(tc.name)
			if tc.wantErr {
				require.Error(t, err, "expected error for name %q", tc.name)
			} else {
				require.NoError(t, err, "unexpected error for name %q", tc.name)
			}
		})
	}
}

// policy add and remove record a pack in policy-mode.yaml; the pack's rules
// load from the binary on top of the mode.
func TestPolicyAddRemovePack(t *testing.T) {
	home := t.TempDir()
	testSetHome(t, home)
	modeFile := filepath.Join(home, ".rampart", "policy-mode.yaml")
	privileged := engine.ToolCall{Tool: "exec", Params: map[string]any{"command": "docker run --privileged alpine"}}
	decide := func() engine.Action {
		eng, err := engine.New(builtInPolicyStore(nil), nil)
		require.NoError(t, err)
		return eng.Evaluate(privileged).Action
	}
	require.NotEqual(t, engine.ActionDeny, decide())

	stdout, _, err := runCLI(t, "policy", "add", "Docker")
	require.NoError(t, err)
	assert.Contains(t, stdout, "built-in standard + docker")
	_, _, err = runCLI(t, "policy", "add", "docker")
	require.NoError(t, err)
	data, err := os.ReadFile(modeFile)
	require.NoError(t, err)
	assert.Equal(t, "packs:\n  - docker\n", string(data))
	assert.Equal(t, engine.ActionDeny, decide())
	_, err = os.Stat(filepath.Join(home, ".rampart", "policies", "docker.yaml"))
	assert.True(t, os.IsNotExist(err), "policy add must not copy files")

	stdout, _, err = runCLI(t, "policy", "list", "--extended")
	require.NoError(t, err)
	assert.Regexp(t, `docker\s.*\spack\s+✓`, stdout)

	stdout, _, err = runCLI(t, "policy", "remove", "docker")
	require.NoError(t, err)
	assert.Contains(t, stdout, "Removed docker")
	data, err = os.ReadFile(modeFile)
	require.NoError(t, err)
	assert.Empty(t, data)
	assert.NotEqual(t, engine.ActionDeny, decide())

	_, _, err = runCLI(t, "policy", "remove", "docker")
	assert.ErrorContains(t, err, "not added")
	_, _, err = runCLI(t, "policy", "add", "strict")
	assert.ErrorContains(t, err, "is a mode")
	_, _, err = runCLI(t, "policy", "add", "no-such-pack")
	assert.ErrorContains(t, err, "not a built-in pack")
}

// A pack copied into ~/.rampart/policies before packs were built in is
// removed as before.
func TestPolicyRemovePackAlsoRemovesOldCopy(t *testing.T) {
	home := t.TempDir()
	testSetHome(t, home)
	path := filepath.Join(home, ".rampart", "policies", "kubernetes.yaml")
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
	require.NoError(t, os.WriteFile(path, []byte("version: \"1\"\n"), 0o644))
	_, _, err := runCLI(t, "policy", "add", "kubernetes")
	require.NoError(t, err)

	stdout, _, err := runCLI(t, "policy", "remove", "kubernetes")
	require.NoError(t, err)
	assert.Contains(t, stdout, "Removed kubernetes")
	assert.Contains(t, stdout, "Removed "+path)
	_, err = os.Stat(path)
	assert.True(t, os.IsNotExist(err))
}
