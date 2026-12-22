package policies

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/peg/rampart/internal/engine"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The disk decides these: the same command is denied when it would reach a
// .env file or the home folder, and runs when it would not.
func TestStandardChecksTheDiskBeforeBlocking(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	mkdir := func(name string, files ...string) string {
		dir := filepath.Join(home, name)
		for _, file := range files {
			require.NoError(t, os.MkdirAll(filepath.Dir(filepath.Join(dir, file)), 0o755))
			require.NoError(t, os.WriteFile(filepath.Join(dir, file), []byte("x"), 0o600))
		}
		return dir
	}
	clean := mkdir("clean", "src/a.go", "docs/b.md", ".env.example", "node_modules/pkg/.env")
	secret := mkdir("secret", "src/a.go", "docs/b.md", "src/.env", ".env.example", ".env")

	eng, err := engine.New(allOSStandard(t), nil)
	require.NoError(t, err)
	for _, tc := range []struct {
		dir, command string
		want         engine.Action
	}{
		{clean, "grep -rn TODO src/", engine.ActionAllow},
		{clean, "grep -rn API_KEY .", engine.ActionAllow},
		{clean, "grep -rn 'a.*b' src | head -5", engine.ActionAllow},
		{clean, "cd src && grep -rn TODO .", engine.ActionAllow},
		{clean, "cd ../secret && grep -rn TODO .", engine.ActionDeny},
		{clean, "for d in ../secret; do cd $d; grep -rn KEY .; done", engine.ActionDeny},
		{clean, "grep -rn KEY $DIR", engine.ActionDeny},
		{clean, "grep -r -e KEY src ../secret", engine.ActionDeny},
		{clean, "grep -r -m 5 src ../secret", engine.ActionDeny},
		{clean, "grep -rn TODO src/ && cat ~/.ssh/id_rsa", engine.ActionDeny},
		{clean, "grep -rn KEY src ../secret/.env", engine.ActionDeny},
		{clean, "ln -s ../secret s && grep -rn KEY s", engine.ActionDeny},
		{clean, "grep -rn KEY missing", engine.ActionDeny},
		{clean, "grep -rn KEY ~", engine.ActionDeny},
		{secret, "grep -rn KEY .", engine.ActionDeny},
		{secret, "grep -rn KEY src", engine.ActionDeny},
		{secret, "grep -rn docs", engine.ActionDeny}, // docs is the pattern
		{secret, "grep -rn KEY docs", engine.ActionAllow},
		{secret, "grep -rn --exclude=.env KEY .", engine.ActionAllow},
		{"", "grep -rn KEY src", engine.ActionDeny},

		{clean, "cp .env.example .env", engine.ActionAllow},
		{secret, "cp .env.example .env", engine.ActionDeny},
		{clean, "cp .env.example .env > ~/.bashrc", engine.ActionDeny},
		{clean, "cp ../secret/.env .env.example", engine.ActionDeny},

		{clean, "find . -name '*.pyc' -delete", engine.ActionAllow},
		{clean, "find . -type f -name '*.pyc' -delete", engine.ActionAllow},
		{clean, "find . -delete -name '*.pyc'", engine.ActionDeny},
		{clean, "find . -name '*' -delete", engine.ActionDeny},
		{clean, "find . -name x -o -delete", engine.ActionDeny},
		{clean, "cd ~ && find . -name '*.txt' -delete", engine.ActionDeny},
		{home, "find . -name '*.txt' -delete", engine.ActionDeny},
		{clean, "find ~ -name '*.txt' -delete", engine.ActionDeny},
	} {
		d := eng.Evaluate(engine.ToolCall{Tool: "exec", WorkDir: tc.dir, Params: map[string]any{"command": tc.command}})
		assert.Equal(t, tc.want.String(), d.Action.String(), "%s in %q: %s", tc.command, filepath.Base(tc.dir), d.Message)
	}
}

func TestStandardGlobReachesCredentials(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	require.NoError(t, os.MkdirAll(filepath.Join(home, ".ssh"), 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(home, ".ssh", "id_rsa"), []byte("x"), 0o600))
	eng, err := engine.New(allOSStandard(t), nil)
	require.NoError(t, err)
	for _, command := range []string{"cat ~/.ss?/id_rsa", "cat ~/.s*/id_*"} {
		assert.Equal(t, engine.ActionDeny, eng.Evaluate(engine.ToolCall{Tool: "exec", Params: map[string]any{"command": command}}).Action, command)
	}
}
