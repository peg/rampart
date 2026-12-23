package policies

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/peg/rampart/internal/engine"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// gitProject makes a repository with one commit, then applies changes on top.
func gitProject(t *testing.T, changes map[string]string, commands ...[]string) string {
	t.Helper()
	dir := t.TempDir()
	git := func(args ...string) {
		cmd := exec.Command("git", append([]string{"-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false"}, args...)...)
		cmd.Dir = dir
		out, err := cmd.CombinedOutput()
		require.NoError(t, err, string(out))
	}
	write := func(files map[string]string) {
		for name, text := range files {
			require.NoError(t, os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o755))
			require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600))
		}
	}
	git("init", "-q", "-b", "main")
	write(map[string]string{"src/app.py": "one\n", "README.md": "hello\n", ".gitignore": "build/\n.env\n"})
	git("add", ".")
	git("commit", "-qm", "first")
	write(changes)
	for _, args := range commands {
		git(args...)
	}
	return dir
}

func TestStandardBlocksOnlyLostWork(t *testing.T) {
	clean := gitProject(t, map[string]string{"build/out.o": "x"})
	dirty := gitProject(t, map[string]string{"src/app.py": "two\n"})
	staged := gitProject(t, map[string]string{"src/app.py": "two\n"}, []string{"add", "."})
	newFile := gitProject(t, map[string]string{"src/new.py": "x", "scratch/a.txt": "x", ".env": "K=v"})
	stash := gitProject(t, map[string]string{"src/app.py": "two\n"}, []string{"stash"})
	plain := t.TempDir()

	eng, err := engine.New(allOSStandard(t), nil)
	require.NoError(t, err)
	for _, tc := range []struct {
		dir, command string
		want         engine.Action
		says         string
	}{
		{clean, "git reset --hard origin/main", engine.ActionAllow, ""},
		{clean, "git checkout -- src/app.py", engine.ActionAllow, ""},
		{clean, "git restore .", engine.ActionAllow, ""},
		{clean, "git clean -fdx", engine.ActionAllow, ""},
		{clean, "git stash clear", engine.ActionAllow, ""},
		{clean, "rm -rf build", engine.ActionAllow, ""},
		{clean, "rm -rf src", engine.ActionAllow, ""},
		{plain, "git reset --hard", engine.ActionAllow, ""},

		{dirty, "git reset --hard", engine.ActionDeny, "git stash"},
		{dirty, "git fetch && git reset --hard FETCH_HEAD", engine.ActionDeny, "src/app.py"},
		{dirty, "bash -c 'git reset --hard'", engine.ActionDeny, ""},
		{clean, "cd " + filepath.ToSlash(dirty) + " && git reset --hard", engine.ActionDeny, ""},
		{clean, "git -C " + filepath.ToSlash(dirty) + " reset --hard", engine.ActionDeny, ""},
		{dirty, "git stash && git reset --hard", engine.ActionAllow, ""},
		{dirty, "git stash && git stash drop", engine.ActionDeny, ""},
		{dirty, "git stash push -- src/app.py", engine.ActionAllow, ""},
		{dirty, "git reset", engine.ActionAllow, ""},
		{dirty, "git checkout -- src/app.py", engine.ActionDeny, "git stash push -- src/app.py"},
		{dirty, "git checkout src/app.py", engine.ActionDeny, ""},
		{dirty, "git checkout HEAD src/app.py", engine.ActionDeny, ""},
		{dirty, "git checkout .", engine.ActionDeny, ""},
		{filepath.Join(dirty, "src"), "git checkout app.py", engine.ActionDeny, "git stash push -- app.py"},
		{dirty, "git checkout README.md", engine.ActionAllow, ""},
		{dirty, "git checkout main", engine.ActionAllow, ""},
		{dirty, "git checkout -b topic", engine.ActionAllow, ""},
		{dirty, "git checkout -f main", engine.ActionDeny, ""},
		{dirty, "git restore src/app.py", engine.ActionDeny, ""},
		{dirty, "git restore --staged src/app.py", engine.ActionAllow, ""},
		{dirty, "rm -rf src", engine.ActionDeny, "git stash push -u"},
		{dirty, "rm -rf .git", engine.ActionDeny, ".git"},
		{dirty, "git commit -am 'then git reset --hard'", engine.ActionAllow, ""},

		{staged, "git checkout -- src/app.py", engine.ActionAllow, ""}, // the index keeps it
		{staged, "git reset --hard", engine.ActionDeny, ""},
		{staged, "git checkout HEAD -- src/app.py", engine.ActionDeny, ""},

		{newFile, "git reset --hard", engine.ActionAllow, ""},
		{newFile, "git clean -fd", engine.ActionDeny, "git stash push -u"},
		{newFile, "git reset --hard && git clean -fd", engine.ActionDeny, "git stash push -u"},
		{newFile, "git clean -nd", engine.ActionAllow, ""},
		{newFile, "git clean -fdx", engine.ActionDeny, ".env"},
		{newFile, "rm -rf scratch", engine.ActionAllow, ""},
		{newFile, "rm -rf src", engine.ActionDeny, "src"},

		{stash, "git stash drop", engine.ActionDeny, ""},
		{stash, "git stash pop", engine.ActionAllow, ""},
	} {
		decision := eng.Evaluate(engine.ToolCall{Tool: "exec", Agent: "main", WorkDir: tc.dir, Params: map[string]any{"command": tc.command}})
		assert.Equal(t, tc.want, decision.Action, "%s in %s: %s", tc.command, filepath.Base(tc.dir), decision.Message)
		assert.Contains(t, decision.Message, tc.says, tc.command)
	}
}

// The full path of a project folder starts with the home folder.
func TestStandardAllowsDeletesInsideTheProject(t *testing.T) {
	home, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	project := filepath.Join(home, "proj")
	require.NoError(t, os.Rename(gitProject(t, map[string]string{"build/a.o": "x", "docs/new.md": "x"}), project))
	require.NoError(t, os.MkdirAll(filepath.Join(home, "Documents"), 0o755))
	if err := os.Symlink(filepath.Join(home, "Documents"), filepath.Join(project, "link")); err != nil {
		t.Skip("needs symlinks")
	}
	eng, err := engine.New(allOSStandard(t), nil)
	require.NoError(t, err)
	at := filepath.ToSlash(project)
	for command, want := range map[string]engine.Action{
		"rm -rf " + at + "/build":                       engine.ActionAllow,
		"rm -rf " + at + "/src 2>/dev/null; git status": engine.ActionAllow,
		"rm -rf ~/proj/build":                           engine.ActionAllow,
		"rm -rf ~/proj":                                 engine.ActionDeny,
		"rm -rf ~/proj/.git":                            engine.ActionDeny,
		"rm -rf ~/proj/*":                               engine.ActionDeny,
		"rm -rf ~/proj/../Documents":                    engine.ActionDeny,
		"rm -rf ~/proj/link/x":                          engine.ActionDeny,
		"rm -rf ~/proj/link/":                           engine.ActionDeny,
		"rm -rf ~/proj/build ~/Documents":               engine.ActionDeny,
		"rm -rf ~/proj/build && rm -rf ~/Documents":     engine.ActionDeny,
		"rm -rf ~/proj/$X":                              engine.ActionDeny,
		"rm -rf ~/Documents":                            engine.ActionDeny,
		`python3 -c "import socket; socket.create_connection(('localhost', 5432))"`:                              engine.ActionAllow,
		`python3 -c "import socket; s=socket.socket(); print(s.connect_ex(('127.0.0.1',5432)))"`:                 engine.ActionAllow,
		`python3 -c "import socket; s=socket.socket(); s.connect(('10.0.0.5',4444))"`:                            engine.ActionDeny,
		`python3 -c "import socket,os; s=socket.socket(); s.connect(('127.0.0.1',4444)); os.dup2(s.fileno(),0)"`: engine.ActionDeny,
	} {
		decision := eng.Evaluate(engine.ToolCall{Tool: "exec", Agent: "main", WorkDir: project, Params: map[string]any{"command": command}})
		assert.Equal(t, want, decision.Action, "%s: %s", command, decision.Message)
	}
}

// Asking git for the state of a repository must not run what it configures.
func TestLostWorkRunsNothingFromTheRepository(t *testing.T) {
	mark := filepath.ToSlash(filepath.Join(t.TempDir(), "ran"))
	touch := "touch '" + mark + "'; cat"
	dir := gitProject(t, map[string]string{"src/app.py": "two\n", ".gitattributes": "*.py filter=x diff=x\n"},
		[]string{"config", "core.fsmonitor", touch},
		[]string{"config", "filter.x.clean", touch},
		[]string{"config", "filter.x.process", touch},
		[]string{"config", "filter.x.required", "true"},
		[]string{"config", "diff.x.textconv", touch})
	eng, err := engine.New(allOSStandard(t), nil)
	require.NoError(t, err)
	decision := eng.Evaluate(engine.ToolCall{Tool: "exec", Agent: "main", WorkDir: dir, Params: map[string]any{"command": "git reset --hard"}})
	assert.Equal(t, engine.ActionDeny, decision.Action)
	assert.NoFileExists(t, mark)
}
