package engine

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestExecutableNameAlias(t *testing.T) {
	for command, want := range map[string]string{
		`rampart.exe allow x`:                                "rampart allow x",
		`C:\Users\a\.rampart\bin\rampart.exe allow`:          "rampart allow",
		`"C:\Program Files\Rampart\rampart.exe" rules reset`: "rampart rules reset",
		`.\rampart allow x`:                                  "rampart allow x",
		`~/.local/bin/rampart token`:                         "rampart token",
		`RAMPART.EXE allow`:                                  "RAMPART allow",
		`rampart allow x`:                                    "",
		`git status`:                                         "",
	} {
		assert.Equal(t, want, executableNameAlias(command), command)
	}
}

// Every spelling of the rampart binary is the binary the rules name.
func TestRampartBinarySpellings(t *testing.T) {
	const policy = `version: "1"
default_action: allow
policies:
  - name: self
    match:
      tool: ["exec"]
    rules:
      - action: deny
        when:
          command_matches: ["rampart allow *", "rampart rules *remove*", "rampart --** allow*"]
`
	eng, err := New(NewMemoryStore([]byte(policy), "s.yaml"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func(was bool) { wslHost = was }(wslHost)
	wslHost = true // deny rules match in any case, as on Windows
	for command, want := range map[string]Action{
		`rampart.exe allow '*'`:                                   ActionDeny,
		`RAMPART.EXE allow '*'`:                                   ActionDeny,
		`C:\Users\a\.rampart\bin\rampart.exe allow x`:             ActionDeny,
		`& "C:\Program Files\Rampart\rampart.exe" rules remove 1`: ActionDeny,
		`.\rampart.exe --config x.yaml allow y`:                   ActionDeny,
		`/usr/local/bin/rampart allow x`:                          ActionDeny,
		`powershell -c "C:\bin\rampart.exe allow x"`:              ActionDeny,
		`cmd /c C:\bin\rampart.exe allow x`:                       ActionDeny,
		`rampart.exe rules`:                                       ActionAllow,
		`C:\bin\rampart.exe status`:                               ActionAllow,
	} {
		if got := eng.Evaluate(ToolCall{Tool: "exec", Params: map[string]any{"command": command}}).Action; got != want {
			t.Errorf("%s = %s, want %s", command, got, want)
		}
	}
}
