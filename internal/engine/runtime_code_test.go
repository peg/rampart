package engine

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestRuntimeCodeCandidates(t *testing.T) {
	for command, want := range map[string][]string{
		// Decoded payloads are offered only with a runtime sink.
		`$c=[char[]]@(114,109,32,126); & powershell $sw $b`: {"rm ~", powerShellRuntimeCode},
		`-join [char[]](0x72,0x6d) | iex`:                   {"rm", powerShellRuntimeCode},
		`iex ([char]114+[char]109)`:                         {"rm", powerShellRuntimeCode},
		`powershell -enc cgBtACAAfgA=`:                      {"rm ~"},
		`[Convert]::FromBase64String('cm0gfg==') | iex`:     {"rm ~", powerShellRuntimeCode},
		`$c=[char[]]@(114,109,32,126); Write-Output $c`:     nil,
		// Literal strings are offered as the commands they are.
		`iex 'rm ~'`:   {"rm ~"},
		`"rm ~" | iex`: {"rm ~", powerShellRuntimeCode},
		`Start-Process pwsh -ArgumentList '-c','rm ~'`: {"pwsh -c rm ~"},
		`iex "gci $env:TEMP"`:                          {powerShellRuntimeCode},
		`[scriptblock]::Create($s)`:                    {powerShellRuntimeCode},
		`cmd /c $x`:                                    {powerShellRuntimeCode},
		`powershell -ExecutionPolicy Bypass $x`:        {powerShellRuntimeCode},
		`powershell -File build.ps1 $x`:                nil,
		`git commit -m "drop iex $x"`:                  nil,
	} {
		assert.Equal(t, want, runtimeCodeCandidates(command), command)
	}
}

func TestShellRuntimeCodeCandidate(t *testing.T) {
	for command, want := range map[string]string{
		`eval "$cmd"`:            shellRuntimeCode,
		`eval $a ${b}`:           shellRuntimeCode,
		`bash -c "$1"`:           shellRuntimeCode,
		`eval "$(ssh-agent -s)"`: "",
		`bash -c 'echo $HOME'`:   "",
		`echo $x`:                "",
	} {
		assert.Equal(t, want, shellRuntimeCodeCandidate(tokenizeForOS(command, "posix")), command)
	}
}
