package engine

import "testing"

func TestExpandShellVariables(t *testing.T) {
	for command, want := range map[string]string{
		"A=.; cat ${A}env":                    "A=.; cat .env",
		`f=$(printf '.%s%s%s' e n v); cat $f`: "f=.env; cat .env",
		"AB=x; A=.; echo $AB $A":              "AB=x; A=.; echo x .",
		"echo $HOME":                          "",
		`$root = 'C:\x'; Get-ChildItem $root`: `C:\x = 'C:\x'; Get-ChildItem C:\x`, // the assignment is rewritten too; harmless for deny matching
	} {
		if got := expandShellVariables(command); got != want {
			t.Errorf("expandShellVariables(%q) = %q, want %q", command, got, want)
		}
	}
}
