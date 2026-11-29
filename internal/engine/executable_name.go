package engine

import "strings"

// executableNameAlias returns command with its program named the way rules
// name it: without a folder (C:\tools\rampart.exe, ./rampart,
// ~/.local/bin/rampart) and without .exe, so "rampart allow" rules cover
// every spelling of the binary. It returns "" when the name is already bare.
// Case is kept; Windows hosts already match deny rules in any case.
func executableNameAlias(command string) string {
	command = strings.TrimSpace(command)
	if command == "" {
		return ""
	}
	head, rest := command, ""
	if quote := command[0]; quote == '"' || quote == '\'' {
		end := strings.IndexByte(command[1:], quote)
		if end < 0 {
			return ""
		}
		head, rest = command[1:end+1], command[end+2:]
	} else if end := strings.IndexAny(command, " \t\n"); end >= 0 {
		head, rest = command[:end], command[end:]
	}
	name := head[strings.LastIndexAny(head, `/\`)+1:]
	if len(name) > 4 && strings.EqualFold(name[len(name)-4:], ".exe") {
		name = name[:len(name)-4]
	}
	if name == "" || name == command[:len(head)] && rest == command[len(head):] {
		return ""
	}
	return name + rest
}

// executableNameAliases returns executableNameAlias of a command and, for a
// cmd /c or powershell -c wrapper, of each statement it runs.
func executableNameAliases(command string) []string {
	var out []string
	if alias := executableNameAlias(command); alias != "" {
		out = append(out, alias)
	}
	if looksLikePowerShellWrapper(command) || looksLikeCmdWrapper(command) {
		if body := NormalizeCommand(command); body != command {
			for _, statement := range powerShellStatements(body) {
				if alias := executableNameAlias(statement); alias != "" {
					out = append(out, alias)
				}
			}
		}
	}
	return out
}
