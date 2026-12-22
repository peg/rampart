package engine

import (
	"regexp"
	"strings"
)

// Agents hide a protected name behind a variable or printf (A=.; cat ${A}env,
// f=$(printf '.%s%s%s' e n v)). expandShellVariables substitutes simple
// literal assignments made earlier in the same command, and printf calls with
// literal arguments, so the deny rules see the name the shell would. A literal
// $(echo ...) and $IFS are replaced the same way. It returns "" when nothing
// changed. Like the other restrictive aliases, the expansion can only add a
// deny.

var (
	shellAssignment = regexp.MustCompile(`(?:^|[;&|\s(])\$?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*('[^']*'|"[^"$` + "`" + `]*"|[^\s;&|'"$` + "`" + `()]+)`)
	shellPrintf     = regexp.MustCompile(`\$\(\s*printf\s+((?:'[^']*'|"[^"$` + "`" + `]*"|[^\s;&|'"$` + "`" + `()]+)(?:\s+(?:'[^']*'|"[^"$` + "`" + `]*"|[^\s;&|'"$` + "`" + `()]+))*)\s*\)`)
	shellEcho       = regexp.MustCompile(`\$\(\s*echo\s+([\w./~-]+(?:\s+[\w./~-]+)*)\s*\)`)
	shellIFS        = regexp.MustCompile(`\$\{IFS[^}]*\}|\$IFS(?:\$\d|\b)`)
	shellWord       = regexp.MustCompile(`'[^']*'|"[^"]*"|[^\s]+`)
)

func expandShellVariables(command string) string {
	if !strings.Contains(command, "$") || len(command) > maxGlobInputLen {
		return ""
	}
	expanded := shellPrintf.ReplaceAllStringFunc(command, func(call string) string {
		words := shellWord.FindAllString(shellPrintf.FindStringSubmatch(call)[1], -1)
		for i := range words {
			words[i] = strings.Trim(words[i], `"'`)
		}
		return evalPrintf(words[0], words[1:])
	})
	for range maxSubcommandDepth + 1 { // innermost first
		expanded = shellEcho.ReplaceAllString(expanded, "$1")
	}
	if !strings.Contains(expanded, "IFS=") {
		expanded = shellIFS.ReplaceAllString(expanded, " ")
	}
	for _, match := range shellAssignment.FindAllStringSubmatch(expanded, -1) {
		name, value := match[1], strings.Trim(match[2], `"'`)
		for _, ref := range []string{"${" + name + "}", "$" + name} {
			expanded = replaceVariable(expanded, ref, value)
		}
	}
	if expanded == command {
		return ""
	}
	return expanded
}

// replaceVariable replaces ref where it is not followed by more of a name
// ($A must not rewrite $AB).
func replaceVariable(command, ref, value string) string {
	var out strings.Builder
	for {
		index := strings.Index(command, ref)
		if index < 0 {
			out.WriteString(command)
			return out.String()
		}
		end := index + len(ref)
		out.WriteString(command[:index])
		if !strings.HasSuffix(ref, "}") && end < len(command) && isNameByte(command[end]) {
			out.WriteString(ref)
		} else {
			out.WriteString(value)
		}
		command = command[end:]
	}
}

func isNameByte(b byte) bool {
	return b == '_' || isASCIILetter(b) || (b >= '0' && b <= '9')
}

// evalPrintf applies %s conversions in order; like the shell, a format with
// leftover arguments is applied again, and one without conversions prints once.
func evalPrintf(format string, args []string) string {
	if !strings.Contains(format, "%s") {
		return format
	}
	var out strings.Builder
	for {
		rest := format
		for strings.Contains(rest, "%s") {
			before, after, _ := strings.Cut(rest, "%s")
			out.WriteString(before)
			if len(args) > 0 {
				out.WriteString(args[0])
				args = args[1:]
			}
			rest = after
		}
		out.WriteString(rest)
		if len(args) == 0 {
			return out.String()
		}
	}
}
