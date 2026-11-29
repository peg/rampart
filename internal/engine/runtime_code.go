package engine

import (
	"encoding/base64"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// Code a command builds at runtime and then runs (iex $s, & powershell $sw $b,
// bash -c "$cmd") cannot be read from its text. Such a command is offered as
// one of these spellings, which the standard profile asks about. Payloads that
// can be decoded from the text ([char[]] codes, [char]NN runs, base64
// literals) are offered as commands of their own, so the usual rules judge
// what they would run. Like every restrictive candidate, these never grant.
const (
	powerShellRuntimeCode = "Invoke-Expression runtime-built-code"
	shellRuntimeCode      = "sh -c runtime-built-code"
)

var (
	psCharArray = regexp.MustCompile(`(?i)\[char\[\]\]\s*@?\(([\s0-9a-fx,]+)\)`)
	psCharCode  = `\[char\]\s*\(?\s*(?:0x[0-9a-f]+|[0-9]+)\s*\)?`
	psCharRun   = regexp.MustCompile(`(?i)` + psCharCode + `(?:\s*[+,]\s*` + psCharCode + `)*`)
	psCharValue = regexp.MustCompile(`(?i)0x[0-9a-f]+|[0-9]+`)
	psBase64    = regexp.MustCompile(`(?i)(?:frombase64string\(\s*|\s-e[a-z]*\s+)['"]?([a-z0-9+/]{4,}={0,2})`)
	// iex or Invoke-Expression in command position, and the rest of the text.
	psInvoke = regexp.MustCompile(`(?i)(^|[;|&({\n])\s*(?:iex|invoke-expression)\b`)
	// Script blocks built from a string.
	psScriptBlock = regexp.MustCompile(`(?i)\[scriptblock\]::create\(|\.invokecommand\.(?:newscriptblock|invokescript)\(`)
	// A whole double-quoted word that is one variable or subexpression: "$b".
	psQuotedVariable = regexp.MustCompile(`^"\$(?:\{[^}]*\}|[\w:]+|\(.*\))"$`)
)

// runtimeCodeCandidates returns the decoded payloads of a PowerShell command
// that runs code built at runtime, the literal strings it runs, and the
// runtime-code spelling when some of that code cannot be read.
func runtimeCodeCandidates(command string) []string {
	lower := strings.ToLower(command)
	if !strings.ContainsAny(command, "$([") && !strings.Contains(lower, "iex") && !strings.Contains(lower, "invoke-expression") &&
		!strings.Contains(lower, "powershell") && !strings.Contains(lower, "pwsh") && !strings.Contains(lower, "cmd") {
		return nil
	}
	if looksLikePowerShellWrapper(command) || looksLikeCmdWrapper(command) {
		// powershell -c "iex $s" runs its statements inside the wrapper.
		if body := NormalizeCommand(command); body != command {
			command += "\n" + body
		}
	}
	var out []string
	runtime, child := false, false
	for _, match := range psInvoke.FindAllStringSubmatchIndex(command, -1) {
		arg := strings.TrimSpace(statementRest(command[match[1]:]))
		if lower := strings.ToLower(arg); strings.HasPrefix(lower, "-command ") || strings.HasPrefix(lower, "-c ") {
			arg = strings.TrimSpace(arg[strings.IndexByte(arg, ' '):])
		}
		piped := command[match[2]:match[3]] == "|"
		switch literal, ok := powerShellLiteral(arg); {
		case ok:
			out = append(out, literal)
		case arg != "" || piped:
			runtime = true
		}
		if piped {
			// 'Remove-Item ~' | iex runs the string piped in.
			stages := strings.Split(command[:match[2]], "|")
			if literal, ok := powerShellLiteral(lastStatement(stages[len(stages)-1])); ok {
				out = append(out, literal)
			}
		}
	}
	if psScriptBlock.MatchString(command) {
		runtime = true
	}
	for _, statement := range strings.FieldsFunc(command, func(r rune) bool { return r == ';' || r == '|' || r == '&' || r == '\n' }) {
		starts, dynamic, payload := powerShellChild(statement)
		runtime = runtime || dynamic
		child = child || starts
		if payload != "" {
			out = append(out, payload)
		}
	}
	if !runtime && !child {
		return out
	}
	out = append(out, decodedPowerShellPayloads(command)...)
	if runtime {
		out = append(out, powerShellRuntimeCode)
	}
	return out
}

// powerShellChild reports a statement that starts powershell, pwsh or cmd
// (directly, with & or Start-Process) and whether the code it runs is built at
// runtime. For Start-Process with a literal argument list it returns the
// command the child runs.
func powerShellChild(statement string) (child, dynamic bool, payload string) {
	words := powerShellWords(strings.TrimLeft(statement, " \t&.({"))
	if len(words) == 0 {
		return false, false, ""
	}
	switch strings.ToLower(words[0]) {
	case "start-process", "saps", "start":
		program, args := "", ""
		positional := 0
		for i := 1; i < len(words); i++ {
			lower := strings.ToLower(words[i])
			switch {
			case (lower == "-filepath" || lower == "-file" || lower == "-f") && i+1 < len(words):
				i++
				program = words[i]
			case (lower == "-argumentlist" || lower == "-args" || lower == "-a") && i+1 < len(words):
				i++
				args = words[i]
			case strings.HasPrefix(lower, "-"):
			case positional == 0:
				positional++
				program = words[i]
			case positional == 1:
				positional++
				args = words[i]
			}
		}
		if !isPowerShellChildProgram(program) {
			return false, false, ""
		}
		if args == "" {
			return true, false, ""
		}
		if runtimeWord(args) {
			return true, true, ""
		}
		var parts []string
		for _, part := range strings.Split(args, ",") {
			if literal, ok := powerShellLiteral(strings.TrimSpace(part)); ok {
				part = literal
			}
			parts = append(parts, part)
		}
		return true, false, shellWrapperBasename(strings.Trim(program, `"'`)) + " " + strings.Join(parts, " ")
	}
	if !isPowerShellChildProgram(words[0]) {
		return false, false, ""
	}
	cmd := strings.HasPrefix(strings.ToLower(shellWrapperBasename(strings.Trim(words[0], `"'`))), "cmd")
	// The words up to the code the child runs: options, their values, and
	// the command, -File script or cmd /c program.
	for i := 1; i < len(words); i++ {
		if runtimeWord(words[i]) {
			return true, true, ""
		}
		lower := strings.ToLower(words[i])
		switch {
		case cmd && (lower == "/c" || lower == "/k" || lower == "/r"):
		case cmd && isCmdSwitch(lower):
		case !cmd && powerShellCodeOption[lower]:
			if i+1 < len(words) && runtimeWord(words[i+1]) {
				return true, true, ""
			}
			return true, false, ""
		case !cmd && powerShellValueOption[lower]:
			i++
			if i < len(words) && runtimeWord(words[i]) {
				return true, true, ""
			}
		case !cmd && strings.HasPrefix(lower, "-"):
		default:
			return true, false, ""
		}
	}
	return true, false, ""
}

// powerShellCodeOption names the code powershell.exe and pwsh run: a
// command, an encoded command or a script.
var powerShellCodeOption = map[string]bool{
	"-command": true, "-c": true, "-file": true, "-f": true,
	"-encodedcommand": true, "-e": true, "-ec": true, "-en": true, "-enc": true, "-enco": true, "-encod": true, "-encode": true, "-encoded": true,
}

// powerShellValueOption takes the next word as its value.
var powerShellValueOption = map[string]bool{
	"-executionpolicy": true, "-ep": true, "-ex": true, "-windowstyle": true, "-w": true, "-version": true, "-v": true,
	"-configurationname": true, "-workingdirectory": true, "-wd": true, "-outputformat": true, "-of": true, "-o": true,
	"-inputformat": true, "-if": true, "-psconsolefile": true, "-settingsfile": true, "-custompipename": true,
}

func isPowerShellChildProgram(word string) bool {
	switch strings.ToLower(strings.TrimSuffix(strings.ToLower(shellWrapperBasename(strings.Trim(word, `"'`))), ".exe")) {
	case "powershell", "pwsh", "cmd":
		return true
	}
	return false
}

// runtimeWord reports a word whose value is computed when the command runs:
// a variable, a subexpression, an array, a quoted variable or a cmd %VAR%.
func runtimeWord(word string) bool {
	return strings.HasPrefix(word, "$") || strings.HasPrefix(word, "(") || strings.HasPrefix(word, "@(") ||
		psQuotedVariable.MatchString(word) || strings.HasPrefix(word, "%") && strings.Count(word, "%") >= 2
}

// powerShellLiteral returns the value of a single-quoted string, or of a
// double-quoted one that expands nothing.
func powerShellLiteral(word string) (string, bool) {
	word = strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(word), "("), ")"))
	if len(word) < 2 || word[0] != word[len(word)-1] {
		return "", false
	}
	body := word[1 : len(word)-1]
	switch word[0] {
	case '\'':
		if strings.Contains(strings.ReplaceAll(body, "''", ""), "'") {
			return "", false
		}
		return strings.ReplaceAll(body, "''", "'"), true
	case '"':
		if strings.ContainsAny(body, "\"$`") {
			return "", false
		}
		return body, true
	}
	return "", false
}

// powerShellWords splits a statement on unquoted whitespace, keeping quotes.
func powerShellWords(statement string) []string {
	var words []string
	start, quote := -1, byte(0)
	for i := 0; i < len(statement); i++ {
		c := statement[i]
		switch {
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case c == '\'' || c == '"':
			quote = c
		case c == ' ' || c == '\t':
			if start >= 0 {
				words = append(words, statement[start:i])
				start = -1
			}
			continue
		}
		if start < 0 {
			start = i
		}
	}
	if start >= 0 {
		words = append(words, statement[start:])
	}
	return words
}

// statementRest returns text up to the end of its statement: an unquoted ;,
// | or newline, or a ) that closes a group it did not open.
func statementRest(text string) string {
	depth, quote := 0, byte(0)
	for i := 0; i < len(text); i++ {
		c := text[i]
		switch {
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case c == '\'' || c == '"':
			quote = c
		case c == '(':
			depth++
		case c == ')':
			if depth == 0 {
				return text[:i]
			}
			depth--
		case depth == 0 && (c == ';' || c == '|' || c == '\n'):
			return text[:i]
		}
	}
	return text
}

func lastStatement(text string) string {
	if i := strings.LastIndexAny(text, ";\n"); i >= 0 {
		text = text[i+1:]
	}
	return strings.TrimSpace(text)
}

// decodedPowerShellPayloads returns the strings that [char[]] code arrays,
// [char]NN runs and base64 literals in a command decode to.
func decodedPowerShellPayloads(command string) []string {
	var out []string
	codes := func(text string) {
		var b strings.Builder
		for _, value := range psCharValue.FindAllString(text, -1) {
			n, err := strconv.ParseInt(value, 0, 32)
			if err != nil || n <= 0 || n > utf8.MaxRune {
				return
			}
			b.WriteRune(rune(n))
		}
		if b.Len() > 1 {
			out = append(out, b.String())
		}
	}
	for _, match := range psCharArray.FindAllStringSubmatch(command, -1) {
		codes(match[1])
	}
	for _, run := range psCharRun.FindAllString(command, -1) {
		codes(strings.ReplaceAll(strings.ToLower(run), "[char]", " "))
	}
	for _, match := range psBase64.FindAllStringSubmatch(command, -1) {
		if text := decodeBase64Text(match[1]); text != "" {
			out = append(out, text)
		}
	}
	return out
}

// decodeBase64Text decodes base64 holding UTF-16LE (as -EncodedCommand
// takes) or UTF-8 text, or returns "".
func decodeBase64Text(value string) string {
	data, err := base64.StdEncoding.DecodeString(value)
	if err != nil {
		if data, err = base64.RawStdEncoding.DecodeString(strings.TrimRight(value, "=")); err != nil {
			return ""
		}
	}
	if len(data) >= 2 && len(data)%2 == 0 && data[1] == 0 {
		units := make([]uint16, len(data)/2)
		for i := range units {
			units[i] = uint16(data[2*i]) | uint16(data[2*i+1])<<8
		}
		return string(utf16.Decode(units))
	}
	if utf8.Valid(data) {
		return string(data)
	}
	return ""
}

// shellRuntimeCodeCandidate returns shellRuntimeCode for eval or sh -c whose
// whole program is a variable: eval "$cmd", bash -c "$1".
func shellRuntimeCodeCandidate(tokens []string) string {
	if len(tokens) < 2 {
		return ""
	}
	program := tokens[1:]
	if shellWrapperBasename(tokens[0]) != "eval" {
		body, wrapped := literalShellPayload(tokens)
		if !wrapped {
			return ""
		}
		program = []string{body}
	}
	if program[0] == "" {
		return ""
	}
	for _, word := range program {
		if strings.TrimSpace(shellVariableReference.ReplaceAllString(word, "")) != "" {
			return ""
		}
	}
	return shellRuntimeCode
}

var shellVariableReference = regexp.MustCompile(`\$(?:\{[^}]*\}|[A-Za-z_][A-Za-z0-9_]*|[0-9@*#?!$-])`)
