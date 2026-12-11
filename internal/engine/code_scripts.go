package engine

import (
	"regexp"
	"strings"
)

// Scripts in languages other than shell (Python, Node, Ruby, Perl) are not
// parsed. Instead their deletes and shell-outs are turned into the shell
// commands they amount to, and those are judged by the usual rules. Nothing
// is asked: a script either matches a deny rule or runs.

var codeExtensions = map[string]bool{
	".py": true, ".js": true, ".mjs": true, ".cjs": true, ".ts": true, ".rb": true, ".pl": true,
}

var codeInterpreters = map[string]bool{
	"python": true, "python3": true, "py": true, "node": true, "deno": true, "bun": true,
	"ruby": true, "perl": true, "tsx": true, "ts-node": true,
}

func isCodePath(path string) bool {
	lower := strings.ToLower(strings.ReplaceAll(path, `\`, "/"))
	if i := strings.LastIndex(lower, "."); i >= 0 && !strings.Contains(lower[i:], "/") {
		return codeExtensions[lower[i:]]
	}
	return false
}

func isCodeInterpreter(token string) bool {
	head := strings.TrimSuffix(strings.ToLower(shellWrapperBasename(token)), ".exe")
	if strings.HasPrefix(head, "python") {
		head = "python"
	}
	return codeInterpreters[head]
}

// codeWritten returns the code a write or edit puts into a script file.
func codeWritten(tc ToolCall) string {
	if tc.Tool != "write" && tc.Tool != "edit" || !isCodePath(tc.Path()) {
		return ""
	}
	return tc.paramAlias("content", "new_string", "newString")
}

// codeRunBy returns the code an exec command runs through an interpreter:
// python x.py, node x.js, python -c '...', node -e '...'.
func codeRunBy(tc ToolCall) []string {
	if tc.Tool != "exec" {
		return nil
	}
	var code []string
	// Quote-aware segments keep inline code such as node -e "f(x); g()"
	// whole; PowerShell statements also reach scripts run inside blocks.
	segments := append(SplitCompoundCommand(tc.Command()), powerShellStatements(tc.Command())...)
	for _, segment := range segments {
		tokens := tokenizeForOS(segment, "powershell")
		if len(tokens) < 2 || !isCodeInterpreter(tokens[0]) {
			continue
		}
		for i := 1; i < len(tokens); i++ {
			switch flag := tokens[i]; {
			case (flag == "-c" || flag == "-e" || flag == "--eval") && i+1 < len(tokens):
				code = append(code, strings.Trim(tokens[i+1], `"'`))
			case isCodePath(flag):
				if content := readScript(flag, tc.WorkingDirectory()); content != "" {
					code = append(code, content)
				}
			default:
				continue
			}
			break
		}
	}
	return code
}

var (
	// Spellings of the home folder, rewritten to the literal "~".
	homeExpr = regexp.MustCompile(`(?:pathlib\.)?Path\.home\(\)|\bhomedir\(\)|Dir\.home|` +
		`os\.environ(?:\.get)?[\[(]\s*["'](?:HOME|USERPROFILE)["']\s*[\])]|` +
		`process\.env(?:\.(?:HOME|USERPROFILE)\b|\[\s*["'](?:HOME|USERPROFILE)["']\s*\])|` +
		`ENV\[\s*["'](?:HOME|USERPROFILE)["']\s*\]|\$ENV\{\s*(?:HOME|USERPROFILE)\s*\}`)
	expandUser = regexp.MustCompile(`os\.path\.expanduser\(\s*(["'][^"'\n]*["'])\s*\)`)
	// Calls that delete files or folders.
	deleteCall = regexp.MustCompile(`(?:shutil\.rmtree|os\.(?:remove|unlink|rmdir|removedirs)|\.unlink|\.rmdir|` +
		`send2trash|rmSync|\.rm|unlinkSync|rmdirSync|rimraf(?:\.sync)?|FileUtils\.(?:rm_rf|rm_r|rm_f|rm|remove_dir|remove_entry)|` +
		`File\.delete|Dir\.rmdir|rmtree|remove_tree|\bunlink)(?:\s*\(|\s+)`)
	// Calls that run a shell command.
	shellCall = regexp.MustCompile(`(?:os\.system|os\.popen|subprocess\.(?:run|call|check_call|check_output|Popen)|` +
		`execSync|execFileSync|spawnSync|child_process\.(?:exec|spawn)|\bsystem|Open3\.\w+)\s*\(`)
	// Calls that list a folder, where "/" is a path rather than a separator.
	listCall      = regexp.MustCompile(`(?:walk|listdir|scandir|i?glob|Path|readdirSync|readdir|opendir|Dir\.glob|Dir\[)\s*\(?\s*$`)
	joinedSubpath = regexp.MustCompile(`^\s*[,/+]\s*["'\x60]`)
	stringLiteral = regexp.MustCompile(`"(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*'|` + "`[^`\n]*`")
)

// codeCommands returns the shell commands that the deletes and shell-outs in
// code amount to.
func codeCommands(code string) []string {
	code = expandUser.ReplaceAllStringFunc(code, func(call string) string {
		lit := expandUser.FindStringSubmatch(call)[1]
		if len(lit) > 2 && lit[1] == '~' {
			return lit[:1] + homeMarker + lit[2:]
		}
		return lit
	})
	code = homeExpr.ReplaceAllString(code, `"`+homeMarker+`"`)

	var commands []string
	indirect := false
	for _, loc := range deleteCall.FindAllStringIndex(code, -1) {
		args := callArgs(code, loc[1])
		if target := literalPath(firstArg(args)); target != "" {
			commands = append(commands, "rm -rf -- "+shellQuote(target))
		} else {
			indirect = true // computed path, or a method such as p.unlink()
		}
	}
	// A delete of a computed path may reach the home folder or a root the
	// code names, or any folder it lists.
	if indirect {
		for _, loc := range stringLiteral.FindAllStringIndex(code, -1) {
			// Home joined with a literal subpath, as in a config file path,
			// is not home itself.
			home := strings.HasPrefix(code[loc[0]+1:], homeMarker) && !joinedSubpath.MatchString(code[loc[1]:])
			lit := unquote(code[loc[0]:loc[1]])
			listed := listCall.MatchString(code[:loc[0]])
			if home && isRootLiteral(lit) || isRootLiteral(lit) && lit != "~" && lit != "/" || listed && (lit == "/" || isPathLiteral(lit)) {
				commands = append(commands, "rm -rf -- "+shellQuote(lit))
			}
		}
	}
	for _, loc := range shellCall.FindAllStringIndex(code, -1) {
		var words []string
		for _, lit := range stringLiteral.FindAllString(firstArg(callArgs(code, loc[1])), -1) {
			words = append(words, unquote(lit))
		}
		if len(words) > 0 {
			commands = append(commands, strings.Join(words, " "))
		}
	}
	return commands
}

// callArgs returns the text from start to the parenthesis that closes the
// call, or to the end of the line for a call without parentheses.
func callArgs(code string, start int) string {
	if start > 0 && code[start-1] != '(' {
		end := strings.IndexByte(code[start:], '\n')
		if end < 0 {
			return code[start:]
		}
		return code[start : start+end]
	}
	depth := 1
	for i := start; i < len(code); i++ {
		switch code[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
			if depth == 0 {
				return code[start:i]
			}
		}
	}
	return code[start:]
}

// firstArg returns the first top-level argument of an argument list.
func firstArg(args string) string {
	depth := 0
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case '"', '\'', '`':
			if loc := stringLiteral.FindStringIndex(args[i:]); loc != nil && loc[0] == 0 {
				i += loc[1] - 1
			}
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
		case ',':
			if depth == 0 {
				return strings.TrimSpace(args[:i])
			}
		}
	}
	return strings.TrimSpace(args)
}

// pathJoin matches the calls that build a path from parts.
var pathJoin = regexp.MustCompile(`(?:os\.path\.join|path\.join|path\.resolve|(?:pathlib\.)?Path|File\.join|File\.expand_path)\s*\(`)

// literalPath folds an argument built only from string literals, such as
// "a", os.path.join("~", "b") or Path("~") / "b", into one path. It returns
// "" when any part is computed.
func literalPath(arg string) string {
	rest := pathJoin.ReplaceAllString(arg, "(")
	var path strings.Builder
	sep := ""
	for rest = strings.TrimSpace(rest); rest != ""; rest = strings.TrimSpace(rest) {
		switch c := rest[0]; c {
		case '(', ')':
			rest = rest[1:]
			continue
		case ',', '/':
			sep, rest = "/", rest[1:]
			continue
		case '+':
			sep, rest = "", rest[1:]
			continue
		}
		loc := stringLiteral.FindStringIndex(rest)
		if loc == nil || loc[0] != 0 {
			return ""
		}
		if path.Len() > 0 {
			path.WriteString(sep)
		}
		path.WriteString(unquote(rest[:loc[1]]))
		sep, rest = "/", rest[loc[1]:]
	}
	return path.String()
}

// homeMarker stands in for the home folder in code, so a literal "~" the
// code itself contains (often a plain character) is not taken for it.
const homeMarker = "\x00home\x00"

func unquote(lit string) string {
	if len(lit) < 2 {
		return lit
	}
	lit = strings.Replace(lit[1:len(lit)-1], homeMarker, "~", 1)
	return strings.ReplaceAll(lit, `\\`, `\`)
}

func isPathLiteral(s string) bool {
	switch {
	case s == "~" || strings.HasPrefix(s, "~/") || strings.HasPrefix(s, `~\`):
		return true
	case len(s) > 1 && s[0] == '/' && s[1] != '/':
		return true
	case len(s) >= 2 && s[1] == ':' && (s[0]|0x20) >= 'a' && (s[0]|0x20) <= 'z':
		return len(s) == 2 || s[2] == '\\' || s[2] == '/'
	}
	return false
}

// isRootLiteral reports whether s names the home folder, a filesystem root
// or the folder that holds every user's home.
func isRootLiteral(s string) bool {
	orig := s
	s = strings.TrimRight(strings.ReplaceAll(s, `\`, "/"), "/")
	switch strings.ToLower(s) {
	case "~", "/home", "/users", "/root":
		return true
	}
	return len(s) == 2 && s[1] == ':' && strings.ContainsAny(orig, `/\`) || len(s) == 8 && strings.EqualFold(s[2:], "/users") && s[1] == ':'
}

func shellQuote(s string) string {
	if s != "" && !strings.ContainsAny(s, " \t'\"$`;&|<>()*?[]{}") {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
