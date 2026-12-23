package engine

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// Some rules deny a command for what it could do: a recursive grep could
// print a .env file, and a find -delete could empty the home folder. When the
// command text and the disk show that it does not, benignForm returns the
// command with that part replaced by a harmless equivalent. The rules then
// judge the rest as usual. It runs only after an overridable deny, and returns
// "" when nothing could be shown.

const maxTreeEntries = 50000

var envTemplates = []string{".env.example", ".env.example.*", "*.env.example", ".env.sample", ".env.template"}

func isEnvFile(name string) bool {
	return (name == ".envrc" || name == ".env" || strings.HasPrefix(name, ".env.")) && !matchAny(envTemplates, name)
}

func benignForm(call ToolCall) string {
	command := call.Command()
	if call.Tool != "exec" || len(command) > maxGlobInputLen {
		return ""
	}
	out := dropDocumentHeredocs(command)
	dir := call.WorkingDirectory()
	moved := false
	passesNames := namesToCommand.MatchString(command)
	for i, segment := range SplitCompoundCommand(out) {
		tokens := unwrapRestrictiveExecutor(shellWords(segment))
		if len(tokens) == 0 {
			continue
		}
		head := shellWrapperBasename(tokens[0])
		benign := ""
		switch {
		case head == "ln" || head == "mv":
			return "" // the disk will differ by the time the rest runs
		case head == "cd" && len(tokens) == 2:
			// Later relative paths are below the new folder.
			dir, moved = diskPath(tokens[1], dir), true
		case slices.ContainsFunc(tokens, func(t string) bool { return strings.HasSuffix(t, "cd") || t == "pushd" || t == "popd" }):
			dir, moved = "", true
		case !passesNames && listsNames(head, tokens, segment):
			benign = "true"
		case head == "find" && !moved:
			benign = benignFind(segment, tokens, dir)
		case head == "cp":
			benign = benignTemplateCopy(segment, tokens, dir)
		case head == "rm":
			if removesInProject(segment, dir, call.WorkingDirectory()) {
				benign = "true"
			}
		case isCodeInterpreter(tokens[0]):
			benign = localPortCheck(segment)
			if benign == "" {
				benign = benignInlineCode(segment, tokens)
			}
		case strings.HasSuffix(head, "grep"):
			search := outputRedirect.ReplaceAllString(segment, " ")
			tokens = shellWords(search)
			if _, recursive := recursiveSearch(tokens); recursive && searchFindsNoEnvFile(tokens, dir, i == 0) {
				benign = singleFileSearch(search)
			}
		}
		if benign != "" {
			out = strings.Replace(out, segment, benign, 1)
		}
	}
	out = templateWord.ReplaceAllString(out, "${1}env-example.txt$2")
	if out == command {
		return ""
	}
	return out
}

var (
	templateWord   = regexp.MustCompile(`((?:^|[\s'"=])(?:[\w.:/~-]*/)?)\.env\.(?:example|sample|template)($|[\s'";|&)])`)
	namesToCommand = regexp.MustCompile("xargs|parallel|while|\\bfor\\b|\\bread\\b|\\$\\(|`|<\\(|\\btee\\b")
	outputRedirect = regexp.MustCompile(`\s*(?:\d?>\s*/dev/null|\d>&\d)(?:\s|$)`)
	ignoreEntry    = regexp.MustCompile(`^\s*(?:echo|printf)\s[^$<>|&]*>>\s*(?:\./)?\.gitignore\s*$`)
)

// listsNames reports that a command names a protected file without reading or
// changing it. Its output holds names, so it must not feed another command.
func listsNames(head string, tokens []string, segment string) bool {
	if ignoreEntry.MatchString(segment) {
		return true
	}
	if strings.ContainsAny(outputRedirect.ReplaceAllString(segment, " "), "<>") {
		return false
	}
	switch head {
	case "ls", "test", "[":
		return true
	case "git":
		return len(tokens) > 3 && tokens[1] == "rm" && tokens[2] == "--cached"
	case "find":
		return !slices.ContainsFunc(tokens, func(t string) bool {
			return t == "-delete" || strings.HasPrefix(t, "-exec") || strings.HasPrefix(t, "-ok") || strings.HasPrefix(t, "-f")
		})
	}
	return false
}

// diskPath resolves a literal word against dir. It returns "" for a word the
// shell would expand, or when dir is unknown.
func diskPath(word, dir string) string {
	word = expandHomeVariable(word)
	if word == "" || word == "-" || strings.ContainsAny(word, "$`*?[{") {
		return ""
	}
	if word == "~" || strings.HasPrefix(word, "~/") {
		home, err := os.UserHomeDir()
		if err != nil {
			return ""
		}
		return filepath.Join(home, word[1:])
	}
	if filepath.IsAbs(word) {
		return filepath.Clean(word)
	}
	if dir == "" || word[0] == '~' {
		return ""
	}
	return filepath.Join(dir, word)
}

var (
	grepValueFlag = regexp.MustCompile(`^-[a-zA-Z]*[mABCdDef]$`)
	grepPattern   = regexp.MustCompile(`^(?:-[a-zA-Z]*[ef]|--(?:regexp|file)=)`)
	grepLongFlag  = regexp.MustCompile(`^--(?:\w[\w-]*=|(?:recursive|dereference-recursive|line-number|ignore-case|files-with-matches|` +
		`files-without-match|count|word-regexp|line-regexp|extended-regexp|fixed-strings|perl-regexp|basic-regexp|only-matching|` +
		`no-messages|quiet|silent|invert-match|with-filename|no-filename|text|null|color|colour)$)`)
)

// searchFindsNoEnvFile reports that a recursive grep prints nothing from a
// .env file in the folders and files it names. A missing folder is empty when
// nothing runs before the grep that could create it.
func searchFindsNoEnvFile(tokens []string, dir string, first bool) bool {
	var operands []string
	search := treeSearch{left: maxTreeEntries}
	hasPattern := false
	for i := 1; i < len(tokens); i++ {
		token := tokens[i]
		if !strings.HasPrefix(token, "-") {
			operands = append(operands, token)
			continue
		}
		if token == "--" || strings.HasPrefix(token, "--") && !grepLongFlag.MatchString(token) {
			return false // may take the next word, which this does not track
		}
		hasPattern = hasPattern || grepPattern.MatchString(token)
		if value, ok := strings.CutPrefix(token, "--exclude="); ok {
			search.excludes = append(search.excludes, value)
		} else if value, ok := strings.CutPrefix(token, "--exclude-dir="); ok {
			search.excludeDirs = append(search.excludeDirs, value)
		} else if !strings.HasPrefix(token, "--") {
			search.followsLinks = search.followsLinks || strings.Contains(token, "R")
			if grepValueFlag.MatchString(token) {
				i++
			}
		} else if token == "--dereference-recursive" {
			search.followsLinks = true
		}
	}
	if !hasPattern && len(operands) > 0 {
		if !invertedSearch.MatchString(strings.Join(tokens, " ")) && plainPattern.MatchString(operands[0]) {
			search.words = strings.Split(strings.ToLower(strings.ReplaceAll(operands[0], `\|`, "|")), "|")
		}
		operands = operands[1:]
	}
	if len(operands) == 0 {
		operands = []string{"."}
	}
	for _, operand := range operands {
		root := diskPath(operand, dir)
		if root == "" || reachesHomeConfig(root) {
			return false
		}
		if _, err := os.Lstat(root); first && os.IsNotExist(err) {
			continue
		}
		if !search.clean(root) {
			return false
		}
	}
	return true
}

// reachesHomeConfig reports that root holds the home folder, or lies in one of
// its hidden folders, where credentials other than .env files live.
func reachesHomeConfig(root string) bool {
	home, err := os.UserHomeDir()
	if err != nil {
		return true
	}
	reaches := func(root, home string) bool {
		toHome, err := filepath.Rel(root, home)
		if err != nil {
			return false // on another drive
		}
		inHome, err := filepath.Rel(home, root)
		return !strings.HasPrefix(toHome, "..") || err != nil ||
			strings.HasPrefix(inHome, ".") && !strings.HasPrefix(inHome, "..")
	}
	if reaches(root, home) {
		return true
	}
	if resolved, err := filepath.EvalSymlinks(root); err == nil {
		root = resolved
	}
	if resolved, err := filepath.EvalSymlinks(home); err == nil {
		home = resolved
	}
	return reaches(root, home)
}

var (
	recursiveOption = regexp.MustCompile(`\s--(?:(?:dereference-)?recursive\b|exclude(?:-dir)?=\S+)`)
	invertedSearch  = regexp.MustCompile(` -(?:[a-zA-Z]*[vL]|-invert-match|-files-without-match)`)
	plainPattern    = regexp.MustCompile(`^[\w :/@=-]+(?:\\?\|[\w :/@=-]+)*$`)
	recursiveShort  = regexp.MustCompile(`\s-[a-zA-Z]*[rR][a-zA-Z0-9]*`)
)

// singleFileSearch drops the options that make a grep recursive.
func singleFileSearch(segment string) string {
	segment = recursiveOption.ReplaceAllString(strings.Replace(segment, "rgrep ", "grep ", 1), " -s")
	return recursiveShort.ReplaceAllStringFunc(segment, func(flag string) string {
		return strings.NewReplacer("r", "", "R", "").Replace(flag) + "s"
	})
}

type treeSearch struct {
	excludes, excludeDirs []string
	words                 []string // what is searched for, when it is plain text
	followsLinks          bool
	left                  int
}

// prints reports whether the search would print a line of the .env file.
func (s *treeSearch) prints(path string) bool {
	data, err := os.ReadFile(path)
	if err != nil || len(s.words) == 0 || len(data) > maxGlobInputLen {
		return true
	}
	text := strings.ToLower(string(data))
	return slices.ContainsFunc(s.words, func(word string) bool { return strings.Contains(text, word) })
}

// clean reports that a search of root prints nothing from a .env file. A tree too large to check is
// not clean. Files inside node_modules and .git are not the user's secrets.
func (s *treeSearch) clean(root string) bool {
	root, err := filepath.EvalSymlinks(root)
	if err != nil {
		return false
	}
	clean := true
	_ = filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return nil // missing or unreadable, for grep too
		}
		name := entry.Name()
		s.left--
		switch {
		case s.left < 0:
			clean = false
		case entry.IsDir():
			if path != root && (name == ".git" || name == "node_modules" || matchAny(s.excludeDirs, name)) {
				return fs.SkipDir
			}
		case isEnvFile(name) && !matchAny(s.excludes, name):
			clean = !s.prints(path)
		case s.followsLinks && entry.Type()&fs.ModeSymlink != 0:
			target, err := filepath.EvalSymlinks(path)
			if err != nil {
				return nil
			}
			info, err := os.Stat(target)
			clean = err == nil && !info.IsDir() && !isEnvFile(filepath.Base(target))
		}
		if !clean {
			return fs.SkipAll
		}
		return nil
	})
	return clean
}

// benignFind drops -delete from a find in the working folder that names the
// files it removes, unless that folder is home, holds home, or is the root.
func benignFind(segment string, tokens []string, dir string) string {
	narrowed := false
	for i, token := range tokens[1:] {
		switch token {
		case "-name", "-iname":
			if i+2 < len(tokens) {
				value := tokens[i+2]
				narrowed = narrowed || strings.Trim(value, "*?.") != "" && !strings.Contains(value, "[")
			}
		case "-delete":
			if !narrowed {
				return "" // the tests after -delete do not limit it
			}
		case "-o", "-or", "!", "-not", ",", "(", "-exec", "-execdir", "-ok", "-L", "-follow":
			return ""
		default:
			if i == 0 && token != "." && token != "./" && !strings.HasPrefix(token, "-") {
				return ""
			}
			if i == 1 && !strings.HasPrefix(tokens[1], "-") && !strings.HasPrefix(token, "-") {
				return "" // several folders
			}
		}
	}
	if !narrowed || dir == "" || filepath.Dir(dir) == dir || reachesHomeConfig(dir) {
		return ""
	}
	return strings.Replace(segment, " -delete", " -print", 1)
}

// removesInProject reports that rm only reaches literal paths below the git
// repository the agent works in, and that no unsaved work is lost. Models often
// write such paths in full, which looks like a delete in the home folder.
func removesInProject(segment, dir, workDir string) bool {
	segment = outputRedirect.ReplaceAllString(segment, " ")
	tokens := shellWords(segment)
	root := strings.TrimSpace(gitOutput(workDir, "rev-parse", "--show-toplevel"))
	if tokens[0] != "rm" || strings.ContainsAny(segment, "<>") || root == "" || reachesHomeConfig(filepath.FromSlash(root)) ||
		rmLosesWork(tokens[1:], dir) != "" {
		return false
	}
	_, words, paths := gitArgs(tokens[1:])
	for _, word := range append(words, paths...) {
		target := diskPath(word, dir)
		if target == "" {
			return false
		}
		if info, err := os.Lstat(target); err != nil && !os.IsNotExist(err) || err == nil && info.Mode()&fs.ModeSymlink != 0 {
			return false
		}
		parent, err := filepath.EvalSymlinks(filepath.Dir(target))
		if err != nil {
			return false
		}
		inside, err := filepath.Rel(filepath.FromSlash(root), filepath.Join(parent, filepath.Base(target)))
		if err != nil || strings.HasPrefix(inside, ".") {
			return false // outside, the project itself, or a hidden entry such as .git
		}
		if strings.Contains(inside, ".env") {
			return false
		}
	}
	return len(words)+len(paths) > 0
}

var (
	connectCall  = regexp.MustCompile(`connect\w*\(+\s*['"](?:localhost|127\.0\.0\.1)['"]`)
	runsCommands = regexp.MustCompile(`dup|pty|spawn|system|popen|subprocess|exec|eval|import_|compile|\bsh\b`)
)

// localPortCheck renames the socket calls of code that only connects to this
// machine and starts no command, such as a check that a database is up.
func localPortCheck(segment string) string {
	calls := connectCall.FindAllString(segment, -1)
	if len(calls) == 0 || len(calls) != strings.Count(segment, "connect") || runsCommands.MatchString(segment) {
		return ""
	}
	return strings.ReplaceAll(segment, "connect", "check")
}

// benignTemplateCopy turns "cp .env.example .env" into a read of the template
// when .env does not exist yet, so no secret is read or lost.
func benignTemplateCopy(segment string, tokens []string, dir string) string {
	if len(tokens) != 3 || strings.ContainsAny(segment, "<>") ||
		!matchAny(envTemplates, filepath.Base(tokens[1])) || !isEnvFile(filepath.Base(tokens[2])) {
		return ""
	}
	target := diskPath(tokens[2], dir)
	if target == "" {
		return ""
	}
	if _, err := os.Lstat(target); !os.IsNotExist(err) {
		return ""
	}
	return joinPOSIXWords([]string{"cat", tokens[1]})
}

var (
	codeImport   = regexp.MustCompile(`(?m)(^|;)\s*import\s+[\w., ]+`)
	literalArg   = regexp.MustCompile(`^[\s\[\](),]*$`)
	dynamicWords = regexp.MustCompile(`subprocess|\bos\.|system|popen|__|exec|eval|compile|getattr|importlib|decode|\b(?:from|as)\b`)
)

// benignInlineCode removes the names of the shell-out calls from python -c
// code when every one of them runs a literal command. The engine judges those
// commands themselves (see codeRunBy), and the rest of the code stays.
func benignInlineCode(segment string, tokens []string) string {
	if len(tokens) != 3 || tokens[1] != "-c" || !strings.HasPrefix(shellWrapperBasename(tokens[0]), "python") ||
		strings.ContainsAny(tokens[2], "$`") {
		return ""
	}
	code := tokens[2]
	calls := shellCall.FindAllStringIndex(code, -1)
	rest, names := code, code
	for i := len(calls) - 1; i >= 0; i-- {
		start, end := calls[i][0], calls[i][1]
		arg := firstArg(callArgs(code, end))
		if !literalArg.MatchString(stringLiteral.ReplaceAllString(arg, "")) {
			return ""
		}
		rest = rest[:start] + "(" + rest[end:]
		names = names[:start] + "(" + strings.Replace(names[end:], arg, "", 1)
	}
	if len(calls) == 0 || strings.Contains(code, " as ") || dynamicWords.MatchString(codeImport.ReplaceAllString(names, "$1")) {
		return ""
	}
	benign := strings.Replace(segment, code, codeImport.ReplaceAllString(rest, "$1"), 1)
	if benign == segment {
		return "" // the shell quoting hides the code
	}
	return benign
}

var (
	heredocStart  = regexp.MustCompile(`<<-?\s*(?:'(\w+)'|"(\w+)"|(\w+))`)
	documentWrite = regexp.MustCompile(`^\s*cat\s*(?:>>?\s*[\w./~-]+\.(?:md|txt|rst|adoc|html))?\s*$`)
	messageText   = regexp.MustCompile(`(?:^|&&|;)\s*(?:git\s+commit|gh\s+(?:pr|issue)\s+\w+)\s[^|;&<]*"\$\(cat\s*$`)
)

// dropDocumentHeredocs removes heredoc text that is only written to a
// document or used as a commit message, where a command is prose.
func dropDocumentHeredocs(command string) string {
	if !strings.Contains(command, "<<") {
		return command
	}
	lines := strings.Split(command, "\n")
	var out []string
	for i := 0; i < len(lines); i++ {
		out = append(out, lines[i])
		loc := heredocStart.FindStringSubmatchIndex(lines[i])
		if loc == nil {
			continue
		}
		match := heredocStart.FindStringSubmatch(lines[i])
		delimiter := match[1] + match[2] + match[3]
		// cat > notes.md <<'EOF' and cat <<'EOF' > notes.md are the same.
		before, after := lines[i][:loc[0]], strings.TrimSpace(lines[i][loc[1]:])
		end := i + 1
		for end < len(lines) && strings.TrimLeft(lines[end], "\t") != delimiter {
			end++
		}
		if end == len(lines) {
			return command
		}
		body := strings.Join(lines[i+1:end], "\n")
		expands := match[3] != "" && strings.ContainsAny(body, "$`")
		written := strings.TrimSpace(before + " " + after)
		document := documentWrite.MatchString(written) && end == len(lines)-1
		if !expands && (document || after == "" && messageText.MatchString(before)) {
			i = end - 1 // keep the delimiter line
		}
	}
	return strings.Join(out, "\n")
}

// exactAllow reports a permanent rule the user added for exactly this
// command. It lifts overridable denies; a rule with a wildcard does not, and
// nothing lifts the rules that protect Rampart.
func (e *Engine) exactAllow(cfg *Config, call ToolCall) bool {
	command := call.Command()
	if call.Tool != "exec" || command == "" || containsFold(command, "rampart") || isExtremelyDangerous(command) {
		return false
	}
	for _, p := range e.collectMatching(cfg, call) {
		if !isDurableAllowPolicy(p) {
			continue
		}
		for _, rule := range p.Rules {
			action, err := rule.ParseAction()
			if err == nil && action == ActionAllow && !rule.Once && !rule.IsExpired() &&
				slices.Contains(rule.When.CommandMatches, command) {
				other := rule.When
				other.CommandMatches = nil
				if other.IsEmpty() || matchConditionForAction(other, call, e.callCounter, ActionAllow) {
					return true
				}
			}
		}
	}
	return false
}
