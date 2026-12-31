// Copyright 2026 The Rampart Authors
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package engine

import (
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"unicode"
)

// ansiEscapeRE matches ANSI escape sequences (CSI and simple ESC[...m).
var ansiEscapeRE = regexp.MustCompile(`\x1b\[[0-9;]*[a-zA-Z]`)

var (
	timeoutDurationRE = regexp.MustCompile(`^(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[smhd])?$`)
	stdbufModeRE      = regexp.MustCompile(`^(?:0|L|B|[0-9]+(?:[kKmMgGtTpPeEzZyY](?:i?[bB])?)?)$`)
)

// ExtractSubcommands extracts commands embedded inside $(...), backticks,
// and eval "..." wrappers. It returns all extracted inner commands. This
// handles one level of nesting for $(...) — e.g. $(echo $(whoami)) yields
// both "echo $(whoami)" and "whoami". It does not attempt to handle deeply
// adversarial nesting; 90% coverage is the goal.
// SanitizeCommand strips null bytes, ANSI escape sequences, and non-printable
// control characters (except \t and \n) from a command string. This prevents
// evasion via invisible characters that shells may ignore but policy matching
// would see as different bytes.
func SanitizeCommand(cmd string) string {
	// Strip ANSI escape sequences first.
	cmd = ansiEscapeRE.ReplaceAllString(cmd, "")

	var b strings.Builder
	b.Grow(len(cmd))
	for _, r := range cmd {
		// Skip null bytes.
		if r == 0 {
			continue
		}
		// Keep tabs and newlines.
		if r == '\t' || r == '\n' {
			b.WriteRune(r)
			continue
		}
		// Skip other control characters (0x01-0x1f).
		if r < 0x20 {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// maxSubcommandDepth bounds nested $(...), backtick, process-substitution and
// eval extraction. Every extracted level is matched again by each command
// rule, so analysis cost grows steeply with depth. EvaluateWith denies commands
// nested deeper than this before matching; real commands stay well below it.
const maxSubcommandDepth = 8

func ExtractSubcommands(cmd string) []string {
	results, _ := extractSubcommands(cmd, 0)
	return results
}

// subcommandDepthExceeded reports whether cmd nests substitutions or eval
// deeper than maxSubcommandDepth.
func subcommandDepthExceeded(cmd string) bool {
	_, overflow := extractSubcommands(cmd, 0)
	return overflow
}

func extractSubcommands(cmd string, level int) ([]string, bool) {
	if level > maxSubcommandDepth {
		return nil, true
	}
	cmd = SanitizeCommand(cmd)
	var results []string
	overflow := false
	collect := func(found []string, exceeded bool) {
		results = append(results, found...)
		overflow = overflow || exceeded
	}

	// Extract $(...) substitutions (handling nested parens).
	collect(extractDollarParen(cmd, level))

	// Extract backtick substitutions.
	collect(extractBackticks(cmd, level))

	// Extract eval arguments.
	collect(extractEval(cmd, level))

	// Extract process substitutions <(...) and >(...).
	collect(extractProcessSubstitution(cmd, level))

	return results, overflow
}

// extractProcessSubstitution finds <(...) and >(...) in cmd and returns inner commands.
func extractProcessSubstitution(cmd string, level int) ([]string, bool) {
	var results []string
	overflow := false
	i := 0
	for i < len(cmd)-1 {
		if (cmd[i] == '<' || cmd[i] == '>') && cmd[i+1] == '(' {
			depth := 1
			start := i + 2
			j := start
			for j < len(cmd) && depth > 0 {
				if cmd[j] == '(' {
					depth++
				} else if cmd[j] == ')' {
					depth--
					if depth == 0 {
						inner := strings.TrimSpace(cmd[start:j])
						if inner != "" {
							results = append(results, inner)
							nested, exceeded := extractSubcommands(inner, level+1)
							results = append(results, nested...)
							overflow = overflow || exceeded
						}
					}
				}
				j++
			}
			i = j
		} else {
			i++
		}
	}
	return results, overflow
}

// extractDollarParen finds all $(...) in cmd and returns the inner commands.
// It handles nested parentheses by counting depth.
func extractDollarParen(cmd string, level int) ([]string, bool) {
	var results []string
	overflow := false
	i := 0
	for i < len(cmd)-1 {
		if cmd[i] == '$' && cmd[i+1] == '(' {
			// Find matching close paren.
			depth := 1
			start := i + 2
			j := start
			for j < len(cmd) && depth > 0 {
				if j+1 < len(cmd) && cmd[j] == '$' && cmd[j+1] == '(' {
					depth++
					j += 2
					continue
				}
				if cmd[j] == ')' {
					depth--
					if depth == 0 {
						inner := strings.TrimSpace(cmd[start:j])
						if inner != "" {
							results = append(results, inner)
							// Recurse to find nested subcommands.
							nested, exceeded := extractSubcommands(inner, level+1)
							results = append(results, nested...)
							overflow = overflow || exceeded
						}
					}
					j++
					continue
				}
				j++
			}
			i = j
		} else {
			i++
		}
	}
	return results, overflow
}

// extractBackticks finds all `...` in cmd and returns the inner commands.
func extractBackticks(cmd string, level int) ([]string, bool) {
	var results []string
	overflow := false
	i := 0
	for i < len(cmd) {
		if cmd[i] == '`' {
			j := i + 1
			for j < len(cmd) && cmd[j] != '`' {
				j++
			}
			if j < len(cmd) {
				inner := strings.TrimSpace(cmd[i+1 : j])
				if inner != "" {
					results = append(results, inner)
					nested, exceeded := extractSubcommands(inner, level+1)
					results = append(results, nested...)
					overflow = overflow || exceeded
				}
				i = j + 1
			} else {
				// Unclosed backtick — skip.
				i++
			}
		} else {
			i++
		}
	}
	return results, overflow
}

// extractEval detects eval "..." or eval '...' and extracts the argument.
func extractEval(cmd string, level int) ([]string, bool) {
	var results []string
	overflow := false
	// Tokenize to find "eval" as a command.
	trimmed := strings.TrimSpace(cmd)
	// Strip env var prefixes to find eval.
	tokens := tokenize(trimmed)
	start := 0
	for start < len(tokens) && isEnvAssignment(tokens[start]) {
		start++
	}
	tokens = tokens[start:]
	if len(tokens) >= 2 && tokens[0] == "eval" {
		inner := strings.Join(tokens[1:], " ")
		if inner != "" {
			results = append(results, inner)
			nested, exceeded := extractSubcommands(inner, level+1)
			results = append(results, nested...)
			overflow = overflow || exceeded
		}
	}
	return results, overflow
}

// SplitCompoundCommand splits a shell command on unquoted &, &&, ||, ;, and |
// operators, returning each segment trimmed. Escaped or quoted delimiters
// are not split on.
func SplitCompoundCommand(cmd string) []string {
	// Tool calls describe the command language chosen by the agent, not the OS
	// running Rampart. Agents routinely invoke bash/sh through Git Bash, WSL,
	// containers, and remote shells from a Windows host. Treat the unwrapped
	// command as POSIX shell syntax; explicit cmd.exe wrappers switch their own
	// inner tokenization to Windows semantics in normalizeSegmentForOS.
	return splitCompoundCommandForOS(cmd, "posix")
}

// splitCompoundCommandForOS exposes shell-specific parsing to cross-platform
// tests. cmd.exe uses caret (not backslash) escaping, does not treat single
// quotes as quoting, and parses &> as a command separator followed by an output
// redirect. POSIX shells treat &> as a combined redirection operator.
func splitCompoundCommandForOS(cmd, goos string) []string {
	var segments []string
	var cur strings.Builder
	i := 0
	inSingle := false
	inDouble := false
	escaped := false

	for i < len(cmd) {
		ch := cmd[i]

		if escaped {
			cur.WriteByte(ch)
			escaped = false
			i++
			continue
		}

		if goos == "windows" && ch == '^' {
			cur.WriteByte(ch)
			if i+1 < len(cmd) {
				cur.WriteByte(cmd[i+1])
				i += 2
			} else {
				i++
			}
			continue
		}

		if goos != "windows" && ch == '\\' && !inSingle {
			cur.WriteByte(ch)
			escaped = true
			i++
			continue
		}

		if goos != "windows" && ch == '\'' && !inDouble {
			inSingle = !inSingle
			cur.WriteByte(ch)
			i++
			continue
		}

		if ch == '"' && !inSingle {
			inDouble = !inDouble
			cur.WriteByte(ch)
			i++
			continue
		}

		if inSingle || inDouble {
			cur.WriteByte(ch)
			i++
			continue
		}

		// Check for &&, ||
		if i+1 < len(cmd) {
			two := cmd[i : i+2]
			if two == "&&" || two == "||" {
				s := strings.TrimSpace(cur.String())
				if s != "" {
					segments = append(segments, s)
				}
				cur.Reset()
				i += 2
				continue
			}
		}

		// A single ampersand is a command separator in POSIX shells and cmd.exe.
		// Descriptor redirects such as 2>&1 and <&0 are not separators. POSIX
		// combined redirects (&> and &>>) stay intact; cmd.exe treats their
		// ampersand as a separator.
		if ch == '&' && !isAmpersandRedirect(cmd, i, goos) {
			s := strings.TrimSpace(cur.String())
			if s != "" {
				segments = append(segments, s)
			}
			cur.Reset()
			i++
			continue
		}

		// Check for ; and |
		// Pipe splits for independent evaluation of each command in the pipeline.
		if ch == '|' {
			s := strings.TrimSpace(cur.String())
			if s != "" {
				segments = append(segments, s)
			}
			cur.Reset()
			i++
			continue
		}

		// Newline as command separator (unquoted).
		if ch == '\n' {
			s := strings.TrimSpace(cur.String())
			if s != "" {
				segments = append(segments, s)
			}
			cur.Reset()
			i++
			continue
		}

		if ch == ';' {
			s := strings.TrimSpace(cur.String())
			if s != "" {
				segments = append(segments, s)
			}
			cur.Reset()
			i++
			continue
		}

		cur.WriteByte(ch)
		i++
	}

	s := strings.TrimSpace(cur.String())
	if s != "" {
		segments = append(segments, s)
	}
	return segments
}

func isAmpersandRedirect(cmd string, i int, goos string) bool {
	if i > 0 && (cmd[i-1] == '>' || cmd[i-1] == '<') {
		return true
	}
	return goos != "windows" && i+1 < len(cmd) && cmd[i+1] == '>'
}

// NormalizeCommand takes a raw shell command string and returns a normalized
// version with shell metacharacter obfuscation removed. This handles the
// common evasion techniques:
//   - Quote stripping: 'rm' → rm, "rm" → rm
//   - Backslash removal: r\m → rm
//   - Env var prefix stripping: FOO=bar rm → rm
//   - Compound commands: each segment normalized independently, joined with " && "
//
// This is intentionally not a full bash parser — it handles the 90% case
// to prevent trivial policy evasion.
func NormalizeCommand(cmd string) string {
	// Normalization follows the command's shell language rather than the host
	// OS. A Windows runner can receive POSIX commands from Git Bash, WSL, SSH,
	// containers, or an agent harness. Host-based tokenization would preserve
	// POSIX quote/backslash evasions and make policy behavior platform-dependent.
	return normalizeCommandForOS(cmd, "posix")
}

func normalizeCommandForOS(cmd, goos string) string {
	cmd = SanitizeCommand(cmd)
	cmd = strings.TrimSpace(cmd)
	if cmd == "" {
		return ""
	}

	segments := splitCompoundCommandForOS(cmd, goos)
	if len(segments) == 0 {
		return ""
	}

	normalized := make([]string, 0, len(segments))
	for _, seg := range segments {
		n := normalizeSegmentForOS(seg, goos)
		if n != "" {
			normalized = append(normalized, n)
		}
	}

	return strings.Join(normalized, " && ")
}

func normalizeSegmentForOS(seg, goos string) string {
	seg = strings.TrimSpace(seg)
	if seg == "" {
		return ""
	}

	tokenOS := goos
	switch {
	case looksLikeCmdWrapper(seg):
		tokenOS = "windows"
	case looksLikePOSIXShellWrapper(seg):
		tokenOS = "posix"
	case looksLikePowerShellWrapper(seg):
		tokenOS = "powershell"
	}
	tokens := tokenizeForOS(seg, tokenOS)
	if len(tokens) == 0 {
		return ""
	}
	if tokenOS == "windows" {
		tokens = removeCmdCarets(tokens)
	}

	tokens = unwrapCommandTokensForOS(tokens, tokenOS)
	tokens = stripLeadingRedirections(tokens)
	if len(tokens) == 0 {
		return ""
	}

	return strings.Join(tokens, " ")
}

// unwrapCommandTokens repeatedly strips leading env assignments, transparent
// POSIX executors, and shell -c wrappers until the token stream stops changing.
// This catches nested forms like `env -i bash -c 'FOO=bar exec sh -c whoami'`.
func unwrapCommandTokensForOS(tokens []string, goos string) []string {
	for {
		next := stripLeadingEnvAssignments(tokens)
		if goos == "posix" {
			next = stripPOSIXTransparentExecutorOnce(next)
		}
		next, nextOS := stripShellWrapperOnceForOS(next, goos)
		if strSlicesEqual(next, tokens) {
			return next
		}
		tokens = next
		goos = nextOS
	}
}

// stripPOSIXTransparentExecutorOnce exposes the command executed by common
// shell builtins/utilities. Unknown or query-only options stay untouched so
// normalization cannot turn a non-executing invocation into a granting match.
func stripPOSIXTransparentExecutorOnce(tokens []string) []string {
	if len(tokens) < 2 {
		return tokens
	}
	name := filepath.Base(strings.ReplaceAll(tokens[0], "\\", "/"))
	switch name {
	case "command":
		i := 1
		for i < len(tokens) {
			switch tokens[i] {
			case "--":
				i++
				if i < len(tokens) {
					return tokens[i:]
				}
				return tokens
			case "-p":
				i++
			case "-v", "-V":
				return tokens
			default:
				if strings.HasPrefix(tokens[i], "-") {
					return tokens
				}
				return tokens[i:]
			}
		}
	case "exec":
		i := 1
		for i < len(tokens) {
			token := tokens[i]
			switch token {
			case "--":
				i++
			case "-a":
				if i+1 >= len(tokens) {
					return tokens
				}
				i += 2
			default:
				if isExecFlag(token) {
					i++
					continue
				}
				if strings.HasPrefix(token, "-") {
					return tokens
				}
				return tokens[i:]
			}
			if i < len(tokens) && token == "--" {
				return tokens[i:]
			}
		}
	case "builtin":
		return tokens[1:] // builtin NAME runs the shell builtin NAME
	case "env":
		return stripPOSIXEnvUtility(tokens)
	case "nohup":
		return stripPOSIXNohup(tokens)
	case "nice":
		return stripPOSIXNice(tokens)
	case "timeout":
		return stripPOSIXTimeout(tokens)
	case "setsid":
		return stripPOSIXSetsid(tokens)
	case "stdbuf":
		return stripPOSIXStdbuf(tokens)
	case "time":
		return stripPOSIXTime(tokens)
	}
	return tokens
}

// stripPOSIXTime exposes the command run by the shell `time` keyword or the
// time(1) utility. Only reporting options are skipped; an unknown option or
// an output file (-o, --output) leaves the tokens unchanged, because writing
// that file is an effect of its own and must not be allowed as the command.
func stripPOSIXTime(tokens []string) []string {
	i := 1
	for i < len(tokens) {
		token := tokens[i]
		switch {
		case token == "--":
			i++
			if i < len(tokens) {
				return tokens[i:]
			}
			return tokens
		case token == "-p" || token == "-l" || token == "-v" || token == "-a" || token == "-q" ||
			token == "--portability" || token == "--verbose" || token == "--append" || token == "--quiet":
			i++
		case token == "-o" || token == "--output" || strings.HasPrefix(token, "--output="):
			return tokens
		case token == "-f" || token == "--format":
			if i+1 >= len(tokens) {
				return tokens
			}
			i += 2
		case strings.HasPrefix(token, "--format="):
			i++
		case strings.HasPrefix(token, "-"):
			return tokens
		default:
			return tokens[i:]
		}
	}
	return tokens
}

func isExecFlag(token string) bool {
	if len(token) < 2 || token[0] != '-' || token == "--" {
		return false
	}
	for _, flag := range token[1:] {
		if flag != 'c' && flag != 'l' {
			return false
		}
	}
	return true
}

func stripPOSIXEnvUtility(tokens []string) []string {
	return stripPOSIXEnvUtilityMode(tokens, false)
}

// stripPOSIXEnvUtilityMode returns the command env runs. With altPathTransparent
// false, an -P (altpath) option leaves the tokens unchanged; deny and ask
// candidates pass true to see the command anyway.
func stripPOSIXEnvUtilityMode(tokens []string, altPathTransparent bool) []string {
	i := 1
	for i < len(tokens) {
		token := tokens[i]
		switch {
		case token == "--":
			i++
			for i < len(tokens) && isEnvAssignment(tokens[i]) {
				i++
			}
			if i < len(tokens) {
				return tokens[i:]
			}
			return tokens
		case token == "-i" || token == "--ignore-environment" ||
			token == "-0" || token == "--null" || token == "-v" || token == "--debug":
			i++
		case token == "-u" || token == "--unset" || token == "-C" ||
			token == "--chdir" || token == "--argv0":
			if i+1 >= len(tokens) {
				return tokens
			}
			i += 2
		case strings.HasPrefix(token, "--unset=") ||
			strings.HasPrefix(token, "--chdir=") ||
			strings.HasPrefix(token, "--argv0="):
			i++
		case strings.HasPrefix(token, "-u") && len(token) > 2 &&
			!strings.ContainsRune(strings.TrimPrefix(token, "-u"), '='):
			// BSD env accepts the option argument without intervening
			// whitespace (for example, -uRAMPART_MODE).
			i++
		case strings.HasPrefix(token, "-C") && len(token) > 2:
			// Likewise, -C/tmp is the attached form of -C /tmp.
			i++
		case token == "-S" || token == "--split-string":
			if i+1 >= len(tokens) {
				return tokens
			}
			expanded := tokenizeForOS(tokens[i+1], "posix")
			if len(expanded) == 0 {
				return tokens
			}
			rewritten := append([]string{tokens[0]}, tokens[1:i]...)
			rewritten = append(rewritten, expanded...)
			rewritten = append(rewritten, tokens[i+2:]...)
			return rewritten
		case strings.HasPrefix(token, "--split-string="):
			expanded := tokenizeForOS(strings.TrimPrefix(token, "--split-string="), "posix")
			if len(expanded) == 0 {
				return tokens
			}
			rewritten := append([]string{tokens[0]}, tokens[1:i]...)
			rewritten = append(rewritten, expanded...)
			rewritten = append(rewritten, tokens[i+1:]...)
			return rewritten
		case strings.HasPrefix(token, "-S") && len(token) > 2:
			expanded := tokenizeForOS(strings.TrimPrefix(token, "-S"), "posix")
			if len(expanded) == 0 {
				return tokens
			}
			rewritten := append([]string{tokens[0]}, tokens[1:i]...)
			rewritten = append(rewritten, expanded...)
			rewritten = append(rewritten, tokens[i+1:]...)
			return rewritten
		case isEnvAssignment(token):
			i++
		default:
			consumesNext, ok := envShortOptions(token)
			if ok && envClusterSetsAltPath(token) && !altPathTransparent {
				// -P chooses the directories the command is looked up in, so
				// the named command may not be the one that runs.
				return tokens
			}
			if ok && consumesNext {
				if i+1 >= len(tokens) {
					return tokens
				}
				i += 2
				continue
			}
			if ok {
				i++
				continue
			}
			if strings.HasPrefix(token, "-") {
				return tokens
			}
			return tokens[i:]
		}
	}
	return tokens
}

// envShortOptions parses a cluster of env short options such as -iv,
// -iu NAME, or -P/bin (BSD altpath). It reports whether the cluster ends in
// an option whose value is the next word, and ok=false for anything else.
func envShortOptions(token string) (consumesNext, ok bool) {
	if len(token) < 2 || token[0] != '-' || token[1] == '-' {
		return false, false
	}
	for at := 1; at < len(token); at++ {
		switch token[at] {
		case 'i', '0', 'v':
		case 'u', 'C', 'P':
			return at == len(token)-1, true
		default:
			return false, false
		}
	}
	return false, true
}

// envClusterSetsAltPath reports whether an env short option cluster that
// envShortOptions accepted includes -P.
func envClusterSetsAltPath(token string) bool {
	for at := 1; at < len(token); at++ {
		switch token[at] {
		case 'P':
			return true
		case 'u', 'C':
			return false // the rest of the cluster is that option's value
		}
	}
	return false
}

func stripPOSIXNohup(tokens []string) []string {
	i := 1
	if tokens[i] == "--help" || tokens[i] == "--version" {
		return tokens
	}
	if tokens[i] == "--" {
		i++
		if i < len(tokens) {
			return tokens[i:]
		}
		return tokens
	}
	if i >= len(tokens) || strings.HasPrefix(tokens[i], "-") {
		return tokens
	}
	return tokens[i:]
}

func stripPOSIXNice(tokens []string) []string {
	i := 1
	for i < len(tokens) {
		token := tokens[i]
		switch {
		case token == "--":
			i++
			if i < len(tokens) {
				return tokens[i:]
			}
			return tokens
		case token == "--help" || token == "--version":
			return tokens
		case token == "-n" || token == "--adjustment":
			if i+1 >= len(tokens) || !isSignedDecimal(tokens[i+1]) {
				return tokens
			}
			i += 2
		case strings.HasPrefix(token, "--adjustment="):
			if !isSignedDecimal(strings.TrimPrefix(token, "--adjustment=")) {
				return tokens
			}
			i++
		case strings.HasPrefix(token, "-n") && len(token) > 2:
			adjustment := strings.TrimPrefix(token, "-n")
			adjustment = strings.TrimPrefix(adjustment, "=")
			if !isSignedDecimal(adjustment) {
				return tokens
			}
			i++
		case len(token) > 1 && token[0] == '-' && isSignedDecimal(token):
			// Historical nice syntax accepts -N as an adjustment.
			i++
		case strings.HasPrefix(token, "-"):
			return tokens
		default:
			return tokens[i:]
		}
	}
	return tokens
}

func stripPOSIXTimeout(tokens []string) []string {
	i := 1
	for i < len(tokens) {
		token := tokens[i]
		switch {
		case token == "--":
			i++
			goto duration
		case token == "--help" || token == "--version":
			return tokens
		case token == "--preserve-status" || token == "--foreground" ||
			token == "--verbose" || token == "-v":
			i++
		case token == "-k" || token == "--kill-after":
			if i+1 >= len(tokens) || !isTimeoutDuration(tokens[i+1]) {
				return tokens
			}
			i += 2
		case strings.HasPrefix(token, "--kill-after="):
			if !isTimeoutDuration(strings.TrimPrefix(token, "--kill-after=")) {
				return tokens
			}
			i++
		case strings.HasPrefix(token, "-k") && len(token) > 2:
			if !isTimeoutDuration(strings.TrimPrefix(token, "-k")) {
				return tokens
			}
			i++
		case token == "-s" || token == "--signal":
			if i+1 >= len(tokens) || !isSignalName(tokens[i+1]) {
				return tokens
			}
			i += 2
		case strings.HasPrefix(token, "--signal="):
			if !isSignalName(strings.TrimPrefix(token, "--signal=")) {
				return tokens
			}
			i++
		case strings.HasPrefix(token, "-s") && len(token) > 2:
			if !isSignalName(strings.TrimPrefix(token, "-s")) {
				return tokens
			}
			i++
		case strings.HasPrefix(token, "-"):
			return tokens
		default:
			goto duration
		}
	}

duration:
	if i+1 >= len(tokens) || !isTimeoutDuration(tokens[i]) {
		return tokens
	}
	return tokens[i+1:]
}

func stripPOSIXSetsid(tokens []string) []string {
	i := 1
	for i < len(tokens) {
		token := tokens[i]
		switch {
		case token == "--":
			i++
			if i < len(tokens) {
				return tokens[i:]
			}
			return tokens
		case token == "--help" || token == "--version":
			return tokens
		case token == "--ctty" || token == "--fork" || token == "--wait" ||
			isSetsidShortOptions(token):
			i++
		case strings.HasPrefix(token, "-"):
			return tokens
		default:
			return tokens[i:]
		}
	}
	return tokens
}

func stripPOSIXStdbuf(tokens []string) []string {
	i := 1
	for i < len(tokens) {
		token := tokens[i]
		switch {
		case token == "--":
			i++
			if i < len(tokens) {
				return tokens[i:]
			}
			return tokens
		case token == "--help" || token == "--version":
			return tokens
		case token == "-i" || token == "-o" || token == "-e" ||
			token == "--input" || token == "--output" || token == "--error":
			if i+1 >= len(tokens) || !isStdbufMode(tokens[i+1]) {
				return tokens
			}
			i += 2
		case hasStdbufLongMode(token):
			i++
		case len(token) > 2 && token[0] == '-' &&
			(token[1] == 'i' || token[1] == 'o' || token[1] == 'e'):
			mode := strings.TrimPrefix(token[2:], "=")
			if !isStdbufMode(mode) {
				return tokens
			}
			i++
		case strings.HasPrefix(token, "-"):
			return tokens
		default:
			return tokens[i:]
		}
	}
	return tokens
}

func isSignedDecimal(value string) bool {
	if value == "" {
		return false
	}
	if value[0] == '+' || value[0] == '-' {
		value = value[1:]
	}
	if value == "" {
		return false
	}
	for i := range value {
		if value[i] < '0' || value[i] > '9' {
			return false
		}
	}
	return true
}

func isTimeoutDuration(value string) bool {
	return value == "inf" || value == "infinity" || timeoutDurationRE.MatchString(value)
}

func isSignalName(value string) bool {
	if value == "" {
		return false
	}
	for _, ch := range value {
		if (ch < '0' || ch > '9') && (ch < 'A' || ch > 'Z') && (ch < 'a' || ch > 'z') {
			return false
		}
	}
	return true
}

func isSetsidShortOptions(token string) bool {
	if len(token) < 2 || token[0] != '-' || strings.HasPrefix(token, "--") {
		return false
	}
	for _, option := range token[1:] {
		if option != 'c' && option != 'f' && option != 'w' {
			return false
		}
	}
	return true
}

func isStdbufMode(value string) bool {
	return stdbufModeRE.MatchString(value)
}

func hasStdbufLongMode(token string) bool {
	for _, prefix := range []string{"--input=", "--output=", "--error="} {
		if strings.HasPrefix(token, prefix) {
			return isStdbufMode(strings.TrimPrefix(token, prefix))
		}
	}
	return false
}

// shellBasenames lists shell binary names that commonly wrap commands via -c.
var shellBasenames = map[string]bool{
	"sh": true, "bash": true, "zsh": true, "dash": true, "ash": true, "ksh": true,
}

var (
	cmdBasenames = map[string]bool{
		"cmd": true, "cmd.exe": true,
	}
	powerShellBasenames = map[string]bool{
		"powershell": true, "powershell.exe": true, "pwsh": true, "pwsh.exe": true,
	}
)

func looksLikeCmdWrapper(command string) bool {
	return looksLikeShellWrapper(command, cmdBasenames)
}

func looksLikePOSIXShellWrapper(command string) bool {
	return looksLikeShellWrapper(command, shellBasenames)
}

func looksLikePowerShellWrapper(command string) bool {
	return looksLikeShellWrapper(command, powerShellBasenames)
}

func looksLikeShellWrapper(command string, basenames map[string]bool) bool {
	command = strings.TrimSpace(command)
	if command == "" {
		return false
	}
	end := strings.IndexFunc(command, unicode.IsSpace)
	if end < 0 {
		end = len(command)
	}
	head := strings.Trim(command[:end], `"'`)
	return basenames[shellWrapperBasename(head)]
}

// isShellBinary checks if a token is a known shell binary, matching by basename
// to handle arbitrary paths (/bin/bash, /usr/local/bin/bash, etc.).
func isShellBinary(token string) bool {
	if shellBasenames[token] {
		return true
	}
	return shellBasenames[filepath.Base(token)]
}

func shellWrapperBasename(token string) string {
	return strings.ToLower(filepath.Base(strings.ReplaceAll(token, "\\", "/")))
}

// shellOptionTakesValue reports whether a POSIX shell option consumes the
// next word (bash -O extglob, --rcfile FILE), so that word is not mistaken
// for a script operand.
func shellOptionTakesValue(token string) bool {
	switch token {
	case "-o", "+o", "-O", "+O", "--rcfile", "--init-file":
		return true
	}
	return false
}

// shellOptionRunsFile reports whether a shell option names a startup file the
// shell runs before its command (bash --rcfile FILE, --init-file FILE).
func shellOptionRunsFile(token string) bool {
	return token == "--rcfile" || token == "--init-file"
}

// hasCFlag checks if a flag token contains -c, either standalone or combined
// (e.g. -lc, -ic). Returns true for any single-dash flag containing 'c'.
func hasCFlag(token string) bool {
	if !strings.HasPrefix(token, "-") || strings.HasPrefix(token, "--") {
		return false
	}
	// Single-dash flag: -c, -lc, -ic, etc.
	return strings.ContainsRune(token[1:], 'c')
}

func stripLeadingEnvAssignments(tokens []string) []string {
	start := 0
	for start < len(tokens) {
		if isEnvAssignment(tokens[start]) {
			start++
			continue
		}
		break
	}
	return tokens[start:]
}

func strSlicesEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func stripShellWrapperOnceForOS(tokens []string, goos string) ([]string, string) {
	if len(tokens) < 2 {
		return tokens, goos
	}

	basename := shellWrapperBasename(tokens[0])
	switch {
	case isShellBinary(tokens[0]):
		// Scan for -c flag (or combined flag containing c) in positions 1+.
		// Skip other flags like --norc, -l, etc.
		for i := 1; i < len(tokens); i++ {
			tok := tokens[i]
			if shellOptionRunsFile(tok) {
				// The shell runs a file before the command string, so the
				// string alone is not what runs. Deny and ask rules still see
				// it through literalShellPayload.
				return tokens, goos
			}
			if shellOptionTakesValue(tok) {
				i++
				continue
			}
			if !strings.HasPrefix(tok, "-") && !strings.HasPrefix(tok, "+") {
				// Reached a non-flag token without finding -c — not a wrapper.
				return tokens, goos
			}
			if hasCFlag(tok) {
				return unwrapInnerTokensForOS(tokens, i+1, "posix"), "posix"
			}
		}
	case cmdBasenames[basename]:
		// cmd.exe options are case-insensitive. /c executes and exits; /k
		// executes and remains open. Both wrap the remaining command string.
		for i := 1; i < len(tokens); i++ {
			tok := strings.ToLower(tokens[i])
			if tok == "/c" || tok == "/k" {
				return removeCmdCarets(unwrapInnerTokensForOS(tokens, i+1, "windows")), "windows"
			}
			if (strings.HasPrefix(tok, "/c") || strings.HasPrefix(tok, "/k")) && len(tok) > 2 {
				attached := tokens[i][2:]
				inner := append([]string{attached}, tokens[i+1:]...)
				if len(inner) == 1 {
					inner = unwrapInnerTokensForOS(inner, 0, "windows")
				}
				return removeCmdCarets(inner), "windows"
			}
			if !strings.HasPrefix(tok, "/") {
				return tokens, goos
			}
		}
	case powerShellBasenames[basename]:
		// PowerShell parameter names are case-insensitive. -Command and its
		// -c alias wrap the remaining command string.
		for i := 1; i < len(tokens); i++ {
			tok := strings.ToLower(tokens[i])
			if tok == "-command" || tok == "-c" {
				return unwrapInnerTokensForOS(tokens, i+1, "powershell"), "powershell"
			}
			if !strings.HasPrefix(tok, "-") {
				return tokens, goos
			}
		}
	}
	return tokens, goos
}

// removeCmdCarets removes cmd.exe's escape marker. It is intentionally
// conservative: a caret-obfuscated executable such as d^el must be evaluated
// as the command cmd.exe will run. Removing every caret is idempotent, which
// keeps nested wrapper normalization safe.
func removeCmdCarets(tokens []string) []string {
	for i := range tokens {
		tokens[i] = strings.ReplaceAll(tokens[i], "^", "")
	}
	return tokens
}

// stripLeadingRedirections removes redirect prefixes that may legally precede
// a command (for example cmd.exe's `>nul del file`). Leaving the prefix in
// place would hide the executable from command_matches rules.
func stripLeadingRedirections(tokens []string) []string {
	for len(tokens) > 0 {
		token := tokens[0]
		if token == ">" || token == ">>" || token == "<" || token == "<<" {
			if len(tokens) < 2 {
				return nil
			}
			tokens = tokens[2:]
			continue
		}
		if isAttachedRedirection(token) {
			tokens = tokens[1:]
			continue
		}
		return tokens
	}
	return tokens
}

func isAttachedRedirection(token string) bool {
	i := 0
	for i < len(token) && token[i] >= '0' && token[i] <= '9' {
		i++
	}
	if i >= len(token) || (token[i] != '>' && token[i] != '<') {
		return false
	}
	i++
	if i < len(token) && token[i] == token[i-1] {
		i++
	}
	return i < len(token)
}

func unwrapInnerTokensForOS(tokens []string, start int, goos string) []string {
	if start >= len(tokens) {
		return tokens
	}
	inner := tokens[start:]
	// If the wrapper got a single quoted command string, re-tokenize it so
	// nested wrappers and compound operators remain visible to matching.
	if len(inner) == 1 {
		if retokenized := tokenizeForOS(inner[0], goos); len(retokenized) > 0 {
			return retokenized
		}
	}
	return inner
}

func tokenizeForOS(cmd, goos string) []string {
	switch goos {
	case "windows":
		return tokenizeWindows(cmd)
	case "powershell":
		return tokenizePowerShell(cmd)
	default:
		return tokenize(cmd)
	}
}

// tokenizePowerShell handles the quoting rules needed to expose a wrapped
// -Command payload. Unlike POSIX shells, backslashes are ordinary path
// characters and the backtick is the escape marker. Both quote styles group
// whitespace.
func tokenizePowerShell(cmd string) []string {
	var tokens []string
	var cur strings.Builder
	var quote byte
	tokenStarted := false

	for i := 0; i < len(cmd); i++ {
		ch := cmd[i]
		if quote == '\'' {
			if ch == '\'' {
				if i+1 < len(cmd) && cmd[i+1] == '\'' {
					cur.WriteByte('\'')
					i++
					continue
				}
				quote = 0
				continue
			}
			cur.WriteByte(ch)
			continue
		}
		if ch == '`' && i+1 < len(cmd) {
			i++
			cur.WriteByte(cmd[i])
			tokenStarted = true
			continue
		}
		if quote == '"' {
			if ch == '"' {
				quote = 0
				continue
			}
			cur.WriteByte(ch)
			continue
		}
		if ch == '\'' || ch == '"' {
			quote = ch
			tokenStarted = true
			continue
		}
		if ch == ' ' || ch == '\t' {
			if tokenStarted {
				tokens = append(tokens, cur.String())
				cur.Reset()
				tokenStarted = false
			}
			continue
		}
		cur.WriteByte(ch)
		tokenStarted = true
	}
	if tokenStarted {
		tokens = append(tokens, cur.String())
	}
	return tokens
}

// tokenizeWindows handles the cmd.exe lexical rules relevant to policy
// matching. Backslashes and single quotes are ordinary characters; double
// quotes group whitespace; and caret escapes the following character outside
// double quotes.
func tokenizeWindows(cmd string) []string {
	var tokens []string
	var cur strings.Builder
	inDouble := false
	tokenStarted := false

	for i := 0; i < len(cmd); i++ {
		ch := cmd[i]
		if ch == '^' && !inDouble && i+1 < len(cmd) {
			i++
			cur.WriteByte(cmd[i])
			tokenStarted = true
			continue
		}
		if ch == '"' {
			inDouble = !inDouble
			tokenStarted = true
			continue
		}
		if (ch == ' ' || ch == '\t') && !inDouble {
			if tokenStarted {
				tokens = append(tokens, cur.String())
				cur.Reset()
				tokenStarted = false
			}
			continue
		}
		cur.WriteByte(ch)
		tokenStarted = true
	}
	if tokenStarted {
		tokens = append(tokens, cur.String())
	}
	return tokens
}

// isEnvAssignment returns true if token looks like VAR=value.
func isEnvAssignment(token string) bool {
	eq := strings.IndexByte(token, '=')
	if eq <= 0 {
		return false
	}
	name := token[:eq]
	for _, r := range name {
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) && r != '_' {
			return false
		}
	}
	// First char must be letter or underscore.
	first := rune(name[0])
	return unicode.IsLetter(first) || first == '_'
}

// tokenize splits a command into tokens, stripping quotes and backslash escapes.
func tokenize(cmd string) []string {
	var tokens []string
	var cur strings.Builder
	i := 0

	for i < len(cmd) {
		ch := cmd[i]

		// Skip whitespace between tokens.
		if ch == ' ' || ch == '\t' {
			if cur.Len() > 0 {
				tokens = append(tokens, cur.String())
				cur.Reset()
			}
			i++
			continue
		}

		// Single-quoted string: everything literal until closing quote.
		if ch == '\'' {
			i++
			for i < len(cmd) && cmd[i] != '\'' {
				cur.WriteByte(cmd[i])
				i++
			}
			if i < len(cmd) {
				i++ // skip closing quote
			}
			continue
		}

		// Double-quoted string: backslash escapes work inside.
		if ch == '"' {
			i++
			for i < len(cmd) && cmd[i] != '"' {
				if cmd[i] == '\\' && i+1 < len(cmd) {
					if cmd[i+1] == '\n' {
						i += 2
						continue
					}
					i++
					cur.WriteByte(cmd[i])
					i++
					continue
				}
				cur.WriteByte(cmd[i])
				i++
			}
			if i < len(cmd) {
				i++ // skip closing quote
			}
			continue
		}

		// Backslash escape outside quotes.
		if ch == '\\' && i+1 < len(cmd) {
			if cmd[i+1] == '\n' {
				i += 2
				continue
			}
			i++
			cur.WriteByte(cmd[i])
			i++
			continue
		}

		cur.WriteByte(ch)
		i++
	}

	if cur.Len() > 0 {
		tokens = append(tokens, cur.String())
	}
	return tokens
}

// heredocStart matches the start of a here-document.
var heredocStart = regexp.MustCompile(`<<-?\s*(?:'(\w+)'|"(\w+)"|(\w+))`)

// withoutInertText returns command without here-document bodies and comments,
// whose quotes the shell does not pair with the ones around them: an
// apostrophe in either must not hide the commands after it. It returns "" when
// there is nothing to remove. A here-document can be code, so the result is
// checked as well as the command as written, never instead of it.
func withoutInertText(command string) string {
	if !strings.Contains(command, "<<") && !strings.Contains(command, "#") {
		return ""
	}
	lines := strings.Split(command, "\n")
	for i := 0; i < len(lines); i++ {
		for from := 0; ; {
			loc := heredocStart.FindStringSubmatchIndex(lines[i][from:])
			if loc == nil {
				break
			}
			match := heredocStart.FindStringSubmatch(lines[i][from:])
			end := slices.IndexFunc(lines[i+1:], func(line string) bool {
				return strings.TrimLeft(line, "\t") == match[1]+match[2]+match[3]
			})
			if end < 0 {
				from += loc[1]
				continue
			}
			lines[i] = lines[i][:from+loc[0]] + " " + lines[i][from+loc[1]:]
			lines = slices.Delete(lines, i+1, i+1+end+1)
		}
	}
	text := strings.Join(lines, "\n")
	var out strings.Builder
	var quote byte
	for i := 0; i < len(text); i++ {
		ch := text[i]
		switch {
		case ch == '\\' && quote != '\'' && i+1 < len(text):
			out.WriteByte(ch)
			i++
			ch = text[i]
		case quote != 0:
			if ch == quote {
				quote = 0
			}
		case ch == '\'' || ch == '"':
			quote = ch
		case ch == '#' && (i == 0 || strings.IndexByte(" \t\r\n;&|()", text[i-1]) >= 0):
			end := strings.IndexByte(text[i:], '\n')
			if end < 0 {
				end = len(text) - i
			}
			i += end - 1
			continue
		}
		out.WriteByte(ch)
	}
	if out.Len() >= len(command) {
		return ""
	}
	return out.String()
}
