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
	"context"
	"fmt"
	"log/slog"
	"os"
	pathpkg "path"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	policyutil "github.com/peg/rampart/internal/policy"
)

const responseRegexMatchTimeout = 100 * time.Millisecond

// regexMatchFunc is a TEST-ONLY override for regex matching behavior
// (e.g., to simulate slow matches for timeout testing). It MUST NOT be
// set in production code. Protected by regexMatchMu to avoid data races
// with concurrent goroutines spawned by matchRegexWithTimeout.
//
// Usage pattern (tests only):
//
//	regexMatchMu.Lock()
//	regexMatchFunc = func(re *regexp.Regexp, s string) bool { ... }
//	regexMatchMu.Unlock()
//	defer func() { regexMatchMu.Lock(); regexMatchFunc = nil; regexMatchMu.Unlock() }()
var (
	regexMatchFunc func(*regexp.Regexp, string) bool // test-only; see comment above
	regexMatchMu   sync.RWMutex
)

func regexMatchString(re *regexp.Regexp, value string) bool {
	regexMatchMu.RLock()
	fn := regexMatchFunc
	regexMatchMu.RUnlock()
	if fn != nil {
		return fn(re, value)
	}
	return re.MatchString(value)
}

// cleanPathsAt canonicalizes p relative to the directory used by the host
// tool. Rampart often runs in a long-lived service or one-shot hook whose own
// process CWD is unrelated to the agent workspace.
func cleanPathsAt(p, workDir string) (cleaned string, resolved string) {
	if p == "" {
		return p, p
	}
	// Filesystem lookup keeps native spelling, including literal Unix backslashes.
	nativePath := filepath.FromSlash(p)
	nativeWorkDir := filepath.FromSlash(workDir)
	if nativeWorkDir != "" && !filepath.IsAbs(nativePath) {
		nativePath = strings.TrimRight(nativeWorkDir, string(filepath.Separator)) + string(filepath.Separator) + nativePath
	}
	// Normalize backslashes to forward slashes BEFORE filepath.Clean.
	// This is critical for security: on Unix, backslash is a valid filename char,
	// so "/home/user\../etc/shadow" would NOT be cleaned by filepath.Clean.
	// By normalizing first, the ".." traversal is properly resolved.
	// This also enables cross-platform policy matching (Windows paths match
	// forward-slash patterns like "**/.ssh/id_*").
	p = strings.ReplaceAll(p, "\\", "/")
	workDir = strings.ReplaceAll(workDir, "\\", "/")
	if workDir != "" && !filepath.IsAbs(p) {
		// Join without cleaning away components before filesystem resolution.
		p = strings.TrimRight(workDir, "/") + "/" + p
	}
	cleaned = filepath.Clean(p)

	// Resolve the full path when it exists. For a not-yet-created leaf, walk
	// upward until EvalSymlinks can resolve an existing ancestor, then append
	// the missing components. This prevents writes through a symlinked parent
	// directory from bypassing policy matching.
	candidate := nativePath
	var missing []string
	for {
		r, err := filepath.EvalSymlinks(candidate)
		if err == nil {
			resolved = r
			for i := len(missing) - 1; i >= 0; i-- {
				resolved = filepath.Join(resolved, missing[i])
			}
			return cleaned, resolved
		}
		if !os.IsNotExist(err) {
			return cleaned, ""
		}
		if info, statErr := os.Lstat(candidate); statErr == nil && info.Mode()&os.ModeSymlink != 0 {
			// A dangling symlink is not a missing leaf. Restoring its spelling
			// under the parent would discard the destination it points to.
			return cleaned, ""
		}

		// filepath.Dir cleans its result, which would change the traversal
		// before we reach an existing ancestor. Split preserves those components.
		dir, leaf := filepath.Split(candidate)
		parent := strings.TrimRight(dir, string(filepath.Separator))
		if parent == filepath.VolumeName(candidate) && dir != "" {
			parent = dir // Preserve a filesystem or Windows volume root.
		}
		if parent == "" {
			parent = "."
		}
		if parent == candidate {
			return cleaned, ""
		}
		missing = append(missing, leaf)
		candidate = parent
	}
}

// pathCandidates returns canonical host-resolved forms first, followed by the
// normalized relative spelling when a host CWD was supplied. Keeping the
// latter preserves compatibility with project policies such as `secrets/**`,
// while absolute and symlink-resolved candidates ensure system-path denies see
// the file the host will actually access. The boolean reports whether local
// filesystem resolution succeeded, including a missing suffix under an existing
// ancestor. An unresolved destination must never establish a grant.
func pathCandidates(call ToolCall) ([]string, bool) {
	path := call.Path()
	workDir := call.WorkingDirectory()
	cleaned, resolved := cleanPathsAt(path, workDir)
	candidates := make([]string, 0, 3)
	appendUnique := func(value string) {
		if value == "" {
			return
		}
		for _, existing := range candidates {
			if existing == value {
				return
			}
		}
		candidates = append(candidates, value)
	}
	appendUnique(cleaned)
	appendUnique(resolved)

	raw := strings.ReplaceAll(path, "\\", "/")
	if workDir != "" && raw != "" && !filepath.IsAbs(raw) {
		appendUnique(filepath.Clean(raw))
	}
	return candidates, path == "" || resolved != ""
}

// isContentSearch reports whether a read call searches beneath a root
// directory (Grep, Glob and equivalent host tools) instead of naming one file.
func (tc ToolCall) isContentSearch() bool {
	return tc.Tool == "read" && tc.paramAlias("pattern", "Pattern", "regex", "query", "Query") != ""
}

// searchRootCandidates returns the spellings of a search call's root. Hosts
// search their working directory when the call names no path.
func searchRootCandidates(call ToolCall) []string {
	if call.Path() != "" {
		candidates, _ := pathCandidates(call)
		return candidates
	}
	workDir := call.WorkingDirectory()
	if strings.TrimSpace(workDir) == "" {
		return nil
	}
	cleaned, resolved := cleanPathsAt(workDir, "")
	if resolved == "" || resolved == cleaned {
		return []string{cleaned}
	}
	return []string{cleaned, resolved}
}

// searchRootPrefixes returns the directory prefixes of a path pattern that end
// in a literal segment, such as "**/.ssh" for "**/.ssh/id_*". A search rooted
// at a matching directory can reach files the full pattern protects. Prefixes
// ending in a wildcard are skipped so "**" alone never covers every root.
func searchRootPrefixes(pattern string) []string {
	segments := strings.Split(strings.ReplaceAll(pattern, "\\", "/"), "/")
	prefixes := make([]string, 0, len(segments))
	for i := 1; i < len(segments); i++ {
		last := segments[i-1]
		if last == "" || strings.ContainsAny(last, "*?[") {
			continue
		}
		prefixes = append(prefixes, strings.Join(segments[:i], "/"))
	}
	return prefixes
}

// filterFiles returns a search's glob filter and the hidden files named by
// patterns that it selects, such as .env for ".env*" or "{.env,*.go}".
func filterFiles(patterns []string, filter string) []string {
	files := []string{filter}
	for _, glob := range expandBraces(filter) {
		dir, name := glob[:strings.LastIndexByte(glob, '/')+1], glob[strings.LastIndexByte(glob, '/')+1:]
		if !strings.HasPrefix(name, ".") {
			continue
		}
		files = append(files, glob)
		for _, piece := range patternNamePieces(patterns) {
			if !strings.ContainsAny(piece, "*?[") && MatchGlob(name, piece) {
				files = append(files, dir+piece)
			}
		}
	}
	return files
}

// matchSearchScopeFirstForAction returns the restrictive pattern a search can
// reach: the root itself, a file selected by the call's glob filter, or a file
// beneath a root that sits inside the pattern's protected directory chain.
func matchSearchScopeFirstForAction(patterns []string, call ToolCall, action Action) string {
	workDir := call.WorkingDirectory()
	filter := strings.ReplaceAll(call.paramAlias("glob", "include", "file_pattern"), "\\", "/")
	for _, root := range searchRootCandidates(call) {
		if matched := matchPathFirstForAction(patterns, root, workDir, action); matched != "" {
			return matched
		}
		if filter != "" && !strings.HasPrefix(filter, "/") {
			for _, file := range filterFiles(patterns, filter) {
				if matched := matchPathFirstForAction(patterns, strings.TrimRight(root, "/")+"/"+file, workDir, action); matched != "" {
					return matched
				}
			}
		}
		for _, pattern := range patterns {
			if matchPathFirstForAction(searchRootPrefixes(pattern), root, workDir, action) != "" {
				return pattern
			}
		}
	}
	return ""
}

// MatchGlob reports whether name matches the glob pattern.
//
// This extends filepath.Match with support for "**" (matches any path depth)
// and command-style patterns where spaces separate arguments:
//
//	"git *"       matches "git push", "git push origin main"
//	"rm -rf *"    matches "rm -rf /", "rm -rf /tmp"
//	"cat ~/.ssh/*" matches "cat ~/.ssh/id_rsa"
//
// An empty pattern matches nothing. A "*" pattern matches everything.
// MatchGlob is intentionally bounded. Enforcement entry points reject
// oversized match inputs before evaluating any allow or deny rules; returning
// false here keeps non-enforcement helpers bounded without partially matching
// a truncated value.
const maxGlobInputLen = 8192

const (
	// Ordinary filepath/segment patterns can safely remain large enough for
	// generated exact command and path approvals. Double-star patterns use the
	// NFA and receive a tighter product bound.
	maxGlobPatternLen       = policyutil.MaxGlobPatternLen
	maxDoubleGlobPatternLen = policyutil.MaxDoubleGlobPatternLen
)

// maxDoubleStarOccurrences bounds the complexity and ambiguity of policy
// patterns. MatchGlob also enforces this limit so callers which construct
// patterns outside Config validation still fail safely.
const maxDoubleStarOccurrences = policyutil.MaxDoubleStarOccurrences

func validateGlobPatterns(field string, patterns []string) error {
	return policyutil.ValidateGlobPatterns(field, patterns)
}

func MatchGlob(pattern, name string) bool {
	pattern, name, ok := normalizeGlobInputs(pattern, name)
	if !ok {
		return false
	}
	if pattern == "*" {
		return true
	}

	// Handle "**" with a bounded NFA-style matcher. Each input rune advances a
	// fixed set of pattern states, so a non-match is O(len(pattern)*len(name))
	// rather than recursively retrying every suffix. No suffix strings are
	// allocated while matching.
	if strings.Contains(pattern, "**") {
		if strings.Count(pattern, "**") > maxDoubleStarOccurrences {
			return false
		}
		return matchDoubleGlob(pattern, name)
	}

	// For command patterns, a trailing "*" should match the rest of the string
	// regardless of slashes or spaces. filepath.Match treats "*" as a single
	// segment glob (no "/" crossing), which breaks patterns like "dd if=*"
	// matching "dd if=/dev/zero of=/dev/sda".
	if strings.HasSuffix(pattern, "*") && !strings.HasSuffix(pattern, "**") {
		prefix := strings.TrimSuffix(pattern, "*")
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}

	// For patterns with leading "*" (e.g. "*curl*webhook.site*"), use
	// substring matching. Split on "*" and verify all parts appear in
	// order within the name. filepath.Match can't handle these because
	// "*" doesn't cross "/" boundaries.
	if strings.HasPrefix(pattern, "*") {
		return matchWildcardSegments(pattern, name)
	}

	// Fall back to filepath.Match for standard glob patterns.
	matched, err := filepath.Match(pattern, name)
	if err != nil {
		return false // invalid pattern = no match, not a panic
	}
	return matched
}

func normalizeGlobInputs(pattern, name string) (string, string, bool) {
	if pattern == "" || len(pattern) > maxGlobPatternLen || len(name) > maxGlobInputLen {
		return "", "", false
	}
	if strings.Contains(pattern, "**") && len(pattern) > maxDoubleGlobPatternLen {
		return "", "", false
	}
	// Use explicit replacement instead of filepath.ToSlash so Windows paths are
	// normalized consistently even when a policy is evaluated on another host.
	return strings.ReplaceAll(pattern, "\\", "/"), strings.ReplaceAll(name, "\\", "/"), true
}

// matchPathGlob applies the documented filesystem glob semantics: '*' and '?'
// stay within one path segment, while only '**' may cross a separator. Command
// patterns intentionally use MatchGlob's broader trailing/leading-star behavior
// because their wildcard commonly spans arguments and URL slashes.
func matchPathGlob(pattern, name string) bool {
	pattern, name, ok := normalizeGlobInputs(pattern, name)
	if !ok || strings.Count(pattern, "**") > maxDoubleStarOccurrences {
		return false
	}
	return matchDoubleGlob(pattern, name)
}

// matchDoubleGlob matches a pattern containing at most two "**" wildcards.
// It uses NFA-style state propagation: every token is visited at most once per
// input rune and the state vectors are bounded by the pattern length. This is
// deliberately index-based; it never constructs a string for an input suffix.
//
// Examples:
//
//	"**/.ssh/id_*"      matches "/home/user/.ssh/id_rsa"
//	"/etc/**"           matches "/etc/passwd"
//	"**/*.go"           matches "/project/src/main.go"
//	"**pastebin.com**"  matches "https://pastebin.com/raw/abc"
//	"**/café/**"        matches "/home/user/café/notes.txt"
func matchDoubleGlob(pattern, name string) bool {
	if globLiteralsIn(pattern, name) {
		tokens, ok := tokenizeDoubleStarGlob(pattern)
		if !ok {
			return false
		}
		if runGlobNFA(tokens, name) {
			return true
		}
	}

	// Preserve the established gitignore-style zero-depth behavior for a
	// leading "**/": it matches both "project/.env" and bare ".env".
	if rest, ok := strings.CutPrefix(pattern, "**/"); ok && globLiteralsIn(rest, name) {
		trimmed, ok := tokenizeDoubleStarGlob(rest)
		return ok && runGlobNFA(trimmed, name)
	}
	return false
}

// globLiteralsIn reports whether every literal run of pattern (the text
// between wildcards and classes) occurs in name, which any match needs. It
// lets a path skip the glob matcher for the many patterns it cannot match.
func globLiteralsIn(pattern, name string) bool {
	for pattern != "" {
		end := strings.IndexAny(pattern, "*?[")
		if end < 0 {
			end = len(pattern)
		}
		if end > 0 && !strings.Contains(name, pattern[:end]) {
			return false
		}
		pattern = pattern[end:]
		if strings.HasPrefix(pattern, "[") {
			// Skip the class; a "]" right after "[" or "[^" is a member.
			close := strings.IndexByte(pattern[min(len(pattern), 2):], ']')
			if close < 0 {
				return true // malformed: let the matcher decide
			}
			pattern = pattern[min(len(pattern), 2)+close+1:]
			continue
		}
		pattern = strings.TrimLeft(pattern, "*?")
	}
	return true
}

type globTokenKind uint8

const (
	globLiteral globTokenKind = iota
	globSingleStar
	globDoubleStar
	globQuestion
	globClass
)

type globRange struct {
	lo rune
	hi rune
}

type globToken struct {
	kind    globTokenKind
	literal rune
	ranges  []globRange
	negated bool
}

func tokenizeDoubleStarGlob(pattern string) ([]globToken, bool) {
	runes := []rune(pattern)
	tokens := make([]globToken, 0, len(runes))
	for i := 0; i < len(runes); i++ {
		switch runes[i] {
		case '*':
			if i+1 < len(runes) && runes[i+1] == '*' {
				tokens = append(tokens, globToken{kind: globDoubleStar})
				i++
			} else {
				tokens = append(tokens, globToken{kind: globSingleStar})
			}
		case '?':
			tokens = append(tokens, globToken{kind: globQuestion})
		case '[':
			token, next, ok := parseGlobClass(runes, i)
			if !ok {
				return nil, false
			}
			tokens = append(tokens, token)
			i = next
		default:
			tokens = append(tokens, globToken{kind: globLiteral, literal: runes[i]})
		}
	}
	return tokens, true
}

func parseGlobClass(pattern []rune, start int) (globToken, int, bool) {
	i := start + 1
	token := globToken{kind: globClass}
	if i < len(pattern) && pattern[i] == '^' {
		token.negated = true
		i++
	}
	for i < len(pattern) && pattern[i] != ']' {
		lo := pattern[i]
		hi := lo
		if i+2 < len(pattern) && pattern[i+1] == '-' && pattern[i+2] != ']' {
			hi = pattern[i+2]
			i += 3
		} else {
			i++
		}
		if lo > hi {
			return globToken{}, 0, false
		}
		token.ranges = append(token.ranges, globRange{lo: lo, hi: hi})
	}
	if i >= len(pattern) || len(token.ranges) == 0 {
		return globToken{}, 0, false
	}
	return token, i, true
}

func runGlobNFA(tokens []globToken, name string) bool {
	current := make([]bool, len(tokens)+1)
	next := make([]bool, len(tokens)+1)
	current[0] = true
	closeGlobStars(tokens, current)

	for _, value := range name {
		clear(next)
		for i, token := range tokens {
			if !current[i] {
				continue
			}
			switch token.kind {
			case globDoubleStar:
				next[i] = true
			case globSingleStar:
				if value != '/' {
					next[i] = true
				}
			case globQuestion:
				if value != '/' {
					next[i+1] = true
				}
			case globLiteral:
				if value == token.literal {
					next[i+1] = true
				}
			case globClass:
				if value != '/' && token.matchesClass(value) {
					next[i+1] = true
				}
			}
		}
		closeGlobStars(tokens, next)
		current, next = next, current
	}
	return current[len(tokens)]
}

func closeGlobStars(tokens []globToken, states []bool) {
	for i, token := range tokens {
		if states[i] && (token.kind == globSingleStar || token.kind == globDoubleStar) {
			states[i+1] = true
		}
	}
}

func (t globToken) matchesClass(value rune) bool {
	matched := false
	for _, item := range t.ranges {
		if value >= item.lo && value <= item.hi {
			matched = true
			break
		}
	}
	if t.negated {
		return !matched
	}
	return matched
}

// matchAny reports whether name matches any of the given glob patterns.
func matchAny(patterns []string, name string) bool {
	for _, p := range patterns {
		if MatchGlob(p, name) {
			return true
		}
	}
	return false
}

func matchCommandHeadFoldFirst(patterns []string, command string) string {
	foldedCommand := foldCommandHead(command)
	for _, pattern := range patterns {
		if MatchGlob(foldCommandHead(pattern), foldedCommand) {
			return pattern
		}
	}
	return ""
}

// foldCommandHead normalizes only the executable/cmdlet token. Command names
// follow host case rules, while arguments may identify case-sensitive remote
// resources such as URL paths and Git refs and must retain their exact bytes.
func foldCommandHead(command string) string {
	end := strings.IndexFunc(command, unicode.IsSpace)
	if end < 0 {
		return strings.ToLower(command)
	}
	return strings.ToLower(command[:end]) + command[end:]
}

// Windows and the default macOS filesystem resolve command and path names
// case-insensitively. Matching must be at least as conservative as the host
// filesystem or mixed-case spellings can bypass a lowercase deny pattern.
// Case-sensitive macOS volumes may consequently over-match, which is the safe
// failure mode for an enforcement boundary.
// isDrivePath reports a Windows drive path (C:\ or C:/), whose names are
// case-insensitive on whatever host Rampart runs.
func isDrivePath(path string) bool {
	return len(path) >= 3 && path[1] == ':' && isASCIILetter(path[0]) && (path[2] == '/' || path[2] == '\\')
}

func platformUsesCaseInsensitiveNames(goos string) bool {
	return goos == "windows" || goos == "darwin"
}

// wslHost reports Linux under WSL, which loads the Windows rules and runs
// Windows programs, whose names and switches ignore case, through interop.
// Deny command rules match case-insensitively there, as on Windows. Ask rules
// keep Linux matching: a folded ask would replace strict mode's default deny.
var wslHost = runtime.GOOS == "linux" && os.Getenv("WSL_DISTRO_NAME") != ""

func matchCommandAnyForAction(patterns []string, command string, action Action) bool {
	return matchCommandFirstForAction(patterns, command, action) != ""
}

func matchCommandAnyForActionOS(patterns []string, command, goos string, action Action) bool {
	return matchCommandFirstForActionOS(patterns, command, goos, action) != ""
}

func matchCommandFirstForAction(patterns []string, command string, action Action) string {
	goos := runtime.GOOS
	if wslHost && action == ActionDeny {
		goos = "windows"
	}
	return matchCommandFirstForActionOS(patterns, command, goos, action)
}

func matchCommandFirstForActionOS(patterns []string, command, goos string, action Action) string {
	if matched := matchFirst(patterns, command); matched != "" {
		return matched
	}
	if !platformUsesCaseInsensitiveNames(goos) {
		return ""
	}
	if actionRestrictsExecution(action) {
		// A restrictive false positive fails safely, so match the complete command
		// conservatively on hosts whose command lookup is case-insensitive.
		return matchFirstFold(patterns, command)
	}
	// Allow/watch matches can grant execution. Normalize only the
	// executable or cmdlet and preserve potentially case-sensitive arguments.
	return matchCommandHeadFoldFirst(patterns, command)
}

func actionRestrictsExecution(action Action) bool {
	return action == ActionDeny || action == ActionAsk || action == ActionRequireApproval
}

// matchRestrictiveAlternateCommandFirst tries native Windows command
// interpretations after the portable shell interpretation has failed. Agent
// harnesses can submit POSIX-shell, cmd.exe, or raw PowerShell payloads on the
// same host, so the host OS alone does not identify the language. Alternate
// interpretations are intentionally limited to restrictive actions: using an
// ambiguous parse to grant execution could widen an allow rule.
func matchRestrictiveAlternateCommandFirst(patterns []string, command string, action Action) string {
	if !actionRestrictsExecution(action) {
		return ""
	}
	if mayNeedRestrictiveCommandAliases(command) {
		for _, alias := range restrictiveCommandAliases(command) {
			if matched := matchCommandFirstForAction(patterns, alias, action); matched != "" {
				return matched
			}
		}
	}
	if looksLikeCmdWrapper(command) {
		if matched := matchRestrictiveCommandDialectFirst(patterns, command, action, "windows"); matched != "" {
			return matched
		}
	}
	if looksLikePowerShellWrapper(command) {
		if matched := matchRestrictiveCommandDialectFirst(patterns, command, action, "powershell"); matched != "" {
			return matched
		}
	}
	// Most commands have identical relevant structure in all three dialects.
	// Avoid reparsing every restrictive non-match unless the input contains a
	// construct whose meaning actually differs from the portable parse.
	cmdAmbiguous := strings.ContainsRune(command, '^') ||
		strings.Contains(command, "&>") ||
		(strings.ContainsRune(command, '\'') && strings.ContainsAny(command, "&|"))
	if cmdAmbiguous {
		if matched := matchRestrictiveCommandDialectFirst(patterns, command, action, "windows"); matched != "" {
			return matched
		}
	}
	if strings.ContainsRune(command, '`') {
		if matched := matchRestrictiveCommandDialectFirst(patterns, command, action, "powershell"); matched != "" {
			return matched
		}
	}
	return ""
}

// matchRestrictiveCommandCandidateFirst applies every conservative
// interpretation of one independently executed command component. It is used
// only by deny/ask actions; ambiguous parsing must never widen an allow.
func matchRestrictiveCommandCandidateFirst(patterns []string, command string, action Action) string {
	if matched := matchCommandFirstForAction(patterns, command, action); matched != "" {
		return matched
	}
	canonical := ""
	overflow := visitCanonicalCommandAliases(command, func(alias string) bool {
		canonical = matchCommandFirstForAction(patterns, alias, action)
		return canonical == ""
	})
	if canonical != "" {
		return canonical
	}
	if overflow && len(patterns) > 0 {
		return patterns[0]
	}
	if normalized := NormalizeCommand(command); normalized != command {
		if matched := matchCommandFirstForAction(patterns, normalized, action); matched != "" {
			return matched
		}
	}
	if matched := matchRestrictiveAlternateCommandFirst(patterns, command, action); matched != "" {
		return matched
	}
	if matched := matchGlobOperandFirst(patterns, command, action); matched != "" {
		return matched
	}
	return matchPerOperandReaderFirst(patterns, command, action)
}

// perOperandReaders apply the same read to every operand, so a protected file
// stays protected when other operands follow it.
var perOperandReaders = map[string]bool{
	"cat": true, "tac": true, "head": true, "tail": true, "less": true, "more": true, "nl": true,
	"strings": true, "xxd": true, "od": true, "hexdump": true, "base64": true,
}

// matchPerOperandReaderFirst matches each operand of a multi-file reader as if
// it were read alone, keeping the reader and its options.
func matchPerOperandReaderFirst(patterns []string, command string, action Action) string {
	variants, complete := restrictiveOperandVariants(command)
	if !complete && len(patterns) > 0 {
		return patterns[0] // An incomplete analysis must not weaken a restriction.
	}
	for _, variant := range variants {
		if matched := matchCommandFirstForAction(patterns, variant, action); matched != "" {
			return matched
		}
	}
	return ""
}

// mayBePerOperandReader is a cheap pre-check for a reader, including one
// behind a transparent executor such as sudo, env or nice.
func mayBePerOperandReader(fields []string) bool {
	for _, field := range fields {
		if perOperandReaders[shellWrapperBasename(field)] {
			return true
		}
	}
	return false
}

// restrictivePOSIXBodyCandidates exposes commands behind ordinary POSIX shell
// grouping and control words. The transformation is deliberately restrictive-
// only and operates at component boundaries, so quoted prose is left intact.
// With definitions it also exposes function bodies and case arms after the
// first. Only deny rules see those: an ask or watch rule that newly fires
// there would replace strict's default deny.
func restrictivePOSIXBodyCandidates(component string, definitions bool) []string {
	original := strings.TrimSpace(component)
	if original == "" {
		return nil
	}

	seen := map[string]bool{original: true}
	result := make([]string, 0, 2)
	appendCandidate := func(candidate string) {
		candidate = strings.TrimSpace(candidate)
		if candidate != "" && !seen[candidate] {
			seen[candidate] = true
			result = append(result, candidate)
		}
	}

	candidate := original
	changed := false
strip:
	for {
		candidate = strings.TrimSpace(candidate)
		if candidate == "" {
			break
		}
		if candidate[0] == '(' || candidate[0] == '{' {
			candidate = candidate[1:]
			changed = true
			continue
		}
		word, rest := leadingShellWord(candidate)
		switch {
		case pipelineShellKeywords[word]:
		case definitions && word == "function": // function name { body; }
			_, rest = leadingShellWord(rest)
		case definitions && strings.HasPrefix(rest, "()"): // name () { body; }
			rest = rest[2:]
		case definitions && (strings.HasSuffix(word, ")") || strings.HasSuffix(word, "(){")): // name() { body; }, name(){ body; }, or a case arm: pattern) body
		default:
			break strip
		}
		candidate = rest
		changed = true
	}
	if changed {
		appendCandidate(trimRestrictiveShellClosers(candidate))
	}

	// A case arm begins after its unquoted pattern terminator. Only consider
	// this form when the component itself starts with the case keyword.
	if word, _ := leadingShellWord(original); word == "case" {
		if body := suffixAfterUnquotedByte(original, ')'); body != "" {
			appendCandidate(trimRestrictiveShellClosers(body))
		}
	}
	return result
}

func leadingShellWord(value string) (string, string) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", ""
	}
	end := strings.IndexAny(value, " \t\r\n")
	if end < 0 {
		return strings.ToLower(value), ""
	}
	return strings.ToLower(value[:end]), strings.TrimSpace(value[end:])
}

func trimRestrictiveShellClosers(value string) string {
	value = strings.TrimSpace(value)
	for value != "" {
		changed := false
		for _, suffix := range []string{")", "}"} {
			if strings.HasSuffix(value, suffix) {
				value = strings.TrimSpace(strings.TrimSuffix(value, suffix))
				changed = true
			}
		}
		wordStart := strings.LastIndexAny(value, " \t\r\n") + 1
		last := strings.ToLower(value[wordStart:])
		switch last {
		case "fi", "done", "esac":
			value = strings.TrimSpace(value[:wordStart])
			changed = true
		}
		if !changed {
			break
		}
	}
	return value
}

func suffixAfterUnquotedByte(value string, target byte) string {
	inSingle, inDouble, escaped := false, false, false
	for i := 0; i < len(value); i++ {
		char := value[i]
		if escaped {
			escaped = false
			continue
		}
		if char == '\\' && !inSingle {
			escaped = true
			continue
		}
		if char == '\'' && !inDouble {
			inSingle = !inSingle
			continue
		}
		if char == '"' && !inSingle {
			inDouble = !inDouble
			continue
		}
		if !inSingle && !inDouble && char == target {
			return strings.TrimSpace(value[i+1:])
		}
	}
	return ""
}

func restrictiveCommandCandidates(command string, action Action) ([]string, bool) {
	candidates, _, overflow := commandCandidates(command, action == ActionDeny)
	return candidates, overflow
}

// commandCandidates returns restrictiveCommandCandidates and the files the
// command writes, creates or removes. Directories it only moves into (cd,
// pushd) are candidates but not writes.
func commandCandidates(command string, definitions bool) ([]string, []string, bool) {
	seen := make(map[string]bool)
	candidates := make([]string, 0, 4)
	var written []string
	synthetic := make(map[string]bool)
	overflow := false
	var appendCandidate func(string, int)
	appendCandidate = func(candidate string, depth int) {
		candidate = strings.TrimSpace(candidate)
		if candidate == "" || seen[candidate] {
			return
		}
		if depth > 16 {
			overflow = true
			return
		}
		seen[candidate] = true
		candidates = append(candidates, candidate)
		// Split original shell syntax before normalization removes quotes.
		// Otherwise quoted prose such as 'example; terraform apply' can
		// manufacture a command component that the shell never executes.
		for _, component := range SplitCompoundCommand(candidate) {
			appendCandidate(component, depth+1)
		}
		for _, body := range restrictivePOSIXBodyCandidates(candidate, definitions) {
			appendCandidate(body, depth+1)
		}
		words := stripLeadingEnvAssignments(tokenizeForOS(candidate, "posix"))
		tokens := unwrapRestrictiveExecutor(words)
		if len(tokens) > 0 && !strSlicesEqual(tokens, unwrapExecutors(words, false)) {
			// The command behind an executor allow rules do not look through.
			appendCandidate(joinPOSIXWords(tokens), depth+1)
		}
		if body, wrapped := literalShellPayload(tokens); wrapped {
			appendCandidate(body, depth+1)
		}
		for _, nested := range launcherPayloads(tokens) {
			appendCandidate(nested, depth+1)
		}
		if definitions {
			// Deny rules only: an ask on "python -c" for C:\Python\python.exe -c
			// would replace strict mode's default deny.
			for _, alias := range executableNameAliases(candidate) {
				appendCandidate(alias, depth+1)
			}
		}
		for _, payload := range append(runtimeCodeCandidates(candidate), shellRuntimeCodeCandidate(tokens)) {
			if payload == powerShellRuntimeCode || payload == shellRuntimeCode {
				synthetic[payload] = true
			}
			appendCandidate(payload, depth+1)
		}
		// Files a command writes, and directories it moves into, are offered
		// as "tee <path>" so one tee rule covers every way of naming the same
		// change. Redirections are read from the quote-masked text so a quoted
		// ">" is prose, not a write. Utility operands are taken only from a
		// simple command; a compound candidate's components are candidates in
		// their own right, so an operand of one never borrows another's verb.
		writes := redirectWriteTargets(tokenizeForOS(maskLiteralRedirects(candidate), "posix"))
		var dirs []string
		if len(SplitCompoundCommand(candidate)) <= 1 {
			// Comments are found in the quoted text, so a quoted or escaped
			// "#" operand is still an operand.
			raw := stripLeadingEnvAssignments(shellWords(stripUnquotedShellComment(candidate)))
			writes = append(writes, executorWriteTargets(raw)...)
			utility := unwrapRestrictiveExecutor(raw)
			if len(utility) > 0 && (shellWrapperBasename(utility[0]) == "cd" || shellWrapperBasename(utility[0]) == "pushd") {
				dirs = pathChangeTargets(utility)
			} else {
				writes = append(writes, pathChangeTargets(utility)...)
			}
		}
		if !synthetic[candidate] {
			written = append(written, writes...)
		}
		for _, target := range append(writes, dirs...) {
			tee := "tee " + joinPOSIXWords([]string{target})
			if !seen[tee] {
				synthetic[tee] = true
			}
			appendCandidate(tee, depth+1)
		}
	}
	appendCandidate(command, 0)
	for _, subcommand := range ExtractSubcommands(command) {
		appendCandidate(subcommand, 0)
	}
	return candidates, written, overflow
}

func matchRestrictiveCommandFirst(patterns []string, command string, action Action) string {
	candidates, overflow := restrictiveCommandCandidates(command, action)
	if overflow && len(patterns) > 0 {
		return patterns[0] // An incomplete analysis must not weaken a restriction.
	}
	for _, candidate := range candidates {
		if matched := matchRestrictiveCommandCandidateFirst(patterns, candidate, action); matched != "" {
			return matched
		}
	}
	return ""
}

func mayNeedRestrictiveCommandAliases(command string) bool {
	trimmed := strings.TrimSpace(command)
	if trimmed == "" {
		return false
	}
	head := trimmed
	if end := strings.IndexAny(head, " \t\r\n"); end >= 0 {
		head = head[:end]
	}
	base := strings.ToLower(shellWrapperBasename(head))
	if base != strings.ToLower(head) {
		return true
	}
	switch base {
	case "rm", "find", "busybox", "toybox":
		return true
	case "bash", "sh", "zsh", "dash":
		return strings.Contains(command, "<<<")
	default:
		return false
	}
}

// restrictiveCommandAliases returns conservative semantic spellings used only
// by deny/ask matching. They let a compact policy describe an operation rather
// than every executable path, equivalent flag order, or multicall wrapper.
func restrictiveCommandAliases(command string) []string {
	withoutComment := stripUnquotedShellComment(command)
	normalized := NormalizeCommand(withoutComment)
	if normalized == "" {
		normalized = withoutComment
	}
	segments := SplitCompoundCommand(normalized)
	if len(segments) == 0 {
		segments = []string{normalized}
	}

	seen := make(map[string]bool)
	aliases := make([]string, 0, len(segments)*2)
	appendAlias := func(tokens []string) {
		if len(tokens) == 0 {
			return
		}
		alias := strings.TrimSpace(strings.Join(tokens, " "))
		if alias == "" || alias == command || seen[alias] {
			return
		}
		seen[alias] = true
		aliases = append(aliases, alias)
	}

	for _, segment := range segments {
		tokens := tokenizeForOS(segment, "posix")
		if len(tokens) == 0 {
			continue
		}
		base := strings.ToLower(shellWrapperBasename(tokens[0]))
		if (base == "busybox" || base == "toybox") && len(tokens) > 1 && !strings.HasPrefix(tokens[1], "-") {
			tokens = tokens[1:]
			base = strings.ToLower(shellWrapperBasename(tokens[0]))
		}
		tokens[0] = base
		appendAlias(tokens)

		if base == "bash" || base == "sh" || base == "zsh" || base == "dash" {
			for i, token := range tokens {
				if token != "<<<" || i+1 >= len(tokens) {
					continue
				}
				appendAlias(tokens[i+1:])
			}
		}
	}
	return aliases
}

// restrictiveRMOperands returns what a recursive rm deletes. -f does not matter:
// without a terminal, rm -r asks nothing.
func restrictiveRMOperands(tokens []string) []string {
	recursive := false
	operands := make([]string, 0, len(tokens))
	optionsEnded := false
	for index := 1; index < len(tokens); index++ {
		token := tokens[index] // redirections were removed by shellWords
		if optionsEnded {
			operands = append(operands, token)
			continue
		}
		if token == "--" {
			optionsEnded = true
			continue
		}
		if strings.HasPrefix(token, "--") {
			recursive = recursive || token == "--recursive"
			continue
		}
		if len(token) > 1 && token[0] == '-' {
			recursive = recursive || strings.ContainsAny(token, "rR")
			continue
		}
		operands = append(operands, token)
	}
	if !recursive {
		return nil
	}
	return operands
}

func stripUnquotedShellComment(value string) string {
	inSingle, inDouble, escaped := false, false, false
	for index := 0; index < len(value); index++ {
		char := value[index]
		if escaped {
			escaped = false
			continue
		}
		if char == '\\' && !inSingle {
			escaped = true
			continue
		}
		if char == '\'' && !inDouble {
			inSingle = !inSingle
			continue
		}
		if char == '"' && !inSingle {
			inDouble = !inDouble
			continue
		}
		if char == '#' && !inSingle && !inDouble &&
			(index == 0 || value[index-1] == ' ' || value[index-1] == '\t' || value[index-1] == '\r' || value[index-1] == '\n') {
			return strings.TrimSpace(value[:index])
		}
	}
	return value
}

const maxCanonicalCommandAliases = 256

func containsFold(value, substring string) bool {
	for len(value) >= len(substring) {
		if strings.EqualFold(value[:len(substring)], substring) {
			return true
		}
		value = value[1:]
	}
	return false
}

func mayNeedCanonicalCommandAliases(command string) bool {
	if strings.Contains(command, "rm") || strings.Contains(command, "find") || strings.ContainsAny(command, "'\"\\") ||
		mayBeWindowsDelete(command) {
		return true
	}
	return platformUsesCaseInsensitiveNames(runtime.GOOS) && strings.IndexFunc(command, unicode.IsUpper) >= 0 &&
		(containsFold(command, "rm") || containsFold(command, "find"))
}

// launcherPayloads returns the literal commands that xargs, find's
// -exec/-execdir/-ok/-okdir actions, and time with an output file run. They are deny/ask candidates only:
// a launcher is not transparent (xargs appends input, find substitutes {}),
// so these payloads never grant an allow. Parsing is deliberately lenient,
// because a misparse here can only add a restrictive candidate.
func launcherPayloads(tokens []string) []string {
	if len(tokens) < 2 {
		return nil
	}
	switch shellWrapperBasename(tokens[0]) {
	case "time":
		// time with an output file is not transparent (it writes the file),
		// so its command is exposed here for deny and ask rules only.
		for i := 1; i < len(tokens); i++ {
			switch token := tokens[i]; {
			case token == "--":
				if i+1 < len(tokens) {
					return []string{joinPOSIXWords(tokens[i+1:])}
				}
				return nil
			case token == "--output" || token == "--format":
				i++
			case strings.HasPrefix(token, "-") && len(token) > 1:
				// A short cluster ending in -o or -f (-ao FILE, -pf FMT)
				// takes the next word as that option's value.
				if !strings.HasPrefix(token, "--") && shortClusterValueNext(token, "of") {
					i++
				}
			default:
				return []string{joinPOSIXWords(tokens[i:])}
			}
		}
	case "xargs":
		if start := xargsCommandStart(tokens); start > 0 && start < len(tokens) {
			return []string{joinPOSIXWords(tokens[start:])}
		}
	case "find":
		var payloads []string
		for i := 1; i < len(tokens); i++ {
			switch tokens[i] {
			case "-exec", "-execdir", "-ok", "-okdir":
			default:
				continue
			}
			end := i + 1
			for end < len(tokens) && tokens[end] != ";" && tokens[end] != "+" {
				end++
			}
			if end > i+1 {
				payloads = append(payloads, joinPOSIXWords(tokens[i+1:end]))
			}
			i = end
		}
		return payloads
	}
	return nil
}

// redirectWriteTargets returns the files that output redirections write. Each
// one becomes a "tee <target>" deny/ask candidate, so a rule written for tee
// also covers `cmd > target` in every path spelling. Duplications such as
// 2>&1 and the /dev sinks are not file writes.
//
// The tokens must come from quote-masked text (maskLiteralRedirects), so every
// remaining ">" is a shell operator, including one attached to the previous
// word (echo x>file). ">&word" writes a file unless word is a descriptor
// number or "-", and "<>" opens its target for writing.
func redirectWriteTargets(tokens []string) []string {
	var targets []string
	add := func(target string) {
		switch target {
		case "", "/dev/null", "/dev/stdout", "/dev/stderr":
			return
		}
		targets = append(targets, target)
	}
	for i, token := range tokens {
		at := strings.IndexByte(token, '>')
		if at < 0 {
			continue
		}
		rest := token[at+1:]
		duplicate := false
		if rest != "" {
			switch rest[0] {
			case '>', '|':
				rest = rest[1:]
			case '&':
				rest = rest[1:]
				duplicate = true
			}
		}
		if rest == "" && i+1 < len(tokens) {
			rest = tokens[i+1]
		}
		if duplicate && (rest == "-" || strings.Trim(rest, "0123456789") == "") {
			continue // 2>&1, >&- and similar move descriptors, not files
		}
		add(rest)
	}
	return targets
}

// executorWriteTargets returns the paths that transparent executors change
// before running their command: env -C/--chdir moves into a directory and
// time -o/--output writes its report to a file.
func executorWriteTargets(tokens []string) []string {
	var targets []string
	for len(tokens) > 1 {
		switch shellWrapperBasename(tokens[0]) {
		case "env":
			targets = append(targets, leadingOptionValues(tokens, 'C', "--chdir", "uCPS",
				map[string]bool{"--unset": true, "--split-string": true, "--argv0": true})...)
		case "time":
			targets = append(targets, leadingOptionValues(tokens, 'o', "--output", "of",
				map[string]bool{"--format": true})...)
		}
		next := stripPOSIXTransparentExecutorOnce(tokens)
		if strSlicesEqual(next, tokens) {
			break
		}
		tokens = next
	}
	return targets
}

// leadingOptionValues returns the values given to one option before a
// command's first operand, in its separate (-C dir), attached (-Cdir),
// clustered (-iC dir, -iCdir) and long (--chdir=dir, --chdir dir) forms.
// shortValues lists every short option that takes a value, so a value that
// belongs to another option is skipped rather than read as the first operand;
// longValues does the same for long options.
func leadingOptionValues(tokens []string, short byte, long, shortValues string, longValues map[string]bool) []string {
	var values []string
	for i := 1; i < len(tokens); i++ {
		token := tokens[i]
		switch {
		case token == "--":
			return values
		case token == long:
			if i+1 < len(tokens) {
				values = append(values, tokens[i+1])
			}
			i++
		case strings.HasPrefix(token, long+"="):
			values = append(values, strings.TrimPrefix(token, long+"="))
		case longValues[token]:
			i++
		case strings.HasPrefix(token, "--"):
		case strings.HasPrefix(token, "-") && len(token) > 1:
			for at := 1; at < len(token); at++ {
				if strings.IndexByte(shortValues, token[at]) < 0 {
					continue
				}
				value := token[at+1:]
				if value == "" && i+1 < len(tokens) {
					i++
					value = tokens[i]
				}
				if token[at] == short && value != "" {
					values = append(values, value)
				}
				break
			}
		case strings.Contains(token, "="):
		default:
			return values
		}
	}
	return values
}

// shortClusterValueNext reports whether a short option cluster's first
// value-taking option (one of shortValues) ends the cluster, so its value is
// the next word.
func shortClusterValueNext(token, shortValues string) bool {
	for at := 1; at < len(token); at++ {
		if strings.IndexByte(shortValues, token[at]) >= 0 {
			return at == len(token)-1
		}
	}
	return false
}

// pathChangingUtilities are the commands whose path operands are created,
// replaced, removed, re-permissioned, or (for cd) become the working
// directory for relative paths that follow.
var pathChangingUtilities = map[string]bool{
	"rm": true, "unlink": true, "rmdir": true, "mkdir": true, "mv": true, "cp": true, "ln": true,
	"install": true, "truncate": true, "shred": true, "touch": true, "chmod": true, "chown": true,
	"chgrp": true, "chflags": true, "rsync": true, "tee": true, "cd": true, "pushd": true,
}

// copyingUtilities change only their destination: the last operand, or the
// directory named by -t/--target-directory. Their sources are only read.
var copyingUtilities = map[string]bool{"cp": true, "install": true, "ln": true, "rsync": true}

// shortOptionValues lists, per utility, the short options that take a value,
// either the rest of the option cluster or the next word.
var shortOptionValues = map[string]string{
	"cp": "St", "mv": "St", "ln": "St", "install": "BSgmot", "rsync": "efT",
}

// rsyncOptionValues lists rsync options whose next word is a pattern or
// command rather than a path rsync changes.
var rsyncOptionValues = map[string]bool{
	"--exclude": true, "--include": true, "--filter": true, "--exclude-from": true,
	"--include-from": true, "--rsh": true, "--rsync-path": true,
}

// rsyncWriteOptions are rsync options whose value is a path rsync writes.
var rsyncWriteOptions = map[string]bool{
	"--backup-dir": true, "--log-file": true, "--write-batch": true, "--only-write-batch": true,
	"--temp-dir": true, "--partial-dir": true,
}

// pathChangeTargets returns the operands a simple command may change. It is
// lenient in the restrictive direction: an operand it cannot rule out is
// returned, and the caller only uses the result for deny and ask rules. The
// tokens must already have shell comments removed.
func pathChangeTargets(tokens []string) []string {
	if len(tokens) < 2 {
		return nil
	}
	head := shellWrapperBasename(tokens[0])
	var targetDirs []string // -t/--target-directory values
	var optionWrites []string
	allOperands := false // a mode in which every operand changes
	optionValue := func(i *int, value string, attached bool) string {
		if !attached && *i+1 < len(tokens) {
			*i++
			return tokens[*i]
		}
		return value
	}
	operands := func() []string {
		var out []string
		options := true
		for i := 1; i < len(tokens); i++ {
			token := tokens[i]
			switch {
			case options && token == "--":
				options = false
			case options && strings.HasPrefix(token, "--"):
				name, value, attached := strings.Cut(token, "=")
				switch {
				case name == "--target-directory" && head != "rsync":
					targetDirs = append(targetDirs, optionValue(&i, value, attached))
				case head == "rsync" && rsyncWriteOptions[name]:
					optionWrites = append(optionWrites, optionValue(&i, value, attached))
				case head == "rsync" && name == "--remove-source-files", head == "install" && name == "--directory":
					allOperands = true
				case head == "rsync" && rsyncOptionValues[name]:
					optionValue(&i, value, attached)
				}
			case options && strings.HasPrefix(token, "-") && len(token) > 1:
				for at, flag := range token[1:] {
					if head == "install" && flag == 'd' {
						allOperands = true // install -d creates every operand
					}
					if !strings.ContainsRune(shortOptionValues[head], flag) {
						continue
					}
					value := optionValue(&i, token[2+at:], token[2+at:] != "")
					switch {
					case flag == 't':
						targetDirs = append(targetDirs, value)
					case head == "rsync" && flag == 'T':
						optionWrites = append(optionWrites, value)
					}
					break
				}
			default:
				out = append(out, token)
			}
		}
		return out
	}
	switch head {
	case "sed", "perl":
		return inPlaceEditTargets(head, tokens)
	case "dd":
		var out []string
		for _, token := range tokens[1:] {
			if strings.HasPrefix(token, "of=") {
				out = append(out, strings.TrimPrefix(token, "of="))
			}
		}
		return out
	case "find":
		var out []string
		changes := false
		for i := 1; i < len(tokens); i++ {
			switch tokens[i] {
			case "-delete":
				changes = true
			case "-fprint", "-fprint0", "-fls", "-fprintf":
				changes = true
				if i+1 < len(tokens) {
					out = append(out, tokens[i+1])
				}
			case "-exec", "-execdir", "-ok", "-okdir":
				end := i + 1
				for end < len(tokens) && tokens[end] != ";" && tokens[end] != "+" {
					end++
				}
				// An action that changes the found path changes the tree
				// under every starting point.
				for _, target := range pathChangeTargets(unwrapRestrictiveExecutor(tokens[i+1 : end])) {
					changes = changes || strings.Contains(target, "{}")
				}
				i = end
			}
		}
		if changes {
			start := 1
			// Options that precede the starting points: -H, -L, -P and the
			// BSD -E, -X, -d, -s, -x; GNU -D takes a value and -O is
			// attached; BSD -f names a starting point of its own.
		leading:
			for start < len(tokens) {
				switch token := tokens[start]; {
				case token == "--":
					start++
					break leading
				case token == "-D":
					start += 2
				case token == "-f" && start+1 < len(tokens):
					out = append(out, tokens[start+1])
					start += 2
				case strings.HasPrefix(token, "-O"):
					start++
				case len(token) > 1 && token[0] == '-' && strings.Trim(token[1:], "HLPEXdsx") == "":
					start++
				default:
					break leading
				}
			}
			for _, token := range tokens[min(start, len(tokens)):] {
				if strings.HasPrefix(token, "-") || token == "(" || token == "!" {
					break
				}
				out = append(out, token) // starting points the actions may change
			}
		}
		return out
	}
	if !pathChangingUtilities[head] {
		return nil
	}
	out := operands()
	switch {
	case copyingUtilities[head] && !allOperands && len(targetDirs) > 0:
		out = nil
	case copyingUtilities[head] && !allOperands && len(out) > 0:
		out = out[len(out)-1:]
	}
	return append(append(out, targetDirs...), optionWrites...)
}

// shellWords tokenizes a simple command and removes its redirections, so a
// redirection never stands in for an operand and an operand written against
// one (rm dir>/dev/null) keeps its own spelling. Redirection operators are
// found in the quote-masked text, so a quoted "<" or ">" stays in its word.
func shellWords(text string) []string {
	words := tokenizeForOS(text, "posix")
	masked := tokenizeForOS(maskLiteralRedirects(text), "posix")
	if len(masked) != len(words) {
		return words // keep every word rather than guess which is a redirection
	}
	out := make([]string, 0, len(words))
	for i := 0; i < len(words); i++ {
		at := strings.IndexAny(masked[i], "<>")
		if at < 0 || len(masked[i]) != len(words[i]) {
			out = append(out, words[i])
			continue
		}
		if prefix := words[i][:at]; !isRedirectionPrefix(prefix) {
			out = append(out, prefix)
		}
		if strings.TrimLeft(masked[i][at:], "<>&|") == "" {
			i++ // the operator's target is the next word
		}
	}
	return out
}

// isRedirectionPrefix reports whether text before a redirection operator is
// part of the redirection (a file descriptor or &) rather than a word.
func isRedirectionPrefix(prefix string) bool {
	if prefix == "" || prefix == "&" {
		return true
	}
	return strings.Trim(prefix, "0123456789") == ""
}

// inPlaceEditTargets returns the files that sed -i or perl -i rewrites, and
// nil when the command does not edit in place. The script, inline or named by
// -e/-f (sed) or -e/-E (perl), is not one of the files.
func inPlaceEditTargets(head string, tokens []string) []string {
	// Short options whose value is the rest of the cluster or, for the
	// script options, the next word.
	rest, script := "efiIl", "ef" // BSD -I is -i that edits each file separately
	if head == "perl" {
		rest, script = "0CdDeEFiIlmMx", "eE"
	}
	inPlace, scriptGiven, options := false, false, true
	var operands []string
	for i := 1; i < len(tokens); i++ {
		token := tokens[i]
		switch {
		case !options || token == "-" || !strings.HasPrefix(token, "-"):
			operands = append(operands, token)
		case token == "--":
			options = false
		case head == "sed" && strings.HasPrefix(token, "--"):
			name, _, attached := strings.Cut(token, "=")
			switch name {
			case "--in-place":
				inPlace = true
			case "--expression", "--file":
				scriptGiven = true
				if !attached {
					i++
				}
			case "--line-length":
				if !attached {
					i++
				}
			}
		default:
			for at, flag := range token[1:] {
				if !strings.ContainsRune(rest, flag) {
					continue
				}
				attached := token[2+at:] != ""
				switch {
				case flag == 'i' || (head == "sed" && flag == 'I'):
					inPlace = true
					// BSD sed -i takes a separate, possibly empty, suffix.
					if !attached && head == "sed" && i+1 < len(tokens) && tokens[i+1] == "" {
						i++
					}
				case strings.ContainsRune(script, flag):
					scriptGiven = true
					if !attached {
						i++
					}
				case head == "sed" && !attached:
					i++ // -l N
				}
				break
			}
		}
	}
	if !inPlace {
		return nil
	}
	if !scriptGiven && len(operands) > 0 {
		operands = operands[1:] // the inline script or perl program file
	}
	return operands
}

// xargsCommandStart returns the index of the utility xargs runs, or 0 when
// xargs falls back to echo.
func xargsCommandStart(tokens []string) int {
	withValue := map[string]bool{
		// BSD -J, -R and -S take a value; GNU --eof and --replace take one
		// only when attached with "=", so they are plain flags here.
		"-I": true, "-J": true, "-L": true, "-n": true, "-P": true, "-R": true, "-S": true, "-s": true,
		"-E": true, "-d": true, "-a": true, "--arg-file": true, "--delimiter": true, "--max-lines": true,
		"--max-args": true, "--max-procs": true, "--max-chars": true, "--process-slot-var": true,
	}
	i := 1
	for i < len(tokens) {
		token := tokens[i]
		switch {
		case token == "--":
			if i+1 < len(tokens) {
				return i + 1
			}
			return 0
		case withValue[token]:
			i += 2
		case strings.HasPrefix(token, "-") && len(token) > 1:
			i++ // flags, attached values (-I{}, -n1, --max-args=1) and unknown options
		default:
			return i
		}
	}
	return 0
}

// joinPOSIXWords rebuilds a command from tokens, single-quoting any word the
// tokenizer would otherwise split or reinterpret.
func joinPOSIXWords(tokens []string) string {
	words := make([]string, len(tokens))
	for i, token := range tokens {
		if token != "" && strings.IndexFunc(token, func(r rune) bool {
			return !(r == '-' || r == '_' || r == '.' || r == '/' || r == '~' || r == '=' || r == ':' ||
				r == ',' || r == '+' || r == '@' || r == '%' || r == '{' || r == '}' ||
				(r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9'))
		}) < 0 {
			words[i] = token
			continue
		}
		words[i] = "'" + strings.ReplaceAll(token, "'", `'\''`) + "'"
	}
	return strings.Join(words, " ")
}

func unwrapRestrictiveExecutor(tokens []string) []string {
	return unwrapExecutors(tokens, true)
}

// unwrapExecutors removes leading transparent executors. With restrictive
// set it also looks through env -P, which allow rules must not see through
// because the altpath decides which binary runs.
func unwrapExecutors(tokens []string, restrictive bool) []string {
	for {
		next := stripPOSIXTransparentExecutorOnce(tokens)
		if restrictive && strSlicesEqual(next, tokens) && len(tokens) > 1 && shellWrapperBasename(tokens[0]) == "env" {
			next = stripPOSIXEnvUtilityMode(tokens, true)
		}
		if restrictive && strSlicesEqual(next, tokens) {
			next = stripPrivilegeWrapper(tokens)
		}
		if len(next) > 1 && (shellWrapperBasename(next[0]) == "busybox" || shellWrapperBasename(next[0]) == "toybox") {
			next = next[1:]
		}
		if strSlicesEqual(next, tokens) {
			return next
		}
		tokens = next
	}
}

func visitCanonicalCommandAliases(command string, visit func(string) bool) bool {
	canonical := mayNeedCanonicalCommandAliases(command)
	// Substitutions ($(...), backticks, <(...)) fetch and run without any
	// separator, so they also qualify; the file-download walker has its own
	// separator check.
	download := strings.ContainsAny(command, ";&|\n$`<") &&
		(containsFold(command, "curl") || containsFold(command, "wget") || containsFold(command, "http") ||
			containsFold(command, "fetch") || containsFold(command, "xh") || strings.ContainsAny(command, "'\"\\"))
	production := strings.ContainsAny(command, "'\"\\") || containsFold(command, "terraform") ||
		containsFold(command, "tofu") || containsFold(command, "pulumi") ||
		containsFold(command, "prisma") || containsFold(command, "alembic") || containsFold(command, "kubectl")
	if !canonical && !download && !production {
		return false
	}
	emitted, overflow := 0, false
	emitAlias := func(alias string) bool {
		if emitted == maxCanonicalCommandAliases {
			overflow = true
			return false
		}
		emitted++
		return visit(alias)
	}
	stopped := false
	if download {
		visitDownloadExecutionAliases(command, func(alias string) bool {
			stopped = !emitAlias(alias)
			return !stopped
		})
		if !stopped {
			visitPipedDownloadExecutionAliases(command, func(alias string) bool {
				stopped = !emitAlias(alias)
				return !stopped
			})
		}
	}
	if !stopped && production {
		visitProductionCommandAliases(command, func(alias string) bool {
			stopped = !emitAlias(alias)
			return !stopped
		})
	}
	if stopped || !canonical {
		return overflow
	}
	segments := SplitCompoundCommand(stripUnquotedShellComment(command))
	windowsSegments := segments
	if unwrapped := NormalizeCommand(command); unwrapped != "" && unwrapped != command {
		// powershell -Command "cd C:\; gci | Remove-Item" runs its statements
		// inside the wrapper, where a backslash escapes nothing.
		windowsSegments = append(append([]string{}, segments...), powerShellStatements(unwrapped)...)
	}
	// "cd ~ && rm -rf Documents" deletes below home: a relative operand also
	// counts below any home or root folder the command changes into.
	cdRoot := protectedChdirTarget(windowsSegments)
	emitPath := func(path string) bool {
		if globsRootFolders(path) && !emitAlias("rm -rf /") {
			return false
		}
		return emitAlias("rm -rf " + path)
	}
	emit := func(operand string) bool {
		if !emitPath(cleanRestrictivePOSIXPath(operand)) {
			return false
		}
		if mapped := windowsPathAsPOSIX(operand); mapped != "" {
			return emitAlias("rm -rf " + mapped)
		}
		if cdRoot != "" && isRelativeDeleteOperand(operand) {
			return emitPath(pathpkg.Join(cdRoot, strings.ReplaceAll(strings.Trim(operand, `"'`), `\`, "/")))
		}
		return true
	}
	visitRM := func(tokens, targets []string) bool {
		for _, operand := range restrictiveRMOperands(tokens) {
			if len(targets) > 0 && strings.Contains(operand, "{}") {
				for _, target := range targets {
					if !emit(pathpkg.Clean(strings.ReplaceAll(operand, "{}", target))) {
						return false
					}
				}
			} else if !emit(operand) {
				return false
			}
		}
		return true
	}
	targets := append(pipedDeleteTargets(windowsSegments), indirectDeleteTargets(command)...)
	for _, segment := range windowsSegments {
		targets = append(targets, windowsDeleteOperands(segment)...)
		targets = append(targets, dotNetDeleteTargets(segment)...)
	}
	for _, operand := range targets {
		if !emit(operand) {
			return overflow
		}
	}
	for _, segment := range segments {
		tokens := unwrapRestrictiveExecutor(shellWords(segment))
		if len(tokens) == 0 {
			continue
		}
		base := shellWrapperBasename(tokens[0])
		if base == "rm" {
			if !visitRM(tokens, nil) {
				return overflow
			}
			continue
		}
		if base != "find" {
			continue
		}
		targets, expression := make([]string, 0, 2), len(tokens)
		for index := 1; index < len(tokens); index++ {
			token := tokens[index]
			if token == "-D" && index+1 < len(tokens) {
				index++
				continue
			}
			if token == "--" || token == "-H" || token == "-L" || token == "-P" || strings.HasPrefix(token, "-O") {
				continue
			}
			if strings.HasPrefix(token, "-") || token == "!" || token == "(" {
				expression = index
				break
			}
			targets = append(targets, token)
		}
		if len(targets) == 0 {
			targets = append(targets, ".")
		}
		for index := expression; len(targets) > 0 && index < len(tokens); index++ {
			if tokens[index] == "-delete" {
				for _, target := range targets {
					if !emit(target) {
						return overflow
					}
				}
				continue
			}
			if tokens[index] != "-exec" && tokens[index] != "-execdir" {
				continue
			}
			end := index + 1
			for end < len(tokens) && tokens[end] != ";" && tokens[end] != "+" {
				end++
			}
			if end == len(tokens) {
				continue
			}
			action := unwrapRestrictiveExecutor(tokens[index+1 : end])
			if len(action) > 0 && shellWrapperBasename(action[0]) == "rm" && !visitRM(action, targets) {
				return overflow
			}
			index = end
		}
	}
	return overflow
}

func maskLiteralRedirects(command string) string {
	if !strings.ContainsAny(command, "<>") {
		return command
	}
	masked := []byte(command)
	var quote byte
	escaped := false
	for index, char := range masked {
		if escaped {
			if char == '<' || char == '>' {
				masked[index] = '='
			}
			escaped = false
			continue
		}
		if char == '\\' && quote != '\'' {
			escaped = true
			continue
		}
		if (char == '\'' && quote != '"') || (char == '"' && quote != '\'') {
			if quote == char {
				quote = 0
			} else if quote == 0 {
				quote = char
			}
		}
		if quote != 0 && (char == '<' || char == '>') {
			masked[index] = '='
		}
	}
	return string(masked)
}

// globsRootFolders reports a glob such as "/*" or "/u*" that matches system
// folders directly below the root.
func globsRootFolders(path string) bool {
	name, _, _ := strings.Cut(strings.TrimPrefix(path, "/"), "/")
	if !strings.HasPrefix(path, "/") || !strings.ContainsAny(name, "*?[") {
		return false
	}
	return slices.ContainsFunc([]string{"bin", "boot", "etc", "home", "lib", "root", "sbin", "usr", "var", "Users", "System"},
		func(folder string) bool { return MatchGlob(name, folder) })
}

func cleanRestrictivePOSIXPath(value string) string {
	cleaned := pathpkg.Clean(value)
	// Keep ordinary relative spellings intact: collapsing them could broaden a
	// policy exclusion across a symlink. Parent/current traversal is restrictive.
	if strings.HasPrefix(value, "/") || cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return cleaned
	}
	return value
}

func matchRestrictiveCommandDialectFirst(patterns []string, command string, action Action, dialect string) string {
	match := func(candidate string) string {
		if matched := matchCommandFirstForActionOS(patterns, candidate, "windows", action); matched != "" {
			return matched
		}
		// The unwrapped body of cmd /c or powershell -c gets the same glob and
		// recursive-read analysis as a top-level command.
		return matchGlobOperandFirst(patterns, candidate, action)
	}

	norm := normalizeCommandForOS(command, dialect)
	if norm != command {
		if matched := match(norm); matched != "" {
			return matched
		}
		for _, segment := range splitCompoundCommandForOS(norm, dialect) {
			if matched := match(segment); matched != "" {
				return matched
			}
		}
	}
	for _, segment := range splitCompoundCommandForOS(command, dialect) {
		if matched := match(segment); matched != "" {
			return matched
		}
		normalizedSegment := normalizeCommandForOS(segment, dialect)
		if normalizedSegment != segment {
			if matched := match(normalizedSegment); matched != "" {
				return matched
			}
		}
	}
	for _, subcommand := range ExtractSubcommands(command) {
		if matched := match(subcommand); matched != "" {
			return matched
		}
		normalizedSubcommand := normalizeCommandForOS(subcommand, dialect)
		if normalizedSubcommand != subcommand {
			if matched := match(normalizedSubcommand); matched != "" {
				return matched
			}
		}
	}
	return ""
}

// grantCommandAnalysis describes every command that a non-restrictive rule
// would authorize. A broad glob matching the raw compound string is not enough:
// each independently executed segment and nested substitution must be covered.
// This prevents a rule such as "git *" from authorizing
// "git status && unrelated-command" merely because '*' spans shell operators.
type grantCommandAnalysis struct {
	normalized string
	components []string
	composite  bool
}

func analyzeGrantCommand(command string) grantCommandAnalysis {
	normalized := NormalizeCommand(command)
	if normalized == "" {
		normalized = command
	}
	segments := SplitCompoundCommand(normalized)
	subcommands := ExtractSubcommands(command)
	analysis := grantCommandAnalysis{
		normalized: normalized,
		composite:  len(segments) > 1 || len(subcommands) > 0,
	}

	// A plain command is overwhelmingly the common path. Avoid a map and a
	// second normalization pass when there is only one already-normalized
	// component.
	if !analysis.composite {
		candidate := strings.TrimSpace(normalized)
		if candidate != "" {
			analysis.components = []string{candidate}
		}
		return analysis
	}

	seen := make(map[string]bool)
	components := make([]string, 0, 4)
	appendComponent := func(candidate string, normalize bool) {
		candidate = strings.TrimSpace(candidate)
		if candidate == "" {
			return
		}
		if normalize {
			if normalizedCandidate := NormalizeCommand(candidate); normalizedCandidate != "" {
				candidate = normalizedCandidate
			}
		}
		if !seen[candidate] {
			seen[candidate] = true
			components = append(components, candidate)
		}
	}

	for _, segment := range segments {
		appendComponent(segment, false)
	}
	for _, subcommand := range subcommands {
		for _, segment := range SplitCompoundCommand(subcommand) {
			appendComponent(segment, true)
		}
	}
	analysis.components = components
	return analysis
}

// matchRestrictiveCommandComponent reports whether one independently executed
// command component satisfies the positive command fields of a restrictive
// rule. Components are evaluated separately so a safe command exclusion cannot
// consume a shell operator and suppress a dangerous sibling.
func matchRestrictiveCommandComponent(cond Condition, component string, action Action) (bool, bool, string) {
	positive := false
	if matched, substring := matchRestrictiveCommandContains(cond.CommandContains, component); matched {
		positive = true
		if len(cond.CommandMatches) > 0 || unexcludedRestrictiveMatch(component, cond.CommandNotMatches, action, func(candidate string) bool {
			ok, _ := matchRestrictiveCommandContains(cond.CommandContains, candidate)
			return ok
		}) {
			return true, true, fmt.Sprintf("command_contains [%q]", substring)
		}
	}
	canonicalPositive, canonicalDetail := false, ""
	overflow := visitCanonicalCommandAliases(component, func(alias string) bool {
		pattern := matchCommandFirstForAction(cond.CommandMatches, alias, action)
		if pattern == "" {
			return true
		}
		canonicalPositive = true
		if !matchCommandAnyForAction(cond.CommandNotMatches, alias, ActionAllow) {
			canonicalDetail = fmt.Sprintf("command_matches [%q] (canonical operand)", pattern)
			return false
		}
		return true
	})
	if canonicalDetail != "" {
		return true, true, canonicalDetail
	}
	if canonicalPositive || overflow && len(cond.CommandMatches) > 0 {
		return overflow, true, ""
	}
	if matched := matchRestrictiveCommandFirst(cond.CommandMatches, component, action); matched != "" {
		positive = true
		if unexcludedRestrictiveMatch(component, cond.CommandNotMatches, action, func(candidate string) bool {
			return matchRestrictiveCommandCandidateFirst(cond.CommandMatches, candidate, action) != ""
		}) {
			return true, true, fmt.Sprintf("command_matches [%q] (restrictive command interpretation)", matched)
		}
	}
	return false, positive, ""
}

func matchCommandContainsFold(substrings []string, command string) (bool, string) {
	lowerCommand := strings.ToLower(command)
	for _, substring := range substrings {
		if strings.Contains(lowerCommand, strings.ToLower(substring)) {
			return true, substring
		}
	}
	return false, ""
}

func matchRestrictiveCommandContains(substrings []string, command string) (bool, string) {
	matched, substring := matchCommandContainsFold(substrings, command)
	if matched || len(substrings) == 0 || !strings.ContainsAny(command, "'\"\\") {
		return matched, substring
	}
	normalized := NormalizeCommand(command)
	if normalized == command {
		return false, ""
	}
	return matchCommandContainsFold(substrings, normalized)
}

// unexcludedRestrictiveMatch reports whether a positively matched component
// still matches after exclusions. Each exclusion is paired with the candidate
// it is meant to excuse: the rule holds when any candidate that matches is not
// itself excluded, so an excluded substitution, nested command or sibling
// operand cannot clear a dangerous command elsewhere in the component.
func unexcludedRestrictiveMatch(component string, exclusions []string, action Action, matches func(string) bool) bool {
	if len(exclusions) == 0 {
		return true
	}
	candidates, overflow := restrictiveCommandCandidates(component, action)
	if overflow {
		return true // An incomplete analysis cannot establish an exclusion.
	}
	positive := false
	for _, candidate := range candidates {
		if !matches(candidate) {
			continue
		}
		positive = true
		if !restrictiveCandidateExcluded(exclusions, candidate) {
			return true
		}
		variants, complete := restrictiveOperandVariants(candidate)
		if !complete {
			return true
		}
		for _, variant := range variants {
			if matches(variant) && !restrictiveCandidateExcluded(exclusions, variant) {
				return true
			}
		}
	}
	// The component matched as a whole; failing to attribute that match to a
	// candidate must not let an exclusion weaken it.
	return !positive
}

// restrictiveCandidateExcluded reports whether one candidate is itself
// excluded: its own spelling, its normalized form, or the same command without
// transparent executors and leading assignments. Exclusions weaken a
// restrictive rule, so retain granting-action matching semantics: executable
// names may follow host case rules, but arguments keep their exact bytes.
func restrictiveCandidateExcluded(patterns []string, candidate string) bool {
	if matchCommandAnyForAction(patterns, candidate, ActionAllow) {
		return true
	}
	if normalized := NormalizeCommand(candidate); normalized != candidate &&
		matchCommandAnyForAction(patterns, normalized, ActionAllow) {
		return true
	}
	tokens := unwrapRestrictiveExecutor(stripLeadingEnvAssignments(tokenizeForOS(candidate, "posix")))
	if unwrapped := strings.Join(tokens, " "); unwrapped != "" && unwrapped != candidate {
		return matchCommandAnyForAction(patterns, unwrapped, ActionAllow)
	}
	return false
}

const maxRestrictiveOperandVariants = 64

// restrictiveOperandVariants splits a multi-file reader such as cat into one
// command per operand, keeping the reader and its options, so an excluded
// operand such as a public key cannot cover a protected sibling. Other
// commands are left whole. The boolean is false when the operand count
// exceeds the analysis bound.
func restrictiveOperandVariants(candidate string) ([]string, bool) {
	if fields := strings.Fields(candidate); len(fields) < 3 || !mayBePerOperandReader(fields) {
		return nil, true
	}
	tokens := unwrapRestrictiveExecutor(stripLeadingEnvAssignments(tokenizeForOS(candidate, "posix")))
	if len(tokens) < 3 || !perOperandReaders[shellWrapperBasename(tokens[0])] {
		return nil, true
	}
	options := []string{shellWrapperBasename(tokens[0])}
	var operands []string
	endOfOptions := false
	for _, token := range tokens[1:] {
		switch {
		case !endOfOptions && token == "--":
			endOfOptions = true
			options = append(options, token)
		case !endOfOptions && strings.HasPrefix(token, "-") && token != "-":
			options = append(options, token)
		default:
			operands = append(operands, token)
		}
	}
	if len(operands) < 2 {
		return nil, true
	}
	if len(operands) > maxRestrictiveOperandVariants {
		return nil, false
	}
	variants := make([]string, 0, len(operands))
	for _, operand := range operands {
		variants = append(variants, strings.Join(append(append([]string(nil), options...), operand), " "))
	}
	return variants, true
}

// restrictiveCommandMatchAfterExclusions returns true when a restrictive rule
// still has at least one positively matched command that is not independently
// excluded. wholeCommandMatched is the result of the broader restrictive
// matcher, which may recognize wrapper or dialect forms that cannot be safely
// attributed to a single component; those cases fail closed.
func restrictiveCommandMatchAfterExclusions(
	cond Condition,
	command string,
	action Action,
	wholeCommandMatched bool,
) (bool, string) {
	analysis := analyzeGrantCommand(command)
	if !analysis.composite {
		matched, positive, detail := matchRestrictiveCommandComponent(cond, command, action)
		if !positive {
			return wholeCommandMatched, ""
		}
		return matched, detail
	}

	matchedComponent := false
	for _, component := range analysis.components {
		matched, positive, detail := matchRestrictiveCommandComponent(cond, component, action)
		if !positive {
			continue
		}
		matchedComponent = true
		if matched {
			return true, detail + " (unexcluded executed component)"
		}
	}
	if matchedComponent {
		return false, ""
	}

	// A positive whole-command match that cannot be assigned to a component must
	// not be weakened by a broad exclusion spanning shell syntax.
	return wholeCommandMatched, ""
}

func isCompositeCommand(command string) bool {
	return analyzeGrantCommand(command).composite
}

func matchExplicitCompositeGrant(patterns []string, command, normalized, goos string, action Action) string {
	for _, pattern := range patterns {
		if !isCompositeCommand(pattern) {
			continue
		}
		if matchCommandAnyForActionOS([]string{pattern}, command, goos, action) ||
			(normalized != command && matchCommandAnyForActionOS([]string{pattern}, normalized, goos, action)) {
			return pattern
		}
	}
	return ""
}

// matchGrantCommandField evaluates command_matches and command_contains for
// allow/watch rules. Composite calls are granted only when the policy
// explicitly matches the complete composite expression or every executed
// component is independently covered.
func matchGrantCommandField(cond Condition, command string, action Action) (bool, string) {
	return matchGrantCommandFieldWithAnalysis(cond, command, action, analyzeGrantCommand(command))
}

func matchGrantCommandFieldWithAnalysis(cond Condition, command string, action Action, analysis grantCommandAnalysis) (bool, string) {
	matchOS := runtime.GOOS
	if looksLikeCmdWrapper(command) || looksLikePowerShellWrapper(command) {
		matchOS = "windows"
	}

	if analysis.composite {
		if matched := matchExplicitCompositeGrant(cond.CommandMatches, command, analysis.normalized, matchOS, action); matched != "" {
			return true, fmt.Sprintf("command_matches [%q] (explicit composite)", matched)
		}
	}

	components := analysis.components
	if len(components) == 0 {
		return false, ""
	}
	firstDetail := ""
	for _, component := range components {
		matched := matchCommandFirstForActionOS(cond.CommandMatches, component, matchOS, action)
		if matched != "" {
			if firstDetail == "" {
				firstDetail = fmt.Sprintf("command_matches [%q]", matched)
			}
			continue
		}

		containsMatched := ""
		for _, substring := range cond.CommandContains {
			if substring != "" && strings.Contains(component, substring) {
				containsMatched = substring
				break
			}
		}
		if containsMatched == "" {
			return false, ""
		}
		if firstDetail == "" {
			firstDetail = fmt.Sprintf("command_contains [%q]", containsMatched)
		}
	}

	if len(components) > 1 {
		firstDetail += " (all executed components)"
	}
	return true, firstDetail
}

func resolvePathPattern(pattern string) string {
	pattern = strings.ReplaceAll(pattern, "\\", "/")
	meta := strings.IndexAny(pattern, "*?[")
	if meta < 0 {
		_, resolved := cleanPathsAt(pattern, "")
		return filepath.ToSlash(resolved)
	}
	separator := strings.LastIndex(pattern[:meta], "/")
	if separator < 0 {
		return pattern
	}
	base := pattern[:separator]
	if base == "" {
		base = "/"
	}
	_, resolvedBase := cleanPathsAt(base, "")
	if resolvedBase == "" {
		return pattern
	}
	return strings.TrimSuffix(filepath.ToSlash(resolvedBase), "/") + pattern[separator:]
}

func matchPathFirstForActionOS(patterns []string, path, workDir, goos string, action Action) string {
	for _, pattern := range patterns {
		candidatePatterns := []string{pattern}
		if workDir != "" && filepath.IsAbs(path) && !filepath.IsAbs(pattern) {
			candidatePatterns = append(candidatePatterns, filepath.Join(workDir, pattern))
		}
		for _, candidatePattern := range append([]string(nil), candidatePatterns...) {
			if resolvedPattern := resolvePathPattern(candidatePattern); resolvedPattern != candidatePattern {
				candidatePatterns = append(candidatePatterns, resolvedPattern)
			}
		}
		candidatePaths := []string{path}
		if workDir != "" && !filepath.IsAbs(path) && filepath.IsAbs(pattern) {
			candidatePaths = append(candidatePaths, filepath.Join(workDir, path))
		}
		for _, candidatePattern := range candidatePatterns {
			for _, candidatePath := range candidatePaths {
				if matchPathGlob(candidatePattern, candidatePath) {
					return pattern
				}
				// A case-folded path match can only make enforcement stricter. Granting
				// actions preserve exact spelling because macOS can use case-sensitive
				// volumes and remote paths may not share the host filesystem semantics.
				if actionRestrictsExecution(action) && (platformUsesCaseInsensitiveNames(goos) || isDrivePath(candidatePath)) &&
					matchPathGlob(strings.ToLower(candidatePattern), strings.ToLower(candidatePath)) {
					return pattern
				}
			}
		}
	}
	return ""
}

func matchPathFirstForAction(patterns []string, path, workDir string, action Action) string {
	return matchPathFirstForActionOS(patterns, path, workDir, runtime.GOOS, action)
}

// matchPathFieldForAction accounts for both the lexical and symlink-resolved
// destinations. Restrictive rules match if any spelling is protected. A
// granting rule must cover every spelling so a workspace symlink cannot grant
// access to a target outside the allowed tree.
func matchPathFieldForAction(patterns []string, call ToolCall, action Action, requireAll bool) (bool, string) {
	// A search reads every file beneath its root, so restrictive rules also
	// consider what the search can reach. Grants keep exact-path semantics.
	if !requireAll && actionRestrictsExecution(action) && call.isContentSearch() {
		if matched := matchSearchScopeFirstForAction(patterns, call, action); matched != "" {
			return true, matched
		}
	}
	candidates, resolved := pathCandidates(call)
	if requireAll && !resolved {
		return false, ""
	}
	if len(candidates) == 0 {
		return false, ""
	}
	workDir := call.WorkingDirectory()
	first := ""
	for _, candidate := range candidates {
		matched := matchPathFirstForAction(patterns, candidate, workDir, action)
		if matched != "" && first == "" {
			first = matched
		}
		if requireAll && matched == "" {
			return false, ""
		}
		if !requireAll && matched != "" {
			return true, matched
		}
	}
	return requireAll && first != "", first
}

func matchDomainAny(patterns []string, domain string) bool {
	return matchDomainFirst(patterns, domain) != ""
}

func matchDomainFirst(patterns []string, domain string) string {
	domain = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	if domain == "" {
		return ""
	}
	for _, p := range patterns {
		pattern := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(p)), ".")
		if pattern == "" {
			continue
		}
		matched, err := filepath.Match(pattern, domain)
		if err == nil && matched {
			return p
		}
	}
	return ""
}

// ExplainConditionForAction mirrors the enforcement match for action before
// rendering the first useful match detail. The upfront check is important for
// conditions with multiple fields, which are ANDed by enforcement.
func ExplainConditionForAction(cond Condition, call ToolCall, action Action) (bool, string) {
	if cond.Default {
		return true, "default: true"
	}
	if cond.IsEmpty() {
		// Empty when: block is unconditional — matches all tool calls.
		// This mirrors matchConditionForAction which also returns true for empty conditions.
		return true, "unconditional (empty when:)"
	}
	if !matchConditionForAction(cond, call, nil, action) {
		return false, ""
	}

	if len(cond.CommandMatches) > 0 || len(cond.CommandContains) > 0 {
		cmd := call.Command()
		if cmd == "" {
			return false, ""
		}
		if !actionRestrictsExecution(action) {
			matched, detail := matchGrantCommandField(cond, cmd, action)
			if !matched {
				return false, ""
			}
			return true, detail
		}

		if matched, detail := restrictiveCommandMatchAfterExclusions(cond, cmd, action, true); matched && detail != "" {
			return true, detail
		}
		if matched, sub := matchRestrictiveCommandContains(cond.CommandContains, cmd); matched {
			return true, fmt.Sprintf("command_contains [%q]", sub)
		}
		if len(cond.CommandMatches) > 0 {
			if matched := matchRestrictiveCommandFirst(cond.CommandMatches, cmd, action); matched != "" {
				return true, fmt.Sprintf("command_matches [%q] (restrictive command interpretation)", matched)
			}
		}
		return false, ""
	}

	if len(cond.CommandEnvAssignments) > 0 {
		cmd := call.Command()
		if cmd == "" {
			return false, ""
		}
		if matched := matchFirstCommandEnvAssignment(cond.CommandEnvAssignments, cmd); matched != "" {
			return true, fmt.Sprintf("command_env_assignments [%q]", matched)
		}
		return false, ""
	}

	if len(cond.PathMatches) > 0 {
		requireAll := !actionRestrictsExecution(action)
		ok, matched := matchPathFieldForAction(cond.PathMatches, call, action, requireAll)
		if !ok || matched == "" {
			return false, ""
		}
		detail := fmt.Sprintf("path_matches [%q]", matched)
		candidates, _ := pathCandidates(call)
		if requireAll && len(candidates) > 1 {
			detail += " (all resolved destinations)"
		}
		return true, detail
	}

	if len(cond.ProtectedTarget) > 0 {
		return true, fmt.Sprintf("protected_target %v", []string(cond.ProtectedTarget))
	}

	if cond.LosesWork {
		return true, "loses_work"
	}

	if len(cond.URLMatches) > 0 {
		url := call.URL()
		matched := matchFirst(cond.URLMatches, url)
		if matched == "" {
			return false, ""
		}
		return true, fmt.Sprintf("url_matches [%q]", matched)
	}

	if len(cond.DomainMatches) > 0 {
		domain := call.Domain()
		matched := matchDomainFirst(cond.DomainMatches, domain)
		if matched == "" {
			return false, ""
		}
		return true, fmt.Sprintf("domain_matches [%q]", matched)
	}

	if cond.AgentDepth != nil {
		if cond.AgentDepth.Gte != nil && call.AgentDepth < *cond.AgentDepth.Gte {
			return false, ""
		}
		if cond.AgentDepth.Lte != nil && call.AgentDepth > *cond.AgentDepth.Lte {
			return false, ""
		}
		if cond.AgentDepth.Eq != nil && call.AgentDepth != *cond.AgentDepth.Eq {
			return false, ""
		}
		return true, fmt.Sprintf("agent_depth [%d]", call.AgentDepth)
	}

	if len(cond.ToolParamMatches) > 0 {
		for param, pattern := range cond.ToolParamMatches {
			val, ok := call.Input[param]
			if !ok {
				continue
			}
			str := fmt.Sprintf("%v", val)
			if MatchGlob(strings.ToLower(pattern), strings.ToLower(str)) {
				return true, fmt.Sprintf("tool_param_matches [%s=%q]", param, pattern)
			}
		}
		return false, ""
	}

	if len(cond.SessionMatches) > 0 {
		return true, fmt.Sprintf("session_matches [%q]", matchFirst(cond.SessionMatches, call.Session))
	}
	if len(cond.SessionNotMatches) > 0 {
		return true, "session_not_matches (no exclusion matched)"
	}

	return false, ""
}

// matchFirst returns the first pattern that matches value, or "".
func matchFirst(patterns []string, value string) string {
	for _, p := range patterns {
		if MatchGlob(p, value) {
			return p
		}
	}
	return ""
}

func matchFirstFold(patterns []string, value string) string {
	lower := strings.ToLower(value)
	for _, p := range patterns {
		if MatchGlob(strings.ToLower(p), lower) {
			return p
		}
	}
	return ""
}

func matchFirstCommandEnvAssignment(patterns []string, cmd string) string {
	return matchFirstCommandEnvAssignmentForOS(patterns, cmd, runtime.GOOS)
}

func matchFirstCommandEnvAssignmentForOS(patterns []string, cmd, goos string) string {
	for _, name := range commandEnvAssignmentNames(cmd) {
		matched := matchFirst(patterns, name)
		// Environment variable names are case-insensitive on Windows, but remain
		// case-sensitive in macOS and Unix shells regardless of filesystem rules.
		if matched == "" && goos == "windows" {
			matched = matchFirstFold(patterns, name)
		}
		if matched != "" {
			return matched
		}
	}
	return ""
}

func commandEnvAssignmentNames(cmd string) []string {
	seen := map[string]bool{}
	names := make([]string, 0)

	var collect func(string, string, int)
	collect = func(raw, dialect string, depth int) {
		if depth > 4 || strings.TrimSpace(raw) == "" {
			return
		}
		segments := splitCompoundCommandForOS(raw, dialect)
		if len(segments) == 0 {
			segments = []string{raw}
		}
		for _, seg := range segments {
			tokens := tokenizeForOS(seg, dialect)
			collectEnvAssignmentNamesFromTokens(tokens, dialect, seen, &names)
			if unwrapped, nextDialect := stripShellWrapperOnceForOS(tokens, dialect); !strSlicesEqual(unwrapped, tokens) {
				collect(strings.Join(unwrapped, " "), nextDialect, depth+1)
			}
		}
		for _, sub := range ExtractSubcommands(raw) {
			collect(sub, dialect, depth+1)
		}
	}

	// Tool calls can select a shell independently of the Rampart host OS.
	// Parsing all supported command languages is conservative for restrictive
	// env-mutation rules and still requires assignment syntax at command start.
	for _, dialect := range []string{"posix", "windows", "powershell"} {
		collect(cmd, dialect, 0)
	}
	return names
}

func collectEnvAssignmentNamesFromTokens(tokens []string, dialect string, seen map[string]bool, names *[]string) {
	if len(tokens) == 0 {
		return
	}
	if dialect == "windows" {
		collectCmdEnvAssignment(tokens, seen, names)
		return
	}
	if dialect == "powershell" {
		collectPowerShellEnvAssignment(tokens, seen, names)
		return
	}
	for i := 0; i < len(tokens); i++ {
		name, ok := envAssignmentName(tokens[i])
		if !ok {
			break
		}
		appendEnvAssignmentName(name, seen, names)
	}

	switch filepath.Base(tokens[0]) {
	case "env":
		for i := 1; i < len(tokens); i++ {
			tok := tokens[i]
			if tok == "--" {
				continue
			}
			if tok == "-u" || tok == "--unset" {
				i++
				continue
			}
			if strings.HasPrefix(tok, "--unset=") || strings.HasPrefix(tok, "-") {
				continue
			}
			name, ok := envAssignmentName(tok)
			if !ok {
				break
			}
			appendEnvAssignmentName(name, seen, names)
		}
	case "export", "declare", "typeset":
		for _, tok := range tokens[1:] {
			if strings.HasPrefix(tok, "-") {
				continue
			}
			if name, ok := envAssignmentName(tok); ok {
				appendEnvAssignmentName(name, seen, names)
			}
		}
	}
}

func collectCmdEnvAssignment(tokens []string, seen map[string]bool, names *[]string) {
	command := strings.ToLower(shellWrapperBasename(tokens[0]))
	if command != "set" && command != "setx" {
		return
	}
	for _, token := range tokens[1:] {
		if strings.HasPrefix(token, "/") {
			continue
		}
		if name, ok := envAssignmentName(strings.Trim(token, `"`)); ok {
			appendEnvAssignmentName(name, seen, names)
		}
		return
	}
}

func collectPowerShellEnvAssignment(tokens []string, seen map[string]bool, names *[]string) {
	first := strings.TrimSpace(tokens[0])
	if name := powerShellSetEnvironmentVariableName(tokens); name != "" {
		appendEnvAssignmentName(name, seen, names)
		return
	}
	if name := powerShellEnvReferenceName(first); name != "" {
		if strings.Contains(first, "=") || (len(tokens) > 1 && tokens[1] == "=") {
			appendEnvAssignmentName(name, seen, names)
		}
		return
	}

	command := strings.ToLower(shellWrapperBasename(first))
	switch command {
	case "set-item", "new-item", "set-content":
		for i := 1; i < len(tokens); i++ {
			token := strings.Trim(tokens[i], `"'`)
			if strings.EqualFold(token, "-path") || strings.EqualFold(token, "-literalpath") {
				continue
			}
			if name := powerShellEnvReferenceName(token); name != "" {
				appendEnvAssignmentName(name, seen, names)
				return
			}
		}
	}
}

func powerShellSetEnvironmentVariableName(tokens []string) string {
	joined := strings.TrimSpace(strings.Join(tokens, " "))
	lower := strings.ToLower(joined)
	methodEnd := -1
	for _, prefix := range []string{
		"[environment]::setenvironmentvariable",
		"[system.environment]::setenvironmentvariable",
	} {
		if strings.HasPrefix(lower, prefix) {
			methodEnd = len(prefix)
			break
		}
	}
	if methodEnd < 0 {
		return ""
	}
	remainder := strings.TrimLeft(joined[methodEnd:], " \t(")
	remainder = strings.TrimLeft(remainder, `"'`)
	if end := strings.IndexAny(remainder, ",\"') \t"); end >= 0 {
		remainder = remainder[:end]
	}
	if !validEnvAssignmentName(remainder) {
		return ""
	}
	return remainder
}

func powerShellEnvReferenceName(token string) string {
	token = strings.TrimSpace(token)
	lower := strings.ToLower(token)
	prefixLen := 0
	switch {
	case strings.HasPrefix(lower, "$env:"):
		prefixLen = len("$env:")
	case strings.HasPrefix(lower, "${env:"):
		prefixLen = len("${env:")
	case strings.HasPrefix(lower, "env:"):
		prefixLen = len("env:")
	default:
		return ""
	}
	name := token[prefixLen:]
	if index := strings.IndexAny(name, "= "); index >= 0 {
		name = name[:index]
	}
	name = strings.TrimSuffix(name, "}")
	if !validEnvAssignmentName(name) {
		return ""
	}
	return name
}

func validEnvAssignmentName(name string) bool {
	if name == "" {
		return false
	}
	for index, r := range name {
		if index == 0 {
			if r != '_' && !unicode.IsLetter(r) {
				return false
			}
			continue
		}
		if r != '_' && !unicode.IsLetter(r) && !unicode.IsDigit(r) {
			return false
		}
	}
	return true
}

func envAssignmentName(token string) (string, bool) {
	if !isEnvAssignment(token) {
		return "", false
	}
	name := token[:strings.IndexByte(token, '=')]
	return name, true
}

func appendEnvAssignmentName(name string, seen map[string]bool, names *[]string) {
	if name == "" || seen[name] {
		return
	}
	seen[name] = true
	*names = append(*names, name)
}

// matchConditionForAction evaluates whether a tool call satisfies a rule's
// condition.
//
// Matching logic:
//   - If Default is true, the condition always matches.
//   - If no conditions are specified (empty), the condition always matches.
//   - CommandMatches/PathMatches/etc. are OR within a field.
//   - CommandNotMatches/PathNotMatches exclude matches.
//   - Multiple field types are AND (e.g., CommandMatches AND PathMatches).
func matchConditionForAction(cond Condition, call ToolCall, counter CallCounter, action Action) bool {
	if cond.Default {
		return true
	}
	if cond.IsEmpty() {
		return true
	}

	matched := false

	// Command matching (for exec tool calls).
	// Shell-aware: normalize the command to prevent evasion via quotes,
	// backslash escapes, and env var prefixes. Also match against each
	// segment of compound commands. We match against BOTH raw and
	// normalized forms for backward compatibility.
	if len(cond.CommandMatches) > 0 || len(cond.CommandContains) > 0 {
		cmd := call.Command()
		if cmd == "" {
			return false
		}
		cmdMatch := false
		negativeAction := ActionDeny
		if actionRestrictsExecution(action) {
			// Exclusions weaken a restrictive rule, so preserve argument casing.
			negativeAction = ActionAllow
		}
		negativeCommandMatch := func(patterns []string, command string) bool {
			return matchCommandAnyForAction(patterns, command, negativeAction)
		}

		var grantAnalysis grantCommandAnalysis
		if !actionRestrictsExecution(action) {
			grantAnalysis = analyzeGrantCommand(cmd)
			cmdMatch, _ = matchGrantCommandFieldWithAnalysis(cond, cmd, action, grantAnalysis)
		} else if len(cond.CommandMatches) > 0 {
			cmdMatch = matchRestrictiveCommandFirst(cond.CommandMatches, cmd, action) != ""
		}

		// command_contains is ORed with command_matches. Restrictive actions use
		// conservative case-insensitive matching; execution-granting actions keep
		// argument bytes exact so case-sensitive remote resources are not widened.
		// Useful for patterns that globs can't express (e.g. bash <(curl URL)
		// where the URL's / prevents glob * from matching across separators).
		if !cmdMatch && actionRestrictsExecution(action) {
			cmdMatch, _ = matchRestrictiveCommandContains(cond.CommandContains, cmd)
		}

		if !cmdMatch {
			return false
		}
		// Exclusions weaken a rule. Skip all normalization and component work
		// when the policy has no exclusions (the normal case).
		if len(cond.CommandNotMatches) > 0 {
			if actionRestrictsExecution(action) {
				if remainsMatched, _ := restrictiveCommandMatchAfterExclusions(cond, cmd, action, cmdMatch); !remainsMatched {
					return false
				}
			} else {
				if negativeCommandMatch(cond.CommandNotMatches, cmd) {
					return false
				}
				norm := grantAnalysis.normalized
				if norm != cmd && negativeCommandMatch(cond.CommandNotMatches, norm) {
					return false
				}
				for _, component := range grantAnalysis.components {
					if negativeCommandMatch(cond.CommandNotMatches, component) {
						return false
					}
				}
			}
		}
		matched = true
	}

	if len(cond.CommandEnvAssignments) > 0 {
		cmd := call.Command()
		if cmd == "" {
			return false
		}
		if matchFirstCommandEnvAssignment(cond.CommandEnvAssignments, cmd) == "" {
			return false
		}
		negativeAction := ActionDeny
		if actionRestrictsExecution(action) {
			negativeAction = ActionAllow
		}
		if matchCommandAnyForAction(cond.CommandNotMatches, cmd, negativeAction) {
			return false
		}
		if norm := NormalizeCommand(cmd); norm != cmd && matchCommandAnyForAction(cond.CommandNotMatches, norm, negativeAction) {
			return false
		}
		matched = true
	}

	// Path matching (for read/write tool calls).
	// Canonicalize path to prevent traversal bypasses (e.g. /etc/../etc/shadow).
	if len(cond.PathMatches) > 0 {
		restrictive := actionRestrictsExecution(action)
		pathMatch, _ := matchPathFieldForAction(cond.PathMatches, call, action, !restrictive)
		if !pathMatch {
			return false
		}
		// Exclusions weaken restrictive rules, so they apply only when every
		// lexical/resolved destination is excluded. For granting rules, any
		// excluded spelling safely narrows the grant.
		if len(cond.PathNotMatches) > 0 {
			exclusionAction := ActionDeny
			exclusionRequiresAll := false
			if restrictive {
				exclusionAction = ActionAllow
				exclusionRequiresAll = true
			}
			if excluded, _ := matchPathFieldForAction(
				cond.PathNotMatches,
				call,
				exclusionAction,
				exclusionRequiresAll,
			); excluded {
				return false
			}
		}
		matched = true
	}

	if len(cond.ProtectedTarget) > 0 {
		if !matchesProtectedTarget(cond, call, counter, action) {
			return false
		}
		matched = true
	}

	if cond.LosesWork {
		if lostWork(call) == "" {
			return false
		}
		matched = true
	}

	// URL matching (for fetch/web tool calls).
	if len(cond.URLMatches) > 0 {
		url := call.URL()
		if url == "" || !matchAny(cond.URLMatches, url) {
			return false
		}
		matched = true
	}

	// Domain matching.
	if len(cond.DomainMatches) > 0 {
		domain := call.Domain()
		if domain == "" || !matchDomainAny(cond.DomainMatches, domain) {
			return false
		}
		matched = true
	}

	// Nested sub-agent depth matching.
	if cond.AgentDepth != nil {
		if cond.AgentDepth.Gte != nil && call.AgentDepth < *cond.AgentDepth.Gte {
			return false
		}
		if cond.AgentDepth.Lte != nil && call.AgentDepth > *cond.AgentDepth.Lte {
			return false
		}
		if cond.AgentDepth.Eq != nil && call.AgentDepth != *cond.AgentDepth.Eq {
			return false
		}
		matched = true
	}

	// MCP tool input parameter matching (case-insensitive glob).
	if len(cond.ToolParamMatches) > 0 {
		paramMatched := false
		for param, pattern := range cond.ToolParamMatches {
			val, ok := call.Input[param]
			if !ok {
				continue
			}
			str := fmt.Sprintf("%v", val)
			if MatchGlob(strings.ToLower(pattern), strings.ToLower(str)) {
				paramMatched = true
				break
			}
		}
		if !paramMatched {
			return false
		}
		matched = true
	}

	// Per-tool call count matching over a sliding time window.
	if cond.CallCount != nil {
		if counter == nil {
			return false
		}

		window, err := time.ParseDuration(strings.TrimSpace(cond.CallCount.Window))
		if err != nil || window <= 0 {
			return false
		}

		targetTool := strings.TrimSpace(cond.CallCount.Tool)
		if targetTool == "" {
			targetTool = call.Tool
		}
		if targetTool == "" {
			return false
		}

		count := counter.Count(targetTool, window, time.Now().UTC())
		if count < cond.CallCount.Gte {
			return false
		}
		matched = true
	}

	// Session matching.
	if len(cond.SessionMatches) > 0 && !matchAny(cond.SessionMatches, call.Session) {
		return false
	}
	if len(cond.SessionNotMatches) > 0 && matchAny(cond.SessionNotMatches, call.Session) {
		return false
	}
	if len(cond.SessionMatches) > 0 {
		matched = true
	}

	return matched
}

// matchResponseCondition evaluates response-side matching for a rule.
//
// Matching logic:
//   - ResponseMatches must have at least one pattern and one must match.
//   - ResponseNotMatches excludes matches.
func matchResponseCondition(
	cond Condition,
	response string,
	regexCache map[string]*regexp.Regexp,
	logger *slog.Logger,
) bool {
	if len(cond.ResponseMatches) == 0 {
		return false
	}
	if response == "" {
		return false
	}
	if !matchAnyRegex(cond.ResponseMatches, response, regexCache, logger, true) {
		return false
	}
	// response_not_matches weakens a response rule. If an exclusion cannot be
	// evaluated within the bound, it must not suppress a restrictive match.
	if matchAnyRegex(cond.ResponseNotMatches, response, regexCache, logger, false) {
		return false
	}
	return true
}

// matchWildcardSegments handles patterns like "*curl*webhook.site*" by
// splitting on "*" and checking that all non-empty segments appear in order.
func matchWildcardSegments(pattern, name string) bool {
	parts := strings.Split(pattern, "*")
	// Text after the last "*" is anchored at the end, as in any glob:
	// "* .env" matches "cat .env", not "cat .environment".
	if last := parts[len(parts)-1]; last != "" {
		if !strings.HasSuffix(name, last) {
			return false
		}
		name = name[:len(name)-len(last)]
		parts = parts[:len(parts)-1]
	}
	remaining := name
	for _, part := range parts {
		if part == "" {
			continue
		}
		idx := strings.Index(remaining, part)
		if idx < 0 {
			return false
		}
		remaining = remaining[idx+len(part):]
	}
	return true
}

func matchAnyRegex(patterns []string, value string, cache map[string]*regexp.Regexp, logger *slog.Logger, timeoutResult bool) bool {
	for _, pattern := range patterns {
		re, ok := cache[pattern]
		if !ok {
			continue
		}
		if matchRegexWithTimeout(pattern, re, value, logger, timeoutResult) {
			return true
		}
	}
	return false
}

func matchRegexWithTimeout(pattern string, re *regexp.Regexp, value string, logger *slog.Logger, timeoutResult bool) bool {
	ctx, cancel := context.WithTimeout(context.Background(), responseRegexMatchTimeout)
	defer cancel()

	resultCh := make(chan bool, 1)
	go func() {
		resultCh <- regexMatchString(re, value)
	}()

	select {
	case matched := <-resultCh:
		return matched
	case <-ctx.Done():
		if logger != nil {
			logger.Warn("engine: response regex match timed out",
				"pattern", pattern,
				"timeout", responseRegexMatchTimeout,
			)
		}
		return timeoutResult
	}
}

// matchesProtectedTarget reports whether the call's path is in one of the
// groups of the classes cond names. A class that was never resolved matches
// nothing for a grant and everything for a restriction.
func matchesProtectedTarget(cond Condition, call ToolCall, counter CallCounter, action Action) bool {
	if cond.targets == nil {
		return actionRestrictsExecution(action)
	}
	for _, group := range cond.targets {
		if matchConditionForAction(group, call, counter, action) {
			return true
		}
	}
	return false
}
