// Copyright 2026 The Rampart Authors
// Licensed under the Apache License, Version 2.0

package engine

import (
	"os"
	"path/filepath"
	"strings"
)

// Paths named in a command are checked against the same rules as the read
// tool, and the files it writes, creates or removes against the same rules as
// the write tool, so a protected file is protected whichever program opens or
// changes it: cat, type, Get-Content, copy, sqlite3, tar, rm, sed -i or a
// redirect. A policy lists a target once, as a path, instead of once per
// program.

// maxCommandPaths bounds how many words of one command are checked as paths.
const maxCommandPaths = 64

// commandPaths returns the words of an exec command that look like paths,
// as POSIX, cmd.exe and PowerShell would split it.
func commandPaths(call ToolCall) []string {
	if call.Tool != "exec" {
		return nil
	}
	command := call.Command()
	if command == "" {
		return nil
	}
	seen := map[string]bool{}
	var paths []string
	var globbed []string
	limit := maxCommandPaths
	add := func(word string) {
		word = strings.TrimLeft(word, "<&|0123456789@") // @file is curl's upload form
		if i := strings.IndexByte(word, '='); i >= 0 && strings.HasPrefix(word, "-") {
			word = word[i+1:]
		}
		if i := strings.IndexByte(word, '>'); i > 0 {
			word = word[:i] // cat .env>copy
		}
		if _, file, ok := strings.Cut(word, "=@"); ok {
			word = file // curl -F name=@file
		}
		word = strings.Trim(word, `"'(),;`)
		word = expandHomeVariable(word)
		if strings.ContainsAny(word, "*?[") {
			globbed = append(globbed, homeGlob(word)...)
		}
		if !looksLikePath(word) || seen[word] || len(paths) >= limit {
			return
		}
		seen[word] = true
		paths = append(paths, word)
	}
	texts := append([]string{command}, ExtractSubcommands(command)...)
	for _, text := range texts {
		for _, goos := range []string{"posix", "windows", "powershell"} {
			skipNext := false
			for _, word := range tokenizeForOS(text, goos) {
				// A redirect target is written, not read; write rules cover it.
				target := strings.TrimLeft(word, "0123456789&")
				if skipNext {
					skipNext = false
					continue
				}
				if strings.HasPrefix(target, ">") {
					skipNext = target == ">" || target == ">>" || target == ">|"
					continue
				}
				add(word)
			}
		}
	}
	// Paths worked out from the command have their own limits, so they cannot
	// push out one that it names.
	limit = len(paths) + maxCommandPaths
	// "cd ~/.ssh && cat id_rsa" names a file below the folder it moves into.
	folder := ""
	for _, segment := range SplitCompoundCommand(command) {
		words := shellWords(segment)
		if len(words) == 2 && words[0] == "cd" {
			folder = expandHomeVariable(strings.TrimRight(words[1], "/"))
			if !strings.HasPrefix(folder, "/") && !strings.HasPrefix(folder, "~") {
				folder = ""
			}
			continue
		}
		if folder == "" || len(words) < 2 {
			continue
		}
		for _, word := range words[1:] {
			if !strings.HasPrefix(word, "-") && !strings.HasPrefix(word, "/") && !strings.HasPrefix(word, "~") {
				add(folder + "/" + word)
			}
		}
	}
	limit = len(paths) + maxCommandPaths
	for _, path := range globbed {
		if !seen[path] && len(paths) < limit {
			seen[path] = true
			paths = append(paths, path)
		}
	}
	return paths
}

// homeGlob returns the files an absolute or home glob matches on this disk.
// The .env rules already cover "/.*", which matches every hidden file.
func homeGlob(pattern string) []string {
	if rest, ok := strings.CutPrefix(pattern, "~/"); ok {
		home, err := os.UserHomeDir()
		if err != nil {
			return nil
		}
		pattern = filepath.Join(home, rest)
	}
	if !filepath.IsAbs(pattern) || strings.Count(pattern, "*") > 4 || strings.HasSuffix(pattern, "/.*") {
		return nil
	}
	matches, _ := filepath.Glob(pattern)
	return matches
}

// homeVariables are the ways a command names the user's home or app data
// folders. POSIX ones become ~ so home rules still match; Windows ones become
// a drive path so Windows rules match them without regard to case.
var homeVariables = []struct{ prefix, home string }{
	{"$env:userprofile", `C:\Users\_`},
	{"$env:localappdata", `C:\Users\_\AppData\Local`},
	{"$env:appdata", `C:\Users\_\AppData\Roaming`},
	{"%userprofile%", `C:\Users\_`},
	{"%localappdata%", `C:\Users\_\AppData\Local`},
	{"%appdata%", `C:\Users\_\AppData\Roaming`},
	{"$env:home", "~"},
	{"${home}", "~"},
	{"$home", "~"},
}

func expandHomeVariable(word string) string {
	lower := strings.ToLower(word)
	for _, v := range homeVariables {
		if strings.HasPrefix(lower, v.prefix) {
			rest := word[len(v.prefix):]
			if rest == "" || rest[0] == '/' || rest[0] == '\\' {
				return v.home + rest
			}
		}
	}
	return word
}

// looksLikePath keeps words with a separator, a leading dot or tilde, or a
// drive letter. Options and plain words are not paths.
func looksLikePath(word string) bool {
	if word == "" || word[0] == '-' || strings.ContainsAny(word, "\n$`") || strings.Contains(word, "://") {
		return false
	}
	// A quoted message such as "fix the .env loader" is prose, not a path.
	// Paths may hold spaces ("User Data"), but only after a separator.
	if space := strings.IndexByte(word, ' '); space >= 0 && !strings.ContainsAny(word[:space], `/\`) {
		return false
	}
	return strings.ContainsAny(word, `/\`) || word[0] == '.' || word[0] == '~' ||
		(len(word) >= 2 && word[1] == ':' && isASCIILetter(word[0]))
}

// commandWrites returns the files an exec command writes, creates or removes:
// redirect targets and the operands of file utilities, as the restrictive
// command rules see them.
func commandWrites(call ToolCall) []string {
	if call.Tool != "exec" || call.Command() == "" {
		return nil
	}
	candidates, written, _ := commandCandidates(call.Command(), true)
	// Recursive deletes in other spellings (Remove-Item -Recurse, rd /s,
	// busybox rm) are rewritten to "rm -rf <path>" for the destructive rules.
	for _, candidate := range candidates {
		visitCanonicalCommandAliases(candidate, func(alias string) bool {
			if target, ok := strings.CutPrefix(alias, "rm -rf "); ok {
				written = append(written, target)
			}
			return true
		})
	}
	for _, candidate := range candidates {
		written = append(written, windowsWriteTargets(tokenizeForOS(candidate, "powershell"))...)
	}
	seen := map[string]bool{}
	var paths []string
	for _, path := range written {
		path = expandHomeVariable(path)
		if path == "" || seen[path] || len(paths) >= maxCommandPaths {
			continue
		}
		seen[path] = true
		paths = append(paths, path)
	}
	return paths
}

// windowsWriteTargets returns the files a PowerShell cmdlet writes, and the
// redirect targets the POSIX reading cannot see because they hold
// backslashes. Like pathChangeTargets it errs toward returning a word.
func windowsWriteTargets(tokens []string) []string {
	var out []string
	for i := 0; i < len(tokens); i++ {
		op := strings.TrimLeft(tokens[i], "0123456789*")
		if !strings.HasPrefix(op, ">") {
			continue
		}
		target := strings.TrimLeft(op, ">")
		if target == "" && i+1 < len(tokens) {
			i++
			target = tokens[i]
		}
		if strings.Contains(target, `\`) {
			out = append(out, target)
		}
	}
	if len(tokens) < 2 {
		return out
	}
	// The positional index of the written path, and the names of the
	// parameters that take it (any unambiguous prefix of three letters on).
	position, names := 0, []string{"path", "literalpath", "filepath", "pspath"}
	cmdlet := shellWrapperBasename(tokens[0])
	switch cmdlet {
	case "set-content", "add-content", "out-file", "new-item", "tee-object", "tee":
	case "copy-item", "move-item", "copy", "move", "cp", "mv":
		position, names = 1, []string{"destination"}
	default:
		return out
	}
	// The POSIX reading already covers tee, cp and mv, and offers each
	// directory cd enters as "tee <dir>"; only backslash paths are new here.
	posix := cmdlet == "tee" || cmdlet == "cp" || cmdlet == "mv"
	add := func(path string) {
		if !posix || strings.Contains(path, `\`) {
			out = append(out, path)
		}
	}
	for i := 1; i < len(tokens); i++ {
		token := tokens[i]
		if !strings.HasPrefix(token, "-") {
			if position == 0 {
				add(token)
			}
			position--
			continue
		}
		name, value, attached := strings.Cut(token[1:], ":")
		name = strings.ToLower(name)
		if !attached && strings.Contains(" force append noclobber nonewline passthru whatif confirm recurse container", " "+name) {
			continue // a switch, or a prefix of one, takes no value
		}
		if !attached && i+1 < len(tokens) {
			i++
			value = tokens[i]
		}
		for _, n := range names {
			if (len(name) >= 3 && strings.HasPrefix(n, name)) || (name == "lp" && n == "literalpath") {
				add(value)
			}
		}
	}
	return out
}

// definitionBodies returns the commands only deny rules see: function bodies
// and case arms after the first (see restrictivePOSIXBodyCandidates).
func definitionBodies(call ToolCall) []string {
	command := call.Command()
	if call.Tool != "exec" || !strings.Contains(command, ")") && !containsFold(command, "function") {
		return nil
	}
	plain, _, _ := commandCandidates(command, false)
	seen := make(map[string]bool, len(plain))
	for _, candidate := range plain {
		seen[candidate] = true
	}
	all, _, _ := commandCandidates(command, true)
	var bodies []string
	for _, candidate := range all {
		if !seen[candidate] {
			bodies = append(bodies, candidate)
		}
	}
	return bodies
}

// commandPathDecision checks each path an exec command names as a read of
// that path, and each file it changes as a write. It reports the first rule
// that denies one, or else the first that asks before a write, as the write
// tool would. Function bodies and case arms after the first are checked as
// commands of their own, and the first rule that asks there asks too.
// Default actions do not apply: a path no rule covers stays up to the
// command's own rules.
func (e *Engine) commandPathDecision(cfg *Config, call ToolCall, opts EvalOptions) Decision {
	var checks []ToolCall
	add := func(tool string, paths []string) {
		for _, path := range paths {
			// Naming a folder reaches what is inside it (tar, cp -r, zip, rm -r).
			for _, p := range []string{path, strings.TrimRight(path, `/\`) + "/_"} {
				checks = append(checks, ToolCall{Agent: call.Agent, AgentDepth: call.AgentDepth, Session: call.Session, RunID: call.RunID,
					Tool: tool, WorkDir: call.WorkingDirectory(), Params: map[string]any{"path": p}})
			}
		}
	}
	add("read", commandPaths(call))
	add("write", commandWrites(call))
	for _, body := range definitionBodies(call) {
		checks = append(checks, ToolCall{Agent: call.Agent, AgentDepth: call.AgentDepth, Session: call.Session, RunID: call.RunID,
			Tool: "exec", WorkDir: call.WorkingDirectory(), Params: map[string]any{"command": body}})
	}
	var ask Decision
	for _, check := range checks {
		matching := e.collectMatching(cfg, check)
		if opts.PolicyFilter != "" {
			matching = filterByProfile(cfg.Policies, matching, opts.PolicyFilter)
		}
		for _, p := range matching {
			res := e.evaluateMatchingPolicy(p, check)
			if !res.matched {
				continue
			}
			decision := Decision{
				Action:            res.action,
				FromProjectPolicy: p.Source == "project",
				MatchedPolicies:   []string{p.Name},
				Message:           res.message,
			}
			if res.action == ActionDeny && opts.liftDenies && p.AllowOverride {
				continue
			}
			decision.overridable = res.action == ActionDeny && p.AllowOverride
			if res.action == ActionDeny && check.Tool != "exec" {
				decision.Suggestions = overrideSuggestions(call, p)
				return decision
			}
			if res.action == ActionAsk && check.Tool != "read" && ask.Action != ActionAsk {
				if res.rule != nil {
					decision.Audit = res.rule.AskAuditEnabled()
					decision.HeadlessOnly = res.rule.HeadlessOnlyEnabled()
				}
				ask = decision
			}
		}
	}
	return ask
}
