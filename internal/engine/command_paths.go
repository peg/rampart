// Copyright 2026 The Rampart Authors
// Licensed under the Apache License, Version 2.0

package engine

import "strings"

// Paths named in a command are checked against the same rules as the read
// tool, so a protected file is protected whichever program opens it: cat,
// type, Get-Content, copy, sqlite3 or tar. A policy lists a secret once, as a
// path, instead of once per reader.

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
	add := func(word string) {
		word = strings.TrimLeft(word, "<&|0123456789")
		if i := strings.IndexByte(word, '='); i >= 0 && strings.HasPrefix(word, "-") {
			word = word[i+1:]
		}
		word = strings.Trim(word, `"'(),;`)
		word = expandHomeVariable(word)
		if !looksLikePath(word) || seen[word] || len(paths) >= maxCommandPaths {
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
	return paths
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

// commandPathDeny checks each path an exec command names as a read of that
// path and reports the first rule that denies it. Default actions do not
// apply: a path no rule covers stays up to the command's own rules.
func (e *Engine) commandPathDeny(cfg *Config, call ToolCall, opts EvalOptions) (Decision, bool) {
	var reads []string
	for _, path := range commandPaths(call) {
		// Naming a folder reaches what is inside it (tar, cp -r, zip, grep -r).
		reads = append(reads, path, strings.TrimRight(path, `/\`)+"/_")
	}
	for _, path := range reads {
		read := ToolCall{Agent: call.Agent, AgentDepth: call.AgentDepth, Session: call.Session, RunID: call.RunID,
			Tool: "read", WorkDir: call.WorkingDirectory(), Params: map[string]any{"path": path}}
		matching := e.collectMatching(cfg, read)
		if opts.PolicyFilter != "" {
			matching = filterByProfile(cfg.Policies, matching, opts.PolicyFilter)
		}
		for _, p := range matching {
			if res := e.evaluateMatchingPolicy(p, read); res.matched && res.action == ActionDeny {
				return Decision{
					Action:            ActionDeny,
					FromProjectPolicy: p.Source == "project",
					MatchedPolicies:   []string{p.Name},
					Message:           res.message,
				}, true
			}
		}
	}
	return Decision{}, false
}
