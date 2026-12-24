package engine

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Commands such as "git reset --hard" are routine on a clean tree and
// destroy work on a dirty one. lostWork asks git which case this is. It
// returns "" when nothing would be lost, and otherwise what would be, with a
// command that reaches the same result and can be undone: an agent that is
// only told no keeps trying.

const gitTimeout = 3 * time.Second

func lostWork(call ToolCall) string {
	if call.Tool != "exec" {
		return ""
	}
	return commandLosesWork(call.Command(), call.WorkingDirectory(), 0)
}

func commandLosesWork(command, dir string, depth int) string {
	if depth > 3 || len(command) > maxGlobInputLen || !strings.Contains(command, "git") && !strings.Contains(command, "rm") {
		return ""
	}
	first := ""
	for _, text := range append([]string{command}, ExtractSubcommands(command)...) {
		at, stashed := dir, false
		for _, segment := range SplitCompoundCommand(text) {
			tokens := unwrapRestrictiveExecutor(shellWords(segment))
			if len(tokens) < 2 {
				continue
			}
			lost := ""
			switch shellWrapperBasename(tokens[0]) {
			case "cd":
				at = diskPath(tokens[1], at)
			case "git":
				lost = gitLosesWork(tokens[1:], at, stashed)
				stashed = stashesAll(tokens[1:], stashed)
			case "rm":
				lost = rmLosesWork(tokens[1:], at)
			default:
				if inner, dialect := stripShellWrapperOnceForOS(tokens, "posix"); dialect == "posix" && !strSlicesEqual(inner, tokens) {
					lost = commandLosesWork(strings.Join(inner, " "), at, depth+1)
				}
			}
			if strings.Contains(lost, "stash push -u") {
				return lost // the advice that also keeps new files
			}
			if first == "" {
				first = lost
			}
		}
	}
	return first
}

// stashesAll follows "git stash && git reset --hard", which loses nothing.
func stashesAll(args []string, before bool) bool {
	if args[0] != "stash" {
		return before
	}
	_, words, paths := gitArgs(args[1:])
	return len(paths) == 0 && (len(words) == 0 || len(words) == 1 && words[0] == "push")
}

func gitLosesWork(args []string, dir string, stashed bool) string {
	for len(args) > 1 && args[0] == "-C" {
		dir, args = diskPath(args[1], dir), args[2:]
	}
	for len(args) > 1 && (args[0] == "--no-pager" || args[0] == "-P") {
		args = args[1:]
	}
	if dir == "" || len(args) == 0 {
		return ""
	}
	if stashed && args[0] != "clean" && args[0] != "stash" {
		return ""
	}
	flags, words, paths := gitArgs(args[1:])
	has := func(names ...string) bool {
		return slices.ContainsFunc(names, func(name string) bool { return slices.Contains(flags, name) })
	}
	switch args[0] {
	case "reset":
		if !has("--hard") {
			return ""
		}
		if files := changedFiles(dir, nil, true); files != nil {
			return "This would erase uncommitted changes in " + nameFiles(files) +
				". Run git stash first, which keeps them, then run this command again"
		}
	case "checkout", "switch":
		if has("-b", "-B", "-c", "-C", "--orphan") {
			return ""
		}
		againstCommit := false
		if len(words) > 0 && (paths != nil || isCommit(dir, words[0])) {
			againstCommit, words = true, words[1:]
		}
		paths = append(words, paths...)
		if len(paths) == 0 {
			if !has("-f", "--force", "--discard-changes") {
				return "" // git keeps the changes or refuses
			}
			againstCommit = true
		}
		return revertLosesWork(dir, paths, againstCommit)
	case "restore":
		if has("--staged", "-S") && !has("--worktree", "-W") {
			return ""
		}
		source := slices.ContainsFunc(flags, func(f string) bool { return f == "-s" || strings.HasPrefix(f, "--source") })
		if len(words) > 1 && has("-s", "--source") {
			words = words[1:]
		}
		return revertLosesWork(dir, append(words, paths...), source)
	case "clean":
		if !slices.ContainsFunc(flags, func(f string) bool { return f == "--force" || isShortFlag(f, "f") }) ||
			slices.ContainsFunc(flags, func(f string) bool { return f == "--dry-run" || isShortFlag(f, "n") }) {
			return ""
		}
		if slices.ContainsFunc(flags, func(f string) bool { return isShortFlag(f, "x") || isShortFlag(f, "X") }) &&
			!slices.ContainsFunc(flags, func(f string) bool { return isShortFlag(f, "e") || strings.HasPrefix(f, "--exclude") }) {
			if files := ignoredSecrets(dir); files != nil {
				return "This would delete settings that git does not track: " + nameFiles(files) +
					". Add -e '.env*' to the command to keep them"
			}
		}
		if files := untrackedFiles(dir, append(words, paths...)); files != nil {
			return "This would delete files that were never committed: " + nameFiles(files) +
				". Run git stash push -u instead. It clears them, undoes changes to other files and keeps a copy of everything"
		}
	case "stash":
		if len(words) > 0 && (words[0] == "drop" || words[0] == "clear") && (stashed || gitOutput(dir, "stash", "list") != "") {
			return "This would erase the changes saved in the stash. Leave the stash as it is and go on: " +
				"it does not affect the working files"
		}
	}
	return ""
}

// gitArgs splits arguments into flags, words before "--" and paths after it.
// paths is nil when there is no "--".
func gitArgs(args []string) (flags, words, paths []string) {
	for i, arg := range args {
		switch {
		case arg == "--":
			return flags, words, append([]string{}, args[i+1:]...)
		case strings.HasPrefix(arg, "-") && len(arg) > 1:
			flags = append(flags, arg)
		case !outputRedirect.MatchString(arg):
			words = append(words, arg)
		}
	}
	return flags, words, nil
}

func isShortFlag(flag, letter string) bool {
	return strings.HasPrefix(flag, "-") && !strings.HasPrefix(flag, "--") && strings.Contains(flag, letter)
}

func revertLosesWork(dir string, paths []string, againstCommit bool) string {
	files := changedFiles(dir, paths, againstCommit)
	if files == nil {
		return ""
	}
	target := joinPOSIXWords(files)
	if len(files) > 5 {
		target = "."
	}
	return "This would erase uncommitted changes in " + nameFiles(files) + ". Run this instead: git stash push -- " +
		target + ". It puts the files back to the last commit and keeps the changes, so the undo is then complete"
}

// rmLosesWork covers a recursive rm of the repository itself, or of a folder
// that git tracks and that has changes or new files in it.
func rmLosesWork(args []string, dir string) string {
	flags, words, paths := gitArgs(args)
	if dir == "" || !slices.ContainsFunc(flags, func(f string) bool {
		return f == "--recursive" || isShortFlag(f, "r") || isShortFlag(f, "R")
	}) {
		return ""
	}
	for _, word := range append(words, paths...) {
		if word == "*" || word == "./*" {
			word = "."
		}
		target := diskPath(word, dir)
		if info, err := os.Stat(target); target == "" || err != nil || !info.IsDir() {
			continue
		}
		if filepath.Base(target) == ".git" {
			return "This would delete the git history of the project. Leave .git in place"
		}
		if gitOutput(target, "ls-files", "--", ".") == "" {
			continue // build output, or a folder the agent made itself
		}
		files := append(changedFiles(target, []string{"."}, true), untrackedFiles(target, []string{"."})...)
		if len(files) > 0 {
			for i := range files {
				files[i] = filepath.ToSlash(filepath.Join(word, files[i]))
			}
			return "This would delete work that is not committed: " + nameFiles(files) +
				". Run git stash push -u first, which keeps it, then run this command again"
		}
	}
	return ""
}

func nameFiles(files []string) string {
	if len(files) > 3 {
		return strings.Join(files[:3], ", ") + " and more"
	}
	return strings.Join(files, ", ")
}

// changedFiles lists tracked files whose changes would be lost. Going back to
// a commit also loses staged changes. A deleted file has nothing to lose.
func changedFiles(dir string, paths []string, staged bool) []string {
	return statusFiles(dir, paths, func(index, tree byte) bool {
		return index != '?' && index != '!' && (strings.IndexByte(" D", tree) < 0 || staged && strings.IndexByte(" D", index) < 0)
	})
}

func untrackedFiles(dir string, paths []string) []string {
	return statusFiles(dir, paths, func(index, _ byte) bool { return index == '?' })
}

// ignoredSecrets lists ignored .env files, which "git clean -x" deletes. It
// does not look inside ignored folders, which are build output.
func ignoredSecrets(dir string) []string {
	files := statusFiles(dir, nil, func(index, _ byte) bool { return index == '!' })
	files = slices.DeleteFunc(files, func(file string) bool { return !strings.HasPrefix(filepath.Base(file), ".env") })
	if len(files) == 0 {
		return nil
	}
	return files
}

func statusFiles(dir string, paths []string, lost func(index, tree byte) bool) []string {
	args := []string{"status", "--porcelain", "-z", "--no-renames", "--ignored", "--"}
	for _, path := range paths {
		if strings.ContainsAny(path, "$`") {
			path = "." // the shell decides, so look at everything
		}
		args = append(args, path)
	}
	prefix := strings.TrimSpace(gitOutput(dir, "rev-parse", "--show-prefix"))
	var files []string
	for _, entry := range strings.Split(gitOutput(dir, args...), "\x00") {
		if len(entry) > 3 && lost(entry[0], entry[1]) {
			file := entry[3:] // relative to the top of the repository
			if rel, err := filepath.Rel(filepath.FromSlash(prefix), filepath.FromSlash(file)); err == nil && prefix != "" {
				file = filepath.ToSlash(rel)
			}
			files = append(files, file)
		}
	}
	return files
}

func isCommit(dir, name string) bool {
	return gitOutput(dir, "rev-parse", "--verify", "--quiet", "--end-of-options", name+"^{commit}") != ""
}

var gitFilter = regexp.MustCompile(`(?m)^filter\.(.+)\.(?:clean|process|required)(?:\s|$)`)

// gitOutput runs a read-only git command. The repository's own settings must
// not make it run a program: the hook can have more rights than the agent.
func gitOutput(dir string, args ...string) string {
	ctx, cancel := context.WithTimeout(context.Background(), gitTimeout)
	defer cancel()
	run := func(args ...string) string {
		cmd := exec.CommandContext(ctx, "git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "GIT_OPTIONAL_LOCKS=0", "GIT_TERMINAL_PROMPT=0", "GIT_NO_LAZY_FETCH=1")
		out, err := cmd.Output()
		if err != nil {
			return ""
		}
		return string(out)
	}
	safe := []string{"--no-pager", "-c", "core.fsmonitor=false", "-c", "core.hooksPath=" + os.DevNull, "-c", "log.showSignature=false"}
	for _, match := range gitFilter.FindAllStringSubmatch(run("config", "--get-regexp", `^filter\.`), -1) {
		name := "filter." + match[1]
		safe = append(safe, "-c", name+".clean=", "-c", name+".process=", "-c", name+".required=false")
	}
	return run(append(safe, args...)...)
}
