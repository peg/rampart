package engine

import (
	"io"
	"os"
	"path/filepath"
	"strings"
)

// Shell scripts are checked as commands, both when an agent writes one and
// when it runs one, so a delete the agent may not run directly cannot be
// written to a file (whole or in pieces) and run with -File.

var scriptExtensions = map[string]bool{
	".ps1": true, ".psm1": true, ".bat": true, ".cmd": true, ".sh": true, ".bash": true, ".zsh": true,
}

func isScriptPath(path string) bool {
	return scriptExtensions[strings.ToLower(filepath.Ext(strings.ReplaceAll(path, `\`, "/")))]
}

// scriptWriteCommand returns the text a write or edit puts into a shell
// script (by extension, or a file starting with #!).
func scriptWriteCommand(tc ToolCall) string {
	if tc.Tool != "write" && tc.Tool != "edit" {
		return ""
	}
	content := tc.paramAlias("content", "new_string", "newString")
	if strings.TrimSpace(content) == "" {
		return ""
	}
	if isScriptPath(tc.Path()) || strings.HasPrefix(content, "#!") {
		return content
	}
	return ""
}

// maxScriptRead bounds how much of a script file is read for checking.
const maxScriptRead = 1 << 20

// scriptsRunBy returns the contents of the script files an exec command
// runs: powershell -File x.ps1, pwsh x.ps1, & .\x.ps1, bash x.sh, ./x.sh,
// cmd /c x.bat. Files that cannot be read are skipped; the command itself is
// still checked by the policy.
func scriptsRunBy(tc ToolCall) []string {
	if tc.Tool != "exec" {
		return nil
	}
	var contents []string
	for _, path := range scriptPathsInCommand(tc.Command()) {
		if content := readScript(path, tc.WorkingDirectory()); content != "" {
			contents = append(contents, content)
		}
	}
	return contents
}

func scriptPathsInCommand(command string) []string {
	var paths []string
	for _, segment := range powerShellStatements(command) {
		tokens := tokenizeForOS(segment, "powershell")
		if len(tokens) == 0 {
			continue
		}
		head := strings.TrimSuffix(strings.ToLower(shellWrapperBasename(tokens[0])), ".exe")
		switch {
		case head == "powershell" || head == "pwsh":
			for i := 1; i < len(tokens); i++ {
				lower := strings.ToLower(tokens[i])
				if (lower == "-file" || lower == "-f") && i+1 < len(tokens) {
					paths = append(paths, tokens[i+1])
					break
				}
				if isScriptPath(tokens[i]) {
					paths = append(paths, tokens[i])
					break
				}
			}
		case head == "bash" || head == "sh" || head == "zsh" || head == "dash" || head == "cmd" ||
			head == "." || head == "source":
			for _, token := range tokens[1:] {
				if isScriptPath(token) {
					paths = append(paths, token)
					break
				}
			}
		case isScriptPath(tokens[0]):
			paths = append(paths, tokens[0])
		}
	}
	return paths
}

func readScript(path, workDir string) string {
	// Windows accepts forward slashes, and other hosts read .\x.ps1 as a name.
	path = strings.ReplaceAll(strings.Trim(path, `"'`), `\`, "/")
	if strings.HasPrefix(path, "~/") {
		if home, err := os.UserHomeDir(); err == nil {
			path = filepath.Join(home, path[2:])
		}
	}
	if !filepath.IsAbs(path) {
		if workDir == "" {
			workDir, _ = os.Getwd()
		}
		path = filepath.Join(workDir, path)
	}
	if info, err := os.Stat(path); err != nil || !info.Mode().IsRegular() {
		return "" // opening a pipe would wait for a writer
	}
	file, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxScriptRead))
	if err != nil {
		return ""
	}
	return string(data)
}
