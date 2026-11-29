// Copyright 2026 The Rampart Authors
// Licensed under the Apache License, Version 2.0

package cli

import (
	"context"
	"encoding/json"
	"html"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	opencodeplugin "github.com/peg/rampart/internal/plugin/opencode"
)

// TestCLIContract checks that every rampart command line Rampart writes into
// an agent's or service manager's config still resolves against the real
// cobra tree: the command exists, every flag exists, and hook --mode/--format
// values are accepted. Nothing is executed.
//
// Installed hooks keep running whatever command line the installing version
// wrote, so a renamed command or flag breaks them silently. If this test
// fails after a rename, keep the old spelling as a hidden alias instead of
// editing the case.
//
// To add a case:
//   - a new generator (setup/protect/launch/serve install writing a command
//     line): add it to generatedCLIContractCases, calling the real generator so
//     the case follows the code;
//   - a command line a released version wrote that the current code no longer
//     writes: add it to legacyCLIContractCases with the releases that wrote it.
//     Never delete a legacy case; old installs still run it.
func TestCLIContract(t *testing.T) {
	cases := append(generatedCLIContractCases(t), legacyCLIContractCases...)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := checkCLIContract(tc.line, tc.want); err != nil {
				t.Fatalf("%s\n  written by: %s\n  line: %s", err, tc.source, tc.line)
			}
		})
	}
}

// TestCLIContractCatchesRenames proves the check is not vacuous.
func TestCLIContractCatchesRenames(t *testing.T) {
	for _, line := range []string{
		"rampart hooks --format codex",     // renamed command
		"rampart hook --fmt codex",         // renamed flag
		"rampart hook --format claude",     // renamed --format value
		"rampart hook --mode enforcing",    // renamed --mode value
		"rampart serve --listen-port 9090", // renamed serve flag
	} {
		want := "rampart hook"
		if strings.Contains(line, "serve") {
			want = "rampart serve"
		}
		if err := checkCLIContract(line, want); err == nil {
			t.Errorf("%q passed the contract check, want failure", line)
		}
	}
}

type cliContractCase struct {
	name   string
	source string // what writes the line, and for legacy cases which releases
	line   string // the command line as written, starting with the rampart binary
	want   string // the cobra command path it must resolve to
}

// legacyCLIContractCases are command lines earlier releases wrote into agent
// configs or service units (from git history of setup*.go, cline.go and
// serve_install.go). Users upgrading Rampart still have these installed.
var legacyCLIContractCases = []cliContractCase{
	{
		name:   "claude-code bare hook",
		source: "setup claude-code, v0.9.20-v1.3 (~/.claude/settings.json)",
		line:   "/usr/local/bin/rampart hook",
		want:   "rampart hook",
	},
	{
		name:   "claude-code hook with format",
		source: "setup claude-code, v1.4+ (~/.claude/settings.json)",
		line:   "'/usr/local/bin/rampart' hook --format claude-code",
		want:   "rampart hook",
	},
	{
		name:   "codex bare legacy",
		source: "setup codex, early v1.4 (~/.codex/hooks.json)",
		line:   "rampart hook --format codex",
		want:   "rampart hook",
	},
	{
		name:   "codex windows",
		source: "setup codex, v1.4+ (hooks.json commandWindows)",
		line:   `"C:\Program Files\Rampart\rampart.exe" hook --format codex`,
		want:   "rampart hook",
	},
	{
		name:   "copilot powershell",
		source: "setup copilot, v1.6+ (powershell hook)",
		line:   `& "C:\Program Files\Rampart\rampart.exe" hook --format copilot`,
		want:   "rampart hook",
	},
	{
		name:   "cline pre hook",
		source: "setup cline, v0.9.20-v1.7 (PreToolUse script)",
		line:   `exec "/usr/local/bin/rampart" hook --format cline`,
		want:   "rampart hook",
	},
	{
		name:   "cline post hook audit mode",
		source: "setup cline, v0.9.20-v1.7 (PostToolUse script)",
		line:   `exec "/usr/local/bin/rampart" hook --format cline --mode audit 2>/dev/null || true`,
		want:   "rampart hook",
	},
	{
		name:   "codex preload wrapper",
		source: "setup codex, v0.9.20-v1.3 (~/.local/bin/codex wrapper)",
		line:   `exec /usr/local/bin/rampart preload -- /usr/bin/codex "$@"`,
		want:   "rampart preload",
	},
	{
		name:   "openclaw systemd proxy with config",
		source: "setup openclaw, v0.9.20-v1.x (rampart-proxy.service)",
		line:   "ExecStart=/usr/local/bin/rampart serve --port 9090 --config /home/u/.rampart/policies/openclaw.yaml",
		want:   "rampart serve",
	},
	{
		name:   "openclaw gateway ExecStartPre",
		source: "setup openclaw, v0.9.20+ (openclaw-gateway.service.d/rampart.conf)",
		line:   `ExecStartPre=-"/usr/local/bin/rampart" setup openclaw --patch-tools-only --port 9090`,
		want:   "rampart setup openclaw",
	},
	{
		name:   "serve install unquoted systemd unit",
		source: "serve install, v0.9.20-v1.7 (rampart-serve.service)",
		line:   "ExecStart=/usr/local/bin/rampart serve --port 9091 --config /etc/rampart.yaml --config-dir /home/u/.rampart/policies --audit-dir /home/u/.rampart/audit --mode monitor --approval-timeout 10m",
		want:   "rampart serve",
	},
	{
		name:   "opencode plugin",
		source: "setup opencode, v1.9+ (rampart.js spawn args)",
		line:   "/usr/local/bin/rampart hook --format opencode --mode enforce",
		want:   "rampart hook",
	},
	{
		name:   "setup openclaw serve install",
		source: "setup openclaw, v1.x (runs the binary)",
		line:   "/usr/local/bin/rampart serve install",
		want:   "rampart serve install",
	},
	{
		name:   "setup openclaw background serve",
		source: "setup openclaw, v1.x (runs the binary)",
		line:   "/usr/local/bin/rampart serve --background",
		want:   "rampart serve",
	},
}

// generatedCLIContractCases renders the command lines the current code
// writes, using the real generators.
func generatedCLIContractCases(t *testing.T) []cliContractCase {
	t.Helper()
	dir := t.TempDir()
	bin := filepath.Join(dir, "bin", "rampart")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	if err := os.MkdirAll(filepath.Dir(bin), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bin, []byte("rampart"), 0o755); err != nil {
		t.Fatal(err)
	}
	oldExecutable, oldLookPath := osExecutable, execLookPath
	osExecutable = func() (string, error) { return bin, nil }
	execLookPath = func(string) (string, error) { return "", os.ErrNotExist }
	t.Cleanup(func() { osExecutable, execLookPath = oldExecutable, oldLookPath })

	var cases []cliContractCase
	add := func(name, source, line, want string) {
		cases = append(cases, cliContractCase{name: "current " + name, source: source, line: line, want: want})
	}
	hook := "rampart hook"

	add("claude-code", "setup claude-code (settings.json)", currentClaudeHookCommand(), hook)
	codex, codexWindows := currentCodexHookCommands()
	add("codex", "setup codex (hooks.json command)", codex, hook)
	add("codex windows", "setup codex (hooks.json commandWindows)", codexWindows, hook)
	bash, powershell := currentCopilotHookCommands()
	add("copilot bash", "setup copilot (bash)", bash, hook)
	add("copilot powershell", "setup copilot (powershell)", powershell, hook)
	add("cursor", "setup cursor (hooks.json)", currentCursorHookCommand(), hook)
	add("gemini", "setup gemini (settings.json)", currentGeminiHookCommand(), hook)
	add("antigravity", "setup antigravity (plugin)", currentAntigravityHookCommand(), hook)
	for _, goos := range []string{"linux", "windows"} {
		for _, event := range clineHookEvents {
			script := createClineHookScript(bin, event, goos)
			add("cline "+event+" "+goos, "setup cline (hook script)", lineInvokingRampart(t, script), hook)
		}
	}

	plugin, err := opencodeplugin.Render(bin)
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`spawn\(binary, (\[[^\]]*\])`).FindSubmatch(plugin)
	if m == nil {
		t.Fatal("opencode plugin: spawn(binary, [...]) not found")
	}
	var spawnArgs []string
	if err := json.Unmarshal(m[1], &spawnArgs); err != nil {
		t.Fatalf("opencode plugin spawn args: %v", err)
	}
	add("opencode", "setup opencode (rampart.js spawn)", shellQuoteCodexHookArg(bin)+" "+strings.Join(spawnArgs, " "), hook)

	// serve install with every optional flag set to a non-default value.
	cfg := serviceConfig{
		Binary:  bin,
		Args:    buildServiceArgs(9091, filepath.Join(dir, "policy.yaml"), filepath.Join(dir, "policies"), filepath.Join(dir, "audit"), "monitor", "10m"),
		Token:   "tok",
		LogPath: filepath.Join(dir, "serve.log"),
		HomeDir: dir,
	}
	unit, err := generateSystemdUnit(cfg)
	if err != nil {
		t.Fatal(err)
	}
	add("serve install systemd", "serve install (systemd unit)", lineInvokingRampart(t, unit), "rampart serve")
	plist, err := generatePlist(cfg)
	if err != nil {
		t.Fatal(err)
	}
	add("serve install launchd", "serve install (launchd plist)", plistProgramArguments(t, plist), "rampart serve")
	task, err := generateWindowsTask(cfg, "user")
	if err != nil {
		t.Fatal(err)
	}
	add("serve install windows task", "serve install (Task Scheduler XML)", windowsTaskCommandLine(t, task), "rampart serve")

	// setup openclaw: proxy service, launchd agent and gateway drop-in.
	quiet := &cobra.Command{}
	quiet.SetOut(io.Discard)
	quiet.SetErr(io.Discard)
	home := filepath.Join(dir, "home")
	if err := installSystemd(quiet, home, bin, "tok", 9090); err != nil {
		t.Fatal(err)
	}
	add("openclaw systemd proxy", "setup openclaw (rampart-proxy.service)",
		lineInvokingRampart(t, readContractFile(t, filepath.Join(home, ".config", "systemd", "user", "rampart-proxy.service"))), "rampart serve")
	if err := installLaunchd(quiet, home, bin, "tok", 9090); err != nil {
		t.Fatal(err)
	}
	add("openclaw launchd proxy", "setup openclaw (com.rampart.proxy.plist)",
		plistProgramArguments(t, readContractFile(t, filepath.Join(home, "Library", "LaunchAgents", "com.rampart.proxy.plist"))), "rampart serve")
	if runtime.GOOS == "linux" {
		gateway := filepath.Join(home, ".config", "systemd", "user", "openclaw-gateway.service")
		if err := os.WriteFile(gateway, []byte("[Service]\nExecStart=/usr/bin/node\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := installOpenClawPreload(quiet, home, bin, "tok", 9090, true, false); err != nil {
			t.Fatal(err)
		}
		dropin := readContractFile(t, filepath.Join(home, ".config", "systemd", "user", "openclaw-gateway.service.d", "rampart.conf"))
		add("openclaw gateway ExecStartPre", "setup openclaw (openclaw-gateway.service.d/rampart.conf)", lineInvokingRampart(t, dropin), "rampart setup openclaw")
	}
	return cases
}

// checkCLIContract resolves line against a fresh cobra tree without running it.
func checkCLIContract(line, want string) error {
	args, err := rampartArgs(line)
	if err != nil {
		return err
	}
	root := NewRootCmd(context.Background(), io.Discard, io.Discard)
	cmd, rest, err := root.Find(args)
	if err != nil {
		return err
	}
	if got := cmd.CommandPath(); got != want {
		return &contractError{"resolved to " + got + ", want " + want}
	}
	if err := cmd.ParseFlags(rest); err != nil {
		return err
	}
	if err := cmd.ValidateArgs(cmd.Flags().Args()); err != nil {
		return err
	}
	if cmd.Name() == "hook" {
		mode, _ := cmd.Flags().GetString("mode")
		format, _ := cmd.Flags().GetString("format")
		return validateHookOptions(mode, format)
	}
	return nil
}

type contractError struct{ msg string }

func (e *contractError) Error() string { return e.msg }

// rampartArgs returns the arguments after the rampart executable in a shell,
// PowerShell, systemd or Windows command line. It stops at shell operators.
func rampartArgs(line string) ([]string, error) {
	tokens := splitContractLine(line)
	for i, tok := range tokens {
		if isRampartExecutable(tok) {
			var args []string
			for _, arg := range tokens[i+1:] {
				if arg == "||" || arg == "|" || arg == "&&" || arg == ";" || strings.Contains(arg, ">") {
					break
				}
				args = append(args, arg)
			}
			return args, nil
		}
	}
	return nil, &contractError{"no rampart executable in command line"}
}

func isRampartExecutable(tok string) bool {
	if i := strings.LastIndexAny(tok, `/\`); i >= 0 {
		tok = tok[i+1:]
	}
	return tok == "rampart" || strings.EqualFold(tok, "rampart.exe")
}

// splitContractLine splits on whitespace, joining quoted segments. Backslash
// escapes only a double quote inside double quotes, so Windows paths survive.
func splitContractLine(line string) []string {
	var tokens []string
	var cur strings.Builder
	inToken := false
	var quote rune
	runes := []rune(line)
	for i := 0; i < len(runes); i++ {
		r := runes[i]
		switch {
		case quote != 0:
			if r == '\\' && quote == '"' && i+1 < len(runes) && runes[i+1] == '"' {
				cur.WriteRune('"')
				i++
			} else if r == quote {
				quote = 0
			} else {
				cur.WriteRune(r)
			}
		case r == '\'' || r == '"':
			quote, inToken = r, true
		case r == ' ' || r == '\t' || r == '\n' || r == '\r':
			if inToken {
				tokens = append(tokens, cur.String())
				cur.Reset()
				inToken = false
			}
		default:
			cur.WriteRune(r)
			inToken = true
		}
	}
	if inToken {
		tokens = append(tokens, cur.String())
	}
	return tokens
}

// lineInvokingRampart returns the one line of a script or unit that runs the
// rampart executable.
func lineInvokingRampart(t *testing.T, text string) string {
	t.Helper()
	var found []string
	for _, line := range strings.Split(text, "\n") {
		if _, err := rampartArgs(line); err == nil && !strings.HasPrefix(strings.TrimSpace(line), "#") {
			found = append(found, line)
		}
	}
	if len(found) != 1 {
		t.Fatalf("want exactly one line running rampart, got %q in:\n%s", found, text)
	}
	return found[0]
}

func plistProgramArguments(t *testing.T, plist string) string {
	t.Helper()
	m := regexp.MustCompile(`(?s)<key>ProgramArguments</key>\s*<array>(.*?)</array>`).FindStringSubmatch(plist)
	if m == nil {
		t.Fatalf("no ProgramArguments in plist:\n%s", plist)
	}
	var args []string
	for _, s := range regexp.MustCompile(`<string>(.*?)</string>`).FindAllStringSubmatch(m[1], -1) {
		args = append(args, shellQuoteCodexHookArg(html.UnescapeString(s[1])))
	}
	return strings.Join(args, " ")
}

func windowsTaskCommandLine(t *testing.T, utf16le []byte) string {
	t.Helper()
	var b strings.Builder
	for i := 2; i+1 < len(utf16le); i += 2 {
		b.WriteRune(rune(uint16(utf16le[i]) | uint16(utf16le[i+1])<<8))
	}
	xml := b.String()
	command := regexp.MustCompile(`<Command>(.*?)</Command>`).FindStringSubmatch(xml)
	arguments := regexp.MustCompile(`<Arguments>(.*?)</Arguments>`).FindStringSubmatch(xml)
	if command == nil || arguments == nil {
		t.Fatalf("no Exec command in task XML:\n%s", xml)
	}
	return windowsQuoteCodexHookArg(html.UnescapeString(command[1])) + " " + html.UnescapeString(arguments[1])
}

func readContractFile(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}
