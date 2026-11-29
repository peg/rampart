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

package cli

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	htmltemplate "html/template"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	texttemplate "text/template"
	"time"
	"unicode/utf16"

	"github.com/peg/rampart/internal/filetxn"
	"github.com/spf13/cobra"
)

const plistLabel = "sh.rampart.serve"

const maxServiceStateFileBytes = 1 << 20

// html/template escapes a leading "<?xml" to "&lt;?xml", so the XML
// declarations are written outside the templates.
const plistDecl = `<?xml version="1.0" encoding="UTF-8"?>` + "\n"

var plistTmpl = htmltemplate.Must(htmltemplate.New("plist").Parse(`<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>sh.rampart.serve</string>
    <key>ProgramArguments</key>
    <array>
        <string>{{.Binary}}</string>
        <string>serve</string>{{range .Args}}
        <string>{{.}}</string>{{end}}
    </array>
    <key>EnvironmentVariables</key>
    <dict>
        <key>RAMPART_TOKEN</key>
        <string>{{.Token}}</string>
    </dict>
    <key>WorkingDirectory</key>
    <string>{{.HomeDir}}</string>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>StandardOutPath</key>
    <string>{{.LogPath}}</string>
    <key>StandardErrorPath</key>
    <string>{{.LogPath}}</string>
</dict>
</plist>
`))

var systemdTmpl = texttemplate.Must(texttemplate.New("unit").Funcs(texttemplate.FuncMap{
	"systemdQuote": systemdQuote,
}).Parse(`[Unit]
Description=Rampart Approval Server
After=network.target

[Service]
Type=simple
ExecStart={{systemdQuote .Binary}} serve{{range .Args}} {{systemdQuote .}}{{end}}
Environment={{systemdQuote (printf "RAMPART_TOKEN=%s" .Token)}}
Restart=on-failure
RestartSec=5

[Install]
WantedBy=default.target
`))

// systemdQuote renders one systemd command/environment word without allowing
// whitespace, control characters, quotes, backslashes, or '%' specifiers to
// change the generated unit. Quoting every word also supports install paths
// and policy directories containing spaces.
func systemdQuote(value string) string {
	var b strings.Builder
	b.Grow(len(value) + 2)
	b.WriteByte('"')
	for _, r := range value {
		switch r {
		case '\\':
			b.WriteString(`\\`)
		case '"':
			b.WriteString(`\"`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		case '%':
			// systemd expands % specifiers even in quoted strings.
			b.WriteString("%%")
		default:
			if r < 0x20 || r == 0x7f {
				fmt.Fprintf(&b, `\x%02x`, r)
			} else {
				b.WriteRune(r)
			}
		}
	}
	b.WriteByte('"')
	return b.String()
}

// serviceConfig holds template data for service file generation.
type serviceConfig struct {
	Binary  string
	Args    []string
	Token   string
	LogPath string
	HomeDir string
}

// commandRunner abstracts exec.Command so we can mock in tests.
type commandRunner func(name string, args ...string) *exec.Cmd

var defaultRunner commandRunner = exec.Command

func buildServiceArgs(port int, configPath, configDir, auditDir, mode string, approvalTimeout string) []string {
	var args []string
	if port != 0 {
		args = append(args, "--port", fmt.Sprintf("%d", port))
	}
	if configPath != "" && configPath != "rampart.yaml" {
		args = append(args, "--config", configPath)
	}
	if configDir != "" {
		args = append(args, "--config-dir", configDir)
	}
	if auditDir != "" {
		args = append(args, "--audit-dir", auditDir)
	}
	if mode != "" && mode != "enforce" {
		args = append(args, "--mode", mode)
	}
	if approvalTimeout != "" && approvalTimeout != "5m" && approvalTimeout != "0s" {
		args = append(args, "--approval-timeout", approvalTimeout)
	}
	return args
}

func resolveServiceToken(tokenFlag string) (string, bool, error) {
	if tokenFlag != "" {
		return tokenFlag, false, nil
	}
	if tok, _ := resolveTokenValue(); tok != "" {
		return tok, false, nil
	}
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", false, fmt.Errorf("generate token: %w", err)
	}
	return hex.EncodeToString(b), true, nil
}

// tokenFilePath returns the path to the persisted token file.
func tokenFilePath() (string, error) {
	dir, err := rampartDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "token"), nil
}

// persistToken writes the token to ~/.rampart/token with owner-only permissions.
// It secures a temporary file before writing the token, then atomically replaces
// the destination so a hardening failure cannot expose or destroy a valid token.
func persistToken(token string) error {
	p, err := tokenFilePath()
	if err != nil {
		return err
	}
	if existing, readErr := readPersistedToken(); readErr == nil {
		if existing == token {
			return nil
		}
	} else if !os.IsNotExist(readErr) {
		return fmt.Errorf("inspect existing token file: %w", readErr)
	}
	dir := filepath.Dir(p)
	if err := ensureRampartDirAccessible(dir); err != nil {
		return fmt.Errorf("prepare token directory: %w", err)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create token directory: %w", err)
	}
	if err := secureDirPermissions(dir); err != nil {
		return fmt.Errorf("secure token directory: %w", err)
	}

	f, err := os.CreateTemp(dir, ".token-*")
	if err != nil {
		return fmt.Errorf("create temporary token file: %w", err)
	}
	tmpPath := f.Name()
	defer os.Remove(tmpPath)

	if err := secureFilePermissions(tmpPath); err != nil {
		_ = f.Close()
		return fmt.Errorf("secure temporary token file: %w", err)
	}
	if _, err := f.WriteString(token); err != nil {
		_ = f.Close()
		return fmt.Errorf("write temporary token file: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return fmt.Errorf("sync temporary token file: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close temporary token file: %w", err)
	}
	if err := filetxn.Replace(tmpPath, p); err != nil {
		return fmt.Errorf("replace token file: %w", err)
	}

	return nil
}

// readPersistedToken reads the token from ~/.rampart/token if it exists.
func readPersistedToken() (string, error) {
	p, err := tokenFilePath()
	if err != nil {
		return "", err
	}
	info, err := os.Lstat(p)
	if err != nil {
		return "", err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return "", fmt.Errorf("token path is not a regular non-symlink file: %s", p)
	}
	if info.Size() > maxServiceStateFileBytes {
		return "", fmt.Errorf("token file exceeds %d bytes", maxServiceStateFileBytes)
	}
	if err := secureFilePermissions(p); err != nil {
		return "", fmt.Errorf("secure token file: %w", err)
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(b)), nil
}

type privateFileSnapshot struct {
	exists bool
	data   []byte
}

func snapshotPrivateFile(path string) (privateFileSnapshot, error) {
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return privateFileSnapshot{}, nil
	}
	if err != nil {
		return privateFileSnapshot{}, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return privateFileSnapshot{}, fmt.Errorf("refusing non-regular or symlinked state file: %s", path)
	}
	if info.Size() > maxServiceStateFileBytes {
		return privateFileSnapshot{}, fmt.Errorf("state file %s exceeds %d bytes", path, maxServiceStateFileBytes)
	}
	if err := secureFilePermissions(path); err != nil {
		return privateFileSnapshot{}, fmt.Errorf("secure state file %s: %w", path, err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return privateFileSnapshot{}, err
	}
	return privateFileSnapshot{exists: true, data: data}, nil
}

func restorePrivateFile(path string, snapshot privateFileSnapshot) error {
	if snapshot.exists {
		return atomicWritePrivateFile(path, snapshot.data)
	}
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return err
	}
	dir := filepath.Dir(path)
	if _, err := os.Stat(dir); os.IsNotExist(err) {
		return nil
	} else if err != nil {
		return err
	}
	return filetxn.SyncDir(dir)
}

func snapshotServiceDefinition(configPath string) (privateFileSnapshot, error) {
	configData, configExists, err := readRegularServiceFile(configPath)
	if err != nil {
		return privateFileSnapshot{}, fmt.Errorf("snapshot service definition: %w", err)
	}
	return privateFileSnapshot{exists: configExists, data: configData}, nil
}

func snapshotServiceToken() (string, privateFileSnapshot, error) {
	tokenPath, err := tokenFilePath()
	if err != nil {
		return "", privateFileSnapshot{}, err
	}
	token, err := snapshotPrivateFile(tokenPath)
	if err != nil {
		return "", privateFileSnapshot{}, fmt.Errorf("snapshot service token: %w", err)
	}
	return tokenPath, token, nil
}

func secureManagedServiceState(configPath string, config privateFileSnapshot) (string, privateFileSnapshot, error) {
	if config.exists {
		if err := secureFilePermissions(configPath); err != nil {
			return "", privateFileSnapshot{}, fmt.Errorf("secure service definition: %w", err)
		}
	}
	return snapshotServiceToken()
}

func rollbackServiceFiles(configPath string, config privateFileSnapshot, tokenPath string, token privateFileSnapshot) error {
	return errors.Join(
		restorePrivateFile(configPath, config),
		restorePrivateFile(tokenPath, token),
	)
}

func withRollbackError(primary, rollback error) error {
	if rollback == nil {
		return primary
	}
	return errors.Join(primary, fmt.Errorf("service rollback failed: %w", rollback))
}

func plistPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, "Library", "LaunchAgents", plistLabel+".plist"), nil
}

func systemdUnitPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".config", "systemd", "user", "rampart-serve.service"), nil
}

func logPath() string {
	home, _ := os.UserHomeDir()
	if home == "" {
		return "/tmp/rampart-serve.log"
	}
	return filepath.Join(home, ".rampart", "serve.log")
}

// stableServiceBinary prefers the PATH entry that resolves to the exact binary
// currently running. Package managers such as Homebrew expose a stable symlink
// while os.Executable can return a versioned Cellar path that is removed by the
// next upgrade. Identity checking prevents an unrelated PATH binary from being
// persisted into a trusted service definition.
func stableServiceBinary(binary string) string {
	name := filepath.Base(binary)
	candidate, err := execLookPath(name)
	if err != nil {
		return binary
	}
	candidate, err = filepath.Abs(candidate)
	if err != nil || samePath(candidate, binary) {
		return binary
	}

	currentInfo, currentErr := os.Stat(binary)
	candidateInfo, candidateErr := os.Stat(candidate)
	if currentErr != nil || candidateErr != nil || !os.SameFile(currentInfo, candidateInfo) {
		return binary
	}
	return candidate
}

// generatePlist returns the plist XML as a string.
func generatePlist(cfg serviceConfig) (string, error) {
	var b strings.Builder
	b.WriteString(plistDecl)
	if err := plistTmpl.Execute(&b, cfg); err != nil {
		return "", err
	}
	return b.String(), nil
}

// generateSystemdUnit returns the systemd unit as a string.
func generateSystemdUnit(cfg serviceConfig) (string, error) {
	var b strings.Builder
	if err := systemdTmpl.Execute(&b, cfg); err != nil {
		return "", err
	}
	return b.String(), nil
}

const windowsTaskName = `Rampart\Serve`

// windowsTaskTmpl registers a logon task for the current user only. A
// per-user LogonTrigger needs no elevation, unlike `schtasks /SC ONLOGON`,
// which defaults to an all-users trigger. The XML also lifts the schtasks
// defaults that would skip the task on battery power or kill it after 72h.
var windowsTaskTmpl = htmltemplate.Must(htmltemplate.New("task").Parse(`<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Description>Rampart approval server</Description></RegistrationInfo>
  <Triggers><LogonTrigger><Enabled>true</Enabled><UserId>{{.User}}</UserId></LogonTrigger></Triggers>
  <Principals><Principal id="Author"><UserId>{{.User}}</UserId><LogonType>InteractiveToken</LogonType><RunLevel>LeastPrivilege</RunLevel></Principal></Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
  </Settings>
  <Actions Context="Author"><Exec><Command>{{.Binary}}</Command><Arguments>{{.Arguments}}</Arguments><WorkingDirectory>{{.WorkDir}}</WorkingDirectory></Exec></Actions>
</Task>
`))

// windowsCommandLine joins args with the quoting rules Go's Windows argv
// parser reverses, so paths with spaces survive Task Scheduler.
func windowsCommandLine(args []string) string {
	quoted := make([]string, len(args))
	for i, arg := range args {
		if arg != "" && !strings.ContainsAny(arg, " \t\"") {
			quoted[i] = arg
			continue
		}
		var b strings.Builder
		b.WriteByte('"')
		slashes := 0
		for _, r := range arg {
			switch r {
			case '\\':
				slashes++
				continue
			case '"':
				b.WriteString(strings.Repeat(`\`, 2*slashes+1))
			default:
				b.WriteString(strings.Repeat(`\`, slashes))
			}
			slashes = 0
			b.WriteRune(r)
		}
		b.WriteString(strings.Repeat(`\`, 2*slashes))
		b.WriteByte('"')
		quoted[i] = b.String()
	}
	return strings.Join(quoted, " ")
}

// generateWindowsTask returns the task XML as UTF-16LE with a BOM, the
// encoding schtasks /XML reliably accepts. The task runs `serve --background`
// so the long-lived server is detached (no console window); the short-lived
// launcher may flash a console briefly at logon.
func generateWindowsTask(cfg serviceConfig, user string) ([]byte, error) {
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-16"?>` + "\n")
	err := windowsTaskTmpl.Execute(&b, map[string]string{
		"User":      user,
		"Binary":    cfg.Binary,
		"Arguments": windowsCommandLine(append([]string{"serve", "--background"}, cfg.Args...)),
		// Not the home folder: serve's default ./rampart.yaml would pick up
		// a stray ~/rampart.yaml there.
		"WorkDir": filepath.Join(cfg.HomeDir, ".rampart"),
	})
	if err != nil {
		return nil, err
	}
	out := []byte{0xff, 0xfe}
	for _, u := range utf16.Encode([]rune(b.String())) {
		out = append(out, byte(u), byte(u>>8))
	}
	return out, nil
}

func installWindows(cmd *cobra.Command, cfg serviceConfig, force, generated bool, port int, runner commandRunner) error {
	// Keep an existing task only while its server answers and its token is
	// on disk. Otherwise it is stale (for example ~/.rampart was deleted), and
	// launch and protect, which install when serve is down, must repair it.
	if !force && !generated && windowsServeAnswering(port) && runner("schtasks.exe", "/Query", "/TN", windowsTaskName).Run() == nil {
		fmt.Fprintf(cmd.ErrOrStderr(), "Service already installed as scheduled task %s\nUse --force to overwrite.\n", windowsTaskName)
		return nil
	}
	user := os.Getenv("USERNAME")
	if domain := os.Getenv("USERDOMAIN"); domain != "" && user != "" {
		user = domain + `\` + user
	}
	if user == "" {
		return fmt.Errorf("resolve current Windows user: USERNAME is not set")
	}
	content, err := generateWindowsTask(cfg, user)
	if err != nil {
		return fmt.Errorf("generate scheduled task: %w", err)
	}
	dir := filepath.Join(cfg.HomeDir, ".rampart")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	xmlFile, err := os.CreateTemp(dir, "serve-task-*.xml")
	if err != nil {
		return err
	}
	defer os.Remove(xmlFile.Name())
	_, err = xmlFile.Write(content)
	if closeErr := xmlFile.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return fmt.Errorf("write scheduled task: %w", err)
	}
	// serve reads the persisted token at startup; the task carries no secret.
	if err := persistToken(cfg.Token); err != nil {
		return fmt.Errorf("persist service token: %w", err)
	}
	if out, err := runner("schtasks.exe", "/Create", "/TN", windowsTaskName, "/XML", xmlFile.Name(), "/F").CombinedOutput(); err != nil {
		return fmt.Errorf("schtasks /Create: %w\n%s", err, out)
	}
	// Replace any running fallback so the new server uses the persisted token.
	if err := stopBackgroundServe(io.Discard, true); err != nil {
		fmt.Fprintf(cmd.ErrOrStderr(), "⚠ Could not stop background Rampart fallback: %v\n", err)
	}
	// IgnoreNew drops a /Run while an earlier instance is still starting.
	_ = runner("schtasks.exe", "/End", "/TN", windowsTaskName).Run()
	if out, err := runner("schtasks.exe", "/Run", "/TN", windowsTaskName).CombinedOutput(); err != nil {
		return fmt.Errorf("schtasks /Run: %w\n%s", err, out)
	}
	if !windowsServeReady(cmd.Context(), port) {
		return fmt.Errorf("scheduled task %s started but rampart serve is not answering on port %d; see %s", windowsTaskName, port, filepath.Join(dir, "serve.log"))
	}
	printSuccess(cmd, cfg.Token, generated, port, "Task Scheduler "+windowsTaskName)
	return nil
}

// windowsServeReady waits up to 15s for serve to answer. A variable so tests
// can skip the network.
var windowsServeReady = func(ctx context.Context, port int) bool {
	url := fmt.Sprintf("http://127.0.0.1:%d/healthz", port)
	for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline); time.Sleep(500 * time.Millisecond) {
		if isRampartHealthReady(ctx, rampartHTTPClient, url) {
			return true
		}
	}
	return false
}

// windowsServeAnswering probes serve once. A variable so tests can skip the
// network.
var windowsServeAnswering = func(port int) bool {
	return isSetupServeReachableAt(fmt.Sprintf("http://127.0.0.1:%d", port))
}

// removeWindowsServeTask deletes the logon task if it exists.
func removeWindowsServeTask(runner commandRunner) (bool, error) {
	if runner("schtasks.exe", "/Query", "/TN", windowsTaskName).Run() != nil {
		return false, nil
	}
	if out, err := runner("schtasks.exe", "/Delete", "/TN", windowsTaskName, "/F").CombinedOutput(); err != nil {
		return false, fmt.Errorf("schtasks /Delete: %w\n%s", err, out)
	}
	return true, nil
}

func newServeInstallCmd(opts *rootOptions, runner commandRunner) *cobra.Command {
	var (
		port            int
		configDir       string
		auditDir        string
		mode            string
		approvalTimeout string
		tokenFlag       string
		force           bool
	)

	if runner == nil {
		runner = defaultRunner
	}

	cmd := &cobra.Command{
		Use:   "install",
		Short: "Install rampart serve as a system service",
		RunE: func(cmd *cobra.Command, _ []string) error {
			binary, err := os.Executable()
			if err != nil {
				return fmt.Errorf("find rampart binary: %w", err)
			}
			binary, _ = filepath.Abs(binary)
			binary = stableServiceBinary(binary)

			token, generated, err := resolveServiceToken(tokenFlag)
			if err != nil {
				return err
			}

			// Warn only if a custom config path was given but the file doesn't exist.
			// When using the default path, rampart serve falls back to the embedded
			// standard policy automatically — no warning needed.
			if opts.configPath != "" && opts.configPath != "rampart.yaml" {
				if _, err := os.Stat(opts.configPath); os.IsNotExist(err) {
					fmt.Fprintf(cmd.ErrOrStderr(), "⚠ Warning: policy file not found: %s\n   The service may fail to start. Run `rampart protect` to set up the default policy.\n\n", opts.configPath)
				}
			}

			homeDir, _ := os.UserHomeDir()
			args := buildServiceArgs(port, opts.configPath, configDir, auditDir, mode, approvalTimeout)
			if runtime.GOOS == "darwin" {
				args = append(args, "--log-file", logPath())
			}
			// Strip control characters from token before embedding in
			// service files. Newlines in a systemd Environment= directive
			// or plist <string> could inject arbitrary directives.
			safeToken := strings.NewReplacer("\n", "", "\r", "", "\t", "").Replace(token)
			cfg := serviceConfig{
				Binary:  binary,
				Args:    args,
				Token:   safeToken,
				LogPath: logPath(),
				HomeDir: homeDir,
			}

			switch runtime.GOOS {
			case "darwin":
				return installDarwin(cmd, cfg, force, generated, port, runner)
			case "linux":
				return installLinux(cmd, cfg, force, generated, port, runner)
			case "windows":
				return installWindows(cmd, cfg, force, generated, port, runner)
			default:
				fmt.Fprintf(cmd.ErrOrStderr(), "Unsupported platform: %s. Run `rampart serve` manually.\n", runtime.GOOS)
				return nil
			}
		},
	}

	defaultAudit := ""
	if home, err := os.UserHomeDir(); err == nil {
		defaultAudit = filepath.Join(home, ".rampart", "audit")
	}

	cmd.Flags().IntVar(&port, "port", defaultServePort, "Port for the serve proxy")
	cmd.Flags().StringVar(&configDir, "config-dir", "", "Policy directory")
	cmd.Flags().StringVar(&auditDir, "audit-dir", defaultAudit, "Audit log directory")
	cmd.Flags().StringVar(&mode, "mode", "enforce", "Mode: enforce | monitor | disabled")
	cmd.Flags().StringVar(&approvalTimeout, "approval-timeout", "5m", "Approval timeout duration")
	cmd.Flags().StringVar(&tokenFlag, "token", "", "Override RAMPART_TOKEN for the service")
	cmd.Flags().BoolVar(&force, "force", false, "Overwrite existing service installation")

	return cmd
}

func installDarwin(cmd *cobra.Command, cfg serviceConfig, force, generated bool, port int, runner commandRunner) error {
	path, err := plistPath()
	if err != nil {
		return err
	}

	configBefore, err := snapshotServiceDefinition(path)
	if err != nil {
		return err
	}
	if configBefore.exists {
		if err := validateManagedLaunchdService(configBefore.data, path, plistLabel); err != nil {
			return fmt.Errorf("refusing to overwrite service definition: %w", err)
		}
	}
	tokenPath, tokenBefore, err := secureManagedServiceState(path, configBefore)
	if err != nil {
		return err
	}
	if configBefore.exists {
		if !force {
			fmt.Fprintf(cmd.ErrOrStderr(), "Service already installed at %s\nUse --force to overwrite.\n", path)
			return nil
		}
	}
	serviceExists := configBefore.exists
	serviceWasLoaded := false
	if serviceExists {
		serviceWasLoaded, err = launchctlServiceLoaded(runner)
		if err != nil {
			return err
		}
	}

	content, err := generatePlist(cfg)
	if err != nil {
		return fmt.Errorf("generate plist: %w", err)
	}

	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	// Ensure log directory exists.
	if err := os.MkdirAll(filepath.Dir(cfg.LogPath), 0o700); err != nil {
		return fmt.Errorf("create service log directory: %w", err)
	}

	// The definition contains the bearer token. Publish it atomically from an
	// owner-only temporary file so readers never observe partial or permissive
	// content on any supported platform.
	if err := requireUnchangedServiceFile(path, configBefore.exists, configBefore.data); err != nil {
		return fmt.Errorf("service definition changed before replacement: %w", err)
	}
	if err := atomicWritePrivateFile(path, []byte(content)); err != nil {
		return fmt.Errorf("write plist: %w", err)
	}

	// Stop before rotating the shared token. Otherwise an old process can keep
	// authenticating with the previous token while hooks read the new one.
	if serviceWasLoaded {
		if out, err := runner("launchctl", "unload", path).CombinedOutput(); err != nil {
			primary := fmt.Errorf("launchctl unload: %w\n%s", err, out)
			return withRollbackError(primary, rollbackDarwinService(runner, path, configBefore, tokenPath, tokenBefore, true))
		}
	}
	if err := persistToken(cfg.Token); err != nil {
		primary := fmt.Errorf("persist service token: %w", err)
		return withRollbackError(primary, rollbackDarwinService(runner, path, configBefore, tokenPath, tokenBefore, serviceWasLoaded))
	}
	if out, err := runner("launchctl", "load", path).CombinedOutput(); err != nil {
		primary := fmt.Errorf("launchctl load: %w\n%s", err, out)
		return withRollbackError(primary, rollbackDarwinService(runner, path, configBefore, tokenPath, tokenBefore, serviceWasLoaded))
	}
	printSuccess(cmd, cfg.Token, generated, port, path)
	return nil
}

func installLinux(cmd *cobra.Command, cfg serviceConfig, force, generated bool, port int, runner commandRunner) error {
	path, err := systemdUnitPath()
	if err != nil {
		return err
	}

	configBefore, err := snapshotServiceDefinition(path)
	if err != nil {
		return err
	}
	if configBefore.exists {
		if err := validateManagedSystemdService(configBefore.data, path); err != nil {
			return fmt.Errorf("refusing to overwrite service definition: %w", err)
		}
	}
	tokenPath, tokenBefore, err := secureManagedServiceState(path, configBefore)
	if err != nil {
		return err
	}
	if configBefore.exists {
		if !force {
			fmt.Fprintf(cmd.ErrOrStderr(), "Service already installed at %s\nUse --force to overwrite.\n", path)
			return nil
		}
	}
	serviceExists := configBefore.exists
	priorState := systemdServiceState{}
	if serviceExists {
		priorState, err = inspectSystemdServiceState(runner, "rampart-serve.service")
		if err != nil {
			return fmt.Errorf("inspect prior systemd service state: %w", err)
		}
	}

	content, err := generateSystemdUnit(cfg)
	if err != nil {
		return fmt.Errorf("generate systemd unit: %w", err)
	}

	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}

	if err := requireUnchangedServiceFile(path, configBefore.exists, configBefore.data); err != nil {
		return fmt.Errorf("service definition changed before replacement: %w", err)
	}
	if err := atomicWritePrivateFile(path, []byte(content)); err != nil {
		return fmt.Errorf("write unit: %w", err)
	}

	// Fail closed during token rotation: stop the old process before changing
	// either the loaded unit or the token hooks will read.
	if priorState.active {
		if out, err := runner("systemctl", "--user", "stop", "rampart-serve.service").CombinedOutput(); err != nil {
			primary := fmt.Errorf("systemctl stop: %w\n%s", err, out)
			return withRollbackError(primary, rollbackLinuxService(runner, path, configBefore, tokenPath, tokenBefore, priorState))
		}
	}
	if out, err := runner("systemctl", "--user", "daemon-reload").CombinedOutput(); err != nil {
		primary := fmt.Errorf("systemctl daemon-reload: %w\n%s", err, out)
		return withRollbackError(primary, rollbackLinuxService(runner, path, configBefore, tokenPath, tokenBefore, priorState))
	}
	if err := persistToken(cfg.Token); err != nil {
		primary := fmt.Errorf("persist service token: %w", err)
		return withRollbackError(primary, rollbackLinuxService(runner, path, configBefore, tokenPath, tokenBefore, priorState))
	}
	if out, err := runner("systemctl", "--user", "enable", "rampart-serve.service").CombinedOutput(); err != nil {
		primary := fmt.Errorf("systemctl enable: %w\n%s", err, out)
		return withRollbackError(primary, rollbackLinuxService(runner, path, configBefore, tokenPath, tokenBefore, priorState))
	}
	if out, err := runner("systemctl", "--user", "start", "rampart-serve.service").CombinedOutput(); err != nil {
		primary := fmt.Errorf("systemctl start: %w\n%s", err, out)
		return withRollbackError(primary, rollbackLinuxService(runner, path, configBefore, tokenPath, tokenBefore, priorState))
	}
	printSuccess(cmd, cfg.Token, generated, port, path)
	return nil
}

func rollbackDarwinService(runner commandRunner, path string, configBefore privateFileSnapshot, tokenPath string, tokenBefore privateFileSnapshot, wasLoaded bool) error {
	var rollbackErrs []error
	if err := rollbackServiceFiles(path, configBefore, tokenPath, tokenBefore); err != nil {
		rollbackErrs = append(rollbackErrs, err)
	}
	if wasLoaded {
		loaded, err := launchctlServiceLoaded(runner)
		if err != nil {
			rollbackErrs = append(rollbackErrs, fmt.Errorf("inspect prior launchd service during rollback: %w", err))
		} else if !loaded {
			if out, loadErr := runner("launchctl", "load", path).CombinedOutput(); loadErr != nil {
				rollbackErrs = append(rollbackErrs, fmt.Errorf("restore prior launchd service: %w\n%s", loadErr, out))
			}
		}
	}
	return errors.Join(rollbackErrs...)
}

type systemdServiceState struct {
	active  bool
	enabled bool
}

func inspectSystemdServiceState(runner commandRunner, service string) (systemdServiceState, error) {
	active, err := inspectSystemctlBooleanState(runner, "is-active", service)
	if err != nil {
		return systemdServiceState{}, err
	}
	enabled, err := inspectSystemctlBooleanState(runner, "is-enabled", service)
	if err != nil {
		return systemdServiceState{}, err
	}
	return systemdServiceState{active: active, enabled: enabled}, nil
}

func inspectSystemctlBooleanState(runner commandRunner, verb, service string) (bool, error) {
	out, runErr := runner("systemctl", "--user", verb, service).CombinedOutput()
	state := strings.ToLower(strings.TrimSpace(string(out)))
	switch verb {
	case "is-active":
		switch state {
		case "active", "activating", "reloading", "deactivating":
			return true, nil
		case "inactive", "failed", "dead", "unknown", "not-found":
			return false, nil
		}
	case "is-enabled":
		switch state {
		case "enabled", "enabled-runtime", "linked", "linked-runtime", "alias":
			return true, nil
		case "disabled", "static", "indirect", "masked", "masked-runtime", "generated", "transient", "bad", "not-found":
			return false, nil
		}
	}
	if runErr != nil {
		return false, fmt.Errorf("systemctl --user %s %s: %w\n%s", verb, service, runErr, out)
	}
	return false, fmt.Errorf("systemctl --user %s %s returned unrecognized state %q", verb, service, state)
}

func rollbackLinuxService(runner commandRunner, path string, configBefore privateFileSnapshot, tokenPath string, tokenBefore privateFileSnapshot, prior systemdServiceState) error {
	var rollbackErrs []error
	if err := rollbackServiceFiles(path, configBefore, tokenPath, tokenBefore); err != nil {
		rollbackErrs = append(rollbackErrs, err)
	}
	if out, err := runner("systemctl", "--user", "daemon-reload").CombinedOutput(); err != nil {
		rollbackErrs = append(rollbackErrs, fmt.Errorf("reload prior systemd definition: %w\n%s", err, out))
	}
	enableVerb := "disable"
	if prior.enabled {
		enableVerb = "enable"
	}
	if out, err := runner("systemctl", "--user", enableVerb, "rampart-serve.service").CombinedOutput(); err != nil {
		rollbackErrs = append(rollbackErrs, fmt.Errorf("restore prior systemd enablement: %w\n%s", err, out))
	}
	activeVerb := "stop"
	if prior.active {
		activeVerb = "start"
	}
	if out, err := runner("systemctl", "--user", activeVerb, "rampart-serve.service").CombinedOutput(); err != nil {
		rollbackErrs = append(rollbackErrs, fmt.Errorf("restore prior systemd activity: %w\n%s", err, out))
	}
	return errors.Join(rollbackErrs...)
}

func launchctlServiceLoaded(runner commandRunner) (bool, error) {
	return launchctlLabelLoaded(runner, plistLabel)
}

func launchctlLabelLoaded(runner commandRunner, label string) (bool, error) {
	out, err := runner("launchctl", "list", label).CombinedOutput()
	if err == nil {
		return true, nil
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) && exitErr.ExitCode() == 113 {
		return false, nil
	}
	message := strings.ToLower(string(out))
	if strings.Contains(message, "could not find service") ||
		strings.Contains(message, "could not find specified service") {
		return false, nil
	}
	return false, fmt.Errorf("launchctl list %s: %w\n%s", label, err, out)
}

func printSuccess(cmd *cobra.Command, token string, generated bool, port int, path string) {
	w := cmd.ErrOrStderr()
	interactive := false
	if file, ok := w.(*os.File); ok {
		interactive = isTerminal(file)
	}
	fmt.Fprintf(w, "\n✅ Rampart service installed: %s\n", path)
	if interactive {
		fmt.Fprintf(w, "   Approvals: http://localhost:%d/approvals#token=%s\n", port, url.QueryEscape(token))
		fmt.Fprintf(w, "   Token:     %s\n", token)
		fmt.Fprintf(w, "   (token also saved to ~/.rampart/token — hooks read it automatically)\n")
	} else {
		fmt.Fprintf(w, "   Approvals: http://localhost:%d/approvals\n", port)
		fmt.Fprintln(w, "   Token:     saved to ~/.rampart/token")
	}
	if generated && interactive {
		fmt.Fprintf(w, "\n   To persist across shell sessions:\n")
		fmt.Fprintf(w, "     echo 'export RAMPART_TOKEN=%s' >> ~/.zshrc\n", token)
	}
}
