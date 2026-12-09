// Copyright 2026 The Rampart Authors
// Licensed under the Apache License, Version 2.0

package cli

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	osexec "os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/peg/rampart/internal/filetxn"
	ocplugin "github.com/peg/rampart/internal/plugin/openclaw"
	"github.com/spf13/cobra"
)

func newProtectCmd(rootOpts *rootOptions) *cobra.Command {
	var noRestart bool
	var noVerify bool
	var reinstall bool
	var serveURL string
	var timeout time.Duration

	cmd := &cobra.Command{
		Use:   "protect [agent]",
		Short: "Protect an installed agent with safe managed defaults",
		Long: `Install and activate Rampart's managed safety guard for an agent harness.

No policy file or rule authoring is required. Protect installs the native
integration, starts Rampart's policy service, enables fail-closed behavior
on a new installation where the host supports it, and verifies the installed
boundary. An existing Claude Code hook keeps its failure mode; setup reports
how to change it. Native-hook integrations use
non-destructive adapter canaries; OpenClaw exercises its live plugin path.

Without an agent argument, Rampart detects installed supported agents and
protects each one through its strongest available native boundary.`,
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := prepareManagedProtection(rootOpts); err != nil {
				return err
			}
			target := ""
			if len(args) == 1 {
				target = strings.ToLower(strings.TrimSpace(args[0]))
			}
			drivers, err := resolveProtectionTargets(target)
			if err != nil {
				return err
			}
			if target == "" {
				fmt.Fprintf(cmd.OutOrStdout(), "Detected %d supported agent(s): ", len(drivers))
				for i, driver := range drivers {
					if i > 0 {
						fmt.Fprint(cmd.OutOrStdout(), ", ")
					}
					fmt.Fprint(cmd.OutOrStdout(), driver.DisplayName)
				}
				fmt.Fprintln(cmd.OutOrStdout())
			} else {
				driver := drivers[0]
				if !driver.OpenClaw && (cmd.Flags().Changed("no-restart") || cmd.Flags().Changed("reinstall")) {
					return fmt.Errorf("protect: --no-restart and --reinstall apply only to OpenClaw")
				}
			}

			_, err = runProtectionPlan(cmd, rootOpts, drivers, protectionPlanOptions{
				NoRestart: noRestart,
				NoVerify:  noVerify,
				Reinstall: reinstall,
				ServeURL:  serveURL,
				Timeout:   timeout,
			})
			return err
		},
	}

	cmd.Flags().BoolVar(&noRestart, "no-restart", false, "Do not restart the OpenClaw gateway after configuration")
	cmd.Flags().BoolVar(&noVerify, "no-verify", false, "Skip active behavioral verification")
	cmd.Flags().BoolVar(&reinstall, "reinstall", false, "Reinstall the bundled OpenClaw plugin even when it is current")
	addServeURLFlag(cmd, &serveURL, "Rampart service URL override used for startup, host configuration, and verification")
	cmd.Flags().DurationVar(&timeout, "timeout", 5*time.Second, "Timeout for each active verification check")
	return cmd
}

func resolveProtectionTargets(target string) ([]integrationDriver, error) {
	target = strings.ToLower(strings.TrimSpace(target))
	if target == "" {
		drivers, err := detectInstalledIntegrationDrivers()
		if err != nil {
			return nil, fmt.Errorf("protect: detect installed agents: %w", err)
		}
		if len(drivers) == 0 {
			return nil, fmt.Errorf("protect: no supported agent detected (supported: OpenClaw, Claude Code, Codex, Pi, Antigravity, GitHub Copilot, Cursor, Cline; Gemini CLI, Hermes, and OpenCode remain experimental)")
		}
		return drivers, nil
	}

	driver, ok := findIntegrationDriver(target)
	if !ok {
		return nil, fmt.Errorf("protect: unsupported target %q (supported: openclaw, claude-code, codex, pi, antigravity, copilot, cursor, cline; Gemini CLI, Hermes, and OpenCode remain experimental)", target)
	}
	if !driver.AutoProtect {
		verification := integrationDriverVerificationCommand(driver)
		if verification == "" {
			verification = "rampart doctor"
		}
		return nil, fmt.Errorf("protect: %s remains experimental; use `rampart setup %s` and `%s` for explicit testing", driver.DisplayName, driver.ID, verification)
	}
	if !integrationDriverSupportsPlatform(driver, runtime.GOOS) {
		return nil, fmt.Errorf("protect: %s is not supported on %s", driver.DisplayName, runtime.GOOS)
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, fmt.Errorf("protect: resolve home: %w", err)
	}
	if driver.Installed == nil || !driver.Installed(home) {
		return nil, fmt.Errorf("protect: %s was not found; install it first, then rerun `rampart protect %s`", driver.DisplayName, driver.ID)
	}
	return []integrationDriver{driver}, nil
}

type protectionPlanOptions struct {
	NoRestart bool
	NoVerify  bool
	Reinstall bool
	ServeURL  string
	Timeout   time.Duration
}

type protectionPlanSummary struct {
	Attempted int
	Succeeded int
}

// runProtectionPlan is the single managed setup-and-verification path used by
// protect. Global Guard installation is performed once, while each integration
// retains ownership of its host-specific transaction and verification
// semantics.
func runProtectionPlan(cmd *cobra.Command, rootOpts *rootOptions, drivers []integrationDriver, opts protectionPlanOptions) (protectionPlanSummary, error) {
	summary := protectionPlanSummary{Attempted: len(drivers)}
	if err := prepareManagedProtection(rootOpts); err != nil {
		return summary, err
	}
	resolvedURL, err := resolveServeURLStrict(opts.ServeURL, fmt.Sprintf("http://localhost:%d", defaultServePort))
	if err != nil {
		return summary, fmt.Errorf("protect: resolve serve URL: %w", err)
	}
	policyDesc, err := enableGuardPack(cmd.OutOrStdout())
	if err != nil {
		return summary, fmt.Errorf("protect: enable managed Guard policy: %w", err)
	}

	ordered := make([]integrationDriver, 0, len(drivers))
	for _, driver := range drivers {
		if driver.OpenClaw {
			ordered = append(ordered, driver)
		}
	}
	for _, driver := range drivers {
		if !driver.OpenClaw {
			ordered = append(ordered, driver)
		}
	}

	// Setup and verification details go to a buffer. They are shown only when
	// a step fails, so a successful run stays a short summary.
	origOut, origErr := cmd.OutOrStdout(), cmd.ErrOrStderr()
	out, errOut := statusWriter(origOut), statusWriter(origErr)
	var detail bytes.Buffer
	cmd.SetOut(&detail)
	cmd.SetErr(&detail)
	defer func() {
		cmd.SetOut(origOut)
		cmd.SetErr(origErr)
	}()
	var protectErrors []error
	fail := func(err error) {
		_, _ = io.Copy(errOut, &detail)
		protectErrors = append(protectErrors, err)
	}

	serviceReady := false
	var lines []string
	var hookHosts []integrationDriver
	for _, driver := range ordered {
		detail.Reset()
		var status string
		if driver.OpenClaw {
			status, err = runProtectOpenClaw(cmd, protectOpenClawOptions{
				NoRestart: opts.NoRestart,
				NoVerify:  opts.NoVerify,
				Reinstall: opts.Reinstall,
				ServeURL:  resolvedURL,
				Timeout:   opts.Timeout,
			})
			if err != nil {
				fail(fmt.Errorf("%s: %w", driver.DisplayName, err))
				continue
			}
			serviceReady = true
		} else {
			if !serviceReady {
				if err := ensureServeRunningForURL(&detail, &detail, resolvedURL); err != nil {
					fail(fmt.Errorf("start Rampart policy service: %w", err))
					break
				}
				serviceReady = true
			}
			status, err = runProtectHookDriver(cmd, rootOpts, driver, protectHookOptions{
				NoVerify: opts.NoVerify,
				ServeURL: resolvedURL,
				Timeout:  opts.Timeout,
			})
			if err != nil {
				fail(fmt.Errorf("%s: %w", driver.DisplayName, err))
				continue
			}
			hookHosts = append(hookHosts, driver)
		}
		summary.Succeeded++
		lines = append(lines, fmt.Sprintf("✓ %s: %s", driver.DisplayName, status))
	}
	for _, line := range lines {
		fmt.Fprintln(out, line)
	}
	fmt.Fprintf(out, "✓ Policy: %s\n", policyDesc)
	if serviceReady {
		fmt.Fprintf(out, "✓ Rampart serve is running at %s\n", resolvedURL)
	}
	printProtectNextStep(out, hookHosts)
	return summary, errors.Join(protectErrors...)
}

// protectCanaryCommand is the harmless command the docs tell users to try in
// a protected host. The managed Guard denies it, and it only prints a word
// when a host never loaded the hook, so it can never expose a file.
const protectCanaryCommand = "echo rampart-canary"

// printProtectNextStep prints the one thing to do next. Hook hosts load hooks
// at session start, so an already-open session must be restarted; launch
// starts a fresh session against a local model.
func printProtectNextStep(w io.Writer, hosts []integrationDriver) {
	if len(hosts) == 0 {
		return
	}
	agent := "<agent>"
	for _, host := range hosts {
		if _, ok := launchTargets[host.ID]; ok {
			// launch's help names agents by their first alias (claude).
			agent = host.ID
			if len(host.Aliases) > 0 {
				agent = host.Aliases[0]
			}
			break
		}
	}
	names := make([]string, len(hosts))
	for i, host := range hosts {
		names[i] = host.DisplayName
	}
	fmt.Fprintf(w, "\nNext: rampart launch %s --model <model>   (local model; or restart %s to use the hooks)\n", agent, strings.Join(names, " and "))
}

func validateManagedProtectionConfig(rootOpts *rootOptions) error {
	if rootOpts == nil {
		return nil
	}
	configPath := strings.TrimSpace(rootOpts.configPath)
	if configPath == "" || configPath == "rampart.yaml" {
		return nil
	}
	return fmt.Errorf("protect: custom --config is not supported by managed protection yet; use the default configuration or manage the service explicitly with `rampart serve install`")
}

func prepareManagedProtection(rootOpts *rootOptions) error {
	if err := validateManagedProtectionConfig(rootOpts); err != nil {
		return err
	}
	if err := ensureDefaultRampartDirAccessible(); err != nil {
		return fmt.Errorf("protect: prepare Rampart data directory: %w", err)
	}
	return nil
}

type protectHookOptions struct {
	NoVerify bool
	ServeURL string
	Timeout  time.Duration
}

// runProtectHookDriver configures and verifies one hook host, writing details
// to cmd's output, and returns a one-line status for the summary.
func runProtectHookDriver(cmd *cobra.Command, rootOpts *rootOptions, driver integrationDriver, opts protectHookOptions) (string, error) {
	w := cmd.OutOrStdout()
	if err := runIntegrationSetup(cmd, rootOpts, driver); err != nil {
		return "", fmt.Errorf("protect %s: configure native integration: %w", driver.ID, err)
	}
	if opts.NoVerify {
		return fmt.Sprintf("configured through %s, verification skipped (run `rampart verify %s`)", driver.Boundary, driver.VerifyTarget), nil
	}
	time.Sleep(150 * time.Millisecond)
	report := runBehavioralVerification(cmd.Context(), driver.VerifyTarget, opts.ServeURL, opts.Timeout)
	receiptErr := writeVerificationReceipt(report)
	fmt.Fprintln(w)
	printVerificationReport(w, report)
	if codexTrustOnlyFailure(report) {
		printCodexTrustSteps(w, "rampart verify "+driver.VerifyTarget)
	}
	if report.Summary.Failed > 0 {
		return "", exitCodeError{code: 1}
	}
	if report.Summary.Unverified > 0 {
		return "", exitCodeError{code: 2}
	}
	if receiptErr != nil {
		return "", fmt.Errorf("protect %s: persist assurance evidence: %w", driver.ID, receiptErr)
	}
	return fmt.Sprintf("protected through %s (%d checks passed)", driver.Boundary, report.Summary.Passed), nil
}

type protectOpenClawOptions struct {
	NoRestart bool
	NoVerify  bool
	Reinstall bool
	ServeURL  string
	Timeout   time.Duration
}

// runProtectOpenClaw configures and verifies OpenClaw, writing details to
// cmd's output, and returns a one-line status for the summary.
func runProtectOpenClaw(cmd *cobra.Command, opts protectOpenClawOptions) (string, error) {
	w := cmd.OutOrStdout()
	errW := cmd.ErrOrStderr()
	resolvedURL, err := resolveServeURLStrict(opts.ServeURL, fmt.Sprintf("http://localhost:%d", defaultServePort))
	if err != nil {
		return "", fmt.Errorf("protect: resolve serve URL: %w", err)
	}
	resolvedURL, err = normalizeOpenClawServeURL(resolvedURL)
	if err != nil {
		return "", fmt.Errorf("protect: invalid OpenClaw policy service URL: %w", err)
	}
	// Install every managed policy before setup starts rampart serve. A fresh
	// protect run must never briefly start with only the Guard layer loaded.
	if err := installOpenClawPolicy(w, errW); err != nil {
		return "", fmt.Errorf("protect: install managed OpenClaw policy: %w", err)
	}

	state := getOpenClawPluginState()
	if opts.Reinstall || !openClawPluginCurrent(state) {
		if err := runSetupOpenClawPluginForServeURL(w, errW, resolvedURL); err != nil {
			return "", fmt.Errorf("protect: configure OpenClaw integration: %w", err)
		}
	} else {
		fmt.Fprintf(w, "✓ OpenClaw plugin v%s is installed and enabled\n", ocplugin.Version())
		if err := ensureServeRunningForURL(w, errW, resolvedURL); err != nil {
			return "", fmt.Errorf("protect: start Rampart policy service: %w", err)
		}
	}
	bin, err := findOpenClawBinary()
	if err != nil {
		return "", fmt.Errorf("protect: find OpenClaw: %w", err)
	}
	if err := configureOpenClawGuardMode(bin, resolvedURL, w, errW); err != nil {
		return "", fmt.Errorf("protect: enable fail-closed OpenClaw guard mode: %w", err)
	}
	restartNote := ""
	if opts.NoRestart {
		restartNote = "; restart the OpenClaw gateway before relying on it"
	} else if err := restartOpenClawGateway(); err != nil {
		return "", fmt.Errorf("protect: restart OpenClaw gateway: %w", err)
	}
	if opts.NoVerify {
		return "configured, verification skipped (run `rampart verify openclaw`)" + restartNote, nil
	}

	// The policy directory is hot-reloaded. A short delay also gives a freshly
	// restarted local gateway a chance to expose the plugin verification method.
	time.Sleep(350 * time.Millisecond)
	report := runBehavioralVerification(cmd.Context(), "openclaw", resolvedURL, opts.Timeout)
	receiptErr := writeVerificationReceipt(report)
	fmt.Fprintln(w)
	printVerificationReport(w, report)
	if report.Summary.Failed > 0 {
		return "", exitCodeError{code: 1}
	}
	if report.Summary.Unverified > 0 {
		return "", exitCodeError{code: 2}
	}
	if receiptErr != nil {
		return "", fmt.Errorf("protect: persist assurance evidence: %w", receiptErr)
	}
	return fmt.Sprintf("protected through its plugin, fail-closed (%d checks passed)%s", report.Summary.Passed, restartNote), nil
}

func openClawPluginCurrent(state openClawPluginState) bool {
	want := strings.TrimSpace(ocplugin.Version())
	if !state.Installed || !state.Allowed || !state.Enabled || !state.StartupExplicit ||
		state.ManifestVersion != want || state.RuntimeVersion != want {
		return false
	}
	return ocplugin.Current(state.Dir)
}

// enableGuardPack turns on the built-in guard pack in policy-mode.yaml, after
// moving aside copies of built-in profiles that older releases wrote. It
// returns the active built-in policy for display.
func enableGuardPack(w io.Writer) (string, error) {
	if err := moveAsideBuiltInCopies(w, false); err != nil {
		return "", err
	}
	if err := recordBuiltInPolicy("", "guard"); err != nil {
		return "", err
	}
	return describeBuiltInPolicy(), nil
}

func configureOpenClawGuardMode(openclawBin, serveURL string, w, errW io.Writer) error {
	serveURL, err := normalizeOpenClawServeURL(serveURL)
	if err != nil {
		return err
	}
	stateDir, configPath, err := resolveOpenClawStateDir(openclawBin)
	if err != nil {
		return fmt.Errorf("resolve active OpenClaw state: %w", err)
	}
	if err := ensureOpenClawExecApprovalConfig(openclawBin, stateDir, configPath); err != nil {
		return fmt.Errorf("repair OpenClaw exec approval configuration: %w", err)
	}
	if err := ensureOpenClawApprovalHardening(w, errW); err != nil {
		return fmt.Errorf("repair OpenClaw approval timeout: %w", err)
	}

	patch := fmt.Sprintf(`{"plugins":{"entries":{"rampart":{"enabled":true,"config":{"failOpen":false,"failOpenTools":null,"serveUrl":%s}}}}}`, strconv.Quote(serveURL))
	var stdout, stderr bytes.Buffer
	cmd := osexec.Command(openclawBin, "config", "patch", "--stdin")
	cmd.Stdin = strings.NewReader(patch)
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	patchErr := cmd.Run()
	if patchErr == nil {
		_, _ = io.Copy(w, &stdout)
		_, _ = io.Copy(errW, &stderr)
		return nil
	}

	// config patch is newer than Rampart's original OpenClaw host floor. Probe
	// the command before falling back: a supported command that rejected the
	// write (schema, Nix mode, permissions) must remain a hard failure.
	if err := osexec.Command(openclawBin, "config", "patch", "--help").Run(); err == nil {
		_, _ = io.Copy(w, &stdout)
		_, _ = io.Copy(errW, &stderr)
		return fmt.Errorf("OpenClaw config patch: %w", patchErr)
	}

	// Older supported hosts still provide path-based config set. Apply the
	// fail-closed values before enablement. Each host-owned write is validated
	// and include-aware; no Rampart whole-file rewrite is used.
	legacyWrites := [][]string{
		{"config", "set", "plugins.entries.rampart.config.failOpenTools", "[]", "--json"},
		{"config", "set", "plugins.entries.rampart.config.failOpen", "false", "--json"},
		{"config", "set", "plugins.entries.rampart.config.serveUrl", strconv.Quote(serveURL), "--json"},
		{"config", "set", "plugins.entries.rampart.enabled", "true", "--json"},
	}
	for _, args := range legacyWrites {
		legacyCmd := osexec.Command(openclawBin, args...)
		legacyCmd.Stdout = w
		legacyCmd.Stderr = errW
		if err := legacyCmd.Run(); err != nil {
			return fmt.Errorf("OpenClaw config patch unavailable (%v); fallback `%s` failed: %w", patchErr, strings.Join(args, " "), err)
		}
	}
	return nil
}

func normalizeOpenClawServeURL(raw string) (string, error) {
	trimmed := strings.TrimRight(strings.TrimSpace(raw), "/")
	parsed, err := url.Parse(trimmed)
	if err != nil || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return "", fmt.Errorf("expected an absolute HTTP(S) URL")
	}
	if parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" || (parsed.Path != "" && parsed.Path != "/") {
		return "", fmt.Errorf("credentials, paths, queries, and fragments are not allowed")
	}
	if !isLoopbackURL(trimmed) {
		return "", fmt.Errorf("OpenClaw's native plugin accepts only a loopback Rampart service")
	}
	return trimmed, nil
}

func isLoopbackURL(raw string) bool {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Host == "" {
		return false
	}
	host := parsed.Hostname()
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func atomicWritePrivateFile(path string, data []byte) error {
	return atomicWritePrivateFileWithMode(path, data, 0o600)
}

func atomicWritePrivateFileWithMode(path string, data []byte, mode os.FileMode) error {
	return atomicWritePrivateFileWithModeAndDurability(path, data, mode, true)
}

// atomicWriteRecoverablePrivateFile atomically publishes owner-only derived
// state without forcing it to stable storage. It is only for files that are
// safely regenerated when absent, stale, or partial after a system crash.
func atomicWriteRecoverablePrivateFile(path string, data []byte) error {
	return atomicWritePrivateFileWithModeAndDurability(path, data, 0o600, false)
}

func atomicWritePrivateFileWithModeAndDurability(path string, data []byte, mode os.FileMode, durable bool) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create %s: %w", dir, err)
	}
	tmp, err := os.CreateTemp(dir, ".rampart-write-*")
	if err != nil {
		return fmt.Errorf("create temporary file: %w", err)
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	if err := secureFilePermissions(tmpPath); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("secure temporary file: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if durable {
		if err := tmp.Sync(); err != nil {
			tmp.Close()
			return err
		}
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmpPath, mode); err != nil {
		return fmt.Errorf("set temporary file mode: %w", err)
	}
	replace := filetxn.ReplaceAtomic
	if durable {
		replace = filetxn.Replace
	}
	if err := replace(tmpPath, path); err != nil {
		return fmt.Errorf("replace %s: %w", path, err)
	}
	return nil
}
