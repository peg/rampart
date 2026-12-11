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
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	osexec "os/exec"
	"os/signal"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"
)

// launchTarget says how to start one agent against a local model. Keys of
// launchTargets are integration driver IDs, so driver aliases (for example
// "claude" for "claude-code") resolve for free. Adding an agent is one entry.
type launchTarget struct {
	// ollama is the `ollama launch <integration>` name.
	ollama string
	// direct builds a fallback invocation for when ollama is not on PATH.
	// Nil means the agent can only be launched through ollama.
	direct func(model string) (bin string, args []string)
	// local builds an invocation against any OpenAI- or Anthropic-compatible
	// server, such as llama.cpp's llama-server or LM Studio. Nil means the
	// agent has no command-line way to point at one.
	local func(baseURL, model string) (bin string, args, env []string)
	// sandbox returns the agent arguments that turn on its own sandbox on
	// goos, given the arguments the user passed. Nil, or no arguments, means
	// the agent has no sandbox there or the user already chose one.
	sandbox func(goos string, extra []string) []string
}

// sandboxDenyRead lists folders an agent's shell sandbox must not read. Rampart
// rules already deny these; the sandbox also stops reads Rampart can't see,
// such as a path built at run time.
var sandboxDenyRead = []string{
	"~/.ssh", "~/.aws", "~/.azure", "~/.config/gcloud", "~/.kube", "~/.docker", "~/.gnupg",
	"~/.netrc", "~/.git-credentials", "~/.npmrc", "~/.pypirc", "~/.config/gh", "~/.cargo/credentials.toml",
	"~/.password-store", "~/.local/share/keyrings", "~/.local/share/kwalletd",
	"~/.mozilla", "~/.config/google-chrome", "~/.config/chromium", "~/.config/BraveSoftware", "~/.config/microsoft-edge",
	"~/Library/Keychains", "~/Library/Cookies", "~/Library/Safari",
	"~/Library/Application Support/Google/Chrome", "~/Library/Application Support/Firefox",
	"~/Library/Application Support/Microsoft Edge", "~/Library/Application Support/BraveSoftware",
}

// claudeSandbox turns on Claude Code's Bash sandbox for this session. It is
// not available on native Windows (WSL2 is fine). failIfUnavailable makes
// Claude Code exit rather than run commands unsandboxed.
func claudeSandbox(goos string, extra []string) []string {
	if goos == "windows" || hasArg(extra, "--settings") {
		return nil
	}
	settings, _ := json.Marshal(map[string]any{"sandbox": map[string]any{
		"enabled":                  true,
		"failIfUnavailable":        true,
		"allowUnsandboxedCommands": false,
		"filesystem":               map[string]any{"denyRead": sandboxDenyRead},
	}})
	return []string{"--settings", string(settings)}
}

// codexSandbox keeps Codex writes inside the workspace and off the network.
func codexSandbox(_ string, extra []string) []string {
	if hasArg(extra, "--sandbox", "-s", "--dangerously-bypass-approvals-and-sandbox", "--yolo", "--full-auto") {
		return nil
	}
	return []string{"--sandbox", "workspace-write"}
}

// hasArg reports whether args sets any of the flags, as --flag or --flag=value.
func hasArg(args []string, flags ...string) bool {
	for _, arg := range args {
		for _, flag := range flags {
			if arg == flag || strings.HasPrefix(arg, flag+"=") {
				return true
			}
		}
	}
	return false
}

var launchTargets = map[string]launchTarget{
	"claude-code": {ollama: "claude", local: func(baseURL, model string) (string, []string, []string) {
		// Claude Code appends /v1/messages itself. The placeholder token keeps
		// a real Anthropic key from being sent to the local server.
		env := []string{"ANTHROPIC_BASE_URL=" + strings.TrimSuffix(baseURL, "/v1"), "ANTHROPIC_AUTH_TOKEN=local", "ANTHROPIC_API_KEY="}
		return "claude", withModel(nil, "--model", model), env
	}, sandbox: claudeSandbox},
	"codex": {ollama: "codex", direct: func(model string) (string, []string) {
		return "codex", withModel([]string{"--oss"}, "-m", model)
	}, local: func(baseURL, model string) (string, []string, []string) {
		if !strings.HasSuffix(baseURL, "/v1") {
			baseURL += "/v1"
		}
		provider := fmt.Sprintf(`model_providers.local={ name = "Local model", base_url = %q, wire_api = "responses" }`, baseURL)
		return "codex", withModel([]string{"-c", `model_provider="local"`, "-c", provider}, "-m", model), nil
	}, sandbox: codexSandbox},
	"opencode": {ollama: "opencode"},
	"pi":       {ollama: "pi"},
}

func launchTargetNames() string {
	names := make([]string, 0, len(launchTargets))
	for id := range launchTargets {
		driver, _ := findIntegrationDriver(id)
		name := id
		if len(driver.Aliases) > 0 {
			name = driver.Aliases[0]
		}
		names = append(names, name)
	}
	sort.Strings(names)
	return strings.Join(names, ", ")
}

// launchDeps are the side effects of launch, injected so tests can prove the
// agent is never started when protection cannot be confirmed.
func withModel(args []string, flag, model string) []string {
	if model == "" {
		return args
	}
	return append(args, flag, model)
}

type launchDeps struct {
	lookPath func(string) (string, error)
	protect  func(cmd *cobra.Command, opts *rootOptions, driver integrationDriver, serveURL string, timeout time.Duration) error
	run      func(cmd *cobra.Command, bin string, args, env []string) error
}

func newLaunchCmd(opts *rootOptions) *cobra.Command {
	return newLaunchCmdWith(opts, launchDeps{lookPath: execLookPath, protect: protectForLaunch, run: runLaunchedAgent})
}

func newLaunchCmdWith(opts *rootOptions, deps launchDeps) *cobra.Command {
	var model, baseURL, serveURL string
	var timeout time.Duration
	var noSandbox bool
	cmd := &cobra.Command{
		Use:   "launch <agent> [--model <name>] [-- agent args...]",
		Short: "Verify Rampart protection, then start an agent on a local model",
		Long: `Start a coding agent against a local model with Rampart enforcing every
tool call.

Launch installs Rampart's hooks for the agent if they are missing, then runs
the same safe canaries as ` + "`rampart verify`" + `. If any check fails or cannot be
verified, the agent is not started. Otherwise it delegates to
` + "`ollama launch <agent>`" + ` (or, for Codex without Ollama, ` + "`codex --oss`" + `).
With --base-url it starts the agent against that server instead, for
llama.cpp, LM Studio, or any OpenAI-compatible (Codex) or
Anthropic-compatible (Claude Code) endpoint.

It also turns on the agent's own sandbox where it has one, as a second wall
for what Rampart's checks can't see: Claude Code's Bash sandbox (macOS,
Linux, WSL2) with credential and browser folders unreadable, and Codex's
workspace-write sandbox. Pass --no-sandbox, or your own sandbox flags after
--, to change that.

Supported agents: ` + launchTargetNames() + `.`,
		Example: `  rampart launch claude --model qwen3-coder
  rampart launch claude --base-url http://127.0.0.1:8080 --model local
  rampart launch codex --model gpt-oss:20b -- --sandbox read-only`,
		Args: func(cmd *cobra.Command, args []string) error {
			n := len(args)
			if dash := cmd.ArgsLenAtDash(); dash >= 0 {
				n = dash
			}
			if n != 1 {
				return fmt.Errorf("launch: expected exactly one agent (%s) before --", launchTargetNames())
			}
			return nil
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			driver, target, err := resolveLaunchTarget(args[0])
			if err != nil {
				return err
			}
			model = strings.TrimSpace(model)
			if strings.HasPrefix(model, "-") {
				return fmt.Errorf("launch: invalid --model %q", model)
			}
			extra := args[1:]
			if !noSandbox {
				sandbox, err := sandboxArgs(cmd, driver, target, runtime.GOOS, extra, deps.lookPath)
				if err != nil {
					return err
				}
				extra = append(sandbox, extra...)
			}
			baseURL = strings.TrimRight(strings.TrimSpace(baseURL), "/")
			bin, argv, env, err := launchCommand(target, model, baseURL, extra, deps.lookPath)
			if err != nil {
				return err
			}
			server, serverName, startHint := modelServer(baseURL)
			modelsURL := strings.TrimSuffix(server, "/v1") + "/v1/models"
			models, err := listModels(cmd.Context(), modelsURL)
			switch {
			case errors.Is(err, errNotModelServer):
				return fmt.Errorf("launch: %s did not return a model list; is %s the model server's address?", modelsURL, server)
			case err != nil:
				return fmt.Errorf("launch: no model server answered at %s; %s, then rerun", server, startHint)
			// llama-server serves its one model whatever the name.
			case model != "" && !slices.Contains(models, model) && !slices.Contains(models, model+":latest") && (baseURL == "" || len(models) != 1):
				fmt.Fprintf(cmd.ErrOrStderr(), "Warning: %s does not list model %q; the agent will fail if the server has no model by that name.\n", serverName, model)
			}
			// Fail closed: nothing below runs unless protection is confirmed.
			if err := deps.protect(cmd, opts, driver, serveURL, timeout); errors.Is(err, errCodexHooksUntrusted) {
				printCodexTrustSteps(cmd.ErrOrStderr(), launchRerunCommand(cmd, args))
				fmt.Fprintln(cmd.ErrOrStderr(), "Codex was not started: it skips untrusted hooks, so Rampart would not see its tool calls.")
				return exitCodeError{code: 1}
			} else if err != nil {
				fmt.Fprintf(cmd.ErrOrStderr(), "\nrampart launch: refusing to start %s: %v\n", driver.DisplayName, err)
				fmt.Fprintf(cmd.ErrOrStderr(), "Fix the checks above, or run `rampart verify %s` for details.\n", driver.VerifyTarget)
				return exitCodeError{code: 1}
			}
			if model != "" {
				serverName = model + " via " + serverName
			}
			fmt.Fprintf(cmd.OutOrStdout(), "rampart: protecting %s with %s\n", driver.DisplayName, serverName)
			return deps.run(cmd, bin, argv, env)
		},
	}
	cmd.Flags().StringVar(&model, "model", "", "Local model name passed to the agent (for example qwen3-coder)")
	cmd.Flags().StringVar(&baseURL, "base-url", "", "Model server URL (llama.cpp, LM Studio) to use instead of Ollama")
	addServeURLFlag(cmd, &serveURL, "Rampart service URL override used for verification")
	cmd.Flags().DurationVar(&timeout, "timeout", 5*time.Second, "Timeout for each verification check")
	cmd.Flags().BoolVar(&noSandbox, "no-sandbox", false, "Do not turn on the agent's own sandbox")
	return cmd
}

// sandboxArgs returns the arguments that turn on the agent's own sandbox, and
// says so, or says why there is none. Claude Code's Linux sandbox needs
// bubblewrap and socat; without them it would exit at startup, so say so first.
func sandboxArgs(cmd *cobra.Command, driver integrationDriver, target launchTarget, goos string, extra []string, lookPath func(string) (string, error)) ([]string, error) {
	var args []string
	if target.sandbox != nil {
		args = target.sandbox(goos, extra)
	}
	if len(args) > 0 && goos == "linux" && driver.ID == "claude-code" {
		for _, tool := range []string{"bwrap", "socat"} {
			if _, err := lookPath(tool); err != nil {
				return nil, fmt.Errorf("launch: Claude Code's sandbox needs bubblewrap and socat (for example `sudo apt install bubblewrap socat`); install them or pass --no-sandbox")
			}
		}
	}
	switch {
	case len(args) > 0:
		fmt.Fprintf(cmd.OutOrStdout(), "Turning on %s's own sandbox as a second wall (--no-sandbox to skip).\n", driver.DisplayName)
	case target.sandbox == nil || goos == "windows":
		fmt.Fprintf(cmd.ErrOrStderr(), "Note: %s has no sandbox here, so only Rampart's checks apply.\n", driver.DisplayName)
		if goos == "windows" {
			fmt.Fprintln(cmd.ErrOrStderr(), "Running the agent as a separate local user keeps it away from your saved passwords and browser data.")
		}
	}
	return args, nil
}

func resolveLaunchTarget(agent string) (integrationDriver, launchTarget, error) {
	driver, ok := findIntegrationDriver(agent)
	target, supported := launchTargets[driver.ID]
	if !ok || !supported {
		return integrationDriver{}, launchTarget{}, fmt.Errorf("launch: unsupported agent %q (supported: %s)", agent, launchTargetNames())
	}
	return driver, target, nil
}

// launchCommand maps an agent, model, and pass-through args to the command
// to execute. Ollama is preferred because it configures the agent's endpoint.
func launchCommand(target launchTarget, model, baseURL string, extra []string, lookPath func(string) (string, error)) (string, []string, []string, error) {
	if baseURL != "" {
		if !strings.HasPrefix(baseURL, "http://") && !strings.HasPrefix(baseURL, "https://") {
			return "", nil, nil, fmt.Errorf("launch: --base-url must start with http:// or https://")
		}
		if target.local == nil {
			return "", nil, nil, fmt.Errorf("launch: --base-url is not supported for %s; set the provider in its own config", target.ollama)
		}
		bin, argv, env := target.local(baseURL, model)
		if _, err := lookPath(bin); err != nil {
			return "", nil, nil, fmt.Errorf("launch: `%s` was not found on PATH", bin)
		}
		return bin, append(argv, extra...), env, nil
	}
	if _, err := lookPath("ollama"); err == nil {
		argv := []string{"launch", target.ollama}
		if model != "" {
			argv = append(argv, "--model", model)
		}
		if len(extra) > 0 {
			argv = append(append(argv, "--"), extra...)
		}
		return "ollama", argv, nil, nil
	}
	if target.direct == nil {
		hint := "set up another model server in the agent's own config and start it directly"
		if target.local != nil {
			hint = "pass --base-url to use another model server"
		}
		return "", nil, nil, fmt.Errorf("launch: `ollama` was not found on PATH; install Ollama (https://ollama.com), or %s", hint)
	}
	bin, argv := target.direct(model)
	if _, err := lookPath(bin); err != nil {
		return "", nil, nil, fmt.Errorf("launch: neither `ollama` nor `%s` was found on PATH", bin)
	}
	return bin, append(argv, extra...), nil, nil
}

// modelServer returns the model server URL the agent will use, a name for it,
// and how to start it. Without --base-url that is Ollama, which
// `ollama launch` and `codex --oss` both talk to.
func modelServer(baseURL string) (url, name, startHint string) {
	if baseURL != "" {
		return baseURL, baseURL, "start llama-server or LM Studio's local server there"
	}
	return ollamaHost(os.Getenv("OLLAMA_HOST")), "Ollama", "start Ollama (`ollama serve`)"
}

// ollamaHost parses OLLAMA_HOST the way Ollama does: no scheme means http on
// port 11434, an explicit http or https scheme defaults to 80 or 443, and a
// missing host is 127.0.0.1.
func ollamaHost(s string) string {
	port := "11434"
	scheme, hostport, ok := strings.Cut(strings.Trim(strings.TrimSpace(s), `"'`), "://")
	switch {
	case !ok:
		scheme, hostport = "http", scheme
	case scheme == "http":
		port = "80"
	case scheme == "https":
		port = "443"
	}
	hostport, _, _ = strings.Cut(hostport, "/")
	host, p, err := net.SplitHostPort(hostport)
	if err != nil {
		host = strings.Trim(hostport, "[]")
	} else if n, err := strconv.Atoi(p); err == nil && n >= 0 && n <= 65535 {
		port = p
	}
	if host == "" {
		host = "127.0.0.1"
	}
	return scheme + "://" + net.JoinHostPort(host, port)
}

var errNotModelServer = errors.New("not a model server")

// listModels returns the model IDs at url, the /v1/models list that Ollama,
// llama.cpp and LM Studio all serve. Any other reply means errNotModelServer,
// such as Rampart's own serve answering on a mistyped port. A variable so
// tests need no model server.
var listModels = func(ctx context.Context, url string) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var list struct {
		Data []struct{ ID string } `json:"data"`
	}
	if resp.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&list) != nil || list.Data == nil {
		return nil, errNotModelServer
	}
	ids := make([]string, len(list.Data))
	for i, m := range list.Data {
		ids[i] = m.ID
	}
	return ids, nil
}

// protectForLaunch installs the agent's hooks when they are missing, then
// requires every safe canary to pass. Unverified counts as failure.
func protectForLaunch(cmd *cobra.Command, opts *rootOptions, driver integrationDriver, serveURL string, timeout time.Duration) error {
	if err := prepareManagedProtection(opts); err != nil {
		return err
	}
	// Launch is an explicit request for this agent, so experimental
	// integrations are allowed here; verification still has to pass.
	if !integrationDriverSupportsPlatform(driver, runtime.GOOS) {
		return fmt.Errorf("launch: %s is not supported on %s", driver.DisplayName, runtime.GOOS)
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return fmt.Errorf("resolve home: %w", err)
	}
	if driver.Installed == nil || !driver.Installed(home) {
		return fmt.Errorf("launch: %s was not found; install it first", driver.DisplayName)
	}
	resolvedURL, err := resolveServeURLStrict(serveURL, fmt.Sprintf("http://localhost:%d", defaultServePort))
	if err != nil {
		return fmt.Errorf("resolve serve URL: %w", err)
	}
	// The Guard policy is what makes the canaries pass, so it is enabled
	// even when hooks already exist, such as after rampart setup claude-code.
	if _, err := enableGuardPack(cmd.OutOrStdout()); err != nil {
		return fmt.Errorf("enable managed Guard policy: %w", err)
	}
	if !integrationConfiguredForAssurance(driver, home) {
		fmt.Fprintf(cmd.OutOrStdout(), "%s is not protected yet; installing Rampart %s...\n", driver.DisplayName, driver.Boundary)
		if err := runIntegrationSetup(cmd, opts, driver); err != nil {
			return fmt.Errorf("configure native integration: %w", err)
		}
	}
	if err := ensureServeRunningForURL(cmd.OutOrStdout(), cmd.ErrOrStderr(), resolvedURL); err != nil {
		return fmt.Errorf("start Rampart policy service: %w", err)
	}
	report := runBehavioralVerification(cmd.Context(), driver.VerifyTarget, resolvedURL, timeout)
	// A service that was already running loads a newly installed policy on
	// its next reload, so give it a moment before treating a failure as final.
	for attempt := 0; attempt < launchVerifyRetries && launchVerificationError(report) != nil && !codexTrustOnlyFailure(report); attempt++ {
		select {
		case <-cmd.Context().Done():
			return cmd.Context().Err()
		case <-time.After(launchVerifyRetryDelay):
		}
		report = runBehavioralVerification(cmd.Context(), driver.VerifyTarget, resolvedURL, timeout)
	}
	_ = writeVerificationReceipt(report)
	return reportLaunchVerification(cmd.OutOrStdout(), report)
}

// reportLaunchVerification prints one line when every check passed and the
// full report otherwise. A Codex trust gap alone is left to the caller, which
// prints the steps to fix it.
func reportLaunchVerification(w io.Writer, report verificationReport) error {
	if codexTrustOnlyFailure(report) {
		return errCodexHooksUntrusted
	}
	if err := launchVerificationError(report); err != nil {
		fmt.Fprintln(w)
		printVerificationReport(w, report)
		return err
	}
	fmt.Fprintf(w, "✓ Rampart verified (%d/%d checks)\n", report.Summary.Passed, report.Summary.Checks)
	return nil
}

// errCodexHooksUntrusted means every check passed except Codex's own trust
// record for the Rampart hooks, which only the user can grant inside Codex.
var errCodexHooksUntrusted = errors.New("codex has not trusted the Rampart hooks yet")

// codexTrustOnlyFailure reports whether the Codex hook trust check is the only
// check that did not pass.
func codexTrustOnlyFailure(report verificationReport) bool {
	if report.Summary.Failed != 1 || report.Summary.Unverified != 0 {
		return false
	}
	for _, check := range report.Checks {
		if check.Status == verificationFail {
			return check.ID == "codex-hook-trust"
		}
	}
	return false
}

// printCodexTrustSteps tells the user how to trust the hooks, which Codex
// only allows from inside Codex, and what to run afterwards.
func printCodexTrustSteps(w io.Writer, rerun string) {
	fmt.Fprintln(w, "\nCodex needs you to trust Rampart's hooks once:")
	fmt.Fprintln(w, "  1. Run `codex`")
	fmt.Fprintln(w, "  2. Type /hooks and trust the Rampart entries")
	fmt.Fprintf(w, "  3. Quit, then rerun `%s`\n", rerun)
}

// launchRerunCommand rebuilds the launch command line the user typed.
func launchRerunCommand(cmd *cobra.Command, args []string) string {
	parts := []string{"rampart", "launch", args[0]}
	for _, name := range []string{"model", "base-url", "serve-url", "timeout", "no-sandbox"} {
		if f := cmd.Flags().Lookup(name); f != nil && f.Changed {
			if f.Value.Type() == "bool" {
				if f.Value.String() == "true" {
					parts = append(parts, "--"+name)
				}
			} else {
				parts = append(parts, "--"+name, f.Value.String())
			}
		}
	}
	if len(args) > 1 {
		parts = append(append(parts, "--"), args[1:]...)
	}
	for i, part := range parts {
		if part == "" || strings.Trim(part, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.,:/=@%+") != "" {
			parts[i] = shellQuoteCodexHookArg(part)
		}
	}
	return strings.Join(parts, " ")
}

// Verification is retried for up to about five seconds while a running
// service picks up policy changes.
var (
	launchVerifyRetries    = 5
	launchVerifyRetryDelay = time.Second
)

func launchVerificationError(report verificationReport) error {
	if report.Summary.Checks == 0 || report.Summary.Failed > 0 || report.Summary.Unverified > 0 {
		return fmt.Errorf("verification did not pass (%d failed, %d unverified of %d checks)",
			report.Summary.Failed, report.Summary.Unverified, report.Summary.Checks)
	}
	return nil
}

// runLaunchedAgent runs the agent in the foreground with this terminal. While
// it runs, Rampart ignores interrupts so Ctrl-C reaches only the agent; the
// agent's exit status becomes Rampart's.
func runLaunchedAgent(cmd *cobra.Command, bin string, args, env []string) error {
	path, err := execLookPath(bin)
	if err != nil {
		return fmt.Errorf("launch: %w", err)
	}
	child := osexec.Command(path, args...)
	child.Stdin, child.Stdout, child.Stderr = os.Stdin, os.Stdout, os.Stderr
	child.Env = append(os.Environ(), env...)
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt)
	defer signal.Stop(signals)
	err = child.Run()
	var exitErr *osexec.ExitError
	if errors.As(err, &exitErr) {
		return exitCodeError{code: exitErr.ExitCode()}
	}
	return err
}
