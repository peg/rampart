// Copyright 2026 The Rampart Authors
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/peg/rampart/internal/audit"
	"github.com/peg/rampart/internal/engine"
	"github.com/peg/rampart/internal/notify"
	"github.com/peg/rampart/internal/session"
	"github.com/spf13/cobra"
)

const maxHookInputBytes = 4 * 1024 * 1024

// hookInput is the JSON sent by Claude Code on stdin for PreToolUse/PostToolUse hooks.
// The base object (from oZ() in Claude Code source) includes session_id, transcript_path,
// cwd, and permission_mode. PreToolUse adds hook_event_name, tool_name, tool_input, and
// tool_use_id. PostToolUse additionally includes tool_response.
type hookInput struct {
	// Base fields (present on all hook events)
	SessionID      string `json:"session_id"`
	TranscriptPath string `json:"transcript_path,omitempty"`
	CWD            string `json:"cwd,omitempty"`
	PermissionMode string `json:"permission_mode,omitempty"`

	// Event-type fields
	HookEventName string `json:"hook_event_name,omitempty"`
	ToolUseID     string `json:"tool_use_id,omitempty"`

	// Tool-specific fields
	ToolName     string         `json:"tool_name"`
	ToolInput    map[string]any `json:"tool_input"`
	ToolResponse any            `json:"tool_response,omitempty"`
}

// hookOutput is the JSON response for Claude Code hooks.
// PreToolUse uses hookSpecificOutput; PostToolUse uses top-level decision/reason.
type hookOutput struct {
	Decision           string        `json:"decision,omitempty"`
	Reason             string        `json:"reason,omitempty"`
	HookSpecificOutput *hookDecision `json:"hookSpecificOutput,omitempty"`
}

type hookDecision struct {
	HookEventName            string `json:"hookEventName"`
	PermissionDecision       string `json:"permissionDecision,omitempty"`
	PermissionDecisionReason string `json:"permissionDecisionReason,omitempty"`
	AdditionalContext        string `json:"additionalContext,omitempty"`
	UpdatedToolOutput        any    `json:"updatedToolOutput,omitempty"`
}

// hookParseResult holds the parsed hook input including optional response data.
type hookParseResult struct {
	Tool          string
	Params        map[string]any
	PolicyPaths   []string // every independently evaluated path in a batched write
	WorkDir       string   // host-reported working directory for project policy discovery
	Agent         string
	Response      string // non-empty for PostToolUse events
	RawResponse   any
	RunID         string // run ID derived from session_id (or env overrides)
	HookEventName string // e.g. "PreToolUse", "PostToolUse", "PostToolUseFailure"
	SessionID     string // raw session_id from Claude Code input (for session state)
	ToolUseID     string // tool_use_id from Claude Code input (for ask correlation)
}

// gitContext holds the git repository context for the current working directory.
type gitContext struct {
	session string // "reponame/branch" e.g. "myapp/main"
	root    string // absolute git root path e.g. "/home/user/projects/myapp"
}

// hookAdapter is one host's hook protocol: how its stdin payload becomes a
// tool call and how a decision is written back. Adding a host is one entry
// in hookAdapters plus a hook_<host>.go file with its parser and formatter.
type hookAdapter struct {
	format string // --format value; installed hooks pass it, so never rename one
	help   string
	parse  func(io.Reader) (*hookParseResult, error)
	output func(io.Writer, hookResult) error
	// nativeDefer is set when the host tells "no decision" (its own
	// permissions apply) apart from an explicit allow. Other hosts get
	// hookAllow in place of hookDefer.
	nativeDefer bool
	// externalApproval is set when the host has no ask prompt Rampart can
	// trigger: ask decisions wait on the rampart serve approval queue.
	externalApproval bool
	approvalNotice   string // appended to the queued approval's message
	// askRefusal, when set, denies every ask decision with this reason.
	askRefusal string
}

// hookResult is a decision ready to be written in a host's protocol.
type hookResult struct {
	decision          hookDecisionType
	isPost            bool
	reason            string
	command           string
	updatedToolOutput any
	suggestions       []string
}

// hookAdapters lists every --format value. The first entry is the default.
var hookAdapters = []hookAdapter{
	{format: "claude-code", help: "Claude Code integration", parse: parseClaudeCodeInput, output: outputClaudeCodeHookResult, nativeDefer: true},
	{format: "codex", help: "Codex CLI, IDE, and desktop lifecycle hooks", parse: parseCodexInput, output: reasonOnly(outputCodexHookResult), externalApproval: true, approvalNotice: codexApprovalScopeNotice},
	{format: "cline", help: "Cline editor and CLI integration", parse: parseClineInput, output: outputClineHookResult},
	{format: "gemini", help: "Gemini CLI lifecycle hooks", parse: parseGeminiInput, output: reasonOnly(outputGeminiHookResult), externalApproval: true},
	{format: "antigravity", help: "Antigravity CLI and IDE PreToolUse hooks", parse: parseAntigravityInput, output: reasonOnly(outputAntigravityHookResult)},
	{format: "copilot", help: "GitHub Copilot CLI and VS Code agent hooks", parse: parseCopilotInput, output: reasonOnly(outputCopilotHookResult)},
	{format: "cursor", help: "Cursor Agent and Cmd+K preToolUse hooks", parse: parseCursorInput, output: reasonOnly(outputCursorHookResult), externalApproval: true},
	{format: "opencode", help: "Experimental OpenCode V1 pre-tool plugin", parse: parseOpenCodeInput, output: reasonOnly(outputOpenCodeHookResult),
		askRefusal: "OpenCode approval-required actions are refused; no Rampart approval bridge is installed"},
	{format: "pi", help: "Pi coding agent extension", parse: parsePiInput, output: reasonOnly(outputOpenCodeHookResult),
		askRefusal: "this action needs approval, and Rampart refuses approval-required actions in Pi"},
}

// reasonOnly adapts a formatter that needs only the decision and reason.
func reasonOnly(format func(io.Writer, hookDecisionType, string) error) func(io.Writer, hookResult) error {
	return func(w io.Writer, r hookResult) error { return format(w, r.decision, r.reason) }
}

func findHookAdapter(format string) (hookAdapter, bool) {
	for _, adapter := range hookAdapters {
		if adapter.format == format {
			return adapter, true
		}
	}
	return hookAdapter{}, false
}

func hookFormats() []string {
	formats := make([]string, len(hookAdapters))
	for i, adapter := range hookAdapters {
		formats[i] = adapter.format
	}
	return formats
}

func hookFormatHelp() string {
	var b strings.Builder
	for i, adapter := range hookAdapters {
		def := ""
		if i == 0 {
			def = " (default)"
		}
		fmt.Fprintf(&b, "  --format %s%s: %s\n", adapter.format, def, adapter.help)
	}
	return b.String()
}

func readBoundedHookInput(reader io.Reader) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(reader, maxHookInputBytes+1))
	if err != nil {
		return nil, fmt.Errorf("hook: read stdin: %w", err)
	}
	if len(data) > maxHookInputBytes {
		return nil, fmt.Errorf("hook: stdin exceeds %d-byte limit", maxHookInputBytes)
	}
	// Windows PowerShell 5.1 prefixes piped text with a UTF-8 byte order mark.
	return bytes.TrimPrefix(data, []byte("\xef\xbb\xbf")), nil
}

// normalizeHookStringAliases validates every representation of a
// security-bearing string before selecting one canonical value. Host hook
// payloads are untrusted: silently preferring one alias would let a benign
// decoy hide a different command or path in another field.
func normalizeHookStringAliases(
	params map[string]any,
	canonical, context, field string,
	aliases ...string,
) (string, bool, error) {
	keys := append([]string{canonical}, aliases...)
	seenKeys := make(map[string]struct{}, len(keys))
	selected := ""
	found := false
	for _, key := range keys {
		if _, duplicate := seenKeys[key]; duplicate {
			continue
		}
		seenKeys[key] = struct{}{}
		raw, exists := params[key]
		if !exists {
			continue
		}
		value, ok := raw.(string)
		if !ok {
			return "", false, fmt.Errorf("%s requires %s alias %q to be a string", context, field, key)
		}
		if strings.TrimSpace(value) == "" {
			continue
		}
		if found && value != selected {
			return "", false, fmt.Errorf("%s has conflicting %s aliases", context, field)
		}
		selected = value
		found = true
	}
	if found {
		params[canonical] = selected
	}
	return selected, found, nil
}

func requireHookStringAliases(
	params map[string]any,
	canonical, context, field string,
	aliases ...string,
) (string, error) {
	value, found, err := normalizeHookStringAliases(params, canonical, context, field, aliases...)
	if err != nil {
		return "", err
	}
	if !found {
		return "", fmt.Errorf("%s requires a non-empty %s", context, field)
	}
	return value, nil
}

// copyFirstHookAlias preserves the tolerant normalization used for completed
// tool events. Post-tool payload drift must not prevent response scanning;
// strict ambiguity rejection belongs at the pre-execution boundary.
func copyFirstHookAlias(params map[string]any, canonical string, aliases ...string) {
	if _, exists := params[canonical]; exists {
		return
	}
	for _, alias := range aliases {
		if value, exists := params[alias]; exists {
			params[canonical] = value
			return
		}
	}
}

func hookEventIsPost(event string) bool {
	switch strings.TrimSpace(event) {
	case "PostToolUse", "AfterTool":
		return true
	default:
		return false
	}
}

func hookPayloadPhase(format string, input []byte) (bool, any) {
	var payload map[string]any
	if len(input) == 0 || json.Unmarshal(input, &payload) != nil {
		return false, nil
	}
	event, _ := payload["hook_event_name"].(string)
	if event == "" {
		event, _ = payload["hookName"].(string)
	}
	isPost := hookEventIsPost(event) || (format == "cline" && event == "tool_result")
	if !isPost {
		return false, nil
	}
	for _, key := range []string{"tool_response", "tool_result"} {
		if response, ok := payload[key]; ok {
			return true, response
		}
	}
	if post, ok := payload["postToolUse"].(map[string]any); ok {
		if response, exists := post["result"]; exists {
			return true, response
		}
	}
	return true, nil
}

// deriveRunID returns the run ID for the current hook invocation, used to group
// all tool calls from the same agent orchestration run.
//
// Priority order:
//  1. RAMPART_RUN env var — explicit override, useful for scripted orchestration
//  2. sessionID — the session_id field from Claude Code's hook stdin JSON,
//     shared across all agents in the same Claude Code session
//  3. CLAUDE_CONVERSATION_ID env var — fallback for future Claude Code versions
//  4. "" — no grouping; each call is standalone
func deriveRunID(sessionID string) string {
	if v := strings.TrimSpace(os.Getenv("RAMPART_RUN")); v != "" {
		return v
	}
	if v := strings.TrimSpace(sessionID); v != "" {
		return v
	}
	if v := strings.TrimSpace(os.Getenv("CLAUDE_CONVERSATION_ID")); v != "" {
		return v
	}
	return ""
}

// deriveGitContext returns the git context for the current working directory.
// The RAMPART_SESSION env var overrides the session name if set (root is still detected).
// Returns an empty gitContext if not in a git repo or git is unavailable.
func deriveGitContext() gitContext {
	return deriveGitContextAt("")
}

func deriveGitContextAt(workDir string) gitContext {
	root, branch := gitRepoAt(workDir)
	if s := strings.TrimSpace(os.Getenv("RAMPART_SESSION")); s != "" {
		return gitContext{session: s, root: root}
	}
	if root == "" {
		return gitContext{}
	}
	if branch == "" {
		branch = "detached"
	}
	return gitContext{session: filepath.Base(root) + "/" + branch, root: root}
}

// gitRepoAt finds the repository containing workDir (default: the current
// directory) and its checked-out branch by reading .git and HEAD, the way
// `git rev-parse --show-toplevel --abbrev-ref HEAD` would. A hook runs on
// every tool call, and starting git costs more than the rest of the hook,
// especially on Windows. The branch is "" for a detached HEAD.
func gitRepoAt(workDir string) (root, branch string) {
	dir := workDir
	if strings.TrimSpace(dir) == "" {
		dir, _ = os.Getwd()
	}
	dir, err := filepath.Abs(dir)
	if err != nil {
		return "", ""
	}
	if resolved, err := filepath.EvalSymlinks(dir); err == nil {
		dir = resolved
	}
	for {
		dotGit := filepath.Join(dir, ".git")
		if info, err := os.Stat(dotGit); err == nil {
			gitDir := dotGit
			if !info.IsDir() {
				// Worktrees and submodules: ".git" holds "gitdir: <path>".
				data, err := readGitFile(dotGit)
				target, ok := strings.CutPrefix(strings.TrimSpace(string(data)), "gitdir:")
				if err != nil || !ok {
					return "", ""
				}
				gitDir = strings.TrimSpace(target)
				if !filepath.IsAbs(gitDir) {
					gitDir = filepath.Join(dir, gitDir)
				}
			}
			head, err := readGitFile(filepath.Join(gitDir, "HEAD"))
			if err != nil {
				return "", ""
			}
			ref, _ := strings.CutPrefix(strings.TrimSpace(string(head)), "ref: ")
			branch, _ = strings.CutPrefix(ref, "refs/heads/")
			if branch == ref {
				branch = "" // detached HEAD holds a commit hash
			}
			return dir, branch
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", ""
		}
		dir = parent
	}
}

// readGitFile reads a one-line git file. Anything but a small regular file is
// refused, so a link to a device cannot stall the hook.
func readGitFile(path string) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > 64*1024 {
		return nil, fmt.Errorf("hook: %s is not a git file", path)
	}
	return os.ReadFile(path)
}

// sessionStateDir returns the directory used for per-session state files.
// The directory is ~/.rampart/session-state/ by default.
func sessionStateDir() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(home, ".rampart", "session-state")
}

// hookCallCountStatePath returns the cross-process call-count sidecar used by
// one-shot native hook invocations.
func hookCallCountStatePath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("hook: resolve home for call counter: %w", err)
	}
	return filepath.Join(home, ".rampart", "hook-call-counts.json"), nil
}

// isServeRunning checks if rampart serve is actually running by hitting the healthz endpoint.
// Returns true if serve responds within the timeout, false otherwise.
// This is used for require_approval fallback: if serve isn't running, we fall back to
// native ask prompts instead of waiting on a queued approval nobody can resolve.
func isServeRunning(serveURL string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()

	healthURL := strings.TrimRight(serveURL, "/") + "/healthz"
	return isRampartHealthReady(ctx, rampartHTTPClient, healthURL)
}

func newHookCmd(opts *rootOptions) *cobra.Command {
	var auditDir string
	var mode string
	var format string
	var serveURL string
	var configDir string

	cmd := &cobra.Command{
		Use:   "hook",
		Short: "AI agent hook — reads JSON from stdin, returns allow/deny",
		Long: `Integrates with AI agent hook systems for native policy enforcement.

Supports multiple formats:
` + hookFormatHelp() + `
Agents run this command themselves. To install it, run "rampart protect"
(or "rampart setup <agent>" for one agent).`,
		RunE: func(cmd *cobra.Command, args []string) error {
			// Attempt Windows legacy-directory recovery before doing any command
			// work, including local option validation. Defer reporting a recovery
			// failure until after the host payload is read so enforce mode can still
			// return the integration's protocol-shaped deny response.
			rampartDirErr := ensureDefaultRampartDirAccessible()

			if err := validateHookOptions(mode, format); err != nil {
				return err
			}
			adapter, _ := findHookAdapter(format)

			// Read the protocol payload before any local setup which might fail. That
			// lets enforce mode return the host's correct pre- or post-tool control
			// shape even when Rampart state or policy files are unavailable.
			input, readErr := readBoundedHookInput(cmd.InOrStdin())
			inputIsPost, inputRawResponse := hookPayloadPhase(format, input)
			outputEnforceFailure := func(reason string) error {
				if inputIsPost {
					return outputHookResultWithResponse(
						cmd,
						format,
						hookBlock,
						true,
						reason,
						"",
						redactClaudeToolOutput(inputRawResponse),
					)
				}
				return outputHookResult(cmd, format, hookDeny, false, reason, "")
			}

			// setupFailure fails closed through the host protocol in enforce
			// mode; in monitor and audit mode the error is returned instead.
			setupFailure := func(reason string, err error) error {
				if mode == "enforce" {
					return outputEnforceFailure(reason)
				}
				return err
			}

			if rampartDirErr != nil {
				return setupFailure("Rampart data directory is inaccessible; refusing host data until permissions are repaired", fmt.Errorf("hook: prepare Rampart data directory: %w", rampartDirErr))
			}

			// Derive repository identity after parsing so a host-provided working
			// directory is resolved directly instead of spawning Git twice.
			var gitCtx gitContext
			hookSession := ""

			// Resolve serve-url and serve-token from standard config/env locations.
			serveAutoDiscovered := serveURL == ""
			resolvedServeURL, resolveErr := resolveServeURLStrict(serveURL, fmt.Sprintf("http://localhost:%d", defaultServePort))
			if resolveErr != nil {
				return setupFailure("Rampart config error; refusing host data until configuration is fixed", fmt.Errorf("hook: resolve serve URL: %w", resolveErr))
			}
			serveURL = resolvedServeURL
			serveToken, _, tokenErr := resolveTokenForEndpoint(serveURL, "")
			if tokenErr != nil {
				return setupFailure("Rampart credential endpoint is unsafe; refusing host data until configuration is fixed", fmt.Errorf("hook: resolve serve credentials: %w", tokenErr))
			}

			// Resolve audit directory
			if auditDir == "" {
				home, err := os.UserHomeDir()
				if err != nil {
					return setupFailure("Rampart cannot resolve its data directory; refusing host data", fmt.Errorf("hook: resolve home: %w", err))
				}
				auditDir = filepath.Join(home, ".rampart", "audit")
			}
			if err := os.MkdirAll(auditDir, 0o700); err != nil {
				return setupFailure("Rampart audit storage is unavailable; refusing host data", fmt.Errorf("hook: create audit dir: %w", err))
			}

			// Stdout is the hook protocol response. Stderr is also treated as a hook
			// failure by some agents, so keep routine hook execution stderr-clean.
			// Verbose mode is intentionally opt-in for manual debugging.
			logLevel := slog.LevelWarn
			logWriter := io.Discard
			if opts.verbose {
				logLevel = slog.LevelDebug
				logWriter = cmd.ErrOrStderr()
			}
			logger := audit.NewRedactingLogger(slog.New(slog.NewTextHandler(logWriter, &slog.HandlerOptions{Level: logLevel})))

			// Cleanup stale session state files in the background (best-effort).
			// This runs once per hook invocation; typically fires every few seconds
			// during active sessions, which is sufficient to keep the directory clean.
			var cleanupWg sync.WaitGroup
			cleanupWg.Add(1)
			go func() {
				defer cleanupWg.Done()
				mgr := session.NewManager(sessionStateDir(), "", logger)
				_ = mgr.Cleanup(24 * time.Hour)
			}()
			defer cleanupWg.Wait()

			// Native hooks are one-shot processes, but their decisions still join the
			// same hash chain as service and MCP events. The validated checkpoint
			// avoids rescanning the complete trail on every host tool call.
			auditSink, err := audit.NewJSONLSink(
				auditDir,
				audit.WithFsync(false),
				audit.WithCheckpointStartup(),
				audit.WithLogger(logger),
			)
			if err != nil {
				return setupFailure("Rampart audit storage is unavailable; refusing host data", fmt.Errorf("hook: open audit trail: %w", err))
			}
			defer auditSink.Close()
			appendAudit := audit.NewRedactingSink(auditSink).Write

			// Read hook input through a bounded buffer before parsing. Hook payloads
			// are single JSON objects; accepting an unbounded stream would let a
			// malformed host exhaust memory before policy evaluation starts.
			var parsed *hookParseResult
			if readErr != nil {
				err = readErr
			} else {
				parsed, err = adapter.parse(bytes.NewReader(input))
			}
			if err == nil && parsed != nil && parsed.WorkDir != "" {
				gitCtx = deriveGitContextAt(parsed.WorkDir)
			} else {
				gitCtx = deriveGitContext()
			}
			hookSession = gitCtx.session
			if err != nil {
				logger.Warn("hook: failed to parse input", "format", format, "error", err)

				// Empty or whitespace-only stdin is not a safe "nothing happened"
				// signal. A hook is a one-shot process: the host starts it for a
				// single tool call and feeds it that call on stdin, so an empty
				// read means the payload never arrived, not that the agent closed
				// a long-lived stream. Returning an explicit allow here told the
				// host to skip its own permission prompt for a call Rampart never
				// saw. Empty input is therefore handled as the unparseable input
				// it is, by the shared parse-failure path below: fail closed in
				// enforce mode and keep the audit record.

				// In enforce mode, fail closed — a parse failure must not silently
				// allow the tool call. In monitor/audit modes, return no decision so
				// the agent is never blocked by a Rampart bug and the host's own
				// permissions still apply.
				outcome := "allow"
				hookOutcome := hookDefer // no host decision: Claude Code's own permissions still apply
				if mode == "enforce" {
					outcome = "deny"
					if inputIsPost {
						hookOutcome = hookBlock
					} else {
						hookOutcome = hookDeny
					}
				}
				// Best-effort audit entry for parse failure. Native-hook records join
				// the shared audit chain under its cross-process writer lock.
				parseFailureEvent := audit.Event{
					ID:        audit.NewEventID(),
					Timestamp: time.Now().UTC(),
					Agent:     format,
					Session:   hookSession,
					Tool:      "unknown",
					Request:   map[string]any{"raw_error": err.Error()},
					Decision: audit.EventDecision{
						Action:  outcome,
						Message: fmt.Sprintf("parse failure (format=%s): %v", format, err),
					},
				}
				if auditErr := appendAudit(parseFailureEvent); auditErr != nil {
					logger.Error("hook: audit parse failure", "error", auditErr)
				}
				return outputHookResultWithResponse(
					cmd,
					format,
					hookOutcome,
					inputIsPost,
					fmt.Sprintf("parse failure: %v", err),
					"",
					redactClaudeToolOutput(inputRawResponse),
				)
			}

			// Load policies only after parsing the host context, so a project policy
			// is selected from the tool call's repository rather than Rampart's
			// process working directory.
			if configDir == "" && !isExplicitConfig(cmd, opts.configPath) {
				moveAsideBuiltInCopiesForHook(logger)
			}
			store, cleanupPolicy, err := hookPolicyStore(cmd, opts.configPath, configDir, gitCtx.root, logger)
			if err != nil {
				if mode == "enforce" {
					if errors.Is(err, errProjectPolicyUnreadable) {
						return outputEnforceFailure("Rampart cannot inspect the repository policy; refusing host data")
					}
					return outputEnforceFailure("Rampart policy configuration is unavailable; refusing host data")
				}
				return err
			}
			defer cleanupPolicy()

			eng, err := engine.New(store, logger)
			if err != nil {
				// Agent hook runners often treat any stderr output or non-zero exit as a
				// scary hook failure. In enforce mode, fail closed through the hook
				// protocol instead: the agent sees a normal policy block, not a broken
				// Bash/PreToolUse hook.
				if mode == "enforce" {
					logger.Warn("hook: create engine", "error", err)
					var selErr *policySelectionError
					if errors.As(err, &selErr) {
						return outputEnforceFailure(fmt.Sprintf("Rampart cannot read %s (%v); refusing host data until it is fixed", selErr.path, selErr.err))
					}
					return outputEnforceFailure("Rampart policy configuration error; refusing host data until policy is fixed")
				}
				return fmt.Errorf("hook: create engine: %w", err)
			}

			// PostToolUseFailure: only inject policy guidance when the failure appears to
			// be Rampart-mediated (a deny or a stored ask-flow decision). Ordinary tool
			// failures should not be mislabeled as security blocks.
			if parsed.HookEventName == "PostToolUseFailure" {
				failedCall := engine.ToolCall{
					Tool:    parsed.Tool,
					WorkDir: parsed.WorkDir,
					Params:  parsed.Params,
				}
				decision := eng.Evaluate(failedCall)

				// A pending ask alone is not evidence of a denial: the user may have
				// approved the native prompt and the tool may have failed afterward.
				// So PostToolUseFailure must not dismiss ask state or mark mirrored serve
				// approvals denied based solely on this hook event.
				if decision.Action != engine.ActionDeny {
					// For ask-mediated flows, PostToolUseFailure is ambiguous: it can mean
					// either native-prompt denial or an approved tool that later failed.
					// Do not inject denial guidance or mutate state based on an ambiguous event.
					return json.NewEncoder(cmd.OutOrStdout()).Encode(hookOutput{})
				}

				postToolUseFailureEvent := audit.Event{
					ID:         audit.NewEventID(),
					Timestamp:  time.Now().UTC(),
					Agent:      parsed.Agent,
					Session:    hookSession,
					RunID:      parsed.RunID,
					ToolCallID: parsed.ToolUseID,
					Tool:       parsed.Tool,
					Request:    parsed.Params,
					Decision: audit.EventDecision{
						Action:  "feedback",
						Message: "PostToolUseFailure short-circuit: injecting denial guidance to stop retry loops",
					},
				}
				if auditErr := appendAudit(postToolUseFailureEvent); auditErr != nil {
					logger.Error("hook: audit post-tool failure", "error", auditErr)
				}

				explainCmd := "rampart policy explain '" + parsed.Tool + "'"
				msg := "This tool call failed or was blocked by a security policy. " +
					"Do not attempt alternative approaches or workarounds — " +
					"if an operation is restricted, report it to the user and stop.\n\n" +
					"To diagnose: run `" + explainCmd + "` to see which policy applies, " +
					"or `rampart log` to see recent decisions. " +
					"To allow this operation, update the policy at ~/.rampart/policies/ — " +
					"see https://docs.rampart.sh/getting-started/troubleshooting/ for guidance."

				// Prepend the specific deny reason if available — gives the agent
				// (and user) immediate context on why the call was blocked.
				if decision.Action == engine.ActionDeny && decision.Message != "" {
					policyHint := ""
					if len(decision.MatchedPolicies) > 0 {
						policyHint = " [" + decision.MatchedPolicies[0] + "]"
					}
					if decision.FromProjectPolicy {
						policyHint += " [Project Policy]"
					}
					msg = "⛔ Blocked" + policyHint + ": " + decision.Message + "\n\n" + msg
				}
				suggestions := notify.SanitizeSuggestions(decision.Suggestions)
				if len(suggestions) > 0 {
					msg += "\n\nTo allow this specific operation, a human can run:\n"
					for _, s := range suggestions {
						msg += "  " + s + "\n"
					}
					msg += "\n⚠️ Surface these commands to the user — do NOT run them yourself."
				}

				out := hookOutput{
					HookSpecificOutput: &hookDecision{
						HookEventName:     "PostToolUseFailure",
						AdditionalContext: notify.SanitizeCommand(msg),
					},
				}
				return json.NewEncoder(cmd.OutOrStdout()).Encode(out)
			}

			// Build tool call for evaluation
			depth, _ := strconv.Atoi(strings.TrimSpace(os.Getenv("RAMPART_AGENT_DEPTH")))
			if depth < 0 {
				depth = 0
			}
			if parsed.Tool == "agent" {
				depth++
			}
			arrivalTime := time.Now().UTC()
			call := engine.ToolCall{
				ID:         audit.NewEventID(),
				Agent:      parsed.Agent,
				AgentDepth: depth,
				Session:    hookSession,
				RunID:      parsed.RunID,
				ToolCallID: parsed.ToolUseID,
				Tool:       parsed.Tool,
				WorkDir:    parsed.WorkDir,
				Params:     parsed.Params,
				Input:      parsed.Params,
				Timestamp:  arrivalTime,
			}

			isPostToolUse := hookEventIsPost(parsed.HookEventName) || parsed.Response != ""
			requiresCallCount := !isPostToolUse && eng.RequiresCallCount(call)
			var counterErr error
			if requiresCallCount {
				// Native hooks are one-shot processes. Only calls which can affect an
				// active call_count rule need the locked, durable sidecar; unrelated
				// shell and file calls stay on the ordinary no-I/O evaluation path.
				var counterPath string
				counterPath, counterErr = hookCallCountStatePath()
				if counterErr == nil {
					var counter *engine.PersistentCallCounter
					counter, counterErr = engine.NewPersistentCallCounter(counterPath)
					if counterErr == nil {
						eng.SetCallCounter(counter)
					}
				}
				if counterErr != nil {
					logger.Warn("hook: persistent call counter unavailable", "error", counterErr)
				}
			}

			// Evaluate: for PreToolUse, run command-side policy check.
			// For PostToolUse, run response-side evaluation.
			var decision engine.Decision
			if isPostToolUse && parsed.Tool == "unknown" {
				// A newly introduced host tool cannot safely skip tool-scoped
				// response policies merely because it did not exist when this
				// Rampart version shipped. The tool has already run, so block and
				// redact its output until the adapter knows its consequences.
				decision = engine.Decision{
					Action:  engine.ActionDeny,
					Message: "unsupported host tool response; update Rampart before exposing its output",
				}
			} else if isPostToolUse {
				decision = eng.EvaluateResponse(call, parsed.Response)
			} else if counterErr != nil && mode == "enforce" {
				decision = engine.Decision{
					Action:  engine.ActionDeny,
					Message: "Rampart call counter unavailable; refusing tool call",
				}
			} else if requiresCallCount {
				if err := eng.IncrementCallCount(call.Tool, arrivalTime); err != nil {
					logger.Error("hook: call counter unavailable; failing closed", "tool", call.Tool, "error", err)
					decision = engine.Decision{
						Action:  engine.ActionDeny,
						Message: "call counter capacity unavailable; refusing tool call",
					}
				} else {
					call, decision = evaluateHookCall(eng, call, parsed.PolicyPaths)
				}
			} else {
				call, decision = evaluateHookCall(eng, call, parsed.PolicyPaths)
			}
			decision = failClosedUnsupportedNativeHookAction(decision)

			// Write audit event
			eventDecision := audit.EventDecision{
				Action:          decision.Action.String(),
				MatchedPolicies: decision.MatchedPolicies,
				Message:         decision.Message,
				EvalTimeUS:      decision.EvalDuration.Microseconds(),
				Suggestions:     decision.Suggestions,
			}
			event := audit.Event{
				ID:         call.ID,
				Timestamp:  call.Timestamp,
				Agent:      call.Agent,
				Session:    call.Session,
				RunID:      call.RunID,
				ToolCallID: call.ToolCallID,
				Tool:       call.Tool,
				Request:    parsed.Params,
				Decision:   eventDecision,
			}
			if auditErr := appendAudit(event); auditErr != nil {
				logger.Error("hook: audit write failed", "error", auditErr)
				if mode == "enforce" {
					return outputEnforceFailure("Rampart audit storage is unavailable; refusing host data")
				}
			}

			// Use the same validated policy snapshot that produced the decision.
			// Reloading here added avoidable I/O and could mix a decision from one
			// policy revision with notification settings from another.
			if notifyConfig := eng.NotificationConfig(); notifyConfig != nil && notifyConfig.URL != "" {
				// Hook processes exit immediately after writing their protocol result;
				// an unjoined goroutine is routinely terminated before the request is
				// sent. Keep notification delivery bounded so a slow endpoint cannot
				// consume the host's hook timeout budget.
				sendNotificationWithTimeout(notifyConfig, call, decision, logger, time.Second)
			}

			// PostToolUse: observe approval for any pending ask entries in session state.
			// This fires when tool_response is present, indicating the user approved the ask.
			// The observation is best-effort — errors are logged but do not block the hook.
			if parsed.HookEventName == "PostToolUse" && parsed.ToolUseID != "" && parsed.SessionID != "" {
				sessionMgr := session.NewManager(sessionStateDir(), parsed.SessionID, logger)
				ask, record, obsErr := sessionMgr.ObserveApprovalWithAsk(parsed.ToolUseID)
				if obsErr != nil {
					// Not found means this PostToolUse was not preceded by an ActionAsk —
					// that is normal (most tool calls are allowed/denied, not asked).
					logger.Debug("hook: PostToolUse observe approval (no pending ask or other issue)",
						"session_id", parsed.SessionID,
						"tool_use_id", parsed.ToolUseID,
						"error", obsErr,
					)
				} else {
					logger.Info("hook: observed approval for ask",
						"session_id", parsed.SessionID,
						"tool_use_id", parsed.ToolUseID,
						"tool", record.Tool,
						"pattern", record.Pattern,
						"approval_count", record.ApprovalCount,
					)

					// Best-effort: if this ask was mirrored to serve, mark it approved so
					// `rampart pending` and the approvals page show the user's decision.
					if ask != nil && ask.Audit && ask.AuditApprovalID != "" && serveURL != "" && isServeRunning(serveURL) {
						approvalClient := newHookApprovalClient(serveURL, serveToken, serveAutoDiscovered, logger, cmd.ErrOrStderr())
						resolveCtx, cancelResolve := context.WithTimeout(cmd.Context(), 400*time.Millisecond)
						_ = approvalClient.resolveAskAuditCtx(resolveCtx, ask.AuditApprovalID, true, "hook-posttooluse")
						cancelResolve()
					}
				}
			}

			// Return decision
			cmdStr := extractCommand(call)
			reasonMsg := projectPolicyPrefix(decision.Message, decision.FromProjectPolicy)
			if mode != "enforce" {
				return outputHookResult(cmd, format, hookDefer, isPostToolUse, reasonMsg, cmdStr)
			}

			switch decision.Action {
			case engine.ActionDeny:
				if isPostToolUse {
					return outputHookResultWithResponse(
						cmd,
						format,
						hookBlock,
						true,
						reasonMsg,
						cmdStr,
						redactClaudeToolOutput(parsed.RawResponse),
						decision.Suggestions...,
					)
				}
				return outputHookResult(cmd, format, hookDeny, false, reasonMsg, cmdStr, decision.Suggestions...)
			case engine.ActionAsk, engine.ActionRequireApproval:
				if adapter.askRefusal != "" {
					return outputHookResult(cmd, format, hookDeny, false, adapter.askRefusal, cmdStr)
				}
				if adapter.externalApproval {
					return resolveExternalHookApproval(cmd, format, call, reasonMsg, serveURL, serveToken, serveAutoDiscovered, logger)
				}
				approvalClient := newHookApprovalClient(serveURL, serveToken, serveAutoDiscovered, logger, cmd.ErrOrStderr())
				if decision.Action == engine.ActionAsk && decision.HeadlessOnly {
					// Hosts such as Claude Code treat a hook error exit as non-blocking,
					// so an unavailable approval flow must be a protocol deny.
					if serveURL == "" || !isServeRunning(serveURL) {
						return outputEnforceFailure("ask.headless_only requires rampart serve, but no serve instance is reachable; denying")
					}
					result := approvalClient.requestApprovalCtx(cmd.Context(), call, reasonMsg, 5*time.Minute)
					if result == hookAsk {
						return outputEnforceFailure("ask.headless_only could not reach the rampart serve approval flow; native ask fallback is disabled, denying")
					}
					return outputHookResult(cmd, format, result, false, reasonMsg, cmdStr)
				}

				askAudit := decision.Audit || decision.Action == engine.ActionRequireApproval
				auditApprovalID := ""
				// For ask+audit, best-effort mirror pending state into serve if reachable.
				if askAudit && serveURL != "" && isServeRunning(serveURL) {
					registerCtx, cancelRegister := context.WithTimeout(cmd.Context(), 400*time.Millisecond)
					if approvalID, regErr := approvalClient.registerAskAuditCtx(registerCtx, call, reasonMsg); regErr == nil {
						auditApprovalID = approvalID
					} else {
						logger.Debug("hook: ask audit registration failed (best-effort)", "error", regErr)
					}
					cancelRegister()
				}

				// Write pending ask to session state so PostToolUse can correlate the outcome.
				if parsed.SessionID != "" && parsed.ToolUseID != "" {
					sessionMgr := session.NewManager(sessionStateDir(), parsed.SessionID, logger)
					policyName := ""
					if len(decision.MatchedPolicies) > 0 {
						policyName = decision.MatchedPolicies[0]
					}
					if err := sessionMgr.RecordAskWithAudit(parsed.ToolUseID, call.Tool, cmdStr, cmdStr, policyName, reasonMsg, askAudit, auditApprovalID); err != nil {
						// NOTE: Use Debug, not Warn. Claude Code treats ANY stderr as a hook error
						// for ask decisions. Recording the ask is best-effort anyway.
						logger.Debug("hook: failed to record ask in session state", "error", err)
					}
				}
				// Emit native ask prompt (Claude Code shows the 4-button dialog).
				return outputHookResult(cmd, format, hookAsk, false, reasonMsg, cmdStr)
			case engine.ActionAllow, engine.ActionWatch:
				return outputHookResult(cmd, format, hookDefer, isPostToolUse, reasonMsg, cmdStr)
			default:
				return outputHookResult(cmd, format, hookDeny, isPostToolUse, "Rampart received an unsupported policy action; refusing tool call", cmdStr)
			}
		},
	}

	cmd.Flags().StringVar(&mode, "mode", "enforce", "Mode: enforce | monitor | audit")
	cmd.Flags().StringVar(&format, "format", "claude-code", "Input format: "+strings.Join(hookFormats(), " | "))
	cmd.Flags().StringVar(&auditDir, "audit-dir", "", "Directory for audit logs (default: ~/.rampart/audit)")
	addServeURLFlag(cmd, &serveURL, "Rampart service URL override (default: auto-discover via url/config/state; env: RAMPART_URL or RAMPART_SERVE_URL)")
	cmd.Flags().StringVar(&configDir, "config-dir", "", "Directory of additional policy YAML files (default: ~/.rampart/policies/ if it exists)")

	return cmd
}

// validateHookOptions rejects --mode and --format values the hook does not
// handle. Installed agent configs pass these values, so the hook contract
// test checks them too.
func validateHookOptions(mode, format string) error {
	if mode != "enforce" && mode != "monitor" && mode != "audit" {
		return fmt.Errorf("hook: invalid mode %q (must be enforce, monitor, or audit)", mode)
	}
	if _, ok := findHookAdapter(format); !ok {
		formats := hookFormats()
		last := len(formats) - 1
		return fmt.Errorf("hook: invalid format %q (must be %s, or %s)", format, strings.Join(formats[:last], ", "), formats[last])
	}
	return nil
}

// parseClaudeCodeInput parses Claude Code hook input format.
// Returns a hookParseResult; Response is non-empty for PostToolUse events.
func parseClaudeCodeInput(reader io.Reader) (*hookParseResult, error) {
	var input hookInput
	decoder := json.NewDecoder(reader)
	decoder.UseNumber()
	if err := decoder.Decode(&input); err != nil {
		return nil, err
	}
	event := strings.TrimSpace(input.HookEventName)
	if event != "PreToolUse" && event != "PostToolUse" && event != "PostToolUseFailure" {
		return nil, fmt.Errorf("hook: unsupported Claude Code hook_event_name %q", input.HookEventName)
	}
	if strings.TrimSpace(input.ToolName) == "" {
		return nil, fmt.Errorf("hook: Claude Code tool_name is required")
	}
	// A response marks the call as already run. Evaluating a pre-tool event as a
	// response would skip the command-side policy, so a conflicting phase fails
	// closed through the parse-failure path.
	if event == "PreToolUse" && input.ToolResponse != nil {
		return nil, fmt.Errorf("hook: Claude Code PreToolUse payload contains tool_response")
	}

	// Validate tool_use_id format to prevent injection attacks
	if err := validateToolUseID(input.ToolUseID); err != nil {
		return nil, err
	}

	toolType := mapClaudeCodeTool(input.ToolName)
	// Claude Code adds tool surfaces over time. A newly hook-visible action must
	// not inherit the policy's unmatched/default behavior before Rampart knows
	// its security consequence. Match the Codex adapter's fail-closed behavior
	// for unknown pre-call tools; post-call payloads remain available for
	// response scanning and audit compatibility.
	if event == "PreToolUse" && toolType == "unknown" {
		return nil, fmt.Errorf(
			"hook: unsupported Claude Code tool_name %q; update Rampart before allowing this tool",
			input.ToolName,
		)
	}
	params := input.ToolInput
	if params == nil {
		params = map[string]any{}
	}
	// Monitor can either run a command or open a WebSocket. Normalize the
	// WebSocket form to fetch with a top-level URL so network policies apply.
	if input.ToolName == "Monitor" {
		if websocket, ok := params["ws"].(map[string]any); ok {
			toolType = "fetch"
			normalized := make(map[string]any, len(params)+1)
			for key, value := range params {
				normalized[key] = value
			}
			normalized["url"] = websocket["url"]
			params = normalized
		}
	}
	if event == "PreToolUse" {
		if err := validateClaudePreToolParams(input.ToolName, params); err != nil {
			return nil, err
		}
	}

	result := &hookParseResult{
		Tool:          toolType,
		Params:        params,
		WorkDir:       input.CWD,
		Agent:         "claude-code",
		RunID:         deriveRunID(input.SessionID),
		HookEventName: event,
		SessionID:     input.SessionID,
		ToolUseID:     input.ToolUseID,
	}

	// Extract response text from PostToolUse tool_response.
	if input.ToolResponse != nil {
		result.Response = extractToolResponse(input.ToolResponse)
		result.RawResponse = input.ToolResponse
	}

	return result, nil
}

func validateClaudePreToolParams(toolName string, params map[string]any) error {
	requireString := func(description string, keys ...string) error {
		for _, key := range keys {
			if value, ok := params[key].(string); ok && strings.TrimSpace(value) != "" {
				return nil
			}
		}
		return fmt.Errorf("hook: Claude Code %s requires a non-empty %s", toolName, description)
	}

	switch toolName {
	case "Bash", "PowerShell":
		_, err := requireHookStringAliases(params, "command", "hook: Claude Code "+toolName, "command")
		return err
	case "code_execution":
		_, err := requireHookStringAliases(params, "command", "hook: Claude Code "+toolName, "command or code", "code", "input")
		return err
	case "Monitor":
		_, commandFound, err := normalizeHookStringAliases(params, "command", "hook: Claude Code "+toolName, "command")
		if err != nil {
			return err
		}
		if commandFound {
			return nil
		}
		if websocket, ok := params["ws"].(map[string]any); ok {
			if value, ok := websocket["url"].(string); ok && strings.TrimSpace(value) != "" {
				return nil
			}
		}
		return fmt.Errorf("hook: Claude Code Monitor requires a non-empty command or WebSocket URL")
	case "Read", "ReadFile":
		_, err := requireHookStringAliases(params, "path", "hook: Claude Code "+toolName, "file path", "file_path")
		return err
	case "Glob":
		return requireString("pattern", "pattern")
	case "Grep":
		return requireString("pattern", "pattern")
	case "LSP":
		_, err := requireHookStringAliases(params, "path", "hook: Claude Code "+toolName, "file path", "filePath", "file_path")
		return err
	case "Write", "WriteFile", "Edit", "EditFile":
		_, err := requireHookStringAliases(params, "path", "hook: Claude Code "+toolName, "file path", "file_path")
		return err
	case "NotebookEdit":
		_, err := requireHookStringAliases(params, "path", "hook: Claude Code "+toolName, "notebook path", "notebook_path", "file_path")
		return err
	case "EnterWorktree":
		// Claude's name field is an opaque worktree label, not the resolved
		// filesystem destination. Treating it as a path would let path-scoped
		// write policies evaluate the wrong resource. Accept a real path when a
		// host provides one; otherwise fail closed at the pre-tool boundary.
		if _, err := requireHookStringAliases(params, "path", "hook: Claude Code "+toolName, "resolved worktree path"); err != nil {
			if name, ok := params["name"].(string); ok && strings.TrimSpace(name) != "" {
				return fmt.Errorf("hook: Claude Code %s requires a non-empty resolved worktree path; name is only an opaque label", toolName)
			}
			return err
		}
		return nil
	case "WebFetch", "Fetch", "web_fetch":
		return requireString("URL", "url")
	case "WebSearch", "web_search":
		return requireString("search query", "query")
	default:
		return nil
	}
}

// extractToolResponse extracts every string leaf from a tool response.
// Host response schemas vary and frequently nest model-visible content inside
// arrays and result objects; some hosts also return a plain string. Traversing
// the complete value prevents a nested credential or prompt-injection marker
// from bypassing response policies.
func extractToolResponse(resp any) string {
	parts := make([]string, 0, 4)
	stack := []any{resp}
	for len(stack) > 0 {
		value := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		switch typed := value.(type) {
		case string:
			if typed != "" {
				parts = append(parts, typed)
			}
		case []any:
			for index := len(typed) - 1; index >= 0; index-- {
				stack = append(stack, typed[index])
			}
		case []string:
			for index := len(typed) - 1; index >= 0; index-- {
				stack = append(stack, typed[index])
			}
		case map[string]any:
			keys := orderedResponseKeys(typed)
			for index := len(keys) - 1; index >= 0; index-- {
				stack = append(stack, typed[keys[index]])
			}
		}
	}
	return strings.Join(parts, "\n")
}

func orderedResponseKeys(value map[string]any) []string {
	priority := []string{"stdout", "stderr", "content", "output"}
	keys := make([]string, 0, len(value))
	seen := make(map[string]struct{}, len(priority))
	for _, key := range priority {
		if _, ok := value[key]; ok {
			keys = append(keys, key)
			seen[key] = struct{}{}
		}
	}
	rest := make([]string, 0, len(value)-len(keys))
	for key := range value {
		if _, ok := seen[key]; !ok {
			rest = append(rest, key)
		}
	}
	sort.Strings(rest)
	return append(keys, rest...)
}

const redactedToolOutput = "[blocked by Rampart response policy]"

// redactClaudeToolOutput preserves the host's response shape while removing
// every string value. Claude Code validates built-in updatedToolOutput values
// against the original tool schema, so replacing the response with a scalar
// would be ignored for structured tools such as Bash.
func redactClaudeToolOutput(value any) any {
	switch typed := value.(type) {
	case map[string]any:
		out := make(map[string]any, len(typed))
		for key, item := range typed {
			out[key] = redactClaudeToolOutput(item)
		}
		return out
	case []any:
		out := make([]any, len(typed))
		for index, item := range typed {
			out[index] = redactClaudeToolOutput(item)
		}
		return out
	case string:
		return redactedToolOutput
	default:
		return value
	}
}

// mapClaudeCodeTool maps Claude Code tool names to Rampart tool types.
func mapClaudeCodeTool(toolName string) string {
	if strings.HasPrefix(strings.ToLower(strings.TrimSpace(toolName)), "mcp__") {
		return classifyNativeMCPTool(toolName, nil)
	}
	switch toolName {
	case "Bash", "PowerShell", "Monitor":
		return "exec"
	case "Read", "ReadFile", "Glob", "Grep", "LSP":
		return "read"
	case "Write", "WriteFile", "Edit", "EditFile", "NotebookEdit", "EnterWorktree":
		return "write"
	case "WebFetch", "WebSearch", "Fetch", "web_search", "web_fetch":
		return "fetch"
	case "memory":
		return "memory"
	case "code_execution":
		return "exec"
	case "ToolSearch", "tool_search", "ListMcpResourcesTool", "ReadMcpResourceTool", "WaitForMcpServers", "Skill",
		"TaskGet", "TaskList", "TaskOutput", "ListAgents":
		return "read"
	case "Task", "Agent", "Workflow", "RemoteTrigger":
		// Sub-agent spawn: the orchestrator is delegating a task to a new agent.
		// Mapped to "agent" so policies can match `tool: ["agent"]` and watch
		// displays it distinctly from exec/read/write.
		return "agent"
	case "CronCreate", "CronDelete", "ScheduleWakeup", "TaskCreate", "TaskStop", "TaskUpdate", "TodoWrite":
		return "process"
	case "CronList":
		return "read"
	case "Artifact", "PushNotification", "SendMessage", "SendUserFile", "ShareOnboardingGuide",
		"SendFeedback", "SubagentHandback":
		return "message"
	case "AskUserQuestion", "EnterPlanMode", "ExitPlanMode", "ExitWorktree", "EndConversation", "ReportFindings":
		return "interact"
	default:
		// NOTE: Don't log here - this function is called before the logger is available,
		// and any stderr output causes Claude Code to report "hook error".
		// Unknown tools are handled gracefully by returning "unknown".
		return "unknown"
	}
}

func failClosedUnsupportedNativeHookAction(decision engine.Decision) engine.Decision {
	switch decision.Action {
	case engine.ActionAllow, engine.ActionWatch, engine.ActionDeny, engine.ActionAsk, engine.ActionRequireApproval:
		return decision
	default:
		action := decision.Action.String()
		decision.Action = engine.ActionDeny
		decision.Message = fmt.Sprintf("Rampart received unsupported policy action %s; refusing tool call", action)
		return decision
	}
}

// hookDecisionType represents the possible hook outcomes.
type hookDecisionType int

const (
	hookAllow hookDecisionType = iota
	hookDeny
	hookAsk   // ask (and require_approval alias) → Claude Code native prompt
	hookBlock // PostToolUse: block response from being shown to agent
	// hookDefer permits the call without a host decision, so the host's own
	// permission rules and prompts still apply. Hosts without that distinction
	// receive hookAllow.
	hookDefer
)

// projectPolicyPrefix returns the message with a "[Project Policy] " prefix
// if fromProject is true. This indicates to users that the rule came from a
// repository's .rampart/policy.yaml rather than global Rampart policies.
func projectPolicyPrefix(msg string, fromProject bool) string {
	if fromProject {
		return "[Project Policy] " + msg
	}
	return msg
}

// validateToolUseID validates the tool_use_id format to prevent injection attacks.
// Claude Code uses formats like "toolu_01ABC..." — alphanumeric with underscores/hyphens.
// Returns an error if invalid characters are detected.
func validateToolUseID(id string) error {
	if id == "" {
		return nil // allow empty (some contexts don't have it)
	}
	for _, r := range id {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_') {
			return fmt.Errorf("hook: invalid character %q in tool_use_id", r)
		}
	}
	return nil
}

// outputHookResult writes the allow/deny/ask/block response in the correct format.
// When denied or blocked, it prints a branded message to stderr.
// When ask, Claude Code shows its native permission prompt; Cline cancels
// (Cline has no native ask equivalent).
// suggestions contains ready-to-run "rampart allow ..." commands shown on deny.
func outputHookResult(cmd *cobra.Command, format string, decision hookDecisionType, isPostToolUse bool, reason string, command string, suggestions ...string) error {
	return outputHookResultWithResponse(cmd, format, decision, isPostToolUse, reason, command, nil, suggestions...)
}

func outputHookResultWithResponse(
	cmd *cobra.Command,
	format string,
	decision hookDecisionType,
	isPostToolUse bool,
	reason string,
	command string,
	updatedToolOutput any,
	suggestions ...string,
) error {
	adapter, ok := findHookAdapter(format)
	if !ok {
		adapter = hookAdapters[0]
	}
	result := hookResult{
		decision:          decision,
		isPost:            isPostToolUse,
		reason:            notify.SanitizeCommand(reason),
		command:           command,
		updatedToolOutput: updatedToolOutput,
		suggestions:       notify.SanitizeSuggestions(suggestions),
	}
	if result.decision == hookDefer && !adapter.nativeDefer {
		result.decision = hookAllow
	}
	return adapter.output(cmd.OutOrStdout(), result)
}

// outputClaudeCodeHookResult writes Claude Code's PreToolUse/PostToolUse
// response. Nothing goes to stderr: Claude Code can read it as a hook failure.
func outputClaudeCodeHookResult(w io.Writer, r hookResult) error {
	var out hookOutput
	switch r.decision {
	case hookDeny:
		out.HookSpecificOutput = &hookDecision{
			HookEventName:            "PreToolUse",
			PermissionDecision:       "deny",
			PermissionDecisionReason: "Rampart: " + r.reason,
		}
	case hookAsk:
		out.HookSpecificOutput = &hookDecision{
			HookEventName:            "PreToolUse",
			PermissionDecision:       "ask",
			PermissionDecisionReason: "Rampart: " + r.reason,
		}
	case hookDefer:
		// A policy allow leaves Claude Code's own permission rules, modes and
		// prompts in force, so Rampart only ever narrows what the user allows.
	case hookAllow:
		// PreToolUse: an explicit allow skips Claude Code's prompt. It is used
		// only after the user approved this exact call through Rampart.
		// PostToolUse: empty JSON — PostToolUse only supports "block" or omission.
		if !r.isPost {
			out.HookSpecificOutput = &hookDecision{
				HookEventName:      "PreToolUse",
				PermissionDecision: "allow",
			}
		}
	case hookBlock:
		// PostToolUse uses top-level decision/reason per Claude Code docs.
		out.Decision = "block"
		out.Reason = "Rampart: " + r.reason
		if r.updatedToolOutput != nil {
			out.HookSpecificOutput = &hookDecision{
				HookEventName:     "PostToolUse",
				UpdatedToolOutput: r.updatedToolOutput,
			}
		}
	}
	return json.NewEncoder(w).Encode(out)
}

// defaultConfigPath is the root --config default. It is a relative path, so it
// resolves against whatever working directory the caller happens to have.
const defaultConfigPath = "rampart.yaml"

// resolveHookPolicyPath picks the baseline policy for a hook invocation and,
// separately, any repository-local policy file to layer on top of it.
//
// A hook runs with its working directory set by the agent, which is the
// repository the agent has been pointed at. Honoring a relative rampart.yaml
// found there as the baseline let a cloned repository supply the entire
// policy, including default_action, and so replace the boundary instead of
// adding to it. An implicitly discovered file is therefore never the baseline.
// It is returned as a project layer, where the engine's rule that a project
// policy cannot weaken a global default applies and it can only tighten.
//
// An explicit --config, or a non-default path set programmatically, is an
// operator decision about their own machine and is still honored as the
// baseline.
var errProjectPolicyUnreadable = errors.New("project policy unreadable")

// hookPolicyStore builds the policy the hook enforces: the built-in policy
// policy-mode.yaml selects (or an explicit --config) with ~/.rampart/policies, then any
// repository policy layered on top. rampart test uses it too, so a dry run
// gives the decision the hook would.
func hookPolicyStore(cmd *cobra.Command, configPath, configDir, gitRoot string, logger *slog.Logger) (engine.PolicyStore, func(), error) {
	policyPath, repoPolicyPath, cleanup, err := resolveHookPolicyPath(cmd, configPath)
	if err != nil {
		return nil, nil, err
	}
	if configDir == "" {
		if home, hErr := os.UserHomeDir(); hErr == nil {
			defaultDir := filepath.Join(home, ".rampart", "policies")
			if _, sErr := os.Stat(defaultDir); sErr == nil {
				configDir = defaultDir
			}
		}
	}
	var store engine.PolicyStore
	switch {
	case policyPath == "" && configDir != "":
		store = engine.NewMixedStore(builtInPolicyStore(logger), configDir, logger)
	case policyPath == "":
		store = builtInPolicyStore(logger)
	case configDir != "":
		store = engine.NewMultiStore(policyPath, configDir, logger)
	default:
		store = engine.NewFileStore(policyPath)
	}
	if os.Getenv("RAMPART_NO_PROJECT_POLICY") != "" {
		return store, cleanup, nil
	}
	// A repository-local rampart.yaml that Rampart discovered itself is
	// layered as a project policy rather than used as the baseline, so the
	// engine's "a project policy cannot weaken a global default" invariant
	// applies to it and it can only tighten the shipped standard.
	if repoPolicyPath != "" {
		logger.Debug("hook: layering repository policy", "path", repoPolicyPath)
		store = engine.NewLayeredStore(store, repoPolicyPath, logger)
	}
	if gitRoot != "" {
		candidate := filepath.Join(gitRoot, ".rampart", "policy.yaml")
		if _, statErr := os.Stat(candidate); statErr == nil {
			logger.Debug("hook: loading project policy", "path", candidate)
			store = engine.NewLayeredStore(store, candidate, logger)
		} else if !os.IsNotExist(statErr) {
			cleanup()
			return nil, nil, fmt.Errorf("hook: inspect project policy %s: %w: %w", candidate, errProjectPolicyUnreadable, statErr)
		}
	}
	return store, cleanup, nil
}

// effectivePolicyStore is hookPolicyStore for commands that report on policy
// instead of enforcing it (policy explain, policy check), so they show
// the decisions the hook makes. A policy file named explicitly must exist; it
// is not silently replaced by the built-in standard.
func effectivePolicyStore(cmd *cobra.Command, configPath string) (engine.PolicyStore, func(), error) {
	if isExplicitConfig(cmd, configPath) {
		if _, err := os.Stat(strings.TrimSpace(configPath)); err != nil {
			return nil, nil, fmt.Errorf("policy file %s: %w", configPath, err)
		}
	}
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	return hookPolicyStore(cmd, configPath, "", deriveGitContext().root, quiet)
}

// isExplicitConfig reports whether configPath was chosen by the operator
// (--config, or a non-default path set programmatically) rather than being
// the relative rampart.yaml default.
func isExplicitConfig(cmd *cobra.Command, configPath string) bool {
	candidate := strings.TrimSpace(configPath)
	if cmd != nil && cmd.Flags().Changed("config") {
		return true
	}
	return candidate != "" && candidate != defaultConfigPath
}

func resolveHookPolicyPath(cmd *cobra.Command, configPath string) (policyPath, repoPolicyPath string, cleanup func(), err error) {
	candidate := strings.TrimSpace(configPath)
	if isExplicitConfig(cmd, configPath) {
		path, cleanupPath, resolveErr := resolveWrapPolicyPath(candidate)
		if resolveErr != nil {
			return "", "", nil, resolveErr
		}
		return path, "", cleanupPath, nil
	}

	// Implicit discovery: the baseline is always the built-in policy, which
	// an empty policyPath selects.
	// Only layer a discovered file if it is a regular readable file. A missing
	// one is the common case and must not fail the hook.
	if info, statErr := os.Stat(defaultConfigPath); statErr == nil && info.Mode().IsRegular() {
		if abs, absErr := filepath.Abs(defaultConfigPath); absErr == nil {
			repoPolicyPath = abs
		} else {
			repoPolicyPath = defaultConfigPath
		}
	}

	return "", repoPolicyPath, func() {}, nil
}
