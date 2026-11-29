// Copyright 2026 The Rampart Authors
// Licensed under the Apache License, Version 2.0

package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"time"
	"unicode"

	"github.com/peg/rampart/internal/engine"
	"github.com/spf13/cobra"
)

// codexHookInput is the stable lifecycle-hook payload shared by Codex CLI,
// the IDE extension, and the desktop app.
type codexHookInput struct {
	SessionID      string          `json:"session_id"`
	TurnID         string          `json:"turn_id,omitempty"`
	AgentID        string          `json:"agent_id,omitempty"`
	AgentType      string          `json:"agent_type,omitempty"`
	TranscriptPath *string         `json:"transcript_path"`
	CWD            string          `json:"cwd"`
	HookEventName  string          `json:"hook_event_name"`
	Model          string          `json:"model,omitempty"`
	PermissionMode string          `json:"permission_mode,omitempty"`
	ToolName       string          `json:"tool_name"`
	ToolInput      json.RawMessage `json:"tool_input"`
	ToolResponse   json.RawMessage `json:"tool_response,omitempty"`
	ToolUseID      string          `json:"tool_use_id,omitempty"`
}

const maxCodexPatchPaths = 100

const codexApprovalScopeNotice = "Approval here satisfies Rampart policy for this invocation. Codex may still require a separate sandbox or permission approval."

func parseCodexInput(reader io.Reader) (*hookParseResult, error) {
	var input codexHookInput
	if err := json.NewDecoder(reader).Decode(&input); err != nil {
		return nil, err
	}
	if input.HookEventName != "PreToolUse" && input.HookEventName != "PostToolUse" {
		return nil, fmt.Errorf("hook: unsupported Codex event %q", input.HookEventName)
	}
	if strings.TrimSpace(input.ToolName) == "" {
		return nil, fmt.Errorf("hook: Codex tool_name is required")
	}
	if strings.TrimSpace(input.SessionID) == "" {
		return nil, fmt.Errorf("hook: Codex session_id is required")
	}
	if strings.TrimSpace(input.ToolUseID) == "" {
		return nil, fmt.Errorf("hook: Codex tool_use_id is required")
	}
	if err := validateToolUseID(input.ToolUseID); err != nil {
		return nil, err
	}

	params, err := decodeCodexToolInput(input.ToolInput)
	if err != nil {
		return nil, err
	}
	mappedTool := mapCodexTool(input.ToolName)
	// Codex adds tool surfaces over time. A newly hook-visible action must not
	// inherit the policy's unmatched/default behavior before Rampart knows its
	// security consequence. Deny the pre-call through the normal parse-failure
	// protocol in enforce mode; monitor/audit modes remain observational.
	if input.HookEventName == "PreToolUse" && mappedTool == "unknown" {
		return nil, fmt.Errorf(
			"hook: unsupported Codex tool_name %q; update Rampart before allowing this tool",
			input.ToolName,
		)
	}
	if input.HookEventName == "PreToolUse" {
		if err := validateCodexActionParams(input.ToolName, mappedTool, params); err != nil {
			return nil, err
		}
	}
	result := &hookParseResult{
		Tool:          mappedTool,
		Params:        params,
		WorkDir:       input.CWD,
		Agent:         "codex",
		RunID:         deriveRunID(input.SessionID),
		HookEventName: input.HookEventName,
		SessionID:     input.SessionID,
		ToolUseID:     input.ToolUseID,
	}
	if input.HookEventName == "PreToolUse" && strings.EqualFold(strings.TrimSpace(input.ToolName), "apply_patch") {
		command, _ := params["command"].(string)
		result.PolicyPaths, err = extractPatchPaths(command, codexPatchSyntax)
		if err != nil {
			return nil, err
		}
		if len(result.PolicyPaths) > 0 {
			// "path" names the call in audit and approval views; policy still
			// evaluates every target through PolicyPaths.
			params["path"] = result.PolicyPaths[0]
			params["paths"] = append([]string(nil), result.PolicyPaths...)
		}
	}
	if strings.EqualFold(strings.TrimSpace(input.ToolName), "apply_patch") {
		movePatchPayload(params)
	}

	if input.HookEventName == "PostToolUse" {
		result.Response, err = decodeCodexToolResponse(input.ToolResponse)
		if err != nil {
			return nil, err
		}
	}
	return result, nil
}

// validateCodexActionParams prevents a recognized tool name with a missing or
// type-confused security-bearing field from falling through an allow-unmatched
// policy. PostToolUse deliberately skips this validation so response scanning
// remains available when a host changes its completed-call payload.
func validateCodexActionParams(toolName, mappedTool string, params map[string]any) error {
	normalizedTool := strings.ToLower(strings.TrimSpace(toolName))
	context := "hook: Codex " + toolName
	switch mappedTool {
	case "exec":
		_, err := requireHookStringAliases(params, "command", context, "command", "cmd", "script", "code")
		return err
	case "write":
		if normalizedTool == "apply_patch" {
			_, err := requireHookStringAliases(params, "command", "hook: Codex apply_patch", "patch command", "patch")
			return err
		}
		_, err := requireHookStringAliases(params, "path", context, "file path", "file_path", "filePath")
		return err
	case "read":
		_, err := requireHookStringAliases(params, "path", context, "file path", "file_path", "filePath")
		return err
	case "fetch":
		_, err := requireHookStringAliases(params, "url", context, "URL", "uri", "href")
		return err
	}
	return nil
}

// movePatchPayload keeps apply_patch text out of the command field. The text
// is file content, not a shell command, so command patterns, the command
// matching bound and the substitution depth limit do not apply to it. Every
// file target the patch names is evaluated against path policy instead, and a
// policy that inspects the payload matches the "patch" parameter, which keeps
// the referenced-parameter matching bound.
func movePatchPayload(params map[string]any) {
	patch, ok := params["command"].(string)
	if !ok {
		return
	}
	delete(params, "command")
	params["patch"] = patch
}

type patchSyntax uint8

const (
	codexPatchSyntax patchSyntax = iota
	clinePatchSyntax
)

// extractPatchPaths returns every file target in the host's apply_patch
// envelope. Evaluating all targets independently prevents a protected file
// later in a multi-file patch from hiding behind an allowed first target.
func extractPatchPaths(patch string, syntax patchSyntax) ([]string, error) {
	prefixes := []string{
		"*** Add File:",
		"*** Update File:",
		"*** Delete File:",
		"*** Move to:",
	}
	seen := make(map[string]struct{})
	var paths []string
	inUpdateHunk := false
	for _, line := range strings.Split(patch, "\n") {
		switch syntax {
		case codexPatchSyntax:
			// Codex retains filename-leading whitespace after the marker's
			// single separator. It trims header endings and accepts indentation
			// outside updates. Update context keeps its leading spaces.
			line = strings.TrimRightFunc(line, unicode.IsSpace)
			if !inUpdateHunk {
				line = strings.TrimLeftFunc(line, unicode.IsSpace)
			}
		case clinePatchSyntax:
			line = strings.TrimSuffix(line, "\r")
		default:
			return nil, fmt.Errorf("hook: unsupported apply_patch syntax")
		}
		for _, prefix := range prefixes {
			if !strings.HasPrefix(line, prefix) {
				continue
			}
			target := strings.TrimPrefix(line, prefix)
			if !strings.HasPrefix(target, " ") {
				return nil, fmt.Errorf("hook: Codex apply_patch contains an invalid file target")
			}
			path := strings.TrimPrefix(target, " ")
			if syntax == clinePatchSyntax {
				// Cline uses JavaScript trim() on each extracted target. Its
				// whitespace set includes BOM but excludes Unicode NEXT LINE.
				path = strings.TrimFunc(path, func(r rune) bool {
					return r == '\uFEFF' || (r != '\u0085' && unicode.IsSpace(r))
				})
			}
			if path == "" || strings.IndexByte(path, 0) >= 0 {
				return nil, fmt.Errorf("hook: Codex apply_patch contains an invalid file target")
			}
			if prefix != "*** Move to:" {
				inUpdateHunk = prefix == "*** Update File:"
			}
			if _, exists := seen[path]; !exists {
				seen[path] = struct{}{}
				paths = append(paths, path)
				if len(paths) > maxCodexPatchPaths {
					return nil, fmt.Errorf(
						"hook: Codex apply_patch touches more than %d paths; split it into smaller calls",
						maxCodexPatchPaths,
					)
				}
			}
			break
		}
	}
	if len(paths) == 0 {
		return nil, fmt.Errorf("hook: Codex apply_patch contains no recognized file targets")
	}
	return paths, nil
}

// evaluateHookCall applies a batched write as a set of indivisible path
// decisions. The most restrictive result wins, so every target must be
// permitted for the host tool call to proceed.
func evaluateHookCall(eng *engine.Engine, call engine.ToolCall, policyPaths []string) (engine.ToolCall, engine.Decision) {
	if len(policyPaths) == 0 {
		return call, eng.EvaluateAndConsume(call, engine.EvalOptions{})
	}

	selectedCall := call
	selectedDecision := engine.Decision{Action: engine.ActionAllow}
	selectedRank := -1
	for _, path := range policyPaths {
		pathCall := call
		pathCall.Params = cloneHookParams(call.Params)
		pathCall.Input = pathCall.Params
		pathCall.Params["path"] = path

		// Claim each one-time allowance before considering the next path. This
		// can conservatively consume an earlier allowance when a later path is
		// denied, but it can never over-authorize a batched write.
		decision := eng.EvaluateAndConsume(pathCall, engine.EvalOptions{})
		rank := hookDecisionRank(decision.Action)
		if rank > selectedRank {
			selectedCall = pathCall
			selectedDecision = decision
			selectedRank = rank
		}
		if decision.Action == engine.ActionDeny {
			break
		}
	}
	return selectedCall, selectedDecision
}

func cloneHookParams(params map[string]any) map[string]any {
	cloned := make(map[string]any, len(params)+1)
	for key, value := range params {
		cloned[key] = value
	}
	return cloned
}

func hookDecisionRank(action engine.Action) int {
	switch action {
	case engine.ActionDeny:
		return 6
	case engine.ActionRequireApproval:
		return 4
	case engine.ActionAsk:
		return 3
	case engine.ActionWatch:
		return 2
	case engine.ActionAllow:
		return 1
	default:
		// Unknown future actions must win a batched evaluation so the caller can
		// normalize them to deny. Ranking them below allow would silently discard
		// the unsupported decision when a later path is permitted.
		return 7
	}
}

func decodeCodexToolInput(raw json.RawMessage) (map[string]any, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return map[string]any{}, nil
	}
	var value any
	if err := decodeUserJSON(raw, &value); err != nil {
		return nil, fmt.Errorf("hook: decode Codex tool_input: %w", err)
	}
	if params, ok := value.(map[string]any); ok {
		return params, nil
	}
	return map[string]any{"input": value}, nil
}

func decodeCodexToolResponse(raw json.RawMessage) (string, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return "", nil
	}
	var value any
	if err := json.Unmarshal(raw, &value); err != nil {
		return "", fmt.Errorf("hook: decode Codex tool_response: %w", err)
	}
	switch response := value.(type) {
	case string:
		return response, nil
	case map[string]any:
		if text := extractToolResponse(response); text != "" {
			return text, nil
		}
	}
	data, err := json.Marshal(value)
	if err != nil {
		return "", fmt.Errorf("hook: encode Codex tool_response: %w", err)
	}
	return string(data), nil
}

func mapCodexTool(toolName string) string {
	normalized := strings.ToLower(strings.TrimSpace(toolName))
	switch normalized {
	case "bash", "shell", "shell_command", "exec_command", "code_execution":
		return "exec"
	case "apply_patch", "edit", "write", "write_file":
		return "write"
	case "read", "view", "read_file":
		return "read"
	case "webfetch", "web_fetch", "browser", "browser_navigate":
		return "fetch"
	case "spawn_agent", "agent":
		return "agent"
	}
	if strings.HasPrefix(normalized, "mcp__") {
		return classifyNativeMCPTool(toolName, nil)
	}
	return "unknown"
}

// resolveExternalHookApproval handles hook protocols that cannot request a
// native user prompt. The exact invocation waits on Rampart's approval queue;
// an approval continues through the host's own sandbox, and an unavailable
// service fails closed.
func resolveExternalHookApproval(
	cmd *cobra.Command,
	format string,
	call engine.ToolCall,
	reason string,
	serveURL string,
	serveToken string,
	autoDiscovered bool,
	logger *slog.Logger,
) error {
	if serveURL == "" || !isServeRunning(serveURL) {
		return outputHookResult(
			cmd,
			format,
			hookDeny,
			false,
			reason+"; approval requires a running Rampart service (`rampart serve`)",
			extractCommand(call),
		)
	}

	// Codex treats stdout as the hook protocol and may surface stderr as a
	// hook failure. Its configured statusMessage provides progress while this
	// call waits in Rampart's approval queue.
	client := newHookApprovalClient(serveURL, serveToken, autoDiscovered, logger, io.Discard)
	approvalMessage := reason
	if adapter, _ := findHookAdapter(format); adapter.approvalNotice != "" {
		approvalMessage += "\n\n" + adapter.approvalNotice
	}
	result := client.requestApprovalCtx(
		cmd.Context(),
		call,
		approvalMessage,
		5*time.Minute,
	)
	if result == hookAsk {
		result = hookDeny
		reason += "; Rampart approval service was unavailable"
	}
	return outputHookResult(cmd, format, result, false, reason, extractCommand(call))
}

func outputCodexHookResult(w io.Writer, decision hookDecisionType, reason string) error {
	var out hookOutput
	switch decision {
	case hookDeny:
		out.HookSpecificOutput = &hookDecision{
			HookEventName:            "PreToolUse",
			PermissionDecision:       "deny",
			PermissionDecisionReason: "Rampart: " + reason,
		}
	case hookAsk:
		// Codex currently rejects permissionDecision:"ask" from PreToolUse.
		// Approval-requiring calls must be resolved through rampart serve
		// before reaching this formatter; fail closed if one reaches it.
		out.HookSpecificOutput = &hookDecision{
			HookEventName:            "PreToolUse",
			PermissionDecision:       "deny",
			PermissionDecisionReason: "Rampart: approval required — " + reason,
		}
	case hookAllow:
		// Empty output leaves Codex's own sandbox and approval policy intact.
		// An explicit allow without updatedInput is rejected by current Codex,
		// and Rampart must never bypass Codex's native permission system.
	case hookBlock:
		out.Decision = "block"
		out.Reason = "Rampart: " + reason
	}
	return json.NewEncoder(w).Encode(out)
}
