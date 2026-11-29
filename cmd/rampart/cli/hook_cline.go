// Copyright 2026 The Rampart Authors
// Licensed under the Apache License, Version 2.0

package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
)

// clineHookInput is the JSON sent by Cline on stdin for PreToolUse hooks.
type clineHookInput struct {
	ClineVersion   string           `json:"clineVersion"`
	HookName       string           `json:"hookName"`
	Timestamp      string           `json:"timestamp"`
	TaskID         string           `json:"taskId"`
	WorkspaceRoots []string         `json:"workspaceRoots"`
	PreToolUse     *clineToolUse    `json:"preToolUse"`
	PostToolUse    *clineToolUse    `json:"postToolUse"`
	ToolCall       *clineToolRecord `json:"tool_call"`
	ToolResult     *clineToolRecord `json:"tool_result"`
}

// clineToolUse represents tool usage in Cline's format.
type clineToolUse struct {
	// ToolName is emitted by current Cline editor and CLI hosts. Tool is kept
	// for compatibility with releases that used the shorter field name.
	Tool       string         `json:"tool"`
	ToolName   string         `json:"toolName"`
	Parameters map[string]any `json:"parameters"`
	Result     any            `json:"result,omitempty"`
}

// clineToolRecord is the lossless current Cline CLI tool_call/tool_result
// record. The parallel preToolUse/postToolUse parameters stringify nested
// values, so Rampart prefers this record when both representations are present.
type clineToolRecord struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Input  any    `json:"input,omitempty"`
	Output any    `json:"output,omitempty"`
}

// clineHookOutput is the JSON response for Cline hooks.
type clineHookOutput struct {
	Cancel              bool   `json:"cancel"`
	ContextModification string `json:"contextModification,omitempty"`
	ErrorMessage        string `json:"errorMessage,omitempty"`
}

// parseClineInput parses Cline hook input format
func parseClineInput(reader io.Reader) (*hookParseResult, error) {
	var input clineHookInput
	decoder := json.NewDecoder(reader)
	decoder.UseNumber()
	if err := decoder.Decode(&input); err != nil {
		return nil, err
	}

	// Cline's editor uses PreToolUse/PostToolUse hook names. Current Cline CLI
	// file hooks use tool_call/tool_result while retaining the nested
	// preToolUse/postToolUse compatibility objects. Normalize both protocols.
	var toolUse *clineToolUse
	var record *clineToolRecord
	isPost := false
	event := ""
	switch {
	case input.PreToolUse != nil && input.PostToolUse != nil:
		return nil, fmt.Errorf("hook: Cline payload contains both preToolUse and postToolUse")
	case input.PreToolUse != nil:
		if input.HookName != "PreToolUse" && input.HookName != "tool_call" {
			return nil, fmt.Errorf("hook: Cline preToolUse payload has hookName %q", input.HookName)
		}
		toolUse = input.PreToolUse
		record = input.ToolCall
		event = "PreToolUse"
	case input.PostToolUse != nil:
		if input.HookName != "PostToolUse" && input.HookName != "tool_result" {
			return nil, fmt.Errorf("hook: Cline postToolUse payload has hookName %q", input.HookName)
		}
		toolUse = input.PostToolUse
		record = input.ToolResult
		isPost = true
		event = "PostToolUse"
	default:
		return nil, fmt.Errorf("no tool use found in input")
	}
	if !isPost && input.ToolResult != nil {
		return nil, fmt.Errorf("hook: Cline preToolUse payload contains tool_result")
	}
	if isPost && input.ToolCall != nil {
		return nil, fmt.Errorf("hook: Cline postToolUse payload contains tool_call")
	}

	toolName := strings.TrimSpace(toolUse.ToolName)
	compatToolName := strings.TrimSpace(toolUse.Tool)
	if toolName != "" && compatToolName != "" && toolName != compatToolName {
		return nil, fmt.Errorf("hook: Cline payload has conflicting tool and toolName values")
	}
	if toolName == "" {
		toolName = compatToolName
	}
	if record != nil {
		recordName := strings.TrimSpace(record.Name)
		if recordName != "" && toolName != "" && recordName != toolName {
			return nil, fmt.Errorf("hook: Cline payload has conflicting nested and record tool names")
		}
		if toolName == "" {
			toolName = recordName
		}
	}
	if toolName == "" {
		return nil, fmt.Errorf("hook: Cline tool name is required")
	}

	params := cloneHookParams(toolUse.Parameters)
	if record != nil && record.Input != nil {
		params = clineParamsFromRecordInput(record.Input)
	}
	toolType := mapClineTool(toolName)
	var policyPaths []string
	var err error
	params, policyPaths, err = normalizeClineParams(toolName, toolType, params, !isPost)
	if err != nil {
		return nil, err
	}
	if toolType == "mcp" {
		if _, exists := params["tool_name"]; !exists {
			parts := strings.Split(toolName, "__")
			if len(parts) > 1 && strings.TrimSpace(parts[len(parts)-1]) != "" {
				params["tool_name"] = parts[len(parts)-1]
			}
		}
		toolType = classifyNativeMCPTool(toolName, params)
	}
	if !isPost && toolType == "unknown" {
		return nil, fmt.Errorf("hook: unsupported Cline tool %q; update Rampart before allowing this tool", toolName)
	}
	toolUseID := ""
	if record != nil {
		toolUseID = strings.TrimSpace(record.ID)
		if err := validateToolUseID(toolUseID); err != nil {
			return nil, err
		}
	}

	result := &hookParseResult{
		Tool:          toolType,
		Params:        params,
		PolicyPaths:   policyPaths,
		WorkDir:       firstNonEmptyString(input.WorkspaceRoots),
		Agent:         "cline",
		HookEventName: event,
		SessionID:     input.TaskID,
		ToolUseID:     toolUseID,
		// Cline's taskId is scoped to a single task/conversation — equivalent
		// to Claude Code's session_id for run grouping purposes.
		RunID: deriveRunID(input.TaskID),
	}

	// The editor emits result inside postToolUse; the current CLI retains the
	// lossless output in tool_result. Keep parameters.output as a legacy fallback.
	if isPost {
		var response any
		if record != nil {
			response = record.Output
		}
		if response == nil {
			response = toolUse.Result
		}
		if response != nil {
			encoded, err := json.Marshal(response)
			if err != nil {
				return nil, fmt.Errorf("hook: encode Cline postToolUse result: %w", err)
			}
			if text, ok := response.(string); ok {
				result.Response = text
			} else {
				result.Response = string(encoded)
			}
			result.RawResponse = map[string]any{"result": response}
		} else if output, ok := params["output"].(string); ok {
			result.Response = output
			result.RawResponse = map[string]any{"output": output}
		}
	}

	return result, nil
}

func firstNonEmptyString(values []string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return value
		}
	}
	return ""
}

func clineParamsFromRecordInput(input any) map[string]any {
	if params, ok := input.(map[string]any); ok {
		return cloneHookParams(params)
	}
	if input == nil {
		return map[string]any{}
	}
	return map[string]any{"input": input}
}

func normalizeClineParams(toolName, toolType string, input map[string]any, enforce bool) (map[string]any, []string, error) {
	params := cloneHookParams(input)
	name := strings.ToLower(strings.TrimSpace(toolName))
	copyAlias := func(destination string, aliases ...string) {
		if _, exists := params[destination]; exists {
			return
		}
		for _, alias := range aliases {
			if value, exists := params[alias]; exists {
				params[destination] = value
				return
			}
		}
	}
	copyAlias("command", "cmd", "script")
	copyAlias("path", "file_path", "filePath", "uri", "directory", "dir_path", "dirPath")
	copyAlias("url", "uri", "href")
	if name == "web_search" {
		copyAlias("url", "query")
	}

	if name == "execute_command" || name == "run_commands" || name == "bash" {
		commands, err := collectClineCommands(params)
		if err != nil {
			return nil, nil, err
		}
		if len(commands) == 0 && enforce {
			return nil, nil, fmt.Errorf("hook: Cline %s requires at least one command", toolName)
		}
		if len(commands) > 0 {
			params["command"] = strings.Join(commands, " && ")
			params["commands"] = append([]string(nil), commands...)
		}
	}

	var policyPaths []string
	if name == "read_file" || name == "read_files" || toolType == "write" {
		var err error
		policyPaths, err = collectClinePaths(params)
		if err != nil {
			return nil, nil, err
		}
		if name == "apply_patch" {
			patch, err := clinePatchText(params, enforce)
			if err != nil {
				return nil, nil, err
			}
			if strings.TrimSpace(patch) != "" {
				patchPaths, patchErr := extractPatchPaths(patch, clinePatchSyntax)
				if patchErr != nil {
					return nil, nil, fmt.Errorf("%s", strings.ReplaceAll(patchErr.Error(), "Codex", "Cline"))
				}
				policyPaths = mergeClinePaths(policyPaths, patchPaths)
				if len(policyPaths) > maxCodexPatchPaths {
					return nil, nil, fmt.Errorf("hook: Cline apply_patch touches more than %d paths; split it into smaller calls", maxCodexPatchPaths)
				}
			}
		}
		if len(policyPaths) == 0 && enforce && (name == "read_file" || name == "read_files" || toolType == "write") {
			return nil, nil, fmt.Errorf("hook: Cline %s requires at least one file path", toolName)
		}
		if len(policyPaths) > 0 {
			params["path"] = policyPaths[0]
			params["paths"] = append([]string(nil), policyPaths...)
		}
	}

	if name == "fetch_web_content" || name == "fetch_web" || name == "web_fetch" || name == "web_search" {
		urls, err := collectClineURLs(params)
		if err != nil {
			return nil, nil, err
		}
		if len(urls) == 0 && enforce {
			return nil, nil, fmt.Errorf("hook: Cline %s requires a URL", toolName)
		}
		if len(urls) > 1 && enforce {
			return nil, nil, fmt.Errorf("hook: Cline %s includes multiple URLs; split it into smaller calls", toolName)
		}
		if len(urls) > 0 {
			params["url"] = urls[0]
		}
	}

	return params, policyPaths, nil
}

func decodeClineNestedValue(value any) any {
	text, ok := value.(string)
	if !ok {
		return value
	}
	trimmed := strings.TrimSpace(text)
	if trimmed == "" || (trimmed[0] != '[' && trimmed[0] != '{') || !json.Valid([]byte(trimmed)) {
		return value
	}
	var decoded any
	if decodeUserJSON([]byte(trimmed), &decoded) == nil {
		return decoded
	}
	return value
}

func collectClineCommands(params map[string]any) ([]string, error) {
	root, exists := params["commands"]
	if !exists {
		for _, key := range []string{"command", "cmd", "input"} {
			if value, ok := params[key]; ok {
				root = value
				exists = true
				break
			}
		}
	}
	if !exists {
		return nil, nil
	}

	commands := make([]string, 0, 4)
	var visit func(any) error
	visit = func(value any) error {
		value = decodeClineNestedValue(value)
		switch typed := value.(type) {
		case string:
			if strings.TrimSpace(typed) == "" {
				return nil
			}
			if len(commands) >= maxCodexPatchPaths {
				return fmt.Errorf("hook: Cline run_commands includes more than %d commands; split it into smaller calls", maxCodexPatchPaths)
			}
			commands = append(commands, typed)
			return nil
		case []any:
			for _, item := range typed {
				if err := visit(item); err != nil {
					return err
				}
			}
			return nil
		case []string:
			for _, item := range typed {
				if err := visit(item); err != nil {
					return err
				}
			}
			return nil
		case map[string]any:
			if nested, ok := typed["commands"]; ok {
				return visit(nested)
			}
			command, _ := typed["command"].(string)
			if strings.TrimSpace(command) == "" {
				if alias, ok := typed["cmd"].(string); ok {
					command = alias
				}
			}
			if strings.TrimSpace(command) == "" {
				return fmt.Errorf("hook: Cline run_commands contains an entry without a command")
			}
			if rawArgs, ok := typed["args"]; ok {
				args, ok := decodeClineNestedValue(rawArgs).([]any)
				if !ok {
					return fmt.Errorf("hook: Cline structured command args must be an array")
				}
				for _, rawArg := range args {
					arg, ok := rawArg.(string)
					if !ok {
						return fmt.Errorf("hook: Cline structured command args must be strings")
					}
					command += " " + shellQuoteCodexHookArg(arg)
				}
			}
			return visit(command)
		default:
			return fmt.Errorf("hook: Cline run_commands has an unsupported command envelope")
		}
	}
	if err := visit(root); err != nil {
		return nil, err
	}
	return commands, nil
}

func collectClinePaths(params map[string]any) ([]string, error) {
	paths := make([]string, 0, 4)
	seen := make(map[string]struct{})
	add := func(path string) error {
		if strings.TrimSpace(path) == "" {
			return nil
		}
		if strings.IndexByte(path, 0) >= 0 {
			return fmt.Errorf("hook: Cline file path contains a NUL byte")
		}
		if _, exists := seen[path]; exists {
			return nil
		}
		if len(paths) >= maxCodexPatchPaths {
			return fmt.Errorf("hook: Cline file operation includes more than %d paths; split it into smaller calls", maxCodexPatchPaths)
		}
		seen[path] = struct{}{}
		paths = append(paths, path)
		return nil
	}
	var visit func(any) error
	visit = func(value any) error {
		value = decodeClineNestedValue(value)
		switch typed := value.(type) {
		case string:
			return add(typed)
		case []any:
			for _, item := range typed {
				if err := visit(item); err != nil {
					return err
				}
			}
		case []string:
			for _, item := range typed {
				if err := add(item); err != nil {
					return err
				}
			}
		case map[string]any:
			for _, key := range []string{"path", "file_path", "filePath", "uri"} {
				if nested, ok := typed[key]; ok {
					if err := visit(nested); err != nil {
						return err
					}
				}
			}
		default:
			return fmt.Errorf("hook: Cline file path has an unsupported value")
		}
		return nil
	}
	for _, key := range []string{"path", "file_path", "filePath", "files", "file_paths", "paths"} {
		if value, ok := params[key]; ok {
			if err := visit(value); err != nil {
				return nil, err
			}
		}
	}
	return paths, nil
}

func mergeClinePaths(left, right []string) []string {
	seen := make(map[string]struct{}, len(left)+len(right))
	merged := make([]string, 0, len(left)+len(right))
	for _, paths := range [][]string{left, right} {
		for _, path := range paths {
			if _, exists := seen[path]; exists {
				continue
			}
			seen[path] = struct{}{}
			merged = append(merged, path)
		}
	}
	return merged
}

func collectClineURLs(params map[string]any) ([]string, error) {
	urls := make([]string, 0, 2)
	seen := make(map[string]struct{})
	add := func(url string) {
		url = strings.TrimSpace(url)
		if url == "" {
			return
		}
		if _, exists := seen[url]; exists {
			return
		}
		seen[url] = struct{}{}
		urls = append(urls, url)
	}
	var visit func(any) error
	visit = func(value any) error {
		value = decodeClineNestedValue(value)
		switch typed := value.(type) {
		case string:
			add(typed)
		case []any:
			for _, item := range typed {
				if err := visit(item); err != nil {
					return err
				}
			}
		case map[string]any:
			value, ok := typed["url"]
			if !ok {
				return fmt.Errorf("hook: Cline web request is missing a URL")
			}
			return visit(value)
		default:
			return fmt.Errorf("hook: Cline web request has an unsupported value")
		}
		return nil
	}
	for _, key := range []string{"url", "requests"} {
		if value, ok := params[key]; ok {
			if err := visit(value); err != nil {
				return nil, err
			}
		}
	}
	return urls, nil
}

// mapClineTool maps Cline tool names to Rampart tool types.
func mapClineTool(toolName string) string {
	name := strings.ToLower(strings.TrimSpace(toolName))
	switch name {
	case "execute_command", "run_commands", "bash":
		return "exec"
	case "read_file", "read_files":
		return "read"
	case "write_to_file", "replace_in_file", "apply_patch", "editor", "new_rule":
		return "write"
	case "search_files", "list_files", "list_code_definition_names", "search_codebase", "search":
		return "read"
	case "browser_action", "web_fetch", "web_search", "fetch_web_content", "fetch_web":
		return "fetch"
	case "use_mcp_tool", "access_mcp_resource":
		return "mcp"
	case "spawn_agent", "use_subagents", "new_task",
		"team_spawn_teammate", "team_shutdown_teammate", "team_status", "team_task",
		"team_run_task", "team_cancel_run", "team_list_runs", "team_await_runs",
		"team_read_mailbox", "team_mission_log", "team_cleanup", "team_create_outcome",
		"team_attach_outcome_fragment", "team_review_outcome_fragment", "team_finalize_outcome",
		"team_list_outcomes":
		return "agent"
	case "team_send_message", "team_broadcast", "report_bug":
		return "message"
	case "ask_followup_question", "ask_question", "attempt_completion", "fetch_instructions",
		"plan_mode_respond", "act_mode_respond", "switch_to_act_mode", "focus_chain",
		"load_mcp_documentation", "condense", "summarize_task", "skills", "use_skill",
		"submit_and_exit":
		return "interact"
	default:
		// Current Cline SDK MCP tool names are server__tool. The full name is
		// retained so the shared MCP classifier can conservatively infer risk.
		if strings.Contains(name, "__") || strings.HasPrefix(name, "mcp_") || strings.HasPrefix(name, "mcp.") {
			return "mcp"
		}
		// NOTE: Don't log here - any stderr output causes the agent to report "hook error".
		return "unknown"
	}
}

// clinePatchText moves Cline's apply_patch text (input, or the older command
// alias) into the "patch" parameter. Before execution, aliases that disagree
// fail closed so every evaluated target comes from the text Cline applies.
func clinePatchText(params map[string]any, enforce bool) (string, error) {
	if enforce {
		patch, _, err := normalizeHookStringAliases(params, "patch", "hook: Cline apply_patch", "patch", "input", "command")
		if err != nil {
			return "", err
		}
		delete(params, "command")
		return patch, nil
	}
	patch, _ := params["input"].(string)
	if strings.TrimSpace(patch) == "" {
		patch, _ = params["command"].(string)
	}
	movePatchPayload(params)
	if strings.TrimSpace(patch) != "" {
		params["patch"] = patch
	}
	return patch, nil
}

// outputClineHookResult writes Cline's response. Cline has no ask, so deny,
// block and ask all cancel. Deny and block also print the branded message on
// stderr, which Cline shows to the user.
func outputClineHookResult(w io.Writer, r hookResult) error {
	if r.decision == hookDeny || r.decision == hookBlock {
		fmt.Fprint(os.Stderr, formatDenyMessage(r.command, r.reason, r.suggestions))
	}
	out := clineHookOutput{Cancel: r.decision == hookDeny || r.decision == hookAsk || r.decision == hookBlock}
	if r.decision == hookDeny || r.decision == hookBlock {
		out.ErrorMessage = "Blocked by Rampart: " + r.reason
	}
	if r.decision == hookAsk {
		out.ErrorMessage = "Rampart: approval required — " + r.reason
	}
	return json.NewEncoder(w).Encode(out)
}
