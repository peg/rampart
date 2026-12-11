// Copyright 2026 The Rampart Authors
// Licensed under the Apache License, Version 2.0

package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
)

// The managed Pi extension sends each tool_call event before the tool runs.
type piHookInput struct {
	Tool      string         `json:"tool"`
	SessionID string         `json:"sessionID"`
	CallID    string         `json:"callID"`
	Directory string         `json:"directory"`
	Args      map[string]any `json:"args"`
}

var (
	piCallIDUnsafe = regexp.MustCompile(`[^A-Za-z0-9_-]`)
	piDrivePath    = regexp.MustCompile(`(?i)^/(?:mnt/|cygdrive/)?([a-z])(?:/(.*))?$`)
)

func parsePiInput(reader io.Reader) (*hookParseResult, error) {
	var input piHookInput
	decoder := json.NewDecoder(reader)
	decoder.UseNumber()
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&input); err != nil {
		return nil, fmt.Errorf("hook: invalid Pi input")
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return nil, fmt.Errorf("hook: Pi requires one JSON object")
	}
	if strings.TrimSpace(input.Tool) == "" || !filepath.IsAbs(input.Directory) || input.Args == nil {
		return nil, fmt.Errorf("hook: Pi requires a tool name, arguments, and an absolute directory")
	}
	params := cloneHookParams(input.Args)
	result := &hookParseResult{
		Params: params, WorkDir: input.Directory, Agent: "pi",
		RunID: deriveRunID(input.SessionID), SessionID: input.SessionID,
		// Nested calls from codemode carry "<parent>/<n>"; the id is only
		// used to correlate the audit record.
		ToolUseID: piCallIDUnsafe.ReplaceAllString(input.CallID, "_"), HookEventName: "PreToolUse",
	}
	required := func(field string) (string, error) {
		value, ok := input.Args[field].(string)
		if !ok || strings.TrimSpace(value) == "" || strings.IndexByte(value, 0) >= 0 {
			return "", fmt.Errorf("hook: Pi requires a valid %s", field)
		}
		return value, nil
	}
	// optionalPath resolves a path argument the way Pi does, defaulting to
	// the working directory.
	optionalPath := func(field string) (string, error) {
		raw, exists := input.Args[field]
		if !exists {
			return input.Directory, nil
		}
		value, ok := raw.(string)
		if !ok || strings.IndexByte(value, 0) >= 0 {
			return "", fmt.Errorf("hook: invalid Pi %s", field)
		}
		if strings.TrimSpace(value) == "" {
			return input.Directory, nil
		}
		return piResolvePath(value, input.Directory, runtime.GOOS), nil
	}

	tool := input.Tool
	switch {
	case tool == "bash" || tool == "powershell":
		result.Tool = "exec"
		command, err := required("command")
		if err != nil {
			return nil, err
		}
		params["command"] = command
	case tool == "read" || tool == "write" || tool == "edit":
		result.Tool = "write"
		if tool == "read" {
			result.Tool = "read"
		}
		target, err := required("path")
		if err != nil {
			return nil, err
		}
		params["path"] = piResolvePath(target, input.Directory, runtime.GOOS)
	case tool == "grep" || tool == "find" || tool == "ls":
		// Searches are judged by the directory they search. grep returns file
		// contents and includes hidden files, so keep it inside the project
		// and away from the home directory.
		result.Tool = "read"
		root, err := optionalPath("path")
		if err != nil {
			return nil, err
		}
		if tool == "grep" && !openCodeGrepRootAllowed(root, input.Directory) {
			return nil, fmt.Errorf("hook: Pi grep outside the project directory is refused")
		}
		params["path"] = root
	case tool == "codemode" || tool == "tool_search":
		// codemode scripts run in a QuickJS sandbox with no file or network
		// access; every tool a script calls comes back through this hook.
		result.Tool = "interact"
	case strings.HasPrefix(strings.ToLower(tool), "mcp__"),
		tool == "list_mcp_resources", tool == "list_mcp_resource_templates", tool == "read_mcp_resource":
		result.Tool = classifyNativeMCPTool(tool, params)
	default:
		// Extension tools: the policy decides, as for Codex's custom tools.
		result.Tool = "unknown"
	}
	return result, nil
}

// piResolvePath mirrors Pi's own path resolution (resolveToCwd): Unicode
// spaces become spaces, a leading @ is dropped, Git Bash drive paths and ~
// expand, and file:// URLs become paths.
func piResolvePath(value, cwd, goos string) string {
	value = strings.Map(func(r rune) rune {
		if r == ' ' || (r >= ' ' && r <= ' ') || r == ' ' || r == ' ' || r == '　' {
			return ' '
		}
		return r
	}, value)
	value = strings.TrimPrefix(value, "@")
	if goos == "windows" && strings.HasPrefix(value, "/") && !strings.HasPrefix(value, "//") && !strings.Contains(value, `\`) {
		if m := piDrivePath.FindStringSubmatch(value); m != nil {
			value = strings.ToUpper(m[1]) + `:\` + strings.ReplaceAll(m[2], "/", `\`)
		}
	}
	if home, err := os.UserHomeDir(); err == nil {
		switch {
		case value == "~":
			value = home
		case strings.HasPrefix(value, "~/") || (goos == "windows" && strings.HasPrefix(value, `~\`)):
			value = filepath.Join(home, value[2:])
		}
	}
	if strings.HasPrefix(value, "file://") {
		if parsed, err := url.Parse(value); err == nil && parsed.Path != "" {
			value = parsed.Path
			if goos == "windows" && len(value) > 2 && value[0] == '/' && value[2] == ':' {
				value = value[1:] // file:///C:/x is C:/x
			}
			value = filepath.FromSlash(value)
		}
	}
	// On Windows, Node resolves a rooted path like "/" or "\\x" on the working
	// directory's drive.
	if goos == "windows" && (strings.HasPrefix(value, "/") || strings.HasPrefix(value, `\`)) &&
		!strings.HasPrefix(value, "//") && !strings.HasPrefix(value, `\\`) {
		value = filepath.VolumeName(cwd) + value
	}
	if !filepath.IsAbs(value) {
		value = filepath.Join(cwd, value)
	}
	return filepath.Clean(value)
}
