// Copyright 2026 The Rampart Authors
// Licensed under the Apache License, Version 2.0

package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func piTestInput(t *testing.T, directory, tool string, args map[string]any) *bytes.Reader {
	t.Helper()
	data, err := json.Marshal(piHookInput{tool, "ses", "call_1/2", directory, args})
	if err != nil {
		t.Fatal(err)
	}
	return bytes.NewReader(data)
}

func TestPiToolMapping(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	project := filepath.Join(home, "project")
	for _, tc := range []struct {
		tool       string
		args       map[string]any
		wantTool   string
		key, value string
	}{
		{"bash", map[string]any{"command": "git status"}, "exec", "command", "git status"},
		{"powershell", map[string]any{"command": "Get-ChildItem"}, "exec", "command", "Get-ChildItem"},
		{"read", map[string]any{"path": "@.env"}, "read", "path", filepath.Join(project, ".env")},
		{"read", map[string]any{"path": "~/.ssh/id_rsa"}, "read", "path", filepath.Join(home, ".ssh", "id_rsa")},
		{"write", map[string]any{"path": "../x\u00a0y", "content": ""}, "write", "path", filepath.Join(home, "x y")},
		{"edit", map[string]any{"path": "a.go", "edits": []any{}}, "write", "path", filepath.Join(project, "a.go")},
		{"grep", map[string]any{"pattern": "x"}, "read", "path", project},
		{"find", map[string]any{"pattern": "*", "path": "~"}, "read", "path", home},
		{"ls", map[string]any{}, "read", "path", project},
		{"codemode", map[string]any{"code": "1"}, "interact", "", ""},
		{"mcp__fs__delete_file", map[string]any{"path": "/x"}, "mcp-destructive", "", ""},
		{"my_extension_tool", map[string]any{}, "unknown", "", ""},
	} {
		parsed, err := parsePiInput(piTestInput(t, project, tc.tool, tc.args))
		if err != nil {
			t.Fatalf("%s: %v", tc.tool, err)
		}
		if parsed.Tool != tc.wantTool || parsed.Agent != "pi" || parsed.ToolUseID != "call_1_2" || parsed.WorkDir != project {
			t.Fatalf("%s: got %+v", tc.tool, parsed)
		}
		if tc.key != "" && parsed.Params[tc.key] != tc.value {
			t.Fatalf("%s: %s = %v, want %q", tc.tool, tc.key, parsed.Params[tc.key], tc.value)
		}
	}
}

func TestPiRefusesMalformedInputAndWideGrep(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	project := filepath.Join(home, "project")
	for _, input := range []string{
		`{"tool":"bash","sessionID":"s","callID":"c","directory":"relative","args":{"command":"x"}}`,
		`{"tool":"bash","sessionID":"s","callID":"c","directory":"/tmp","args":{"command":""}}`,
		`{"tool":"read","sessionID":"s","callID":"c","directory":"/tmp","args":{"path":7}}`,
		`{"tool":"bash","sessionID":"s","callID":"c","directory":"/tmp","args":{"command":"x"},"extra":1}`,
		`{"tool":"","sessionID":"s","callID":"c","directory":"/tmp","args":{}}`,
	} {
		if _, err := parsePiInput(strings.NewReader(input)); err == nil {
			t.Fatalf("accepted %s", input)
		}
	}
	for _, root := range []string{"~", "..", "/"} {
		if _, err := parsePiInput(piTestInput(t, project, "grep", map[string]any{"pattern": "KEY", "path": root})); err == nil {
			t.Fatalf("grep rooted at %q was allowed", root)
		}
	}
}

func TestPiResolvePathMatchesPi(t *testing.T) {
	home, _ := os.UserHomeDir()
	cwd := t.TempDir()
	if got := piResolvePath("~", cwd, runtime.GOOS); got != filepath.Clean(home) {
		t.Fatalf("~ = %q", got)
	}
	if runtime.GOOS != "windows" {
		if got := piResolvePath("file:///etc/passwd", cwd, runtime.GOOS); got != "/etc/passwd" {
			t.Fatalf("file URL = %q", got)
		}
		return
	}
	for in, want := range map[string]string{
		"/c/Users/x/.env":   `C:\Users\x\.env`,
		"file:///C:/x/.env": `C:\x\.env`,
		"/":                 filepath.VolumeName(cwd) + `\`,
		`\Windows`:          filepath.VolumeName(cwd) + `\Windows`,
	} {
		if got := piResolvePath(in, cwd, "windows"); got != want {
			t.Fatalf("%q = %q, want %q", in, got, want)
		}
	}
}
