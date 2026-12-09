// Copyright 2026 The Rampart Authors
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package cli

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var updateHookGolden = flag.Bool("update-hook-golden", false, "rewrite testdata/hook_golden files")

const hookGoldenPolicy = `version: "1"
default_action: allow
policies:
  - name: golden-deny
    match:
      tool: exec
    rules:
      - action: deny
        when:
          command_matches: ["golden-deny*"]
        message: "golden deny"
  - name: golden-ask
    match:
      tool: exec
    rules:
      - action: ask
        when:
          command_matches: ["golden-ask*"]
        message: "golden ask"
  - name: golden-ask-audit
    match:
      tool: exec
    rules:
      - action: ask
        ask:
          audit: true
        when:
          command_matches: ["golden-auditask*"]
        message: "golden audited ask"
  - name: golden-headless
    match:
      tool: exec
    rules:
      - action: ask
        ask:
          headless_only: true
        when:
          command_matches: ["golden-headless*"]
        message: "golden headless ask"
  - name: golden-response
    match:
      tool: exec
    rules:
      - action: deny
        when:
          response_matches: ["secret-[0-9]+"]
        message: "golden response"
`

// hookGoldenFormat holds representative host payloads for one --format value.
// pre and post receive a JSON-quoted command and an absolute working directory.
type hookGoldenFormat struct {
	pre  func(cmd, dir string) string
	post func(cmd, dir string) string
}

var hookGoldenFormats = map[string]hookGoldenFormat{
	"claude-code": {
		pre: func(cmd, dir string) string {
			return fmt.Sprintf(`{"session_id":"golden","cwd":%q,"hook_event_name":"PreToolUse","tool_name":"Bash","tool_use_id":"toolu_golden","tool_input":{"command":%s}}`, dir, cmd)
		},
		post: func(cmd, dir string) string {
			return fmt.Sprintf(`{"session_id":"golden","cwd":%q,"hook_event_name":"PostToolUse","tool_name":"Bash","tool_use_id":"toolu_golden","tool_input":{"command":%s},"tool_response":"output contains secret-42"}`, dir, cmd)
		},
	},
	"codex": {
		pre: func(cmd, dir string) string {
			return fmt.Sprintf(`{"session_id":"golden","turn_id":"golden","transcript_path":null,"cwd":%q,"hook_event_name":"PreToolUse","tool_name":"Bash","tool_use_id":"golden","tool_input":{"command":%s}}`, dir, cmd)
		},
		post: func(cmd, dir string) string {
			return fmt.Sprintf(`{"session_id":"golden","turn_id":"golden","transcript_path":null,"cwd":%q,"hook_event_name":"PostToolUse","tool_name":"Bash","tool_use_id":"golden","tool_input":{"command":%s},"tool_response":"output contains secret-42"}`, dir, cmd)
		},
	},
	"cline": {
		pre: func(cmd, dir string) string {
			return fmt.Sprintf(`{"clineVersion":"4","hookName":"PreToolUse","taskId":"golden","workspaceRoots":[%q],"preToolUse":{"toolName":"execute_command","parameters":{"command":%s}}}`, dir, cmd)
		},
		post: func(cmd, dir string) string {
			return fmt.Sprintf(`{"clineVersion":"4","hookName":"PostToolUse","taskId":"golden","workspaceRoots":[%q],"postToolUse":{"toolName":"execute_command","parameters":{"command":%s},"result":"output contains secret-42"}}`, dir, cmd)
		},
	},
	"gemini": {
		pre: func(cmd, dir string) string {
			return fmt.Sprintf(`{"session_id":"golden","cwd":%q,"hook_event_name":"BeforeTool","tool_name":"run_shell_command","tool_input":{"command":%s}}`, dir, cmd)
		},
		post: func(cmd, dir string) string {
			return fmt.Sprintf(`{"session_id":"golden","cwd":%q,"hook_event_name":"AfterTool","tool_name":"run_shell_command","tool_input":{"command":%s},"tool_response":{"llmContent":"output contains secret-42"}}`, dir, cmd)
		},
	},
	"antigravity": {
		pre: func(cmd, dir string) string {
			return fmt.Sprintf(`{"toolCall":{"name":"run_command","args":{"CommandLine":%s,"Cwd":%q}},"stepIdx":1,"conversationId":"golden","workspacePaths":[%q]}`, cmd, dir, dir)
		},
	},
	"copilot": {
		pre: func(cmd, dir string) string {
			return fmt.Sprintf(`{"session_id":"golden","cwd":%q,"hook_event_name":"PreToolUse","tool_name":"Bash","tool_use_id":"golden","tool_input":{"command":%s}}`, dir, cmd)
		},
		post: func(cmd, dir string) string {
			return fmt.Sprintf(`{"session_id":"golden","cwd":%q,"hook_event_name":"PostToolUse","tool_name":"Bash","tool_use_id":"golden","tool_input":{"command":%s},"tool_result":{"resultType":"success","textResultForLlm":"output contains secret-42"}}`, dir, cmd)
		},
	},
	"cursor": {
		pre: func(cmd, dir string) string {
			return fmt.Sprintf(`{"conversation_id":"golden","generation_id":"golden-generation","cwd":%q,"hook_event_name":"preToolUse","tool_name":"Shell","tool_use_id":"golden","tool_input":{"command":%s}}`, dir, cmd)
		},
	},
	"opencode": {
		pre: func(cmd, dir string) string {
			return fmt.Sprintf(`{"tool":"bash","sessionID":"golden","callID":"golden","directory":%q,"args":{"command":%s}}`, dir, cmd)
		},
	},
	"pi": {
		pre: func(cmd, dir string) string {
			return fmt.Sprintf(`{"tool":"bash","sessionID":"golden","callID":"golden","directory":%q,"args":{"command":%s}}`, dir, cmd)
		},
	},
}

// TestHookGolden pins the exact stdout, stderr and error of `rampart hook`
// for every --format value across allow, deny, ask (plain, audited, headless-only),
// monitor mode, response blocking and unparseable input. Installed agent
// hooks depend on these bytes. Regenerate with -update-hook-golden only for
// an intended protocol change.
func TestHookGolden(t *testing.T) {
	cases := []struct {
		name string
		mode string
		cmd  string
		post bool
		raw  string
	}{
		{name: "allow", mode: "enforce", cmd: "echo golden-allow"},
		{name: "deny", mode: "enforce", cmd: "golden-deny-me"},
		{name: "ask", mode: "enforce", cmd: "golden-ask-me"},
		{name: "ask_audit", mode: "enforce", cmd: "golden-auditask-me"},
		{name: "ask_headless_only", mode: "enforce", cmd: "golden-headless-me"},
		{name: "monitor_deny", mode: "monitor", cmd: "golden-deny-me"},
		{name: "post_block", mode: "enforce", cmd: "echo golden-post", post: true},
		{name: "invalid_input", mode: "enforce", raw: "{not json"},
		{name: "invalid_input_monitor", mode: "monitor", raw: "{not json"},
	}
	if len(hookFormats()) != len(hookGoldenFormats) {
		t.Fatalf("golden payloads cover %d formats, hook accepts %d", len(hookGoldenFormats), len(hookFormats()))
	}
	for _, format := range hookFormats() {
		payloads, ok := hookGoldenFormats[format]
		if !ok {
			t.Fatalf("no golden payload for --format %s", format)
		}
		t.Run(format, func(t *testing.T) {
			var got strings.Builder
			for _, tc := range cases {
				if tc.post && payloads.post == nil {
					continue
				}
				home := t.TempDir()
				testSetHome(t, home)
				for _, key := range []string{"RAMPART_URL", "RAMPART_SERVE_URL", "RAMPART_TOKEN", "RAMPART_RUN", "RAMPART_AGENT_DEPTH", "RAMPART_SESSION"} {
					t.Setenv(key, "")
				}
				workDir := filepath.Join(home, "work")
				if err := os.MkdirAll(workDir, 0o700); err != nil {
					t.Fatal(err)
				}
				policyPath := filepath.Join(home, "policy.yaml")
				if err := os.WriteFile(policyPath, []byte(hookGoldenPolicy), 0o600); err != nil {
					t.Fatal(err)
				}
				input := tc.raw
				if input == "" {
					quoted, _ := json.Marshal(tc.cmd)
					build := payloads.pre
					if tc.post {
						build = payloads.post
					}
					input = build(string(quoted), workDir)
				}
				var stdout, stderr string
				var runErr error
				osStderr := captureStderr(t, func() {
					stdout, stderr, runErr = runHookWithStdin(t, &rootOptions{configPath: policyPath}, input,
						"--mode", tc.mode,
						"--format", format,
						"--audit-dir", filepath.Join(home, "audit"),
						"--serve-url", "http://127.0.0.1:1",
					)
				})
				errText := "<nil>"
				if runErr != nil {
					errText = runErr.Error()
				}
				fmt.Fprintf(&got, "### %s\n--- stdout\n%s--- stderr\n%s--- os.Stderr\n%s--- error\n%s\n\n",
					tc.name, stdout, stderr, osStderr, errText)
			}
			path := filepath.Join("testdata", "hook_golden", format+".golden")
			if *updateHookGolden {
				if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(got.String()), 0o644); err != nil {
					t.Fatal(err)
				}
				return
			}
			want, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("read golden (run with -update-hook-golden to create): %v", err)
			}
			if got.String() != string(want) {
				t.Fatalf("hook output for --format %s changed.\n--- got\n%s\n--- want\n%s", format, got.String(), want)
			}
		})
	}
}

func TestHookGoldenRejectsUnknownOptions(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"--format", "nope"}, `hook: invalid format "nope" (must be claude-code, codex, cline, gemini, antigravity, copilot, cursor, opencode, or pi)`},
		{[]string{"--mode", "nope"}, `hook: invalid mode "nope" (must be enforce, monitor, or audit)`},
	} {
		home := t.TempDir()
		testSetHome(t, home)
		_, _, err := runHookWithStdin(t, &rootOptions{}, "{}", append(tc.args, "--audit-dir", filepath.Join(home, "audit"))...)
		if err == nil || err.Error() != tc.want {
			t.Fatalf("%v: err = %v, want %q", tc.args, err, tc.want)
		}
	}
}

// Every hook adapter belongs to an integration driver, so setup, verify and
// status know the host the hook serves.
func TestHookAdaptersMatchIntegrationDrivers(t *testing.T) {
	for _, format := range hookFormats() {
		if driver, ok := findIntegrationDriver(format); !ok || driver.ID != format {
			t.Errorf("--format %s has no integration driver with that ID", format)
		}
	}
}

// PostToolUseFailure guidance must point at commands that exist.
func TestHookPostToolUseFailureGuidance(t *testing.T) {
	home := t.TempDir()
	testSetHome(t, home)
	policyPath := filepath.Join(home, "policy.yaml")
	if err := os.WriteFile(policyPath, []byte(hookGoldenPolicy), 0o600); err != nil {
		t.Fatal(err)
	}
	payload := `{"session_id":"golden","hook_event_name":"PostToolUseFailure","tool_name":"Bash","tool_use_id":"toolu_golden","tool_input":{"command":"golden-deny-me"}}`
	stdout, _, err := runHookWithStdin(t, &rootOptions{configPath: policyPath}, payload, "--audit-dir", filepath.Join(home, "audit"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stdout, "`rampart log`") || strings.Contains(stdout, "rampart watch") {
		t.Fatalf("guidance = %s, want `rampart log` and no `rampart watch`", stdout)
	}
}
