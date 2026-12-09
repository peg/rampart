// Copyright 2026 The Rampart Authors
// Licensed under the Apache License, Version 2.0

package pi

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// The child stands in for `rampart hook --format pi`: it records what it was
// sent and answers with a fixed decision. Nothing is executed.
func TestMain(m *testing.M) {
	if mode := os.Getenv("RAMPART_PI_TEST_CHILD"); mode != "" {
		data, _ := io.ReadAll(os.Stdin)
		capture, _ := json.Marshal(struct {
			Arguments []string        `json:"arguments"`
			Payload   json.RawMessage `json:"payload"`
		}{os.Args[1:], data})
		if os.WriteFile(os.Getenv("RAMPART_PI_TEST_CAPTURE"), capture, 0o600) != nil {
			os.Exit(8)
		}
		switch mode {
		case "allow", "nonzero":
			fmt.Println(`{"decision":"allow"}`)
		case "deny":
			fmt.Println(`{"decision":"deny","reason":"policy reason marker"}`)
		case "malformed":
			fmt.Print(`{"decision":`)
		case "ask":
			fmt.Println(`{"decision":"ask"}`)
		}
		if mode == "nonzero" {
			os.Exit(7)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

const runner = `import { pathToFileURL } from "node:url";
const { default: extension } = await import(pathToFileURL(process.argv[2]).href);
const variant = process.argv[3];
let handler;
extension({ on: (name, fn) => { if (name === "tool_call") handler = fn; } });
const input = { path: "marker.txt", content: "marker", nested: { list: [{ value: "original" }] } };
if (variant === "getter") Object.defineProperty(input, "extra", { enumerable: true, get() { return "x"; } });
if (variant === "sparse") input.nested.list.length = 2;
if (variant === "proxy") input.nested = new Proxy(input.nested, {});
const event = { toolName: "write", toolCallId: "call_1/2", input };
const ctx = { cwd: process.argv[4], sessionManager: { getSessionId: () => "ses_1" } };
const pending = handler(event, ctx);
if (variant === "mutation") input.nested.list[0].value = "changed";
const result = await pending;
let frozen = false;
try { input.nested.list[0].value = "after"; } catch { frozen = true; }
process.stdout.write(JSON.stringify({ blocked: !!result?.block, reason: result?.reason ?? "", frozen }));
`

func TestExtensionBlocksUnlessRampartAllowsTheExactInput(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("Node.js is required to test the embedded extension")
	}
	if runtime.GOOS == "windows" {
		t.Skip("the test child is reached through a symlink")
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, child, variant, reason string
		blocked, called              bool
	}{
		{name: "allow freezes input", child: "allow", called: true},
		{name: "deny passes the policy reason", child: "deny", blocked: true, called: true, reason: "policy reason marker"},
		{name: "ask blocks", child: "ask", blocked: true, called: true, reason: "could not evaluate"},
		{name: "malformed reply blocks", child: "malformed", blocked: true, called: true, reason: "could not evaluate"},
		{name: "nonzero exit blocks", child: "nonzero", blocked: true, called: true, reason: "could not evaluate"},
		{name: "missing binary blocks", child: "missing", blocked: true, reason: "could not evaluate"},
		{name: "change during evaluation blocks", child: "allow", variant: "mutation", blocked: true, called: true, reason: "could not evaluate"},
		{name: "getter blocks without a call", child: "allow", variant: "getter", blocked: true, reason: "could not evaluate"},
		{name: "sparse array blocks", child: "allow", variant: "sparse", blocked: true, reason: "could not evaluate"},
		{name: "proxy blocks", child: "allow", variant: "proxy", blocked: true, reason: "could not evaluate"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			binary := filepath.Join(dir, "rampart ' \" $() ; marker")
			if tc.child != "missing" {
				if err := os.Symlink(self, binary); err != nil {
					t.Fatal(err)
				}
			}
			module, err := Extension.Render(binary)
			if err != nil {
				t.Fatal(err)
			}
			modulePath, runnerPath, capturePath := filepath.Join(dir, "ext.mjs"), filepath.Join(dir, "runner.mjs"), filepath.Join(dir, "capture.json")
			if os.WriteFile(modulePath, module, 0o600) != nil || os.WriteFile(runnerPath, []byte(runner), 0o600) != nil {
				t.Fatal("write fixtures")
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			command := exec.CommandContext(ctx, node, runnerPath, modulePath, tc.variant, dir)
			command.Env = append(os.Environ(), "RAMPART_PI_TEST_CHILD="+tc.child, "RAMPART_PI_TEST_CAPTURE="+capturePath)
			var stdout, stderr bytes.Buffer
			command.Stdout, command.Stderr = &stdout, &stderr
			if err := command.Run(); err != nil {
				t.Fatalf("runner: %v; %s", err, stderr.String())
			}
			var got struct {
				Blocked, Frozen bool
				Reason          string
			}
			if err := json.Unmarshal(stdout.Bytes(), &got); err != nil {
				t.Fatalf("decode %q: %v", stdout.String(), err)
			}
			if got.Blocked != tc.blocked || !strings.Contains(got.Reason, tc.reason) {
				t.Fatalf("got %+v, want blocked=%t reason containing %q", got, tc.blocked, tc.reason)
			}
			if !tc.blocked && !got.Frozen {
				t.Fatal("allowed input stayed mutable")
			}
			capture, err := os.ReadFile(capturePath)
			if !tc.called {
				if err == nil {
					t.Fatal("Rampart was called for input it should refuse first")
				}
				return
			}
			var recorded struct {
				Arguments []string
				Payload   struct {
					Tool, SessionID, CallID, Directory string
					Args                               map[string]any
				}
			}
			if err != nil || json.Unmarshal(capture, &recorded) != nil {
				t.Fatalf("read capture: %v", err)
			}
			if strings.Join(recorded.Arguments, " ") != "hook --format pi --mode enforce" ||
				recorded.Payload.Tool != "write" || recorded.Payload.SessionID != "ses_1" ||
				recorded.Payload.CallID != "call_1/2" || recorded.Payload.Directory != dir || recorded.Payload.Args["path"] != "marker.txt" {
				t.Fatalf("payload = %+v", recorded)
			}
		})
	}
}

func TestRenderNeedsAnAbsoluteBinary(t *testing.T) {
	if _, err := Extension.Render("rampart"); err == nil {
		t.Fatal("a relative executable would allow PATH shadowing")
	}
	data, err := Extension.Render(filepath.Join(t.TempDir(), "rampart"))
	if err != nil || !Extension.Managed(data) || bytes.Contains(data, []byte("__RAMPART_BINARY_JSON__")) {
		t.Fatalf("render: %v", err)
	}
}
