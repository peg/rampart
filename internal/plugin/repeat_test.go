package plugin_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/peg/rampart/internal/plugin/opencode"
	"github.com/peg/rampart/internal/plugin/pi"
)

// Each runner sends one refused call four times, then a different one, then
// the first again after a new user message. It prints one letter per call:
// p for the plain reason, r for the reason with the "do not repeat" note, and
// S when the agent was stopped.
const piRepeats = `
const on = {};
let stopped = false;
plugin({ on: (name, fn) => { on[name] = fn; } });
send = async (path) => {
  stopped = false;
  const ctx = { cwd: process.cwd(), abort: () => { stopped = true; }, ui: { notify() {} } };
  const { reason } = await on.tool_call({ toolName: "write", toolCallId: "c", input: { path } }, ctx);
  return [reason, stopped];
};
prompt = () => on.before_agent_start();
`

const openCodeRepeats = `
let stopped = "";
const hooks = await plugin.server({ directory: process.cwd(), client: { session: { abort: async ({ path }) => { stopped = path.id; } } } });
send = async (path) => {
  stopped = "";
  try { await hooks["tool.execute.before"]({ tool: "write", sessionID: "ses", callID: "c" }, { args: { path } }); }
  catch (error) { return [error.message, stopped === "ses"]; }
};
prompt = () => hooks["chat.message"]({ sessionID: "ses" });
`

func TestRepeatedRefusalsStopTheAgent(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil || runtime.GOOS == "windows" {
		t.Skip("needs Node.js and a POSIX shell")
	}
	dir := t.TempDir()
	binary := filepath.Join(dir, "rampart")
	if err := os.WriteFile(binary, []byte("#!/bin/sh\ncat >/dev/null\necho '{\"decision\":\"deny\",\"reason\":\"no\"}'\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, setup string
		render      func(string) ([]byte, error)
	}{
		{"pi", piRepeats, pi.Extension.Render},
		{"opencode", openCodeRepeats, opencode.Render},
	} {
		t.Run(tc.name, func(t *testing.T) {
			module, err := tc.render(binary)
			if err != nil {
				t.Fatal(err)
			}
			modulePath, runnerPath := filepath.Join(dir, tc.name+".mjs"), filepath.Join(dir, tc.name+"-run.mjs")
			runner := "const { default: plugin } = await import(process.argv[2]);\nlet send, prompt;" + tc.setup + `
let out = "";
const step = async (path) => {
  const [reason, stop] = await send(path);
  out += !reason.includes("blocked this tool call: no") ? "?" : stop ? "S" : reason.includes("Do not send it again") ? "r" : "p";
};
for (const path of ["a", "a", "a", "a", "b"]) await step(path);
await prompt();
await step("a");
process.stdout.write(out);
`
			if os.WriteFile(modulePath, module, 0o600) != nil || os.WriteFile(runnerPath, []byte(runner), 0o600) != nil {
				t.Fatal("write fixtures")
			}
			out, err := exec.Command(node, runnerPath, modulePath).CombinedOutput()
			if err != nil || strings.TrimSpace(string(out)) != "prSSpp" {
				t.Fatalf("got %q, %v; want prSSpp", out, err)
			}
		})
	}
}
