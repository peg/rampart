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
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"
)

func fakeLookPath(found ...string) func(string) (string, error) {
	return func(name string) (string, error) {
		for _, f := range found {
			if f == name {
				return "/usr/bin/" + name, nil
			}
		}
		return "", os.ErrNotExist
	}
}

type launchRecorder struct {
	protectErr error
	protected  string
	ran        bool
	bin        string
	args       []string
	env        []string
}

func (r *launchRecorder) deps(onPath ...string) launchDeps {
	return launchDeps{
		lookPath: fakeLookPath(onPath...),
		protect: func(_ *cobra.Command, _ *rootOptions, d integrationDriver, _ string, _ time.Duration) error {
			r.protected = d.ID
			return r.protectErr
		},
		run: func(_ *cobra.Command, bin string, args, env []string) error {
			r.ran, r.bin, r.args, r.env = true, bin, args, env
			return nil
		},
	}
}

func runLaunch(t *testing.T, deps launchDeps, args ...string) (string, error) {
	t.Helper()
	out, _, err := runLaunchWithServer(t, nil, deps, args...)
	return out, err
}

// runLaunchWithServer runs launch with the model server check answering
// serverErr, and returns the URL that was checked.
func runLaunchWithServer(t *testing.T, serverErr error, deps launchDeps, args ...string) (string, string, error) {
	t.Helper()
	var probed string
	orig := listModels
	listModels = func(_ context.Context, url string) ([]string, error) {
		probed = url
		return []string{"qwen3-coder:latest", "gpt-oss:20b", "local", "m"}, serverErr
	}
	t.Cleanup(func() { listModels = orig })
	var out, errOut bytes.Buffer
	cmd := newLaunchCmdWith(&rootOptions{}, deps)
	cmd.SetOut(&out)
	cmd.SetErr(&errOut)
	cmd.SetArgs(args)
	err := cmd.Execute()
	return out.String() + errOut.String(), probed, err
}

func TestLaunchArgumentMapping(t *testing.T) {
	tests := []struct {
		name     string
		onPath   []string
		args     []string
		wantBin  string
		wantArgs []string
		wantErr  string
	}{
		{"claude via ollama", []string{"ollama"}, []string{"claude"}, "ollama", []string{"launch", "claude"}, ""},
		{"claude-code id with model", []string{"ollama"}, []string{"claude-code", "--model", "qwen3-coder"}, "ollama", []string{"launch", "claude", "--model", "qwen3-coder"}, ""},
		{"claude passthrough", []string{"ollama"}, []string{"claude", "--model", "m", "--", "-p", "hi"}, "ollama", []string{"launch", "claude", "--model", "m", "--", "-p", "hi"}, ""},
		{"codex via ollama", []string{"ollama", "codex"}, []string{"codex", "--model", "gpt-oss:20b"}, "ollama", []string{"launch", "codex", "--model", "gpt-oss:20b"}, ""},
		{"codex fallback", []string{"codex"}, []string{"codex", "--model", "gpt-oss:20b", "--", "--sandbox", "read-only"}, "codex", []string{"--oss", "-m", "gpt-oss:20b", "--sandbox", "read-only"}, ""},
		{"codex fallback no model", []string{"codex"}, []string{"codex"}, "codex", []string{"--oss"}, ""},
		{"opencode via ollama", []string{"ollama"}, []string{"opencode", "--model", "qwen3-coder"}, "ollama", []string{"launch", "opencode", "--model", "qwen3-coder"}, ""},
		{"opencode without ollama", []string{"opencode"}, []string{"opencode"}, "", nil, "start it directly"},
		{"pi without ollama", []string{"pi"}, []string{"pi"}, "", nil, "start it directly"},
		{"claude on a llama.cpp server", []string{"ollama", "claude"}, []string{"claude", "--base-url", "http://127.0.0.1:8899/", "--model", "offrail-27b"}, "claude", []string{"--model", "offrail-27b"}, ""},
		{"codex on a llama.cpp server", []string{"codex"}, []string{"codex", "--base-url", "http://127.0.0.1:8899", "--", "--sandbox", "read-only"}, "codex", []string{"-c", `model_provider="local"`, "-c", `model_providers.local={ name = "Local model", base_url = "http://127.0.0.1:8899/v1", wire_api = "responses" }`, "--sandbox", "read-only"}, ""},
		{"opencode with base url", []string{"opencode"}, []string{"opencode", "--base-url", "http://127.0.0.1:1234"}, "", nil, "--base-url is not supported for opencode"},
		{"base url without scheme", []string{"claude"}, []string{"claude", "--base-url", "127.0.0.1:8899"}, "", nil, "must start with http://"},
		{"base url agent missing", nil, []string{"claude", "--base-url", "http://127.0.0.1:8899"}, "", nil, "`claude` was not found"},
		{"claude without ollama", nil, []string{"claude"}, "", nil, "or pass --base-url"},
		{"codex with nothing installed", nil, []string{"codex"}, "", nil, "neither `ollama` nor `codex`"},
		{"unknown agent", []string{"ollama"}, []string{"cursor"}, "", nil, "unsupported agent \"cursor\" (supported: claude, codex, opencode, pi)"},
		{"flag-like model", []string{"ollama"}, []string{"claude", "--model=--yes"}, "", nil, "invalid --model"},
		{"two agents", []string{"ollama"}, []string{"claude", "codex"}, "", nil, "expected exactly one agent"},
		{"no agent", []string{"ollama"}, []string{"--", "claude"}, "", nil, "expected exactly one agent"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := &launchRecorder{}
			// Sandbox arguments are covered by TestLaunchTurnsOnAgentSandbox.
			_, err := runLaunch(t, rec.deps(tt.onPath...), append([]string{"--no-sandbox"}, tt.args...)...)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("err = %v, want %q", err, tt.wantErr)
				}
				if rec.protected != "" || rec.ran {
					t.Fatalf("protect/run reached on invalid input (protected=%q ran=%v)", rec.protected, rec.ran)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !rec.ran || rec.bin != tt.wantBin || !reflect.DeepEqual(rec.args, tt.wantArgs) {
				t.Fatalf("ran %v %q %q, want %q %q", rec.ran, rec.bin, rec.args, tt.wantBin, tt.wantArgs)
			}
		})
	}
}

func TestLaunchRefusesWhenProtectionFails(t *testing.T) {
	rec := &launchRecorder{protectErr: errors.New("verification did not pass (1 failed, 0 unverified of 3 checks)")}
	out, err := runLaunch(t, rec.deps("ollama"), "--no-sandbox", "claude", "--model", "qwen3-coder")
	if ExitCode(err) != 1 {
		t.Fatalf("exit = %d (%v), want 1", ExitCode(err), err)
	}
	if rec.protected != "claude-code" {
		t.Fatalf("protect called for %q, want claude-code", rec.protected)
	}
	if rec.ran {
		t.Fatal("agent was started although protection failed")
	}
	if !strings.Contains(out, "refusing to start Claude Code") || !strings.Contains(out, "1 failed") {
		t.Fatalf("output missing refusal reason:\n%s", out)
	}
}

// With the real protection step and no agent installed, protection cannot be
// confirmed, so the agent must never be executed.
func TestLaunchRealProtectionNeverExecsUnconfirmedAgent(t *testing.T) {
	testSetHome(t, t.TempDir())
	t.Setenv("PATH", t.TempDir())
	ran := false
	deps := launchDeps{
		lookPath: fakeLookPath("ollama"),
		protect:  protectForLaunch,
		run:      func(*cobra.Command, string, []string, []string) error { ran = true; return nil },
	}
	out, err := runLaunch(t, deps, "codex")
	if err == nil || ran {
		t.Fatalf("err = %v ran = %v, want refusal without exec", err, ran)
	}
	if !strings.Contains(out, "refusing to start Codex") {
		t.Fatalf("output missing refusal:\n%s", out)
	}
}

func TestLaunchVerificationErrorFailsClosed(t *testing.T) {
	tests := []struct {
		name    string
		summary verificationSummary
		wantErr bool
	}{
		{"all pass", verificationSummary{Checks: 3, Passed: 3}, false},
		{"failed", verificationSummary{Checks: 3, Passed: 2, Failed: 1}, true},
		{"unverified", verificationSummary{Checks: 3, Passed: 2, Unverified: 1}, true},
		{"no checks", verificationSummary{}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := launchVerificationError(verificationReport{Summary: tt.summary})
			if (err != nil) != tt.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

// Launch is an explicit opt-in, so an experimental integration such as
// OpenCode is not refused for being experimental.
func TestLaunchAllowsExperimentalIntegration(t *testing.T) {
	skipOnWindows(t, "OpenCode integration is Linux and macOS only")
	testSetHome(t, t.TempDir())
	t.Setenv("PATH", t.TempDir())
	driver, _, err := resolveLaunchTarget("opencode")
	if err != nil {
		t.Fatal(err)
	}
	cmd := &cobra.Command{}
	cmd.SetContext(context.Background())
	err = protectForLaunch(cmd, &rootOptions{}, driver, "", time.Second)
	if err == nil || strings.Contains(err.Error(), "experimental") || !strings.Contains(err.Error(), "not found") {
		t.Fatalf("err = %v, want not-found refusal", err)
	}
}

func TestLaunchClaudeOnLocalServerKeepsAnthropicKeyHome(t *testing.T) {
	rec := &launchRecorder{}
	if _, err := runLaunch(t, rec.deps("claude"), "--no-sandbox", "claude", "--base-url", "http://127.0.0.1:8899/v1"); err != nil {
		t.Fatal(err)
	}
	want := []string{"ANTHROPIC_BASE_URL=http://127.0.0.1:8899", "ANTHROPIC_AUTH_TOKEN=local", "ANTHROPIC_API_KEY="}
	if !reflect.DeepEqual(rec.env, want) {
		t.Fatalf("env = %q, want %q", rec.env, want)
	}
}

func TestLaunchTurnsOnAgentSandbox(t *testing.T) {
	claude := claudeSandbox("linux", nil)
	if len(claude) != 2 || claude[0] != "--settings" ||
		!strings.Contains(claude[1], `"failIfUnavailable":true`) || !strings.Contains(claude[1], `"~/.ssh"`) {
		t.Fatalf("claude sandbox args = %q", claude)
	}
	for name, got := range map[string][]string{
		"claude on native Windows":  claudeSandbox("windows", nil),
		"claude with own settings":  claudeSandbox("darwin", []string{"--settings", "x.json"}),
		"codex with own sandbox":    codexSandbox("linux", []string{"--sandbox=read-only"}),
		"codex with sandbox bypass": codexSandbox("linux", []string{"--dangerously-bypass-approvals-and-sandbox"}),
	} {
		if got != nil {
			t.Errorf("%s: got %q, want no sandbox args", name, got)
		}
	}
	if got := codexSandbox("windows", nil); !reflect.DeepEqual(got, []string{"--sandbox", "workspace-write"}) {
		t.Errorf("codex sandbox args = %q", got)
	}

	// Claude Code's Linux sandbox needs bubblewrap and socat; launch says so
	// before starting rather than letting Claude Code exit.
	driver, target, err := resolveLaunchTarget("claude")
	if err != nil {
		t.Fatal(err)
	}
	cmd := &cobra.Command{}
	if _, err := sandboxArgs(cmd, driver, target, "linux", nil, fakeLookPath("socat")); err == nil || !strings.Contains(err.Error(), "bubblewrap") {
		t.Fatalf("missing bwrap: err = %v, want bubblewrap hint", err)
	}
	if got, err := sandboxArgs(cmd, driver, target, "linux", nil, fakeLookPath("bwrap", "socat")); err != nil || len(got) != 2 {
		t.Fatalf("with bwrap and socat: args = %q err = %v", got, err)
	}

	rec := &launchRecorder{}
	if _, err := runLaunch(t, rec.deps("codex"), "codex"); err != nil {
		t.Fatal(err)
	}
	if want := []string{"--oss", "--sandbox", "workspace-write"}; !reflect.DeepEqual(rec.args, want) {
		t.Fatalf("codex launch args = %q, want %q", rec.args, want)
	}
}

// Codex hooks can only be trusted from inside Codex, so when that is the only
// failing check launch says how, with the exact command to rerun, and still
// does not start Codex.
func TestLaunchExplainsCodexTrustAndRefuses(t *testing.T) {
	rec := &launchRecorder{protectErr: errCodexHooksUntrusted}
	out, err := runLaunch(t, rec.deps("ollama", "codex"), "codex", "--model", "gpt-oss:20b", "--", "-c", "a b")
	if ExitCode(err) != 1 || rec.ran {
		t.Fatalf("exit = %d ran = %v, want 1 without starting Codex", ExitCode(err), rec.ran)
	}
	for _, want := range []string{
		"Codex needs you to trust Rampart's hooks once",
		"Type /hooks and trust the Rampart entries",
		"rerun `rampart launch codex --model gpt-oss:20b -- -c 'a b'`",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("output missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "Fix the checks above") {
		t.Fatalf("trust gap should not point at checks that were not printed:\n%s", out)
	}
}

func TestReportLaunchVerification(t *testing.T) {
	check := func(id string, status verificationStatus) verificationCheck {
		return verificationCheck{ID: id, Name: id, Status: status}
	}
	pass := verificationReport{Target: "codex", Summary: verificationSummary{Checks: 2, Passed: 2},
		Checks: []verificationCheck{check("a", verificationPass), check("b", verificationPass)}}
	trustOnly := verificationReport{Target: "codex", Summary: verificationSummary{Checks: 2, Passed: 1, Failed: 1},
		Checks: []verificationCheck{check("a", verificationPass), check("codex-hook-trust", verificationFail)}}
	trustAndMore := verificationReport{Target: "codex", Summary: verificationSummary{Checks: 2, Failed: 2},
		Checks: []verificationCheck{check("a", verificationFail), check("codex-hook-trust", verificationFail)}}
	trustAndUnverified := verificationReport{Target: "codex", Summary: verificationSummary{Checks: 2, Failed: 1, Unverified: 1},
		Checks: []verificationCheck{check("a", verificationUnverified), check("codex-hook-trust", verificationFail)}}

	var out bytes.Buffer
	if err := reportLaunchVerification(&out, pass); err != nil || out.String() != "✓ Rampart verified (2/2 checks)\n" {
		t.Fatalf("pass: err = %v output = %q, want one line", err, out.String())
	}
	out.Reset()
	if err := reportLaunchVerification(&out, trustOnly); !errors.Is(err, errCodexHooksUntrusted) || out.Len() != 0 {
		t.Fatalf("trust only: err = %v output = %q", err, out.String())
	}
	for name, report := range map[string]verificationReport{"trust and another failure": trustAndMore, "trust and unverified": trustAndUnverified} {
		out.Reset()
		err := reportLaunchVerification(&out, report)
		if err == nil || errors.Is(err, errCodexHooksUntrusted) || !strings.Contains(out.String(), "Rampart boundary verification") {
			t.Fatalf("%s: err = %v, want full report and failure:\n%s", name, err, out.String())
		}
	}
}

// Launch checks the model server before anything else runs, so a stopped
// server is one clear line rather than a confusing agent failure, and names
// the server on success.
func TestLaunchChecksModelServer(t *testing.T) {
	t.Setenv("OLLAMA_HOST", "")
	tests := []struct {
		name, ollamaHost string
		onPath, args     []string
		wantURL, wantOK  string
		wantDown         string
	}{
		{"ollama", "", []string{"ollama"}, []string{"claude", "--model", "qwen3-coder"},
			"http://127.0.0.1:11434", "rampart: protecting Claude Code with qwen3-coder via Ollama\n",
			"launch: no model server answered at http://127.0.0.1:11434; start Ollama (`ollama serve`), then rerun"},
		{"OLLAMA_HOST", "0.0.0.0:11500/", []string{"ollama"}, []string{"opencode"},
			"http://0.0.0.0:11500", "rampart: protecting OpenCode with Ollama\n", "start Ollama"},
		{"codex --oss", "", []string{"codex"}, []string{"codex", "--model", "gpt-oss:20b"},
			"http://127.0.0.1:11434", "rampart: protecting Codex with gpt-oss:20b via Ollama\n", "start Ollama"},
		{"llama.cpp", "", []string{"claude"}, []string{"claude", "--base-url", "http://127.0.0.1:8080/", "--model", "local"},
			"http://127.0.0.1:8080", "rampart: protecting Claude Code with local via http://127.0.0.1:8080\n",
			"launch: no model server answered at http://127.0.0.1:8080; start llama-server or LM Studio's local server there, then rerun"},
	}
	for _, host := range []string{"localhost", "example.com:8000", ":11500", "https://ollama.lan", "http://[::1]:9000/x", " \"10.0.0.2\" "} {
		tests = append(tests, struct {
			name, ollamaHost string
			onPath, args     []string
			wantURL, wantOK  string
			wantDown         string
		}{"OLLAMA_HOST " + host, host, []string{"ollama"}, []string{"opencode"}, map[string]string{
			"localhost":           "http://localhost:11434",
			"example.com:8000":    "http://example.com:8000",
			":11500":              "http://127.0.0.1:11500",
			"https://ollama.lan":  "https://ollama.lan:443",
			"http://[::1]:9000/x": "http://[::1]:9000",
			" \"10.0.0.2\" ":      "http://10.0.0.2:11434",
		}[host], "rampart: protecting OpenCode with Ollama\n", "start Ollama"})
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("OLLAMA_HOST", tt.ollamaHost)
			args := append([]string{"--no-sandbox"}, tt.args...)
			rec := &launchRecorder{}
			out, probed, err := runLaunchWithServer(t, nil, rec.deps(tt.onPath...), args...)
			if err != nil || !rec.ran || probed != tt.wantURL+"/v1/models" || !strings.HasSuffix(out, tt.wantOK) {
				t.Fatalf("up: err = %v ran = %v probed = %q output:\n%s", err, rec.ran, probed, out)
			}
			rec = &launchRecorder{}
			_, _, err = runLaunchWithServer(t, errors.New("connection refused"), rec.deps(tt.onPath...), args...)
			if err == nil || !strings.Contains(err.Error(), tt.wantDown) || rec.protected != "" || rec.ran {
				t.Fatalf("down: err = %v protected = %q ran = %v, want %q before protecting", err, rec.protected, rec.ran, tt.wantDown)
			}
		})
	}
}

// Launch asks the server for its model list, which Ollama, llama.cpp and LM
// Studio all serve at /v1/models, so a port where some other service answers
// fails before the agent starts. A model the server does not list is only a
// warning, because servers resolve aliases.
func TestLaunchProbesModelList(t *testing.T) {
	notFound := func(w http.ResponseWriter, r *http.Request) { http.NotFound(w, r) }
	// Rampart serve: its approvals page at / and a JSON 404 elsewhere.
	serve := func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			_, _ = w.Write([]byte("<html>Rampart approvals</html>"))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"error":"not found"}`))
	}
	models := func(ids ...string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/v1/models" {
				http.NotFound(w, r)
				return
			}
			body := `{"object":"list","data":[`
			for i, id := range ids {
				if i > 0 {
					body += ","
				}
				body += `{"id":"` + id + `","object":"model"}`
			}
			_, _ = w.Write([]byte(body + "]}"))
		}
	}
	tests := []struct {
		name     string
		handler  http.HandlerFunc
		ollama   bool
		model    string
		wantErr  string
		wantWarn bool
	}{
		{"404 everywhere", notFound, false, "local", "/v1/models did not return a model list", false},
		{"rampart serve", serve, false, "local", "/v1/models did not return a model list", false},
		{"rampart serve as OLLAMA_HOST", serve, true, "qwen3-coder", "/v1/models did not return a model list", false},
		{"ollama", models("qwen3-coder:latest", "gpt-oss:20b"), true, "qwen3-coder", "", false},
		{"openai-compatible", models("qwen/qwen3-coder-30b", "local"), false, "local", "", false},
		{"llama.cpp ignores the name", models("gpt-oss-20b.gguf"), false, "local", "", false},
		{"missing model", models("gpt-oss:20b"), true, "qwen3-coder", "", true},
		{"missing model at base URL", models("a", "b"), false, "local", "", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := httptest.NewServer(tt.handler)
			defer srv.Close()
			args := []string{"--no-sandbox", "claude", "--model", tt.model}
			t.Setenv("OLLAMA_HOST", "")
			if tt.ollama {
				t.Setenv("OLLAMA_HOST", srv.URL)
			} else {
				args = append(args, "--base-url", srv.URL+"/v1")
			}
			rec := &launchRecorder{}
			var out bytes.Buffer
			cmd := newLaunchCmdWith(&rootOptions{}, rec.deps("ollama", "claude"))
			cmd.SetOut(&out)
			cmd.SetErr(&out)
			cmd.SetArgs(args)
			err := cmd.Execute()
			if tt.wantErr != "" {
				want := srv.URL + tt.wantErr
				if err == nil || !strings.Contains(err.Error(), want) || strings.Contains(err.Error(), "\n") || rec.protected != "" || rec.ran {
					t.Fatalf("err = %v protected = %q ran = %v, want one line containing %q before protecting", err, rec.protected, rec.ran, want)
				}
				return
			}
			if err != nil || !rec.ran {
				t.Fatalf("err = %v ran = %v output:\n%s", err, rec.ran, out.String())
			}
			if warned := strings.Contains(out.String(), `does not list model "`+tt.model+`"`); warned != tt.wantWarn {
				t.Fatalf("warned = %v, want %v; output:\n%s", warned, tt.wantWarn, out.String())
			}
		})
	}
}
