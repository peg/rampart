---
title: Troubleshooting
description: "Fix common problems with rampart launch, local model servers, hooks that do not fire, and unexpected denials."
---

# Troubleshooting

Start here:

```bash
rampart doctor        # what is installed and configured
rampart verify --all  # safe test calls through each configured agent
rampart status        # mode and today's decisions
```

`verify` never runs the test commands and never calls a model. A pass means
the hook is installed and Rampart answers it correctly, not that the running
agent loaded it.

## `rampart launch` problems

**`no model server answered at <url>`.** Nothing replied at that address.
Start the server ([Ollama](../local-models/ollama.md),
[llama.cpp](../local-models/llama-cpp.md), [LM Studio](../local-models/lm-studio.md))
and check it with `curl <url>`. For Ollama, launch uses `OLLAMA_HOST` if set.

**`` `ollama` was not found on PATH ``.** Claude Code and OpenCode launch
through Ollama unless you pass `--base-url`. Install Ollama, or point
`--base-url` at llama.cpp or LM Studio.

**`--base-url is not supported for opencode`.** OpenCode reads its provider
from `opencode.json`. Add the provider there, run `rampart setup opencode`,
and start `opencode` yourself.

**`Claude Code was not found; install it first`.** Launch protects an agent
that is already installed. Install it, then rerun.

**`Claude Code's sandbox needs bubblewrap and socat`.** On Linux, install them
(`sudo apt install bubblewrap socat`) or pass `--no-sandbox`.

**`Codex needs you to trust Rampart's hooks once`.** Codex skips hooks you
have not reviewed. Run `codex`, type `/hooks`, trust the Rampart entries, quit,
and rerun the launch command it printed.

**`refusing to start <agent>`.** A protection check failed. The lines above
it say which. Run `rampart verify <agent>` for details, fix that, and rerun.

## The agent's commands are not checked {#commands-not-blocked}

Ask the agent to run `echo rampart-canary`. Rampart denies it on purpose. If
it runs:

1. Run `rampart protect <agent>` again, then restart the agent.
2. Codex: trust the hooks in `/hooks` (see above).
3. Cline CLI: do not use `--yolo`; it turns hooks off.
4. Run `rampart doctor` and read what it reports for that agent.

!!! warning "Found a way around a deny rule?"
    Report it privately as described in
    [SECURITY.md](https://github.com/peg/rampart/blob/main/SECURITY.md), not in
    a public issue.

## Something I need is blocked {#everything-blocked}

Read the denial reason, then ask Rampart which rule matched:

```bash
rampart policy explain "npm install example"
rampart test --tool read "/etc/shadow"
```

Neither command runs anything. If an `ask` rule keeps prompting for a command
you trust, `rampart allow "npm install *"` adds a rule. A deny rule still wins
over an allow. See [Customizing policy](../guides/customizing-policy.md).

To check a policy file you wrote:

```bash
rampart policy check ./policy.yaml
rampart --config ./policy.yaml test "git status"
```

## Claude Code reports a hook error {#hook-error-startup}

Check `rampart version` works in the shell that starts Claude Code. After
moving or upgrading the binary, refresh the hooks:

```bash
rampart protect claude-code
```

## `rampart: command not found` {#rampart-command-not-found}

Open a new terminal. Then check where your install method put the binary:

- Homebrew: `brew list peg/tap/rampart`
- Script: `/usr/local/bin` or `~/.local/bin`
- Windows: `~\.rampart\bin`
- Go: `$(go env GOPATH)/bin`, which must be on your `PATH`

## OpenClaw is not protected

Run `rampart protect openclaw` (add `--reinstall` to replace the plugin
files), then `openclaw plugins list`. OpenClaw blocks tool calls while the
Rampart service is down; check `rampart status`. See [OpenClaw](../integrations/openclaw.md).

## Still stuck? {#still-stuck}

[Search existing issues](https://github.com/peg/rampart/issues), or open a
short report with your Rampart and agent versions, OS, the step that failed,
and the error message.

[Report a bug](https://github.com/peg/rampart/issues/new?template=bug-report.yml){ .md-button .md-button--primary }

Reports are public. Leave out credentials, private paths, full logs, prompts
and config files.
