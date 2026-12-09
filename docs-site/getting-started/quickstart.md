---
title: Quickstart
description: "Install Rampart, protect your agent, and start it on a local model."
---

# Quickstart

You need a coding agent (Claude Code, Codex, Pi or OpenCode) and a local model
server ([Ollama](../local-models/ollama.md), [llama.cpp](../local-models/llama-cpp.md)
or [LM Studio](../local-models/lm-studio.md)).

## 1. Install

```bash
brew install peg/tap/rampart
```

Or `curl -fsSL https://rampart.sh/install | sh` on macOS and Linux,
`irm https://rampart.sh/install.ps1 | iex` on Windows. See [Install](installation.md).

## 2. Protect

```bash
rampart protect
```

This finds the agents you have installed, adds Rampart's hooks to each,
starts the local policy service, and runs safe test calls to confirm the
hooks deny what they should. To protect one agent: `rampart protect claude-code`.

OpenCode is experimental and is not picked up here; `rampart launch opencode`
sets it up.

## 3. Launch

```bash
rampart launch claude --model qwen3-coder
```

Launch checks that the model server answers, installs the hooks if they are
missing, reruns the test calls, and only then starts the agent. With Ollama
installed it hands off to `ollama launch`. For llama.cpp or LM Studio, pass
the server URL:

```bash
rampart launch claude --base-url http://127.0.0.1:8080 --model local
```

Arguments after `--` go to the agent:

```bash
rampart launch codex --model gpt-oss:20b -- --sandbox read-only
```

## Check it works

Ask the agent to run `echo rampart-canary`. Rampart denies that command on
purpose. If the agent just prints `rampart-canary`, the hooks are not active;
see [Troubleshooting](troubleshooting.md).

Then, in another terminal:

```bash
rampart status      # protection, mode, today's decisions
rampart log -f      # live view of every decision
```

## Next

- [How it works](how-it-works.md)
- [Policy](../features/policy-engine.md): change what is allowed
- [Approvals](../features/approvals.md): what happens when a rule says `ask`
