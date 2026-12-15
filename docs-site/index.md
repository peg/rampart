---
title: Documentation
description: "Rampart is a policy gate for AI coding agents running on local models. It checks each shell command, file access and fetch before it runs, and logs the decision."
hide:
  - navigation
  - toc
---

<p class="docs-eyebrow">Rampart documentation</p>

<div class="hero-title" markdown>

<span id="rampart"></span>

# A policy gate for coding agents on local models

</div>

<p class="hero-subtitle">Rampart checks every command, file access and fetch your agent makes before it runs. Deny, allow, or ask you first. Everything is logged.</p>

## Three commands

```bash
brew install peg/tap/rampart        # or: curl -fsSL https://rampart.sh/install | sh
rampart protect                     # install hooks for the agents you have
rampart launch claude --model qwen3-coder
```

`rampart launch` checks that your model server answers and that Rampart's
hooks block a test command, then starts the agent. If any check fails, the
agent does not start.

Supported agents for `launch`: `claude` (Claude Code), `codex`, `opencode`, `pi`.
Model servers: [Ollama](local-models/ollama.md),
[llama.cpp](local-models/llama-cpp.md), [LM Studio](local-models/lm-studio.md).

Windows: `irm https://rampart.sh/install.ps1 | iex`, then see
[Windows](guides/windows.md). Other install methods: [Install](getting-started/installation.md).

## Why

Local models are easier to steer with prompt injection and more likely to
make surprising tool calls than hosted models. Rampart puts a fixed policy in
front of the agent's tools, so a bad suggestion from the model still cannot
read `~/.ssh`, pipe a download into a shell, or delete your home directory.

Rampart is not a sandbox. It sees what the agent's hooks show it.
`rampart launch` also turns on the agent's own sandbox where it has one.
See [How it works](getting-started/how-it-works.md) and
[Use with a sandbox](guides/sandbox.md).

## Next

- [Quickstart](getting-started/quickstart.md): the three commands, with what to expect
- [Local models](integrations/local-models.md): Ollama, llama.cpp, LM Studio
- [Policy](features/policy-engine.md): what is blocked by default, and how to change it
- [Approvals and audit](features/approvals.md): approve held calls, read the log
- [Other agents](integrations/index.md): Cursor, Cline, Copilot, OpenClaw, MCP servers
- [Troubleshooting](getting-started/troubleshooting.md)
