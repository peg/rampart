---
title: Local models
description: "Start Claude Code, Codex or OpenCode on a local model with Ollama, llama.cpp or LM Studio, with Rampart's checks passing first."
---

# Local models

`rampart launch` starts a coding agent on a local model with Rampart in front
of its tools:

```bash
rampart launch <agent> [--model <name>] [--base-url <url>] [-- agent args...]
```

| Model server | Command | Agents |
|---|---|---|
| [Ollama](../local-models/ollama.md) | `rampart launch claude --model qwen3-coder` | claude, codex, opencode, pi |
| [llama.cpp](../local-models/llama-cpp.md) | `rampart launch claude --base-url http://127.0.0.1:8080 --model local` | claude, codex |
| [LM Studio](../local-models/lm-studio.md) | `rampart launch codex --base-url http://127.0.0.1:1234 --model <model>` | claude, codex |

## What launch does

1. **Checks the model server answers.** Without `--base-url` that is Ollama,
   at `OLLAMA_HOST` or `127.0.0.1:11434`. It must list models at `/v1/models`. If nothing
   answers, launch stops: `no model server answered at <url>`.
2. **Protects the agent.** If Rampart's hooks are missing it installs them,
   the same as `rampart protect <agent>`, and starts the local policy service.
3. **Tests the hooks.** It runs the same safe test calls as
   `rampart verify <agent>`. Nothing is executed and no model is called. If
   any check fails, the agent is not started and launch exits with status 1.
4. **Turns on the agent's sandbox** where it has one (Claude Code on macOS,
   Linux and WSL2; Codex). `--no-sandbox` skips this. On Linux, Claude Code's
   sandbox needs `bubblewrap` and `socat`.
5. **Starts the agent.** With Ollama on `PATH` this is
   `ollama launch <agent> --model <name>`. Without Ollama, Codex falls back to
   `codex --oss`. With `--base-url`, launch points the agent at that server
   itself.

The agent's exit status becomes launch's exit status.

## Choosing a model

Use a model trained for tool calling, such as `qwen3-coder` or `gpt-oss:20b`.
Small models often call tools badly; that is a model problem, not a Rampart
one. Models with a `:cloud` suffix in Ollama run on Ollama's servers, not on
your machine.

## Limits

- The checks prove the hooks are installed and Rampart answers them
  correctly. They cannot see whether the running agent loaded them. Codex
  also needs you to trust the hook once in `/hooks`; see [Codex](codex-cli.md).
- Rampart checks tool calls. It does not inspect prompts or model output.
