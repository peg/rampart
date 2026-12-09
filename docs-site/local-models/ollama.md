---
title: Ollama
description: "Run Claude Code, Codex, Pi or OpenCode on an Ollama model with Rampart checking every tool call."
---

# Ollama

Ollama is the default model server for `rampart launch`. Launch hands off to
`ollama launch`, which points the agent at Ollama for you.

## Install

Install Ollama from [ollama.com](https://ollama.com/download), or
`brew install ollama`. You need a version that has the `ollama launch`
command. Then pull a model that can call tools:

```bash
ollama pull qwen3-coder
```

## Start the server

The desktop app starts the server for you. Without it:

```bash
ollama serve
```

It listens on `127.0.0.1:11434`. Launch reads `OLLAMA_HOST` the same way
Ollama does, so if you moved the server, export the same `OLLAMA_HOST` before
running launch.

## Launch

```bash
rampart launch claude --model qwen3-coder
rampart launch codex --model gpt-oss:20b
rampart launch opencode --model qwen3-coder
rampart launch pi --model qwen3-coder
```

Launch runs `ollama launch <agent> --model <name>`. Arguments after `--` are
passed on, for example:

```bash
rampart launch claude --model qwen3-coder -- -p "explain this repo"
```

If `ollama` is not on `PATH`, Codex falls back to `codex --oss -m <name>`,
which also talks to Ollama. Claude Code, OpenCode and Pi need `ollama` on `PATH`,
or use `--base-url` with another server.

## Check it works

```bash
curl http://127.0.0.1:11434        # prints "Ollama is running"
ollama list                        # your model is listed
```

If the server is down, launch stops before starting anything:

```text
launch: no model server answered at http://127.0.0.1:11434; start Ollama (`ollama serve`), then rerun
```

Once the agent is running, ask it to run `echo rampart-canary`. Rampart
denies it. If the agent prints `rampart-canary` instead, the hooks are not
active; see [Troubleshooting](../getting-started/troubleshooting.md).

## Tips

- Coding agents send long prompts. If the agent loses track, raise Ollama's
  context length, for example `OLLAMA_CONTEXT_LENGTH=32768 ollama serve`.
- Models with a `:cloud` suffix run on Ollama's servers, not locally.
