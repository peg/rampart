---
title: llama.cpp
description: "Run Claude Code or Codex on a llama.cpp llama-server model with Rampart checking every tool call."
---

# llama.cpp

Point `rampart launch` at `llama-server` with `--base-url`.

## Install

```bash
brew install llama.cpp
```

Or download a release from
[github.com/ggml-org/llama.cpp](https://github.com/ggml-org/llama.cpp/releases).
You need a recent build: Claude Code needs the Anthropic Messages endpoint
(`/v1/messages`) and Codex needs the OpenAI Responses endpoint
(`/v1/responses`).

## Start the server

```bash
llama-server --jinja -c 32768 --port 8080 -m ./model.gguf
```

Or let it download a model from Hugging Face:

```bash
llama-server --jinja -c 32768 --port 8080 -hf ggml-org/gpt-oss-20b-GGUF
```

- `--jinja` is required for tool calls.
- `-c` sets the context size. Coding agents send long prompts; small
  contexts fail in confusing ways.

## Launch

```bash
rampart launch claude --base-url http://127.0.0.1:8080 --model local
rampart launch codex  --base-url http://127.0.0.1:8080 --model local
```

`llama-server` serves the one model it loaded, so the `--model` name is a
label the agent sends along.

- **Claude Code:** launch sets `ANTHROPIC_BASE_URL` to the server, a
  placeholder `ANTHROPIC_AUTH_TOKEN`, and clears `ANTHROPIC_API_KEY`, so a real
  Anthropic key is never sent to the local server.
- **Codex:** launch adds a `local` model provider for this run only with `-c`
  flags (adding `/v1` to the URL if missing). Your `config.toml` is not changed.
- **OpenCode:** `--base-url` is not supported. Add an OpenAI-compatible
  provider for the server in `opencode.json`, run `rampart setup opencode`,
  then start `opencode` yourself.
- **Pi:** `--base-url` is not supported. Add the server to Pi's `models.json`
  (or use Pi's `/llama` command), run `rampart protect pi`, then start `pi`.

## Check it works

```bash
curl http://127.0.0.1:8080/health   # {"status":"ok"} once the model is loaded
```

Launch checks that something answers at the `--base-url` before it does
anything else. If nothing does:

```text
launch: no model server answered at http://127.0.0.1:8080; start llama-server or LM Studio's local server there, then rerun
```

Once the agent is running, ask it to run `echo rampart-canary`. Rampart
denies it. If the agent prints `rampart-canary`, the hooks are not active;
see [Troubleshooting](../getting-started/troubleshooting.md).

## Problems

- **HTTP 500 from Codex:** some chat templates reject Codex's second system
  message. Use the model's tool-calling template
  (`--chat-template-file <file>`).
- **Tool calls appear as plain text:** you left out `--jinja`, or the model
  was not trained for tool calls.
