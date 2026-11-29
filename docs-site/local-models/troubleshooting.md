---
title: Local model troubleshooting
description: "Fix rampart launch problems with Ollama, llama.cpp and LM Studio: server not reachable, wrong port, no tool calling, context too small."
---

# Local model troubleshooting

Before it starts the agent, `rampart launch` checks two things: that the model
server lists its models at `/v1/models`, and that Rampart's hooks pass the
same safe checks as `rampart verify <agent>`. It does not load the model, call
it, or check what it can do. If `--model` is not in the server's list, launch
prints a warning and starts the agent anyway, because servers accept aliases.
There is no warning when a `--base-url` server lists a single model, since
`llama-server` serves its one model under any name. Problems with the model itself show up only once
the agent is running.

## The model server is not reachable

```text
launch: no model server answered at http://127.0.0.1:11434; start Ollama (`ollama serve`), then rerun
```

Launch sent a `GET` to `/v1/models` at that address and got no reply within
2 seconds. Start the server and check it with `curl`:

| Server | Start | Default address | Check |
|---|---|---|---|
| Ollama | `ollama serve` or the desktop app | `127.0.0.1:11434` | `curl http://127.0.0.1:11434/v1/models` |
| llama.cpp | `llama-server ... --port 8080` | `127.0.0.1:8080` | `curl http://127.0.0.1:8080/v1/models` |
| LM Studio | `lms server start` or **Developer → Start server** | `127.0.0.1:1234` | `curl http://127.0.0.1:1234/v1/models` |

Without `--base-url`, launch uses Ollama. With `--base-url`, it uses that URL,
which must start with `http://` or `https://`.

## The wrong port

- **Ollama:** launch reads `OLLAMA_HOST` the way Ollama does. Export the same
  value in the shell where you run launch. With no scheme the port defaults to
  `11434`; with `http://` and no port it is `80`, and with `https://` it is
  `443`.
- **llama.cpp and LM Studio:** pass the port the server prints at startup,
  for example `--base-url http://127.0.0.1:1234` for LM Studio. A trailing
  `/v1` is fine either way: launch strips it for Claude Code and adds it for
  Codex.
- **Another service on that port** (Rampart's own `serve` uses `9090`) fails
  the check:

  ```text
  launch: http://127.0.0.1:9090/v1/models did not return a model list; is http://127.0.0.1:9090 the model server's address?
  ```

- A server too old to have the endpoint the agent needs (`/v1/messages` for
  Claude Code, `/v1/responses` for Codex) passes the check, and the agent's
  first model request fails.

## The model does not call tools

Symptoms: the agent prints the command it would run as plain text, or answers
without running anything. Rampart checks tool calls, so with no tool calls it
has nothing to check and the audit log (`rampart log`) stays empty.

- **Ollama:** `ollama show <model>` lists `tools` under Capabilities for models
  that can call tools. Try `qwen3-coder` or `gpt-oss:20b`.
- **llama.cpp:** start `llama-server` with `--jinja`. Without it, tool calls
  come back as text.
- **LM Studio:** pick a model it marks as supporting tool use.

Small models often call tools badly even when they support them.

## The context is too small

Coding agents send long system prompts and tool definitions. A small context
window cuts them off, and the agent forgets its tools, repeats itself, or
stops mid-task. Raise it on the server:

- **Ollama:** `OLLAMA_CONTEXT_LENGTH=32768 ollama serve`
- **llama.cpp:** `llama-server -c 32768 ...`
- **LM Studio:** set the context length when you load the model, for example
  `32768`.

## Launch refuses to start the agent

```text
rampart launch: refusing to start Claude Code: verification did not pass (...)
```

The model server answered, but a Rampart check failed. The lines above it say
which one. See [Troubleshooting](../getting-started/troubleshooting.md#rampart-launch-problems)
for the other launch errors, such as a missing `ollama` binary, the Linux
sandbox packages, and Codex hook trust.

## What `rampart doctor` checks

```bash
rampart doctor
```

`doctor` checks the Rampart side: the binary on `PATH`, the active policy and
your policy files, the `serve` service and its token, and each agent's hooks
(including whether Codex has trusted them). `rampart doctor --fix` repairs
what it can, and `--json` prints the same results for scripts.

`doctor` does not contact the model server. If `doctor` is clean and the agent
still fails, the problem is the model server or the model: work through the
sections above.
