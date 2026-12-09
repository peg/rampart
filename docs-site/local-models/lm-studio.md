---
title: LM Studio
description: "Run Claude Code or Codex on an LM Studio model with Rampart checking every tool call."
---

# LM Studio

Point `rampart launch` at LM Studio's local server with `--base-url`.

## Install

Install LM Studio from [lmstudio.ai](https://lmstudio.ai), then download a
model that supports tool use (LM Studio marks these) from its model search.
Use a recent version: Claude Code needs the Anthropic-compatible
`/v1/messages` endpoint and Codex needs the OpenAI Responses endpoint
(`/v1/responses`).

## Start the server

In the app, open the **Developer** tab, load your model, and turn on
**Start server**. Or from a terminal with LM Studio's `lms` command:

```bash
lms server start          # listens on 127.0.0.1:1234
lms load <model>
```

Give the model a large context length when you load it (for example 32768).
Coding agents send long prompts.

## Launch

Use the model identifier LM Studio shows (also listed by `lms ls`):

```bash
rampart launch codex  --base-url http://127.0.0.1:1234 --model <model>
rampart launch claude --base-url http://127.0.0.1:1234 --model <model>
```

- **Claude Code:** launch sets `ANTHROPIC_BASE_URL` to the server, a
  placeholder `ANTHROPIC_AUTH_TOKEN`, and clears `ANTHROPIC_API_KEY`, so a real
  Anthropic key is never sent to LM Studio.
- **Codex:** launch adds a `local` model provider for this run only with `-c`
  flags (adding `/v1` to the URL if missing). Your `config.toml` is not changed.
- **OpenCode:** `--base-url` is not supported. Add LM Studio as a provider in
  `opencode.json`, run `rampart setup opencode`, then start `opencode`
  yourself.
- **Pi:** `--base-url` is not supported. Add LM Studio to Pi's `models.json`,
  run `rampart protect pi`, then start `pi`.

## Check it works

```bash
curl http://127.0.0.1:1234/v1/models   # lists the loaded model
```

Launch checks that something answers at the `--base-url` before it does
anything else. If nothing does:

```text
launch: no model server answered at http://127.0.0.1:1234; start llama-server or LM Studio's local server there, then rerun
```

Once the agent is running, ask it to run `echo rampart-canary`. Rampart
denies it. If the agent prints `rampart-canary`, the hooks are not active;
see [Troubleshooting](../getting-started/troubleshooting.md).
