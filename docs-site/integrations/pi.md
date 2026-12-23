---
title: Pi
description: "Rampart checks every Pi coding agent tool call before it runs, on Linux, macOS and Windows, with no approval prompts."
---

# Pi

[Pi](https://pi.dev) runs tool calls without asking first; its own docs
recommend a container. Rampart adds a global Pi extension that checks every
tool call before it runs and blocks the ones your policy denies. It adds no
prompts: a blocked call returns Rampart's reason to the model, and the session
carries on. If the model sends the same blocked call three times, Rampart stops
the run and Pi waits for you.

## Run on a local model

```bash
rampart launch pi --model qwen3-coder
```

This installs the extension, checks that it blocks a test command, then runs
`ollama launch pi`. For llama.cpp or LM Studio, add the server to Pi's
`models.json`, run `rampart protect pi`, then start `pi` yourself.

## Setup without launch

```bash
rampart protect pi      # or plain `rampart protect`, which finds Pi
```

This writes one file, `extensions/rampart.js`, under `$PI_CODING_AGENT_DIR`
(default `~/.pi/agent`). Restart Pi, or run `/reload`. Other extensions and
settings are left alone, and a `rampart.js` you wrote yourself is never
replaced. Remove it with `rampart setup pi --remove`.

After upgrading Rampart, rerun `rampart protect pi` so the extension points
at the new executable. `rampart verify pi` checks the file and the adapter; it
cannot see whether a running Pi loaded it.

## What is checked

| Pi tool | Checked as | What Rampart sees |
| --- | --- | --- |
| `bash`, `powershell` | `exec` | The command |
| `read` | `read` | The file, resolved the way Pi resolves it (`~`, `@path`, relative paths) |
| `write`, `edit` | `write` | The file |
| `grep`, `find`, `ls` | `read` | The directory searched. `grep` returns file contents, so it is refused outside the project and at or above your home folder |
| `codemode`, `tool_search` | `interact` | Nothing. Codemode scripts run in a sandbox with no file or network access, and every tool a script calls is checked on its own |
| `mcp__*` | MCP rules | The tool name, as for [`rampart mcp`](../features/mcp-proxy.md) |
| Other extension tools | `unknown` | The tool name; your policy decides |

A rule that says `ask` blocks the call, because Pi has no way to wait for
an approval from Rampart.

## Limits

- `pi --no-extensions` skips the extension, so Rampart sees nothing.
- An extension that loads after Rampart and changes a tool call's input
  makes that call fail rather than run unchecked arguments.
- `grep` inside the project searches hidden files, so it can return the
  contents of a `.env` file in that project.
- Rampart is not a sandbox. Pi's own advice still applies: use a
  container for untrusted work.
