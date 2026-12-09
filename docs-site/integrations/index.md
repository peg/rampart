---
title: Other agents
description: "Use Rampart with Cursor, Cline, GitHub Copilot, Antigravity, Gemini CLI, Hermes, OpenClaw, MCP servers and any CLI agent."
---

# Other agents

`rampart launch` covers Claude Code, Codex, OpenCode and [Pi](pi.md) on local models.
Rampart also protects these agents through their own hook or plugin systems,
whatever model they use. `rampart protect` picks up the ones marked "yes"
automatically; the others need `rampart setup <agent>`.

| Agent | Command | Picked up by `protect` | Platforms |
|---|---|---|---|
| Cursor | `rampart protect cursor` | yes | all |
| Cline | `rampart protect cline` | yes | all |
| GitHub Copilot CLI / VS Code | `rampart protect copilot` | yes | all |
| Antigravity CLI / IDE | `rampart protect antigravity` | yes | all |
| [OpenClaw](openclaw.md) | `rampart protect openclaw` | yes | Linux, macOS |
| Gemini CLI (experimental) | `rampart setup gemini` | no | Linux, macOS |
| Hermes Agent (experimental) | `rampart setup hermes --enable` | no | Linux, macOS |
| Claude Desktop, any MCP client | [`rampart mcp --`](../features/mcp-proxy.md) | no | all |
| Any CLI agent that uses `$SHELL` | `rampart wrap -- <agent>` | no | Linux, macOS |
| Your own agent | [HTTP API](../reference/api-reference.md) on `127.0.0.1:9090` | no | all |

After setup, restart the agent, then check:

```bash
rampart verify --all
```

This runs safe test calls through each configured integration. It proves the
hook is installed and Rampart answers it correctly; it cannot see whether the
running agent loaded the hook. Remove an integration with
`rampart setup <agent> --remove`.

## Approval paths and limits

What happens on an `ask` rule depends on the agent:

| Agent | `ask` |
|---|---|
| Claude Code | Claude Code's own permission prompt |
| Codex | Rampart's approval queue (needs `rampart serve`); denies if the queue is unavailable |
| OpenCode | refused; no approval path |
| Pi | refused; no approval path |
| Cursor | Rampart's approval queue; Cursor's own hook `ask` is not enforced |
| Cline | refused with the approval message; Cline has no way to resume |
| GitHub Copilot | Copilot's own approval prompt |
| Antigravity | Antigravity's own prompt, even for tools marked Always Allow |
| Gemini CLI | Rampart's approval queue; denies if unavailable |
| Hermes | Hermes's own prompt on current versions; older versions block |
| OpenClaw | OpenClaw's own approval UI |
| `rampart mcp` | Rampart's approval queue holds the call |
| `rampart wrap` | the command waits until approved or denied |

See [Approvals](../features/approvals.md) for the queue, the approvals page
and phone notifications.

## Notes per agent

**Cursor.** Writes one entry to `~/.cursor/hooks.json` with `failClosed: true`,
covering local Agent chat and Cmd+K. Cursor Tab and Cloud Agents do not use
that file and are not covered.

**Cline.** Writes `PreToolUse` and `PostToolUse` hooks to
`~/Documents/Cline/Hooks/` (`.ps1` files on Windows); `--workspace` writes
`.clinerules/hooks` instead. Cline CLI's `--yolo` mode turns hooks off, so do
not use it with Rampart.

**GitHub Copilot.** One file, `~/.copilot/hooks/rampart.json`, serves Copilot
CLI and VS Code agent sessions. VS Code hooks are a Preview feature upstream.
Inline completions do not go through hooks.

**Antigravity.** Installs a plugin in `~/.gemini/config/plugins/rampart` for
both the CLI and the IDE. Antigravity's post-tool event does not include tool
output, so there is no output scanning.

**Gemini CLI.** Adds `BeforeTool` and `AfterTool` hooks to
`~/.gemini/settings.json`. Experimental, and never installed by bare
`protect` because Antigravity shares `~/.gemini`.

**Hermes Agent.** Installs a user plugin that checks tools before they run and
needs `rampart serve`. Unknown tool names are blocked. Restart any running
Hermes gateway after setup.

**Any CLI agent.** `rampart wrap` sets `$SHELL` to a checking shim, so it sees
only commands the agent runs through `$SHELL`. Direct process starts and file
or network calls from inside the agent are not seen. Add `--mode monitor` to
log without blocking.
