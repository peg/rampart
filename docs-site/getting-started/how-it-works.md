---
title: How it works
description: "How Rampart checks an agent's tool calls: hooks, policy, the local service, approvals and the audit log."
---

# How it works

```text
agent wants to run a tool
  -> agent's hook calls `rampart hook`
  -> Rampart checks the call against your policy
  -> allow | deny | ask
  -> decision written to the audit log
```

<div class="architecture-figure" markdown>

```d2 alt="An agent action reaches Rampart's hook and policy engine. Policy allows, denies, or asks for approval. Every decision is written to a local audit log."
--8<-- "docs/architecture.d2"
```

</div>

## Hooks

Claude Code, Codex and OpenCode let an outside program approve or refuse each
tool call before it runs. `rampart protect` and `rampart launch` install
Rampart there. Rampart sees shell commands, file reads and writes, web
fetches, MCP tool calls and sub-agent calls, as each agent reports them.

The model does not matter. A local model and a hosted one go through the same
hook, so the same policy applies.

## Decisions

- **allow**: the call goes ahead. The agent's own permission prompts still apply.
- **deny**: the call is refused and the agent is told why.
- **ask**: a person has to approve it. Claude Code shows its own prompt;
  Codex and OpenCode handle it differently. See [Approvals](../features/approvals.md).
- **watch**: allowed, and flagged in the log.

The default policy denies destructive commands, reads of credential files
such as `~/.ssh` and `~/.aws`, and piping a download into a shell. See
[Policy](../features/policy-engine.md).

## The local service

`rampart serve` is a small HTTP service on `127.0.0.1:9090`. It holds pending
approvals, serves the approvals page, and reloads policy when files change.
`rampart protect` installs it as a background service (systemd on Linux,
launchd on macOS, a login-time process on Windows). Claude Code and Codex
hooks still check ordinary allow and deny rules if the service is down.

## Audit log

Every decision is appended to `~/.rampart/audit/` as JSON lines, one file a
day, each entry hashed together with the one before so edits show up. Read it
with `rampart watch`, `rampart log` or `rampart audit`. See
[Audit trail](../features/audit-trail.md).

## What it is not

Rampart is not a sandbox. It checks what the hook shows it and nothing else:
what an allowed program does once it is running is outside its view, and a
pattern-based deny rule can be dodged by a determined rewrite of the command.

`rampart launch` therefore also turns on the agent's own sandbox where there
is one: Claude Code's Bash sandbox on macOS, Linux and WSL2 (credential and
browser folders unreadable) and Codex's `workspace-write` sandbox. Pass
`--no-sandbox` to skip it.

Rampart does not filter prompts or model output, and never sends your
commands anywhere. Webhook notifications, if you configure them, go where you
point them.

See the [threat model](../reference/threat-model.md) for the full boundary.
