---
title: Claude Code
description: "Add Rampart policy hooks to Claude Code. Block matched hook-visible actions, restrict file access, and audit observed decisions, including in bypass-permissions mode."
---

# Claude Code

Rampart checks Claude Code's tool calls through its native hooks.

## Run on a local model

```bash
rampart launch claude --model qwen3-coder                                   # Ollama
rampart launch claude --base-url http://127.0.0.1:8080 --model local        # llama.cpp
rampart launch claude --base-url http://127.0.0.1:1234 --model <model>      # LM Studio
```

Launch installs the hooks if missing, tests them, turns on Claude Code's Bash
sandbox (macOS, Linux, WSL2), and starts Claude Code. With `--base-url` it
sets `ANTHROPIC_BASE_URL`, a placeholder `ANTHROPIC_AUTH_TOKEN`, and clears
`ANTHROPIC_API_KEY`, so a real key never reaches the local server. The server
must speak the Anthropic Messages API (`/v1/messages`). See
[Local models](local-models.md).

Rampart evaluates Bash, PowerShell, and other tool calls that Claude Code sends
to lifecycle hooks. A matched deny is returned before that tool runs and the
decision is audited. Rampart does not inspect arbitrary behavior inside an
allowed command and cannot govern a host action that Claude Code does not emit
to hooks.

## What Gets Protected by Default

Rampart's built-in standard policy uses three different defaults depending on the risk:

| Category | Example | Default |
|---------|---------|---------|
| Destructive commands | `rm -rf /`, `dd if=/dev/urandom of=/dev/sda` | `deny` |
| Credential stores / secret files | `cat ~/.ssh/id_rsa`, `cat ~/.aws/credentials`, Read of `~/.codex/auth.json` | `deny` |
| Sensitive agent-state artifacts | Read of `~/.claude/history.jsonl`, reading Claude sessions, editing `~/.claude/settings.json` | `ask` |

This split is deliberate. Secret stores are too dangerous to expose silently. But agent history, shell snapshots, durable memory, and security-relevant settings are often legitimate to inspect, so Rampart requires human approval instead of hard-blocking them.

## Setup without launch

```bash
rampart protect claude-code
```

This installs the managed Guard rules and wildcard `PreToolUse`, `PostToolUse`, and
`PostToolUseFailure` hooks. Rampart currently classifies:

- **Bash, PowerShell, and Monitor commands** (`exec`)
- **Read, Glob, Grep, and LSP calls** (`read`)
- **Write, Edit, NotebookEdit, and worktree creation** (`write`)
- **WebFetch and WebSearch calls** (`fetch`)
- **MCP tools** (`mcp`)
- **Agent, Workflow, and remote-routine delegation** (`agent`)
- **Artifact, notification, message, and user-file delivery** (`message`)
- **Cron, wakeup, and task-state operations** (`process`)

These mappings were reviewed against Claude Code 2.1.220. In enforce mode,
future unknown `PreToolUse` tool names fail closed until Rampart is updated.
Claude documents some host-owned tools that intentionally do not emit `PreToolUse`;
`EndConversation` is one benign example and has no file or network effect.

Rampart normalizes Claude's `LSP.filePath` and
`NotebookEdit.notebook_path` fields before applying path rules. An
`EnterWorktree` call must include the resolved `path`; a name-only call fails
closed because `name` is an opaque label, not a filesystem destination that a
path policy can evaluate.

## How It Works

Claude Code has a built-in [hook system](https://code.claude.com/docs/en/hooks)
that allows external tools to evaluate calls before they execute and replace
tool output before the next model turn. Rampart registers as a hook handler.

```
Claude Code → PreToolUse  → Rampart policy → Allow/Deny/Ask
            → tool runs
            → PostToolUse → Response policy → Pass/Redact + Audit
```

When Claude Code wants to run a command, it sends the tool call to `rampart hook` via stdin. Rampart evaluates it against your policies and returns a JSON response:

```json
// Allowed by policy (no decision: Claude Code's own permission rules and prompts still apply)
{}

// Approved by you through Rampart's approval queue
{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"allow"}}

// Denied
{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"Rampart: Destructive command blocked"}}

// Requires approval (waits for human decision)
{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"ask","permissionDecisionReason":"Rampart: Manual approval required"}}
```

**Allow behavior:** A policy allow returns no decision, so Claude Code's permission mode, allow/ask/deny
rules and prompts apply as if Rampart were not installed. Monitor and audit
modes never return a decision. The explicit `allow` is reserved for a call you
approved through Rampart's own approval queue, such as a `headless_only` ask.

**Ask behavior:** When a policy action is `ask`, the hook returns `"permissionDecision":"ask"`. Claude Code shows its native permission prompt, so the user approves or denies directly in the Claude Code UI.

Calls denied by the working `PreToolUse` hook do not execute. If a response-side rule denies successful tool
output, Rampart returns a shape-preserving `updatedToolOutput` with string
content redacted and a block reason. The tool has already run. Claude replaces
what the model sees only if it accepts that output shape; this does not remove
prior side effects or upstream telemetry. See Claude's
[post-tool contract](https://code.claude.com/docs/en/hooks#posttooluse-decision-control).

### Failure boundary

Local policy evaluation and native `ask` do not require `rampart serve`.
Rampart-handled malformed input and policy errors deny in enforce mode.
By default Claude Code lets a command hook that times out, cannot launch, exits
unexpectedly, or prints invalid output proceed through its normal permission
flow, so a failure of Rampart itself would not stop the tool call. This differs
from Claude Agent SDK callback hooks.

Claude Code 2.1.295 and newer support `onFailure: "block"` on command hooks.
Rampart sets it on the **PreToolUse** hook only, so the Post hooks keep the
default and a scanning failure cannot hide tool output:

- A **new installation** on a detected supported Claude Code fails closed.
- An **existing installation** is never changed silently. Setup reports that
  fail-closed is available and how to enable it.
- `rampart setup claude-code --hook-failure=block` opts in explicitly and
  refuses an older or undetected Claude Code, because an older release may
  reject a settings file with an unknown hook field.
  `--hook-failure=continue` returns to Claude Code's default.
- `rampart verify claude-code` reports the active mode.

Setup checks the version of the `claude` command on your `PATH`. An IDE
extension or desktop app that runs its own older Claude Code may ignore the
field, or reject the settings file, so update those surfaces too.

With fail-closed enabled, a Rampart crash or hang blocks tool calls until it is
fixed or the mode is reverted. Run the setup command above from a terminal
outside Claude Code, or edit the settings file, to revert. A hung hook is still
treated as failed only after Claude's documented command-hook timeout. Rampart
configures this documented host behavior but does not verify it by launching
Claude Code. See the
[upstream failure contract](https://code.claude.com/docs/en/hooks#timeouts).

## Usage

Just use Claude Code normally:

```bash
claude
```

Allowed calls continue normally. Use `rampart watch` or the local audit log to
confirm which calls actually crossed the Rampart boundary.

## Verification

```bash
rampart verify claude-code
```

This checks installed hook configuration, readable hook-disabling settings,
and the adapter with safe, non-executing canaries. It does not launch Claude or
prove that a Claude process loaded and invoked the hook.

## Monitor in Real Time

```bash
rampart watch
```

## Custom Policy

Claude Code hooks always start from Rampart's built-in `standard` profile. To
customize it:

- Use `rampart allow "<command>"` or `rampart block "<command>"` for a
  durable rule. A command `allow` without `--for` or `--once` overrides `ask`
  rules; temporary and path allows do not, and a matching deny still wins.
- Add your own policy file with new policy names in `~/.rampart/policies/`.
  It applies from the next tool call.

Editing a copied `~/.rampart/policies/standard.yaml`, or changing
`default_action` there, does not change hook decisions, because the built-in
policies of the same name win. `rampart test` reads that file, so its answer
can differ from the hook's while such a copy exists.

See the [policy schema](../reference/policy-schema.md) for the full policy format.

## Uninstall

```bash
rampart setup claude-code --remove
```

This removes the Rampart hooks from Claude Code's settings. Your policies and audit logs in `~/.rampart/` are preserved.

## Troubleshooting

### Verify hooks are installed

```bash
cat ~/.claude/settings.json
```

You should see Rampart entries for `PreToolUse`, `PostToolUse`, and
`PostToolUseFailure`.

### Test a decision

```bash
echo '{"tool_name":"Bash","tool_input":{"command":"rm -rf /"}}' | rampart hook
```

### Check audit log

```bash
rampart audit tail
```
