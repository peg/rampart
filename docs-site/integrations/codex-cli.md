---
title: Codex
description: Protect Codex CLI, IDE, and desktop local tool calls with native lifecycle hooks.
---

# Codex

Rampart uses [Codex lifecycle hooks](https://developers.openai.com/codex/hooks)
to evaluate local tool calls before they run. Codex CLI, the IDE extension, and
the desktop app can share this user-level setup when their local runtimes
support lifecycle hooks and use the same `CODEX_HOME`.

## Run on a local model

```bash
rampart launch codex --model gpt-oss:20b                                    # Ollama
rampart launch codex --base-url http://127.0.0.1:8080 --model local         # llama.cpp
rampart launch codex --base-url http://127.0.0.1:1234 --model <model>       # LM Studio
```

Launch installs the hooks if missing, tests them, adds `--sandbox
workspace-write` unless you pass your own sandbox flag after `--`, and starts
Codex. With Ollama it runs `ollama launch codex`; without Ollama it falls back
to `codex --oss`. With `--base-url` it adds a `local` model provider for this
run only (OpenAI Responses API, `/v1/responses`) and leaves `config.toml`
alone. The first time, Codex asks you to trust the hooks in `/hooks`; launch
tells you how. See [Local models](local-models.md).

## Setup without launch

```bash
rampart setup codex
```

Rampart adds wildcard `PreToolUse` and `PostToolUse` entries to
`$CODEX_HOME/hooks.json`, or `~/.codex/hooks.json` when `CODEX_HOME` is unset.
Existing unrelated hooks are preserved. If an older Rampart release installed
`~/.local/bin/codex`, setup removes that managed preload wrapper to avoid
evaluating shell commands twice.

Codex treats user hooks as executable configuration. Open `/hooks` in Codex,
review the exact Rampart command, and trust it. A changed hook definition must
be reviewed again. Rampart cannot see whether you trusted the hooks, so
`rampart doctor` and `rampart verify` report them as configured, not active.

If your Codex `config.toml` sets `allow_managed_hooks_only = true`, Codex skips
user hooks, including Rampart's, and `doctor` and `verify` report a failure.
Managed configuration can also set it, and Rampart does not read managed
configuration.

## Coverage

Codex reports supported local tool calls through the same lifecycle protocol:

- shell and unified execution calls;
- reads, writes, edits, and `apply_patch`;
- MCP tool calls;
- web/browser-style local tools;
- delegated-agent calls when the host emits the lifecycle event.

Rampart evaluates every target in a multi-file `apply_patch`; the most
restrictive decision wins. The patch text is file content, not a shell
command: command patterns do not match it, and a policy that inspects it uses
the `patch` tool parameter. Unfamiliar future tool names fail closed in enforce
mode until Rampart classifies them. Hosted tools and specialized paths that do
not emit lifecycle hooks remain outside this boundary.

### Execution context visibility

In Codex 0.159.3, the
[unified execution handler](https://github.com/openai/codex/blob/rust-v0.159.3/codex-rs/core/src/tools/handlers/unified_exec/exec_command.rs)
reports `exec_command` as `Bash` with only `command` in `tool_input`. It omits
the requested `workdir` and `shell`. The
[hook's `cwd`](https://developers.openai.com/codex/hooks#common-input-fields)
describes the session working directory, which can differ from the requested
execution directory.
Rampart policy and approval review are limited to the fields Codex supplies;
they cannot confirm the omitted execution directory or shell.

## Decisions and approvals

Allowed calls continue through Codex's own sandbox and permission checks.
Denied calls receive Codex's structured `PreToolUse` denial. Ordinary local
allow/deny evaluation does not require `rampart serve`.

Codex does not currently accept an `ask` decision from `PreToolUse`. Approval
policies use Rampart's blocking external approval queue:

```bash
rampart serve
rampart approve      # list and approve pending calls
```

If the approval service is unavailable, the call is denied.

### Why Codex may ask again

Approving the Rampart request satisfies Rampart policy for that invocation.
Codex may then request its own sandbox escalation or permission approval.
Both decisions remain necessary when both policies require review. A Rampart
approval does not grant Codex broader filesystem or network access, and a
native denial still prevents execution.

Codex 0.159.3 has a separate
[`PermissionRequest` hook](https://learn.chatgpt.com/docs/hooks#permissionrequest)
that can decide a pending native approval. Rampart does not automatically
approve it: the
[external hook input](https://github.com/openai/codex/blob/rust-v0.159.3/codex-rs/hooks/src/events/permission_request.rs#L171)
omits the tool-call ID, and its Bash input omits the requested execution
directory and sandbox permissions. Those missing fields prevent safely
binding a prior Rampart approval to the full native request. Deferring every
Rampart `ask` to this hook would also miss calls that need no native approval.

### Reduce routine reviews deliberately

If you want a specific routine command to run without a Rampart review, add
an explicit global user rule, for example:

```bash
rampart allow "python3 -m unittest -q" --global --tool exec
```

This authorizes the command whenever that rule matches. It does not pin the
test files or their future contents: the same command can execute changed
repository code. Choose this only when that continuing authority is intended;
avoid broad interpreter patterns such as `python3 **`. Keep Codex's sandbox,
permission rules and reviewer enabled. Other Rampart rules that require review,
such as publication rules, can still produce a second approval alongside
Codex's native request.

This is an optional policy change, not an automatic handoff between approval
systems. Rampart does not compile its policies into Codex prefix rules or
change native permissions to suppress prompts.

## Verify

```bash
rampart verify codex
```

This checks the installed hook definition and exercises the live Rampart
adapter with safe, non-executing canaries. It proves installed configuration
and adapter behavior without launching a model.

## Uninstall

```bash
rampart setup codex --remove
```

Only Rampart's lifecycle hooks and a recognized legacy Rampart wrapper are
removed. Other hooks remain untouched.

## Platforms

Native lifecycle-hook setup supports Linux, macOS, and Windows. Rampart writes
both POSIX and Windows hook command forms. Codex controls hook timeout behavior,
so Rampart does not claim a host timeout fails closed.
