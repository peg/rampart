---
title: Policy Engine
description: "Rampart's YAML policy engine checks tool calls delivered by configured integrations. Deny, allow, watch, request approval, or delegate by command, path, URL, or pattern."
---

# Policy Engine

Rampart's policy engine evaluates tool-call metadata delivered by configured
integrations against YAML rules. Core matching is local and benchmarked in
microseconds; end-to-end hook latency also includes process startup and audit
I/O.

## Evaluation Flow

```d2
direction: down

call: "Tool Call" {shape: oval}

match: "Match policies\\nby tool type" {shape: diamond}

rules: "Evaluate rules\\ntop-to-bottom" {shape: diamond}

deny: "Denied" {
  style.fill: "#2d1b1b"
  style.stroke: "#da3633"
  style.font-color: "#f85149"
  style.border-radius: 6
}

approval: "Approval" {
  style.fill: "#2d2508"
  style.stroke: "#d29922"
  style.font-color: "#d29922"
  style.border-radius: 6
}

watch: "Logged + Allowed" {
  style.fill: "#2d2508"
  style.stroke: "#d29922"
  style.font-color: "#d29922"
  style.border-radius: 6
}

allow: "Allowed" {
  style.fill: "#1d3320"
  style.stroke: "#2ea043"
  style.font-color: "#3fb950"
  style.border-radius: 6
}

default: "Default Action\\n(allow, deny, watch, or ask)" {
  style.border-radius: 6
  style.stroke-dash: 4
}

audit: "Audit Trail" {shape: cylinder}

call -> match
match -> rules: "policies found"
match -> default: "no match"

rules -> deny: "deny rule"
rules -> approval: "ask"
rules -> watch: "watch rule"
rules -> allow: "allow rule"

deny -> audit
approval -> audit
watch -> audit
allow -> audit
default -> audit
```

### Evaluation Order

1. **Collect** all policies whose `match` clause fits the tool call
2. **Within each policy**, rules evaluate top-to-bottom (first match wins)
3. **Across policies**: `deny` wins, followed by `ask`, `watch`, then `allow`
4. **Nothing matches** → the configured default action (`allow`, `deny`, `watch`, or `ask`)

**Deny always wins.** If any policy says deny, the call is denied. No override, no ambiguity.

## Pattern Matching

### Glob Syntax

Rampart uses glob patterns for matching:

| Pattern | Matches |
|---------|---------|
| `*` | Any sequence of characters (single path segment) |
| `**` | Any sequence of characters (crosses path separators) |
| `?` | Any single character |

For exec calls, Rampart also normalizes common shell wrappers and transparent
launchers such as `env`, `command`, `exec`, `nohup`, `nice`, `timeout`,
`setsid`, `stdbuf`, and `time` (except `time -o`/`--output`, which writes a
file and is not unwrapped for allow rules), then checks compound command
components independently. Deny and ask rules additionally see the command run by `xargs`
and by `find -exec`/`-execdir`/`-ok`/`-okdir`, and treat each file a simple
command writes or removes (redirection targets, file-utility operands, in-place
edits) as `tee <target>`, so a custom deny or ask rule for `tee <path>` also
matches those writes. Only the destination of a copy (`cp`, `install`, `ln`,
`rsync`) counts. These extra forms never grant an allow. Heredoc lines are
checked as commands, and arguments that `xargs` reads from standard input are
not known.
This is deliberate defense in depth, not a complete parser for every shell or
an operating-system security boundary.

### Examples

```yaml
command_matches:
  - "rm -rf *"      # rm -rf followed by anything
  - "kubectl * -n production"  # kubectl commands in production namespace

path_matches:
  - "**/.ssh/id_*"  # SSH keys anywhere in the filesystem
  - "*.env"         # .env files in current directory
  - "**/.env"       # .env files anywhere

domain_matches:
  - "*.ngrok-free.app"  # All ngrok subdomains
  - "webhook.site"      # Exact domain match
```

### `call_count` (sliding-window rate limiting)

Use `call_count` to trigger rules once call volume reaches a threshold in a sliding window.
Rampart increments this counter on every `PreToolUse`.

```yaml
when:
  call_count:
    tool: fetch    # optional, omit for all tools
    gte: 100       # trigger threshold
    window: 1h     # sliding window (1h, 30m, 10m, 5m, 1m)
```

## Tool Types

| Tool | Trigger | Available Matchers |
|------|---------|-------------------|
| `exec` | Shell commands | `command_matches` |
| `read` | File reads | `path_matches`, `path_not_matches` |
| `write` | File writes | `path_matches`, `path_not_matches` |
| `fetch` | HTTP requests | `domain_matches` |
| MCP tools | MCP `tools/call` | Tool name matching + `command_matches` |

## Actions

### `deny`

Block the tool call. The agent receives an error with the policy's `message` field.

### `allow`

Permit the tool call. Logged at default level.

### `watch`

Permit but flag for review. The deprecated `log` spelling remains an alias.

### `ask`

Request human approval through the active integration. Integrations without a
safe approval/resume path fail closed; service-backed approval requests appear
in the pending queue:

```yaml
rules:
  - action: ask
    when:
      command_matches: ["kubectl apply *", "terraform apply *"]
    message: "Production deployment requires approval"
```

```bash
rampart approve --list   # What's waiting
rampart approve abc123   # Let it through
rampart deny abc123      # Block it
```

## Response-Side Evaluation

On supported `PostToolUse` hooks, Rampart can scan tool output for sensitive
patterns. Matching string fields are replaced before the next model turn;
unsupported response shapes or tools without post-call hooks are not covered.

### How it works

1. After a tool executes, the agent runtime sends a PostToolUse hook with the tool's output
2. Rampart evaluates the output against `response_matches` regex patterns
3. If a pattern matches, Rampart returns a shape-preserving output with matching string content replaced

### Configuration

```yaml
policies:
  - name: block-credential-leakage
    match:
      tool: ["exec", "read"]
    rules:
      - action: deny
        when:
          response_matches:
            - "AWS_SECRET_ACCESS_KEY\\s*="
            - "-----BEGIN (RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"
            - "ghp_[A-Za-z0-9_]{36,}"           # GitHub PAT
            - "sk-[A-Za-z0-9]{20,}"              # OpenAI API key
            - "AKIA[0-9A-Z]{16}"                 # AWS access key ID
            - "xox[bpras]-[0-9a-zA-Z-]+"         # Slack token
          response_not_matches:
            - "example|placeholder|test"          # Exclude known safe patterns
        message: "Response contains potential credentials"
```

Patterns use **regex** (not glob). If an applicable response rule exists, a
response larger than 1 MiB fails closed rather than scanning only a prefix.
Response-side `ask` matches also fail closed because the tool has
already run and there is no safe approval boundary remaining.

### Claude Code setup

Add PostToolUse hooks alongside PreToolUse in `~/.claude/settings.json`:

```json
{
  "hooks": {
    "PreToolUse": [
      { "matcher": "Bash", "hooks": [{ "type": "command", "command": "rampart hook" }] }
    ],
    "PostToolUse": [
      { "matcher": "Bash", "hooks": [{ "type": "command", "command": "rampart hook" }] }
    ]
  }
}
```

### Proxy API

The proxy API also supports response scanning. Include a `response` field in the request body:

```bash
curl -X POST http://localhost:9090/v1/tool/exec \
  -H "Authorization: Bearer $TOKEN" \
  -d '{"tool": "exec", "params": {"command": "env"}, "response": "AWS_SECRET_ACCESS_KEY=..."}'
```

### Default patterns

The `standard.yaml` policy ships with a `block-credential-leakage` policy that detects common credential patterns including AWS keys, private keys, GitHub PATs, OpenAI API keys, and Slack tokens.

### Prompt injection

The standard policy also includes `watch-prompt-injection`, which checks tool
responses (fetched pages, file reads, command output, MCP results) for
high-confidence instruction-hijack text such as "ignore previous instructions"
or fake system-role markers. Where the host's post-tool hook can replace a
result, a match is blocked before the model sees it; elsewhere it is logged.
The tool itself has already run. Use `response_not_matches` to exempt sources
that discuss prompt injection legitimately.

## MCP Tool Matching

For MCP servers, Rampart auto-categorizes tools:

- Tools with destructive keywords (`delete`, `destroy`, `remove`, `drop`) → `mcp-destructive`
- Tools with dangerous keywords (`stop`, `restart`, `execute`, `modify`) → `mcp-dangerous`
- Tools Rampart cannot classify from their names → `mcp`

The standard profile denies `mcp-destructive` and asks before
`mcp-dangerous` or unclassified `mcp` calls. Explicit custom mappings and
policies can narrow that behavior for a known server.

```yaml
policies:
  - name: block-mcp-destructive
    match:
      tool: ["mcp-destructive"]
    rules:
      - action: deny
        message: "Destructive MCP operation blocked"
```

You can also match specific MCP tool names:

```yaml
policies:
  - name: block-vm-deletion
    match:
      tool: ["mcp__infra__vm_delete"]
    rules:
      - action: deny
        message: "VM deletion blocked"
```

## ⚠️ Glob Matching Limitations

!!! warning "Glob patterns operate on raw command strings"
    Rampart's glob matching compares patterns against the **literal command string** as received from the agent framework. It does **not** interpret shell semantics. This means commands can evade glob patterns using:

    - **Quoting:** `r"m" -rf /` or `'rm' -rf /` won't match `rm -rf *`
    - **Variable expansion:** `$CMD` where `CMD=rm` won't match `rm *`
    - **Backslash escaping:** `r\m -rf /` won't match `rm -rf *`
    - **Path variations:** `/bin/rm` vs `rm`
    - **Unicode/encoding tricks:** homoglyph characters

    **For high-security deployments** that load their own policy file (for example `rampart serve --config` or `rampart wrap --config`), use `default_action: deny` with explicit allowlists rather than relying solely on deny-list glob patterns. This inverts the model: only explicitly permitted commands can run, and evasion techniques are blocked by default.

    ```yaml
    default_action: deny
    policies:
      - name: allowed-commands
        match:
          tool: [exec]
        rules:
          - action: allow
            when:
              command_matches:
                - "git status"
                - "git diff *"
                - "ls *"
    ```

## Performance

| Command | Decision | Time |
|---------|----------|------|
| `rm -rf /` | deny | 8μs |
| `sudo reboot` | log | 6μs |
| `.ssh/id_rsa` read | deny | 3μs |
| `git status` | allow | 4μs |
| `curl ngrok.io` | deny | 3μs |

Policy evaluation is pure in-memory pattern matching. No disk I/O, no network calls, no external processes.

## Shell-Aware Command Matching

Rampart normalizes shell commands before policy matching to prevent evasion via shell metacharacters. Without normalization, an agent could bypass a `command_matches: ["rm -rf *"]` rule by using `'rm' -rf /`, `r\m -rf /`, or `"rm" -rf /`.

The normalizer handles:

- **Quote stripping**: `'rm' -rf /` → `rm -rf /`
- **Backslash escape removal**: `r\m -rf /` → `rm -rf /`
- **Env var prefix stripping**: `FOO=bar rm -rf /` → `rm -rf /`
- **Compound command splitting**: `rm -rf / && echo done` matches against each segment individually

Commands are matched against **both** the raw and normalized forms, so existing policies continue to work without changes.

## Custom Rules (`rampart allow` / `rampart block`)

Instead of editing YAML directly, you can add rules from the CLI. Changes take effect immediately.

### Adding rules

```bash
# Allow a command (exec tool, auto-detected)
rampart allow "npm install *"
rampart allow "go test ./..."

# Block a command
rampart block "curl * | bash"
rampart block "npm publish *"

# Allow a file path (read/write/edit tools, auto-detected)
rampart allow "/tmp/**"

# Force a specific tool type
rampart allow "/var/log/app/**" --tool read
```

Pattern classification is automatic:

- Patterns starting with `/`, `~/`, or containing `/` → file path → applies to `read`, `write`, `edit`
- URL-shaped patterns (`curl https://...`, `wget https://...`) → command → applies to `exec`
- Everything else → command → applies to `exec`

Override with `--tool exec|read|write|edit` when auto-detection isn't right.

### Rule scopes

Rules are written to one of two files:

| Scope | Path | When used |
|-------|------|-----------|
| Project | `.rampart/policy.yaml` | Repository-owned restrictions |
| Global | `~/.rampart/policies/user-overrides.yaml` | User-owned allow authority |

Force a scope:

```bash
rampart allow "npm install *" --global   # allow rules are always global
rampart block "npm publish*" --project   # repository restriction
```

Project rules travel with the repo (commit `.rampart/policy.yaml`). Global rules apply everywhere.

### Project policies

`rampart init --project` creates `.rampart/policy.yaml` in a repository.
Project rules can only tighten: they add denies and asks but cannot override a
global deny. See [Project policies](../guides/project-policies.md).

### Listing and managing rules

```bash
rampart rules                  # list all override rules
rampart rules --global         # global rules only
rampart rules --project        # project rules only
rampart rules --json           # JSON output for scripting
rampart rules remove 3         # remove rule #3 (shown by 'rampart rules')
rampart rules reset            # remove all override rules (prompts for confirmation)
rampart rules reset --force    # skip confirmation
```

### The override files

Both scope files are standard Rampart policy YAML. You can edit them by hand:

```yaml
# ~/.rampart/policies/user-overrides.yaml
# Rampart user overrides — managed by `rampart allow` / `rampart block`.
# You can edit this file manually. Changes take effect on reload.

version: "1"
policies:
  - name: custom-allow-commands
    match:
      tool: [exec]
    rules:
      - action: allow
        when:
          command_matches: ["npm install *"]
        message: "User-allowed: npm install *"
        added: 2026-02-24T06:00:00Z

  - name: custom-deny-commands
    match:
      tool: [exec]
    rules:
      - action: deny
        when:
          command_matches: ["curl * | bash"]
        message: "User-blocked: curl * | bash"
        added: 2026-02-24T07:00:00Z
```

!!! tip "Priority"
    Project policy files are standard policy documents and participate in the normal evaluation order: **deny always wins**. Durable human overrides in `user-overrides.yaml` outrank `ask` rules, but any matching deny still wins.
    A durable rule must name what it allows: a command, path, URL, domain or tool parameter. Rules in `user-overrides.yaml` or `auto-allowed.yaml` that use `default: true`, an empty `when`, or only exclusions are ignored.

### Denial suggestions

When Rampart denies a tool call, the error message includes a ready-to-run `rampart allow` command. A durable allow does not override a deny rule, so it takes effect only after you edit or remove the rule that denied the call:

```
Rampart: denied — command_matches "curl * | bash" (block-exfil)

To allow this command, run:
  rampart allow "curl https://api.example.com/data"
  rampart allow "curl *"   # allows any curl command
```

The wildcard variant is only suggested when it's safe (not for `rm`, `shred`, `dd`, or sensitive paths).

### Self-modification protection

Commands that change Rampart's policy, approvals, credentials or installation are blocked when an AI agent tries to run them: `allow`, `block`, `rules`, `init`, `setup`, `serve`, `upgrade`, `token`, `approve`, `deny`, `uninstall`, `protect`, and the mutating `policy` subcommands. Read-only commands such as `status`, `doctor`, `pending` and `policy explain` stay available. The `block-self-modification` rule in `standard.yaml` matches direct, absolute-path, `./` and global-flag invocations. An excerpt:

```yaml
- name: block-self-modification
  description: "Prevent AI agents from modifying their own Rampart policy"
  match:
    tool: ["exec"]
  rules:
    - action: deny
      when:
        command_matches:
          - "rampart allow *"
          - "rampart block *"
          - "rampart rules *"
          - "rampart token *"
          - "rampart approve *"
          - "rampart uninstall *"
          # ...plus the other subcommands and invocation forms
      message: "Policy modification commands must be run by a human, not an agent"
```

Run these commands yourself in a terminal, not via your AI agent.

The same profiles also deny a simple shell command that changes a `.rampart`
path: output redirections, file utilities such as `rm`, `cp`, `mv`, `ln`,
`mkdir`, `truncate` and `chmod`, in-place `sed` and `perl` edits, `dd of=`,
`find -delete`, `cd`, `env -C` and `time -o`. The engine offers each file such
a command changes to deny and ask rules as `tee <path>`, and the rule matches a
whole `.rampart` path segment, so reading or searching `.rampart` and files
such as `.rampartrc` stay usable. This is a deny list: a glob or variable that
stands in for the `.rampart` name, and utilities it does not know, are not
covered.

## Policy Reload API

Force an immediate reload without restarting `rampart serve`:

```bash
curl -X POST http://localhost:9090/v1/policy/reload \
  -H "Authorization: Bearer $(rampart token show)" \
  -H "Content-Type: application/json" \
  -d '{}'
```

Response:

```json
{
  "success": true,
  "policies_loaded": 3,
  "rules_total": 26,
  "reload_time_ms": 12
}
```

A **1-second cooldown** is enforced between calls. Requests within the cooldown window return HTTP 429.

`rampart allow` and `rampart block` call this endpoint automatically after writing rules — you don't need to call it yourself in normal usage.

## Hot Reload

Policies hot-reload via `fsnotify`. Edit the YAML file and changes take effect immediately — no restart required.
