---
title: Policy file reference
description: "The Rampart policy YAML format: policies, rules, conditions, protected targets, notifications and inline tests."
---

# Policy file reference

This is the format of files in `~/.rampart/policies/`, of a project's
`.rampart/policy.yaml`, and of the built-in profiles and packs. Run
`rampart policy show standard` to read a complete real example. For how the
files are combined, see [How policy works](../features/policy-engine.md).

```yaml
version: "1"              # required
default_action: allow     # allow | deny | ask | watch; deny if omitted

protected_targets:        # optional, see below
  secret:
    - paths: ["**/.vault/**"]

notify:                   # optional, see Approvals and audit
  url: "https://hooks.slack.com/services/..."
  on: ["deny", "ask"]

policies:
  - name: ask-before-deploy     # unique name
    description: "optional"
    priority: 10                # lower runs first; default 100
    enabled: true               # false turns the policy off
    allow_override: false       # true lets `rampart allow "<exact command>"` lift its denies
    match:
      tool: ["exec"]            # required; a name, a glob, or a list
      agent: "*"                # optional agent glob
      session: "*"              # optional session glob
    rules:
      - action: ask             # deny | ask | watch | allow
        when:
          command_matches: ["kubectl apply *", "terraform apply*"]
        message: "Deploys need approval"

tests:                    # optional, see Inline tests
  - name: asks before apply
    tool: exec
    params: {command: "terraform apply"}
    expect: ask
```

The decoder is strict: an unknown key is an error. Run
`rampart policy check <file>` to lint a file, with suggestions for typos.

## Tools

`match.tool` selects the kind of call:

| Tool | Calls |
|------|-------|
| `exec` | Shell commands |
| `read` | File reads |
| `write`, `edit` | File writes and edits |
| `fetch` | HTTP requests |
| `mcp-destructive` | MCP tools whose names contain words like `delete`, `destroy`, `drop` |
| `mcp-dangerous` | MCP tools whose names contain words like `stop`, `restart`, `execute` |
| `mcp` | Other MCP tools |
| `mcp__server__tool` | One MCP tool by name |

## Conditions

`when` holds conditions. All fields given must match (AND); within a field,
any pattern may match (OR). A rule with no `when` matches every call in scope.

| Condition | Matches |
|-----------|---------|
| `command_matches`, `command_not_matches` | Glob patterns on the command |
| `command_contains` | Case-insensitive substrings of the command |
| `command_env_assignments` | Names of variables assigned in the command, such as `LD_PRELOAD` |
| `path_matches`, `path_not_matches` | Glob patterns on the file path |
| `protected_target` | A path in one of the named [protected target](#protected-targets) classes |
| `loses_work: true` | A `git` or recursive `rm` command that would destroy uncommitted changes, new files or a stash. Rampart asks git, so the same command passes on a clean tree. The refusal says what would be lost and how to keep it |
| `url_matches`, `domain_matches` | Glob patterns on a fetch URL or its domain |
| `tool_param_matches` | Map of parameter name to glob, for MCP tool arguments |
| `session_matches`, `session_not_matches` | Glob patterns on the session identity |
| `agent_depth` | Sub-agent depth: `{gte: 1}`, `{lte: 2}` or `{eq: 0}` (0 is the top-level agent) |
| `call_count` | Call volume in a sliding window: `{tool: fetch, gte: 100, window: 1h}` |
| `response_matches`, `response_not_matches` | Regular expressions on tool output |
| `default: true` | Every call; use as a final catch-all |

Globs: `*` matches within one path segment, `**` across `/`, `?` one
character.

`deny` and `ask` command rules see more than the literal text. They also
check the command run by `xargs` and `find -exec`, a download that is saved
and then run (matched as `curl URL | sh`), and every file a command writes as
`tee <path>`. These extra forms never make an `allow` rule match.

`response_matches` runs after the tool, on hosts whose post-tool hook can
replace the output. A match redacts the output before the model sees it. An
`ask` on a response fails closed, since the tool has already run.

## Protected targets

`protected_targets` defines named classes of paths. Each class is a list of
groups; a path is in a group when it matches one of `paths` and none of that
group's `except`:

```yaml
protected_targets:
  secret:
    - paths: ["**/.ssh/id_*"]
      except: ["**/*.pub"]

policies:
  - name: block-secret-reads
    match:
      tool: ["read"]
    rules:
      - action: deny
        when:
          protected_target: secret        # or a list: [secret, self, system]
        message: "Secrets are off limits"
```

Classes from all loaded files are merged, so your file can add paths to
standard's `secret`, `self` and `system` classes without redefining them. The
access kind comes from `match.tool` (`read`, or `write`/`edit`); exec commands
are checked through the paths they read and change. A `protected_target` rule
cannot use `action: allow`.

## Inline tests

A `tests:` block makes a policy file check itself:

```bash
rampart test my-policy.yaml
```

```text
  ✅ asks before apply

1 passed, 0 failed (1 total)
```

| Field | Required | Meaning |
|-------|----------|---------|
| `name` | yes | Test name |
| `tool` | yes | `exec`, `read`, `write`, `edit`, `fetch`, ... |
| `params` | yes | The call: `command`, `path` or `url` |
| `expect` | yes | `allow`, `deny`, `ask` or `watch` |
| `expect_message` | no | Glob on the decision message |
| `agent` | no | Agent identity for the call |

`rampart test <file>` loads that file on its own, without the built-in
policy, so the tests check exactly the rules in it. Tests can also live in a
separate file that names the policy with `policy: ./my-policy.yaml`.
`--run "<glob>"` picks tests by name, `--verbose` shows the matching
policies, and `--json` prints machine-readable results. The command exits 1
if any test fails, so it works in CI.

To check a single call against the full active policy instead, pass the call:

```bash
rampart test "terraform apply"
rampart test --tool read ~/.aws/credentials
```
