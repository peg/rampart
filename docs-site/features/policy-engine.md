---
title: How policy works
description: "How Rampart decides: a built-in mode (standard, strict or monitor), optional packs and overlays, protected targets, your own policy files, and tighten-only project files."
---

# How policy works

Every tool call an agent makes (a shell command, a file read or write, a fetch,
an MCP call) is checked against a set of YAML policies before it runs. The
result is one of four actions:

| Action | Effect |
|--------|--------|
| `deny` | Blocked. The agent gets the rule's message. |
| `ask` | Paused until a person decides. See [Approvals and audit](approvals.md). |
| `watch` | Allowed and flagged in the audit log. |
| `allow` | Allowed. |

All matching policies are evaluated. **Deny wins**, then `ask`, then `watch`,
then `allow`. Within one policy, rules are checked top to bottom and the first
match counts. If nothing matches, the `default_action` applies.

The active policy is built from these layers:

1. A built-in **mode**: `standard`, `strict` or `monitor`.
2. Built-in **packs** and **overlays** you added.
3. Your own files in `~/.rampart/policies/`.
4. A **project file**, `.rampart/policy.yaml`, in the repository the agent works in.

Check what is loaded and why a call gets its decision:

```bash
rampart policy rules                    # every active policy and the file it came from
rampart policy explain "git push -f"    # which rules match a command
rampart test --tool read ~/.ssh/id_rsa  # dry-run one call
```

## Modes

| Mode | What it does |
|------|--------------|
| `standard` | The default. Blocks destructive commands, credential reads, exfiltration and edits to Rampart itself; asks before risky operations; allows the rest. |
| `strict` | Standard plus a deny-by-default allowlist: unlisted commands and tools are denied, and commands whose effect can't be read from the text ask. |
| `monitor` | Logs every call and blocks nothing, except that agents still cannot change Rampart itself or write to protected targets. |

Set the mode with `rampart init --profile <mode>`. The old names `paranoid`
and `yolo` still work as aliases for `strict` and `monitor` and print a
deprecation notice.

Standard includes extra rules for the host OS on Windows (and WSL) and macOS.

## Where the built-in policy lives

Built-in profiles and packs are compiled into the `rampart` binary, so an
upgrade updates them and there is nothing to copy. Which ones are active is
recorded in `~/.rampart/policy-mode.yaml`:

```yaml
mode: standard
packs:
  - guard
  - docker
```

A missing file means `standard` with no packs. `rampart init`,
`rampart policy add` and `rampart policy remove` edit this file. Old copies of
built-in profiles that earlier releases wrote to `~/.rampart/policies/` are
moved to `~/.rampart/policies/.old/` by `rampart upgrade` if you never edited
them.

## Packs and overlays

A pack adds rules on top of the mode. It can deny or ask for more; it never
allows what the mode blocks.

```bash
rampart policy list               # modes, overlays and packs
rampart policy show kubernetes    # print a pack's YAML
rampart policy add kubernetes
rampart policy remove kubernetes
```

The packs are embedded from
[`policies/packs/`](https://github.com/peg/rampart/tree/main/policies/packs):
`aws-cli`, `docker`, `kubernetes`, `node-python` and `terraform`.

Two overlays are added the same way, usually for you:

| Overlay | Added by | What it adds |
|---------|----------|--------------|
| `guard` | `rampart protect`, `rampart launch` | Asks before force-pushes, publishing, deploys and privileged changes; denies SSH and Rampart key reads from the shell. |
| `openclaw` | `rampart protect openclaw` | Allowlists for OpenClaw's tools and asks for anything else. |

## Protected targets

Standard defines three named classes of paths, `protected_targets`:

| Class | Holds |
|-------|-------|
| `secret` | Credentials, keys, tokens, `.env` files, password stores, browser profiles |
| `self` | Rampart's own files and binary, and the agent hook files that load it |
| `system` | OS, boot and login configuration (`/etc`, `/usr`, `/boot`, Windows system folders, shell startup files, `~/.ssh`) |

Standard denies reading `secret` and writing any of the three. This applies to
shell commands too: every path a command names is checked as a read, and every
file it writes, creates or removes (redirects, `cp`, `mv`, `rm`, `tee`,
`sed -i`, ...) is checked as a write, whichever program does it.

A rule refers to a class with the `protected_target:` condition, and any
policy file can add paths to a class. See
[Policy file reference](../reference/policy-schema.md#protected-targets).

## Your own policy files

Put your own policy files in `~/.rampart/policies/`. Every `.yaml` file there
loads on top of the built-in policy. Your files can add rules and add paths to
protected target classes. They cannot replace the built-in policy: a policy
that reuses a built-in policy name is ignored, deny still wins, and when two
layers set different `default_action` values, the stricter one applies.

For one-off rules, use the CLI instead of editing YAML:

```bash
rampart allow "npm install *"      # ~/.rampart/policies/user-overrides.yaml
rampart allow "/tmp/build/**" --tool write --for 1h
rampart block "npm publish *"      # .rampart/policy.yaml in a git repo, else custom.yaml
rampart rules                      # list rules added this way
rampart rules remove 3
```

Allow rules always go to your home directory, never to a project file. A
command allow without `--for` or `--once` is stored as a user override in
`user-overrides.yaml` and skips matching `ask` rules. When it names the exact
command, without a wildcard, it also lifts a `deny` from a policy with
`allow_override: true`. In standard those are the rules for destructive
commands, credentials, uploads and inline code. Rules that protect Rampart and
the system, and deleting the root or home folder, cannot be lifted. Other rules
go to `custom.yaml`, where a matching `deny` still wins. When a block can be
lifted, the message suggests the `rampart allow` command to run if you agree.

Standard also looks at the disk before it blocks a recursive `grep`, a
`find . -name ... -delete` or `cp .env.example .env`. They run when nothing
from a `.env` file would be printed or replaced and the folder is not your home
folder. Commands that only list or test for a protected file, such as
`ls .env*` or `test -f .env`, run too.

Agents cannot run these commands. Standard denies `rampart allow`, `block`,
`rules`, `init`, `setup`, `protect`, `approve`, `deny`, `token`, `serve`,
`upgrade`, `uninstall` and `policy remove`, along with shell edits to
`.rampart` paths. Run them yourself in a terminal. (`rampart policy add` stays
available: a pack can only add restrictions.)

`rampart serve` reloads policy files when they change. Hooks read them on
every call.

## Project policies

A repository can ship a policy in `.rampart/policy.yaml` at its git root.
`rampart init --project` writes a commented starter file. The hook loads it
whenever the agent works in that repository.

A project file can only tighten. It can add `deny`, `ask` and `watch` rules
and add protected paths, but a decision is never looser than the one your
global layers reach without it: an `allow` in a project file cannot override a
global deny or ask, and it cannot loosen `default_action`. When the hook
denies a call because of the project file, the message starts with
`[Project Policy]`.

```yaml
# .rampart/policy.yaml
version: "1"
policies:
  - name: staging-first
    match:
      tool: exec
    rules:
      - action: deny
        when:
          command_matches: ["*--env=prod*"]
        message: "Deploy to staging first"
```

If the file exists but is unreadable or invalid, the hook fails closed.
Set `RAMPART_NO_PROJECT_POLICY=1` to skip project files, for example in a
repository you don't trust.

## Limits

Matching works on the command text the agent sends. Rampart strips quotes,
backslash escapes, environment prefixes and common wrappers (`env`, `nohup`,
`timeout`, `bash -c`, ...) and checks each part of a compound command, but it
is not a full shell interpreter: variables, aliases and programs that do the
same thing under another name can get past a deny list. `strict` mode inverts
this with an allowlist. For untrusted workloads, also use OS isolation. See
the [threat model](../reference/threat-model.md).

## Next

- [Policy file reference](../reference/policy-schema.md): rule syntax and inline tests
- [Approvals and audit](approvals.md): what happens on `ask`, and the audit log
