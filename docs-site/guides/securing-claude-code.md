---
title: Securing Claude Code — Complete Safety Guide
description: "Step-by-step guide to securing Claude Code with Rampart. Block dangerous commands, restrict file access, detect prompt injection, and keep audits."
---

# Securing Claude Code — Complete Safety Guide

Claude Code provides native permissions and sandbox controls. Rampart adds operator-owned policy at its supported tool hooks. Keep the host controls appropriate to your work; this additional boundary does not make unrestricted execution safe.

## The Risk

Claude Code can execute shell commands, read files, and modify code across your workspace. In unrestricted mode, there is no built-in policy layer deciding whether an action is safe for your environment. If the model hallucinates or misinterprets context, harmful commands can run immediately.

Prompt injection is another practical risk. When Claude reads web pages or external tool output, malicious text can try to override the original task with instructions like exfiltrating secrets or running remote scripts. The agent cannot always distinguish trusted instructions from hostile content.

Accidental credential access is common in real repositories. Files such as `.env`, cloud credential files, and SSH keys may be reachable from normal tool calls. Without explicit policy, sensitive reads and follow-on network actions are easy to miss.

The goal is not to disable Claude Code automation. The goal is to add guardrails so dangerous actions are blocked, risky actions require review, and all activity is auditable.

## Quick Setup (2 minutes)

1. Install Rampart.

```bash
brew install peg/tap/rampart
```

2. Protect Claude Code. This installs the native hooks and the managed Guard
   rules, then verifies the installed boundary.

```bash
rampart protect claude-code
```

`rampart setup claude-code` installs only the hooks; use it when you manage
your own policies.

3. Verify health and policy status.

```bash
rampart doctor
```

## What Gets Protected

| Tool type | Example | Policy coverage |
|-----------|---------|-----------------|
| `exec` | `rm -rf /`, `curl ... | bash` | Block destructive and remote execution patterns, allow safe commands, or require approval |
| `read` | `cat ~/.ssh/id_rsa`, `cat ~/.aws/credentials` | Deny credential stores and high-confidence secret paths, log policy matches |
| `write` | Editing `/etc/*` or production config | Enforce path rules, require approval for high-risk targets |
| `fetch` | Web content, API responses, MCP output | Monitor for prompt injection and suspicious exfiltration directives |

## Understanding the Standard Policy

Claude Code hooks always start from Rampart's built-in standard policy. Files
in `~/.rampart/policies/` can add policies with new names, and `rampart allow`
and `rampart block` add durable rules, but editing a copied `standard.yaml`
there does not change hook decisions.

The default model is:

- **Deny** credential stores and high-confidence secret paths
- **Ask** for sensitive agent-state artifacts such as session history, shell snapshots, durable memory, and security-relevant config
- **Keep product-specific mechanics separate** in product profiles like `openclaw.yaml`

That split matters. A credential file should not be silently exposed. But some agent artifacts, like Claude Code history or settings, are sensitive in a different way: a human may still intentionally inspect or modify them. Those are better handled with `ask` instead of a blanket deny.

Policies are evaluated on each hook-visible tool call delivered to Rampart. You
can inspect why a command was allowed or denied with:

```bash
rampart policy explain --tool exec 'rm -rf /'
```

The explain output marks the winning policy, shows where it came from, and calls out durable user overrides from `user-overrides.yaml` so you can tell whether an `Allow Always` decision is coming from learned local policy.

For hooks, add stricter rules as your own named policies: a matching deny always wins. `default_action` in a file under `~/.rampart/policies/` does not change hook decisions.

## Customizing for Your Workflow

If a legitimate command gets blocked, add a targeted `allow` rule that is as specific as possible. Match by command prefix, working path, or repository scope instead of broad wildcards.

For operations that are valid but risky, use `action: ask` instead of unconditional allow. This keeps velocity while preserving human control over sensitive actions.

```yaml
- name: deploy-prod
  match:
    tool: exec
  rules:
    - action: ask
      when:
        command_matches: ["kubectl apply -f prod/*.yaml"]
      message: "Production deploy — approve?"
```

## Prompt Injection Protection

Rampart includes a `watch-prompt-injection` policy in the standard profile. It checks tool responses for instruction-override patterns, exfiltration directives, and role-hijack attempts.

This matters for Claude Code because prompts are not the only input channel. Web pages, fetched docs, and MCP tool output can all carry hidden or explicit instructions intended to redirect the agent.

The default action is `deny`. The check runs after the tool, so there is no approval point left: on a high-confidence match the post-tool hook blocks the response and records the decision. The tool itself has already run.

## Verifying It Works

Run these checks after setup:

```bash
rampart doctor
rampart watch
```

Then ask Claude Code to run the harmless canary `echo rampart-canary`. With `rampart protect` active, the managed Guard denies it with a "Rampart canary" reason; if it just prints `rampart-canary`, the hook or the Guard is not loaded. `rampart setup` alone does not install the Guard, so the canary runs. Confirm you see the deny event in `rampart watch` and the audit log.

## Common Questions

**Q: Will Rampart slow down Claude Code?**  
A: Core matching is benchmarked in microseconds. Hook process startup, audit
I/O, machine load, and policy size determine end-to-end overhead.

**Q: What if a legitimate command gets blocked?**  
A: Add an allow rule to your policy, or use `action: ask` so you decide per-instance.

**Q: Does this work with --dangerously-skip-permissions?**  
A: Yes — Rampart hooks into Claude Code's hook system, which operates independently of the permissions mode.

**Q: What if Rampart's service goes down?**  
A: Core allow/deny policy evaluation runs inside `rampart hook`, so it continues
without the background service. Approval APIs, approvals-page mirroring, and other
service-backed features are unavailable until `rampart serve` returns. Invalid
or unreadable local policy fails closed.
