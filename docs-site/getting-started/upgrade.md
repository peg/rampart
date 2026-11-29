---
title: Upgrade
description: "Upgrade Rampart safely with Homebrew, Go, or install script workflows. Keep policy protections current for Claude Code and other AI coding agents."
---

# Upgrade

## Check Your Version

```bash
rampart version
```

## Upgrade Methods

### Homebrew

```bash
brew upgrade peg/tap/rampart
```

If `rampart serve install` was run from an older Homebrew release, its service
definition may contain a versioned `Cellar` path. Reinstall that service once
after upgrading (repeat any non-default service flags you use):

```bash
rampart serve install --force
```

Current releases persist Homebrew's stable `rampart` symlink after verifying it
resolves to the running binary, so later `brew upgrade rampart` operations do
not strand the service on a removed version directory.

### Go Install

```bash
go install github.com/peg/rampart/cmd/rampart@latest
```

### Windows

Rerun the official PowerShell installer:

```powershell
irm https://rampart.sh/install.ps1 | iex
```

Use this installer for every Windows binary upgrade. It also repairs the affected
legacy `~\.rampart` ACL found on v1.2.x installations.

### Install script (macOS and Linux)

Rerun the official installer:

```bash
curl -fsSL https://rampart.sh/install | sh
```

It verifies the release checksum and embedded version, replaces the binary
atomically, and restarts a managed systemd or launchd Rampart service. Avoid
copying an unchecked archive over an existing executable.

Not sure which method installed Rampart? `rampart upgrade` prints the matching
command. It does not download or replace anything itself.

### Custom background services: manual migration

The v1.9.1 updater restarts a `serve --background` process with default options.
Installing a corrected destination binary cannot repair that earlier restart.
Automatic preservation of custom background launch options and working directory
also remains unavailable; use this route for later upgrades of such a service.

1. Record the service's original command options and working directory from
   your deployment definition. Keep credentials in their existing secret source;
   do not paste tokens into shell history or issue reports. If the original
   options are unavailable, recover them before upgrading.
2. Stop the background service with `rampart serve stop`. For a systemd or
   launchd service, stop it through that service manager instead and retain its
   definition. Service-backed protection is unavailable while stopped, so pause
   dependent agents during the migration.
3. Install the selected release with the checksum/version-validating installer,
   or stage a verified release binary beside the old executable and atomically
   replace it. Retain a copy of the old binary until verification succeeds.
   Do not invoke v1.9.1's self-updater while the custom service is running.
4. Return to the original working directory and start the new binary with the
   original options. Preserve relative policy, audit, log and certificate paths,
   listener address/port, mode, timeouts and any bridge setting. For example:

   ```bash
   cd /path/to/original/service-directory
   /path/to/rampart serve --background --config policies.yaml \
     --audit-dir audit --port 9191 --mode enforce --no-openclaw-bridge
   ```

   Substitute your recorded command; these example flags are not defaults to
   apply to an existing installation. Retain the existing token/signing files,
   unrelated configuration and their permissions.
5. Confirm the intended endpoint reports the new version and original mode,
   and check the intended policy and audit locations. If validation fails, stop
   that candidate process before restoring the retained binary and restarting
   it with the same original options and directory. Do not infer recovery from
   a different reachable Rampart service.

The core release does not add automatic service recovery or runtime-bound
verification receipts. A saved verification timestamp cannot establish the
identity or mode of a currently running service. Service-manager definitions
remain authoritative for their own launches; the manual background migration
does not prove systemd or launchd upgrade/recovery behavior.

### Verify

```bash
rampart version
rampart upgrade --no-binary
rampart protect
rampart verify --all
```

`rampart upgrade --no-binary` refreshes unmodified built-in policy profiles in
`~/.rampart/policies/` to the new binary's versions; edited and custom policies
are preserved. Run `rampart protect` once after replacing the binary. It preserves user-owned
configuration, refreshes Rampart-managed hooks and plugins for detected agents,
migrates recognized legacy integrations, and runs the matching behavioral
verification. This is especially important when a release adds a newer native
host boundary. The aggregate verifier then re-checks the policy path and each
configured integration with an active safe verifier without invoking a model.
Use `rampart doctor` as well when you have a static-only integration such as
Hermes.

## Approval state and OpenClaw review

The approval-state migration preserves live pending requests and their original
action identity while redacting stored review data. Previously issued legacy
one-time replay grants are retired; retrying those actions requires fresh
approval. Older binaries cannot use the new approval-state format.

The service creates an owner-only identity key beside its pending journal:
`~/.rampart/pending-approvals.jsonl.identity-key`. Keep this key with
`pending-approvals.jsonl` and its `.approved-once` directory when backing up or
restoring approval state. It is separate from the audit signing key. A missing
or malformed identity key blocks authorization over the new state; substituting
another key does not recover the original approvals. Stop services using that
state before restoring a matching backup. Custom journal locations use the same
`.identity-key` and `.approved-once` suffixes.

Native OpenClaw plugin approvals now offer **allow once** and **deny**.
Persistent allowances require explicit operator policy; existing operator
policies are retained. The plugin supplies the complete redacted action and
available host context. OpenClaw's 512-character limit applies to that entire
review after escaping, not just to the command. Oversized or unavailable review
blocks before creating a native approval. Split such actions into smaller
independently reviewable requests or define an explicit policy after reviewing
the intended allowance. Upgrade and restart the policy service as well as the
plugin; an older service without the complete review response blocks asks.

When also upgrading OpenClaw, its own configuration migrations may be required
before `rampart protect openclaw` can succeed. If the host reports retired
configuration fields and instructs you to run `openclaw doctor --fix`, review
and perform that host migration, then retry protection and verification.
Rampart does not rewrite arbitrary upstream-owned configuration.

## What Upgrades Preserve

Binary upgrades preserve user-owned state. `rampart upgrade --no-binary`
refreshes unchanged Rampart-managed built-in policy profiles; edited and custom
policies are preserved:

| Preserved | Location |
|-----------|----------|
| Your policies | `~/.rampart/policies/` |
| Audit logs | `~/.rampart/audit/` |
| Signing key | `~/.rampart/signing.key` |
| Agent configuration and non-Rampart hooks | `~/.claude/settings.json` etc. |

Existing Rampart hooks keep calling the upgraded binary, so enforcement remains
in place during the transition. Run `rampart protect` once to refresh only the
managed integration entries and adopt any newer hook or plugin format. Custom
policies, unrelated host hooks, memories, sessions, and credentials are not
replaced.

## Legacy approval actions

`action: require_approval` was removed in v0.9.9 and is rejected by the policy
engine and linter. Replace it with `action: ask` before using an old policy with
a current release. Native and external approval paths have different owners;
see [approval paths and limits](support-matrix.md#approval-paths-and-limits).
`ask.audit: true` adds best-effort native review mirroring; it does not make the
approvals page another native approval owner. `ask.headless_only: true` selects the
service-backed blocking path for the Claude hook; use `deny` when an unattended
job must not wait for review.

Run `rampart policy lint /path/to/policy.yaml` after editing. The old
`require_approval` spelling remains accepted only in notification filters for
compatibility, not as a policy action.

## Breaking Changes

Check the [CHANGELOG](https://github.com/peg/rampart/blob/main/CHANGELOG.md) before upgrading. Breaking changes (if any) are listed under each version.

Notable past changes:

- **v1.12.0**: Run `rampart doctor` right after upgrading. A policy file that
  still uses `action: webhook` or a rule-level `webhook:` block no longer
  loads, and while any policy file fails to load Rampart refuses every tool
  call. Replace those rules with `ask` or `deny` (`rampart policy lint` points
  to them). `notify:` webhooks are unchanged. `rampart upgrade` now only prints
  the upgrade command for your install; it no longer downloads anything, and
  its `[version]` argument, `--yes` and `--no-policy-update` are gone. These
  commands and flags were removed: `rampart policy sync`, `search`, `fetch`
  and `install`; `rampart report compliance`; `rampart audit witness`;
  `rampart audit verify --witness-config` and `--require-witness`; and
  `rampart serve --syslog` and `--cef`. Scripts that call them now fail. An
  existing `~/.rampart/policies/org-sync.yaml` keeps loading but no longer
  updates. Deny rules now also apply behind `sudo`, `doas` and `pkexec`, so
  some commands that used to prompt are now refused.
- **v1.11.0**: In enforce mode, an ask through `rampart mcp` now waits up to
  five minutes for a decision in the `rampart serve` approval queue instead of
  being refused; an MCP client with a shorter request timeout may give up
  first. Webhook receivers that match `action: "require_approval"` should also
  accept `ask`, which every approval notification now reports, and the
  `command` field of approval notifications and `GET /v1/approvals` is now a
  display summary that names the MCP tool. If you copied `policies/ci.yaml`
  into your policy directory, upgrades leave it unchanged; replace it with
  `standard.yaml` plus the `headless` overlay.
- **v1.10.0**: No action is needed after upgrading. Claude Code no longer
  receives an `allow` from Rampart for a policy allow, so Claude Code's own
  permission prompts and rules apply again. If you relied on Rampart to
  suppress those prompts, add Claude Code permission rules or choose a
  permission mode. Existing Claude Code hooks keep letting calls through when
  the hook itself cannot run; run `rampart setup claude-code --hook-failure=block`
  to opt in to fail-closed behavior on Claude Code 2.1.295 or later, and
  confirm that every Claude Code surface you use (CLI, IDE extension, desktop)
  is on a version that accepts the setting. The alpha Python SDK is removed
  (call the HTTP API instead), and `rampart quickstart` now exits non-zero
  with a pointer to `rampart protect <agent>`.
- **v0.2.0**: Webhook JSON fields changed to snake_case. If you parse webhook payloads, update your field names.

## Versioning

Rampart's Go module path is `github.com/peg/rampart`. Go requires a `/v2`
module path for a 2.0 release, so behavior changes such as the v1.10.0 Claude
Code change ship as minor releases and are listed above and in the changelog.
