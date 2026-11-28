<div align="center">

# Rampart

**Guardrails for AI agents running on local models.**

<img src="docs/og.png" alt="Rampart — Run any model. Keep the final say." width="100%">

[![CI](https://github.com/peg/rampart/actions/workflows/ci.yml/badge.svg)](https://github.com/peg/rampart/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/peg/rampart?style=flat)](https://github.com/peg/rampart/releases)
[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](LICENSE)
[![Docs](https://img.shields.io/badge/Docs-docs.rampart.sh-FFD400?style=flat)](https://docs.rampart.sh)

[Install](#install) · [Local models](#run-a-local-model) · [Integrations](#integrations) · [Policies](#a-policy-you-can-read) · [Docs](https://docs.rampart.sh)

</div>

---

A coding agent on a local model reads files, runs commands and calls the
network, and it can be talked into the wrong one by a README, a web page or a
tool result. Rampart checks each action the agent's harness exposes against
rules on your machine, before it runs, and answers **deny**, **ask** or
**allow**. Its decisions go to a hash-chained audit log.

```text
DENY   read  ~/.ssh/id_ed25519                [block-credential-access]
ASK    exec  kubectl apply -f production.yaml [guard-external-changes]
ALLOW  exec  go test ./...                     [allow-unmatched]
```

Works with Ollama, llama.cpp and LM Studio, and with hosted models too. The
policy engine is one Go binary. It needs no model and sends no traffic.

Rampart is **not a sandbox**. It sees only what the integration shows it, not
syscalls or network traffic inside a process you already allowed. Read the
[threat model](docs/THREAT-MODEL.md) before relying on it.

## Install

```bash
brew install peg/tap/rampart      # or: curl -fsSL https://rampart.sh/install | sh

rampart protect                   # configure the agents it finds
rampart verify --all              # prove the hooks answer, without a model
rampart watch                     # see decisions live
```

<details>
<summary><strong>Windows and Go</strong></summary>

```powershell
irm https://rampart.sh/install.ps1 | iex
```

On Windows, Claude Code, Codex, Cursor, Cline, Copilot and Antigravity are
supported. OpenCode, OpenClaw, Hermes, Gemini CLI, `wrap` and `preload` are
Linux and macOS only. See the
[support matrix](https://docs.rampart.sh/getting-started/support-matrix/).

```bash
go install github.com/peg/rampart/cmd/rampart@latest   # Go 1.26.11+
```

To upgrade, rerun your install command (`rampart upgrade` prints it), then
`rampart upgrade --no-binary` to refresh the built-in policies.

</details>

## Run a local model

`rampart launch` installs the hooks, runs the verify canaries, and only then
starts the agent on your model. If a check fails, the agent does not start.
It also turns on the agent's own sandbox where there is one (Claude Code on
macOS, Linux and WSL2; Codex everywhere), as a second wall for what a hook
can't see.

```bash
rampart launch claude   --model qwen3-coder      # via ollama launch
rampart launch codex    --model gpt-oss:20b
rampart launch opencode --model qwen3-coder      # Linux and macOS

# llama.cpp, LM Studio or any compatible server
rampart launch codex --base-url http://127.0.0.1:1234 --model qwen3-coder
```

Already using OpenCode? `rampart setup opencode` adds the plugin to your
existing setup. [Local models guide →](https://docs.rampart.sh/integrations/local-models/)

## Integrations

| Agent | How Rampart sees actions | Status |
| --- | --- | --- |
| **Claude Code** | Pre/post tool hooks | Supported |
| **Codex** | Lifecycle hooks (CLI, IDE, desktop) | Supported |
| **OpenCode** | Native plugin | Experimental; `ask` refuses the call |
| **OpenClaw** | `before_tool_call` plugin | Supported; live host verifier |
| **Cursor** | Agent and Cmd+K `preToolUse` hook | Supported |
| **Cline** | Editor and CLI hook files | Supported |
| **GitHub Copilot** | CLI adapter and VS Code Preview hooks | Supported; VS Code hooks in preview |
| **Antigravity** | `PreToolUse` plugin | Supported |
| **Hermes Agent** | `pre_tool_call` plugin | Experimental |
| **Gemini CLI** | `BeforeTool`/`AfterTool` hooks | Experimental |
| **MCP servers** | `rampart mcp` stdio proxy | Supported |
| **Anything else** | `rampart wrap` shell or `rampart preload` | Limited; Linux and macOS |

`rampart protect` sets up the supported agents it finds. Experimental ones are
opt-in: `rampart setup opencode`, `rampart setup hermes`, `rampart setup gemini`.
The [support matrix](https://docs.rampart.sh/getting-started/support-matrix/)
lists platforms, verifier strength and each host's limits.

## A policy you can read

Policies are local YAML and reload when you save them. An example you might
add (not the built-in default):

```yaml
version: "1"

policies:
  - name: block-credential-reads
    match:
      tool: [read]
    rules:
      - action: deny
        when:
          path_matches: ["**/.ssh/id_*", "**/.aws/credentials", "**/.env"]
        message: "Credential access blocked"

  - name: approve-production
    match:
      tool: [exec]
    rules:
      - action: ask
        when:
          command_matches: ["kubectl apply *", "terraform apply *"]
        message: "Production change requires approval"
```

Or skip the YAML:

```bash
rampart allow "npm install *"
rampart block "curl * | bash"
rampart test "rm -rf /"
```

`rampart init --project` creates a per-repo `.rampart/policy.yaml`. Set
`RAMPART_NO_PROJECT_POLICY=1` in repositories you don't trust.
[Policy guide →](https://docs.rampart.sh/features/policy-engine/)

## Approvals and audit

Where an `ask` shows up depends on the agent. OpenClaw and Hermes use their own
approval UI. Others use Rampart's queue; an agent with no way to approve gets
the call refused.

```bash
rampart pending --details
rampart approve <id>      # or: rampart deny <id>
rampart audit tail --follow
rampart audit verify      # check the hash chain
```

Audit records redact common credential shapes but still hold command
structure, so treat `~/.rampart/audit` as sensitive.
[Approval paths and limits →](https://docs.rampart.sh/getting-started/support-matrix/#approval-paths-and-limits)

## Documentation

[Quick start](https://docs.rampart.sh/getting-started/quickstart/) ·
[Support matrix](https://docs.rampart.sh/getting-started/support-matrix/) ·
[CLI reference](https://docs.rampart.sh/reference/cli-commands/) ·
[MCP proxy](https://docs.rampart.sh/features/mcp-proxy/) ·
[Threat model](docs/THREAT-MODEL.md) ·
[Changelog](CHANGELOG.md)

## Contributing

Bug fixes, integration work, docs and hardening are welcome. Start with
[CONTRIBUTING.md](CONTRIBUTING.md). Report vulnerabilities privately through
[SECURITY.md](SECURITY.md).

[Snare](https://snare.sh) is the companion project: canary credentials that
catch what got through. Rampart blocks; Snare catches.

## License

[Apache 2.0](LICENSE)
