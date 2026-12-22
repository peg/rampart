<div align="center">

# Rampart

**Guardrails for AI agents running on local models.**

<img src="docs/og.png" alt="Rampart — Run any model. Keep the final say." width="100%">

[![CI](https://github.com/peg/rampart/actions/workflows/ci.yml/badge.svg)](https://github.com/peg/rampart/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/peg/rampart?style=flat)](https://github.com/peg/rampart/releases)
[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](LICENSE)
[![Docs](https://img.shields.io/badge/Docs-docs.rampart.sh-FFD400?style=flat)](https://docs.rampart.sh)

</div>

---

A coding agent on a local model reads files, runs commands and calls the
network, and a README or a web page can talk it into the wrong one. Rampart
checks each action the agent reports before it runs and answers **deny**, **ask** or **allow**,
using rules on your machine. It needs no model and sends no traffic.

```text
DENY   read  ~/.ssh/id_ed25519                [block-credential-access]
ASK    exec  kubectl apply -f production.yaml [guard-external-changes]
ALLOW  exec  go test ./...                     [allow-unmatched]
```

## Quick start

```bash
# macOS and Linux
curl -fsSL https://rampart.sh/install | sh

# Windows (PowerShell)
irm https://rampart.sh/install.ps1 | iex
```

Then start your agent through Rampart:

```bash
rampart launch claude --model qwen3-coder
```

`launch` installs the hooks, checks they really block, and only then starts the
agent on your model through Ollama. It works the same for `codex`,
`opencode` and `pi`. To use llama.cpp or LM Studio with Claude Code or Codex, add
`--base-url http://127.0.0.1:8080`.

Watch decisions live with `rampart log --follow`.

## Learn more

- [Local models guide](https://docs.rampart.sh/integrations/local-models/): Ollama, llama.cpp, LM Studio
- [Other agents](https://docs.rampart.sh/getting-started/support-matrix/): Cursor, Cline, Copilot, OpenClaw, MCP servers and more
- [Writing policies](https://docs.rampart.sh/features/policy-engine/): rules are plain YAML
- [Other install methods](https://docs.rampart.sh/getting-started/installation/): Homebrew, Go, upgrades
- [Threat model](docs/THREAT-MODEL.md): Rampart is not a sandbox. It sees what
  the agent's hooks show it, not what happens inside a command it allowed.
- [Use with a sandbox](https://docs.rampart.sh/guides/sandbox/): run Rampart
  inside OpenShell or Docker, so each covers what the other can't

## Contributing

Bug fixes, docs and hardening are welcome. Start with
[CONTRIBUTING.md](CONTRIBUTING.md), and report vulnerabilities privately through
[SECURITY.md](SECURITY.md).

[Snare](https://snare.sh) is the companion project: canary credentials that
catch what got through.

Licensed under [Apache 2.0](LICENSE).
