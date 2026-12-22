---
title: Use with a sandbox
description: "Run Rampart inside a sandbox such as OpenShell or Docker: the sandbox limits what an agent can reach, Rampart decides what it should do."
---

# Use Rampart with a sandbox

Rampart is not a sandbox. It decides what the agent **should** do; a sandbox
limits what it **can** do. Use both.

| | A sandbox alone | Rampart alone |
| --- | --- | --- |
| `rm -rf .` in the project it works on | Allowed: the project is writable | Blocked |
| `cat .env` in that project | Allowed: the project is readable | Blocked |
| Uploading a file to a host you allowed for the model | Allowed | `.env` and key uploads blocked |
| Reaching a host you never allowed | Blocked | Allowed unless a rule matches |
| A command hidden in a script, or obfuscated | Still confined | May get through |

Rampart sees each tool call as the agent reports it, so a command it allows
can do more than the command line shows. The sandbox still confines it. The
sandbox can't tell deleting your project from deleting a build folder.
Rampart can.

## OpenShell

[OpenShell](https://github.com/ai-openshell/openshell) runs the agent in a
container with kernel limits on files and system calls, and blocks network
access you haven't granted. Rampart runs unchanged inside it. Tested with
OpenShell 0.1.12, Pi and OpenCode, and a model on the host.

**1. Build an image with your agent and Rampart.** Pi shown; add
`opencode-ai` to the `npm install` line for OpenCode.

```dockerfile
FROM node:24-trixie-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates curl fd-find ripgrep && rm -rf /var/lib/apt/lists/*
RUN curl -fsSL https://rampart.sh/install | sh
RUN npm install -g @earendil-works/pi-coding-agent
RUN mkdir -p /workspace && chown node:node /workspace
USER node
WORKDIR /workspace
ENV HOME=/workspace
RUN rampart setup pi
```

```bash
docker build -t pi-rampart .
```

OpenShell runs the agent with `HOME` set to `/workspace`, one of the few
places it can write. Setting the same in the image puts the agent hook where
the agent will look, and Rampart keeps its policy and audit log beside it.
Pi uses `fd` and `ripgrep` and can't download them inside the sandbox, so
the image includes them.

**2. Let the agent reach your model.** Save this as `local-model.yaml`. It
lets only Node (Pi) and OpenCode talk to the model server on your machine:

```yaml
id: local-model
display_name: Local model
category: inference
inference_capable: true
credentials: []
endpoints:
  - host: host.openshell.internal
    port: 11434          # Ollama; 8080 for llama.cpp, 1234 for LM Studio
    protocol: rest
    access: read-write
    enforcement: enforce
binaries:
  - /usr/local/bin/node
  - /usr/local/lib/node_modules/opencode-ai/bin/*
```

```bash
openshell profile import -f local-model.yaml
openshell provider create --name local --type local-model
```

**3. Start the sandbox with your project.**

```bash
openshell sandbox create --name pi --from pi-rampart:latest \
  --provider local --upload .:/workspace/project
```

In the sandbox shell, point the agent at
`http://host.openshell.internal:11434/v1` (Pi's `~/.pi/agent/models.json`,
OpenCode's `~/.config/opencode/opencode.json`), `cd project` and start it.
Keep the project in a subfolder so it stays apart from Rampart's files.

Check it inside the sandbox: `rampart protect pi` starts Rampart's local
service and runs its checks. `rampart log` shows each decision, and
`openshell logs pi` shows the network side.

## Claude Code and Codex

Both have their own sandbox. `rampart launch claude` turns on Claude Code's
[Bash sandbox](https://code.claude.com/docs/en/sandboxing) (macOS, Linux,
WSL2), and `rampart launch codex` runs Codex with
[`--sandbox workspace-write`](https://developers.openai.com/codex/concepts/sandboxing).
Leave them on.

## Docker

The image above also works with plain Docker. Mount the project below
`/workspace` so the agent's files and Rampart's stay out of it:

```bash
docker run --rm -it -v "$PWD":/workspace/project -w /workspace/project pi-rampart pi
```

Plain Docker limits files but not the network, so reaching hosts you never
meant to allow is back on Rampart alone.
