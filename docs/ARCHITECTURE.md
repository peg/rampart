# Architecture

Rampart checks each tool call an AI coding agent makes against a YAML policy
and tells the agent to allow it, deny it, or ask a person. Every decision is
written to a local, hash-chained audit log. This page follows one tool call
through the code.

```mermaid
flowchart TD
    protect["rampart protect / rampart launch<br/>install hooks, start serve, verify"] -.-> agent
    agent["Agent (Claude Code, Codex, OpenCode, ...)"] -->|"tool call JSON on stdin"| hook["rampart hook --format ..."]
    hook --> engine["Policy engine<br/>internal/engine"]
    engine -->|"allow / watch / deny"| hook
    engine -->|"ask"| approvals["rampart serve<br/>/v1/approvals + /approvals page"]
    approvals -->|"approved / denied"| hook
    hook -->|"decision in the host's protocol"| agent
    hook --> audit[("~/.rampart/audit<br/>hash-chained JSONL")]
    approvals --> audit
```

## 1. Setup: `rampart protect` and `rampart launch`

Code: `cmd/rampart/cli/protect.go`, `launch.go`, `integration_driver.go`,
`setup_*.go`.

- `rampart protect [agent]` finds installed agents (or takes one), writes the
  managed guard policy to `~/.rampart/policies/guard.yaml`, installs the
  agent's native hook (the same code as `rampart setup <agent>`), starts
  `rampart serve` in the background, and runs the safe canaries from
  `rampart verify`.
- `rampart launch <agent> --model X` checks that the model server (Ollama, or
  `--base-url` for llama.cpp / LM Studio) answers, does the same protection
  steps for that one agent, and refuses to start the agent if any canary
  fails. It then runs `ollama launch <agent>`, or the agent directly against
  `--base-url`, with the agent's own sandbox turned on where it has one.

Each supported agent is one `integrationDriver` entry in
`integration_driver.go`: how to detect it, how to set it up, how to verify it.

## 2. Per call: `rampart hook`

Code: `cmd/rampart/cli/hook.go` and `hook_<agent>.go`.

The agent runs `rampart hook --format <agent>` before (and for some agents
after) each tool call, with the call as JSON on stdin. The hook:

1. Parses the host's JSON into an `engine.ToolCall` (`parse*Input`).
2. Builds the policy with `hookPolicyStore`: the embedded `standard` profile
   (or an explicit `--config`), plus every file in `~/.rampart/policies/`,
   plus a repository `rampart.yaml` or `<git root>/.rampart/policy.yaml`
   layered on top. Project policy can only tighten, never loosen.
   `rampart test`, `rampart policy check` and `rampart policy explain` use the
   same function, so they show what the hook would decide.
3. Evaluates the call with the engine.
4. Appends an audit event.
5. Writes the decision back in the host's own format and exit code.

The hook is a short-lived process; it does not need `rampart serve` for
allow, watch or deny. In enforce mode, any error it cannot recover from
(unparseable input, unreadable policy) becomes a deny.

## 3. Decision: the policy engine

Code: `internal/engine/` (`engine.go`, `policy.go`, `matcher.go`,
`shellparse.go`). Built-in profiles: `policies/*.yaml`, embedded by
`policies/embed.go`.

- Policies whose `match` fits the tool call are collected and sorted by
  priority. Inside a policy, rules run top to bottom and the first match wins.
- Across policies the most restrictive result wins: `deny`, then `ask`, then
  `watch`, then `allow`. A deny returns immediately.
- No matching policy means the file's `default_action` (`deny` in
  `standard`).
- Shell commands are normalized first (quotes, backslashes, env prefixes,
  `bash -c`, compound commands, `$(...)`), and each part is checked. See the
  limits in [THREAT-MODEL.md](THREAT-MODEL.md).

`policies/testdata/corpus.yaml` is the attack corpus for `standard`, replayed
by `TestStandardCorpus`.

## 4. Approvals: `rampart serve`

Code: `cmd/rampart/cli/serve.go`, `internal/proxy/`, `internal/approval/`.

`rampart serve` is the long-running local service, on `127.0.0.1:9090` by
default, behind a bearer token (`rampart token` prints it). It loads the
embedded `standard` profile (or `--config`) plus `~/.rampart/policies/`,
reloads on file changes (fsnotify), and holds the approval queue. It builds
that store in `serve.go`, not through `hookPolicyStore`, so it does not layer
repository policy.

What happens on `ask` depends on the agent:

- **Claude Code**: its own permission prompt. With `ask.audit: true` the hook
  also mirrors the request into serve; with `ask.headless_only: true` it waits
  on serve instead of prompting.
- **Codex, Gemini, Cursor**: the hook posts to `POST /v1/approvals` and polls
  `GET /v1/approvals/{id}` until someone decides or it times out. No serve
  means deny.
- **OpenCode**: deny; there is no approval bridge yet.

A person resolves a pending request with `rampart approve` / `rampart deny`,
or on the approvals page (`GET /approvals`, a single static file:
`internal/proxy/approvals.html`). The page holds no data; it calls the `/v1`
API with the token from its URL fragment, or with a signed link from a
notification. The HTTP API is in [API-REFERENCE.md](API-REFERENCE.md).

## 5. Record: the audit log

Code: `internal/audit/`.

Hook and serve append JSONL events to `~/.rampart/audit/`. Each event has a
ULID and the SHA-256 hash of the previous one, so `rampart audit verify` can
detect edits and gaps. Secrets are redacted before writing. Read it with
`rampart log`, `rampart audit tail` or `rampart watch`. The files are still
owned by the user, so the chain shows tampering; it does not prevent it.

## Other entry points

These reach the same engine and are secondary to the hook path above:

- `rampart mcp proxy` (`internal/mcp/`): a stdio proxy in front of an MCP
  server.
- `rampart wrap` / `rampart preload` (`cmd/rampart/cli/wrap.go`, `preload/`):
  a shell shim or `LD_PRELOAD` library for agents without hooks. Both are
  cooperative; a process can go around them.
- OpenClaw plugin and bridge (`internal/plugin/openclaw/`, `internal/bridge/`),
  Hermes and OpenCode plugins (`internal/plugin/hermes/`,
  `internal/plugin/opencode/`).
- `POST /v1/tool/{name}` on serve, for custom agents that call over HTTP.

## Design choices

- **Local only.** No telemetry and no cloud dependency. Data leaves the
  machine only through a notification you configure.
- **Fail closed** where Rampart owns the decision. Where the host decides
  what a failed hook means, that is documented per agent.
- **YAML, not a general policy language.** The question is narrow ("may this
  tool call run?"), so the engine is small and fast enough to run in a
  per-call process.
