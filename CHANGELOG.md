# Changelog

All notable changes to Rampart are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- `rampart launch --base-url <url>` starts Claude Code or Codex against any
  local model server, such as llama.cpp's `llama-server` or LM Studio, after
  the same fail-closed verification. Before, launch needed Ollama, or
  `codex --oss` for Codex.

### Performance

- The hook reads the repository root and branch from `.git` instead of
  starting `git` on every tool call. A hook call on Linux dropped from about
  29 ms to 21 ms; process starts cost more on Windows.

### Fixed

- A policy pattern that starts with `*` now matches only names that end
  with its last literal part, as globs do. `* .env` matched any command
  containing ` .env`, so `cat .environment` and `git commit -m 'add
  .env.example'` were denied. Check custom rules that relied on the old
  substring behavior; end them with `*` to keep it.
- Commit messages, `git add` and `echo` that name a `.env` file are no longer
  denied. Reads inside them (`echo $(cat .env)`) still are.
- `type ENV~1` and other reads of the Windows 8.3 short name of `.env` are
  denied.
- `rampart verify codex` and `rampart doctor` now read Codex's hook trust
  records in `config.toml` and fail when Codex has not trusted Rampart's
  hooks, because Codex skips untrusted hooks. Before, verify reported the
  hooks as configured.
- `rampart test "<command>"` now judges a call with the same policy the
  installed hook enforces: the built-in standard profile, `~/.rampart/policies`,
  and a `rampart.yaml` or `.rampart/policy.yaml` layered as a project policy.
  Before, a `rampart.yaml` in the working folder replaced the standard policy
  in `rampart test` only.
- Windows recursive deletes through a pipeline (`Get-ChildItem C:\ -Recurse |
  Remove-Item`) and `[IO.Directory]::Delete` are judged like `rm -rf` of the
  same folder.
- PowerShell recursive searches (`gci -r | sls KEY`) are denied like
  `grep -r` unless the listing has `-Include` or `-Filter`, and `cmd /c` or
  `powershell -c` bodies get the same glob and recursive-search checks as a
  top-level command.
- `rm -rf ./build` and other deletes of a named subfolder are no longer
  denied; only `rm -rf ./*` is.
- The standard, OpenClaw and Guard profiles now treat any shell command that
  names a `.env` file the same way they already treated `cat .env`: denied.
  This includes `.env.example` and `source .env`; use the file read tool to
  view examples.
- Deny rules now also catch a file reached through a shell glob or brace
  (`cat .en?`, `cat .{env,x}`) and recursive search that would read it
  (`grep -r`, `rgrep`, `rg --hidden` or `-uu`).

- Windows recursive deletes in their native spellings are judged like
  `rm -rf` of the same folder: `Remove-Item -Recurse C:\`, `rm -r -fo`,
  `rd /s`, `del /s /q D:\*`, Git Bash `rm -rf /c/`, `format C:`, and a
  trailing wildcard such as `Remove-Item 'C:\*'` even without `-Recurse`.
- A delete whose target comes from a pipeline, loop, `$_`, `xargs` or a
  variable (`gci ~ | % { ri $_ -r }`, `for d in ~/*; do rm -rf "$d"; done`)
  treats every path the command names as a target, so the home, root and
  system rules apply whatever the spelling. A relative delete after `cd` or
  `Set-Location` into home or a drive root counts as a delete there.
  Redirections such as `2>&1 | head` no longer hide a wrapped delete.
- Shell scripts are checked as commands when an agent writes one (`.ps1`,
  `.bat`, `.sh`, or a `#!` file) and when it runs one (`powershell -File`,
  `bash x.sh`, `& .\x.ps1`), so a blocked delete cannot be put in a script
  and run.
- Agents cannot stop Rampart on Windows (`Stop-Process`, `taskkill`) or
  delete its folder through `$env:USERPROFILE`, and cannot read
  `~/.rampart/audit`.
- `-EncodedCommand`, `-enc` and `-ec` are denied after other PowerShell
  options, not only directly after `powershell`.
- Windows reads of `.env` through .NET, `for /f`, `findstr /s`,
  `Select-String -Path *` and `gc *` are denied.
- The paranoid profile no longer lets allowlisted `cat`, `grep` or `tail`
  read `.env`, SSH private keys, AWS credentials, `.netrc` or
  `.git-credentials`.
- The hook accepts a UTF-8 byte order mark on stdin, which PowerShell 5.1
  adds when piping.
- `rampart setup claude-code --hook-failure=block` waits up to 20 seconds
  for `claude --version`. On a cold Windows start it took longer than the
  old 3 seconds, and setup installed no hook.
- `rampart launch` installs the Guard policy even when the agent's hooks
  already exist. After `rampart setup claude-code`, launch refused to start
  because its exfiltration check failed under the standard policy.

### Changed

- The Read, Grep and Glob tools are denied on `.env` files in the standard
  profile (they were only logged). `.env.example`, `.env.sample` and
  `.env.template` stay readable.
- Windows-only rules moved from `standard.yaml` to `policies/windows.yaml`
  and macOS-only rules to `policies/macos.yaml`. The standard profile adds
  them on their OS (Windows rules also under WSL), so macOS and Linux no
  longer load Windows patterns.
- A recursive `grep` without `--include` is denied in the standard, OpenClaw
  and Guard profiles, because it reads `.env` files under its root. Use `rg`,
  which skips hidden files, or `grep -r --include=<glob>`.

## [1.12.0] - 2026-11-27

### Added

- **Experimental OpenCode integration is back** — `rampart setup opencode`
  installs a dependency-free plugin that checks OpenCode's shell, file, patch,
  and web-fetch tool calls against local Rampart policy before they run, for
  any model provider, including local models through Ollama, LM Studio, or
  llama.cpp. It needs no `rampart serve`. Linux and macOS with a POSIX shell
  only. The plugin loads in OpenCode 1.x and 2.x, and `rampart verify opencode`
  fails for any other release. A missing or failing `rampart`, a malformed reply, or a ten-second
  timeout refuses the call, as do `ask`, `require_approval`, and unmapped
  tools such as MCP and `task`. `glob`, `grep`, and `list` are checked as
  reads of the directory they search, and `grep` must stay inside the project. `rampart doctor` checks the
  installed file and warns when `OPENCODE_PURE` would skip plugins; it does not
  prove OpenCode loaded the plugin. `rampart verify opencode` checks the
  plugin and sends a deny canary through the OpenCode adapter;
  `rampart launch opencode` runs it before starting OpenCode, retrying for a
  few seconds while a running `rampart serve` reloads policy. Bare
  `rampart protect` does not enroll OpenCode. The integration was
  parked before 1.10.0; this restores it on the current hook, which now
  answers `allow` for OpenCode where it defers for Claude Code.
- **`rampart launch <agent>`** — one command to a protected local-model
  agent. Launch installs Rampart's hooks for Claude Code, Codex or OpenCode if they are
  missing, runs the same safe canaries as `rampart verify`, and refuses to
  start the agent unless every check passes. It then runs
  `ollama launch <agent> [--model <name>] [-- args]`, or `codex --oss` when
  Ollama is not installed.

### Removed

- **In-process self-upgrade** — `rampart upgrade` no longer downloads or
  replaces the binary. It prints the upgrade command for how Rampart was
  installed (`brew upgrade peg/tap/rampart`, the `install.sh` one-liner, or the
  `install.ps1` one-liner on Windows); those installers verify checksums and
  restart managed services. The `[version]` argument and the `--yes` and
  `--no-policy-update` flags are gone. `rampart upgrade --no-binary` still
  refreshes unmodified built-in policy profiles; run it after upgrading.
- **Syslog and CEF audit export** — the `rampart serve --syslog` and `--cef`
  flags are gone. The JSONL audit log can be forwarded with any log shipper.
- **`rampart policy sync`** — the git-based policy sync command and its
  `status` and `stop` subcommands are gone. To share a team policy, distribute
  the YAML file yourself (for example, a `git pull` into `~/.rampart/policies/`).
  An existing `~/.rampart/policies/org-sync.yaml` keeps loading as a normal
  policy file and no longer updates.
- **Compliance reports** — `rampart report compliance` is gone. `rampart report`
  (HTML) and `rampart report export` are unchanged.
- **Experimental external audit witness** — `rampart audit witness` and the
  `--witness-config` and `--require-witness` flags of `rampart audit verify`
  are gone. The local hash-chained audit log and `rampart audit verify` remain.
- **Policy registry** — `rampart policy search`, `fetch` and `install`, the
  embedded registry manifest, `RAMPART_REGISTRY_URL`, community-policy
  suggestions in `rampart init` and `rampart doctor`, and
  `rampart init --profile <community-policy>` are gone. `rampart policy list`
  and `show` cover built-in profiles only, and `list --refresh` is gone. To add
  a policy, copy its YAML into `~/.rampart/policies/` (for example
  `rampart policy show production-guard > ~/.rampart/policies/production-guard.yaml`,
  or a file from `policies/community/`), or use project policies.
- **The `webhook` policy action and semantic verification** — rules can no
  longer hand a decision to an external HTTP service, so the rampart-verify
  sidecar no longer plugs into Rampart. A policy with `action: webhook` or a
  rule-level `webhook:` block now fails to load and `rampart policy lint`
  reports it; replace the rule with `ask` or `deny`. `notify:` webhook
  notifications are unchanged.

### Security

- **Privilege wrappers no longer soften deny rules** — deny and ask rules now
  judge the command that `sudo`, `doas` or `pkexec` runs, including after
  combined options such as `sudo -nu root` and `sudo -R <dir>`, so a command
  that a deny rule matches on its own stays denied behind a privilege wrapper
  instead of becoming an approval prompt. Allow rules still do not look
  through a wrapper.
- **OpenCode `grep` stays inside the project** — OpenCode's grep returns file
  contents and searches hidden files, so a grep rooted outside the project
  directory, or at or above the home directory, is refused.
- **Rampart's approval keys are protected like its tokens** — the standard,
  guard and OpenClaw profiles deny direct reads of the files that back
  approvals. The threat model now states that approvals are advisory when the
  agent runs as the same OS user as Rampart.

## [1.11.1] - 2026-11-26

### Security

- **Pipes into a shell stay denied** — the standard profile's pipe-to-shell
  rule now denies a pipe into any word that starts with `sh` unless the next
  character can only continue a plain command name: a letter, digit, `_`, or
  `-`. 1.11.0 listed the denied characters instead and missed some forms the
  shell can still resolve to `sh`. Every form 1.10.0 denied is denied again,
  apart from pipes into commands such as `sha256sum`, `shasum`, `shuf`, and
  `shred`.

## [1.11.0] - 2026-11-25

### Security

- **WebSocket frames to the OpenClaw gateway use a cryptographically random
  mask key** — `github.com/gorilla/websocket` moves from v1.5.3 to the upstream
  commit that resolves GO-2026-6278 (GHSA-w67g-5rqw-f597), where the client
  mask key came from a non-cryptographic generator. Upstream has not tagged a
  release with the fix, so the module is pinned to that commit. Rampart uses
  the library only as a client, in the OpenClaw approval bridge.

### Changed

- **The unattended-run profile is now an overlay** — `policies/ci.yaml`, a
  full profile that was never embedded in the binary or installed by
  `rampart init`, is replaced by `policies/examples/headless.yaml`. Install it
  next to a base profile such as `standard`; its deny rules replace that
  profile's approval prompts for package installation, privileged execution,
  persistence changes, cloud uploads, and unclassified or dangerous MCP tools,
  and the base profile keeps its own rules and updates. A copy of `ci.yaml`
  you placed in your policy directory is not changed by upgrades; replace it
  with `standard.yaml` plus the overlay. See the CI/Headless Agents guide.

### Removed

- `policies/demo.yaml`, which was never embedded in the binary and could not
  be installed by name.

### Fixed

- Pipes into commands whose names start with `sh`, such as `sha256sum`,
  `shasum`, `shuf`, and `shred`, are no longer denied as obfuscated execution
  by the standard profile. 1.11.0 still allowed some other pipes into `sh`
  that 1.10.0 denied; 1.11.1 denies them again.

- `rampart mcp` now sends `ask` and `require_approval` decisions in enforce
  mode to the running `rampart serve` approval queue, using the same client as
  the Codex, Gemini and Cursor hooks, and holds the call until the request is
  resolved or expires, waiting at most five minutes. Approval forwards the
  original request unchanged. Denial, expiry, timeout, a missing token, or an
  unreachable service returns a JSON-RPC error. Every ask through the proxy was
  previously refused. The MCP client owns its own request timeout and may
  abandon a longer wait, and later client messages wait behind a pending
  approval.
- **Signed approval links open a confirmation page** — tapping the
  `resolve_url` in a Slack, Discord, Teams or webhook notification previously
  returned `404` because the route accepted only `POST`. A `GET` now shows a
  no-script page with the redacted request and Approve and Deny buttons; the
  decision is a form `POST` to the same signed URL, so link previews cannot
  resolve an approval. Signed links still cannot set `persist`, record
  `signed-link` as the resolver, and work from another device only when
  `serve` is exposed over TLS or a reverse proxy with `--resolve-base-url`
  set. JSON API responses are unchanged.
- **One notification per MCP approval, naming the MCP tool** — with a
  `notify:` URL, an ask through `rampart mcp` previously sent two webhook
  posts: a plain one from the proxy and the one from `rampart serve` with the
  approval link. In enforce mode the proxy now leaves ask notifications to
  `serve`, and sends its own only when `serve` did not notify: the approval
  could not reach `serve`, in which case the call is denied, or `serve` queued
  it but its own policy sends no approval notification. The `201` response of
  `POST /v1/approvals` gains a `notified` boolean for this. Deny and other
  notifications are unchanged.
  Approval notifications, the signed-link page, the dashboard, `rampart watch`
  and `rampart pending` named only the generic `mcp` tool type for MCP calls;
  they now show the server tool name, redacted like the command. The
  `command` field of notifications and `GET /v1/approvals` is now this display
  summary, which also falls back to the URL for fetch calls.
- **Approval notifications always report `action: "ask"`** — an approval
  requested through the `rampart serve` queue, such as one from `rampart mcp`
  or a hook, was delivered as `require_approval`, while the same ask notified
  by the proxy said `ask`. Receivers now see one spelling. `on:` filters accept
  either spelling as before.

## [1.10.0] - 2026-11-10

### Security

- **Release builds use Go 1.26.11** — the module baseline, container build and
  source-build requirement now use the Go patch release that resolves the
  called standard-library vulnerability GO-2026-6859 in `net/http`, reported
  against Go 1.26.10.
- **Rampart's own files are protected from common shell writes** — the
  standard and OpenClaw profiles now deny a simple shell command that changes a
  `.rampart` path through an output redirection, a file utility such as `rm`,
  `cp`, `mv`, `ln`, `mkdir`, `truncate` or `chmod`, an in-place `sed` or `perl`
  edit, `dd of=`, `find -delete`, `cd`, `pushd`, `env -C` or `time -o` (also
  inside option clusters such as `env -iC` and `time -ao`, and after `find -H`,
  `-L` or `-P`), so an agent cannot remove or replace the managed Guard policy
  that way. Only the
  destination of `cp`, `install`, `ln` and `rsync` counts, so copying a policy
  out of `.rampart` is allowed. This is a deny list, not a complete boundary: a
  glob or variable that stands in for the `.rampart` name, and utilities it
  does not know, are not covered. Reading or mentioning `.rampart` (`cat`,
  `ls`, `grep`, commit messages) and files such as `.rampartrc` are not
  affected, but heredoc lines are checked as commands, so a heredoc line that
  is itself such a command is denied.
- **Custom `tee` rules also match the same writes made other ways** — a deny or
  ask rule for `tee <path>` now also matches a redirection to `<path>` and the
  file utilities above changing it. Review custom `tee` rules for new matches.
- **Launchers no longer hide the command they run** — `time` is unwrapped like
  `env` and `nohup`, so `time <command>` gets the decision of `<command>`.
  When `time` writes an output file (`-o`/`--output`) it is not unwrapped for
  allow rules, and the output file is checked as a write. The commands run by
  `xargs` (including `-I`, `-J` and `--replace`) and by `find -exec`,
  `-execdir`, `-ok` and `-okdir` are checked by deny and ask rules. These
  payloads never create a new allow. Arguments that `xargs` reads from
  standard input are not known to Rampart.
- **Shell wrappers are unwrapped through more of their options** — a shell
  option that takes a value (`bash -O extglob -c`), a cluster of `env` options
  (`env -iu NAME`), `builtin`, and `time` before a `( … )` or `{ … }` group no
  longer hide the command they run. A shell started with `--rcfile` or
  `--init-file`, and `env -P`, run a file or binary Rampart does not see, so
  deny and ask rules check the command they name but it is never allowed on
  its own. A redirection written against an operand (`path>/dev/null`) no
  longer hides the operand.
- **OpenClaw browser navigation is judged by the URL OpenClaw opens** — the
  adapter derives `url`, `domain` and `scheme` from `targetUrl` (or `url` when
  it is absent), so a second, conflicting alias cannot decide the policy.
- **Audit readers count every event the verifier counts** — views, reports and
  exports classify records by event id, as chain verification does, so extra
  fields on a real event cannot hide it from them.
- **`rampart protect` suggests a canary that is harmless without Rampart** —
  the first test is now `echo rampart-canary`, which the managed Guard denies.
  The previous canary read a plausible SSH key path, which a host that never
  loaded the hook would have read.
- **Audit hashes cover every stored field** — a record with a field the
  schema does not define, a repeated key, or a schema key spelled with anything
  but lowercase ASCII letters, digits and underscores (another letter case, or
  a letter that JSON decoding folds onto one) now fails `rampart audit verify`
  and every other hash check. Before, such
  a record could be changed while its hash still verified.
- **Malformed audit records are reported, not skipped silently** — `audit
  tail`, `watch` and the HTML report warn about them, `rampart serve` logs a
  warning when its audit API reads them, and the compliance report and export
  fail.
- **`init --from-audit` learns only from verified history** — a directory must
  pass `rampart audit verify` and a single file must have a valid hash on every
  record, or no rules are generated. `--allow-unverified` opts out and marks the
  generated policy.
- **OpenClaw replies must stay on the originating provider** — a send whose
  explicit `channel` names another provider, or names one when the origin
  provider is unknown, needs approval even when its target ID matches the
  originating conversation.
- **Codex hooks that cannot run are not reported as installed** — `doctor` and
  `verify` fail when the Rampart hook entry carries fields that change how
  Codex runs it, such as `async`, or when the user `config.toml` sets
  `allow_managed_hooks_only = true`. `rampart setup codex` repairs the entry.
  Rampart cannot see whether you trusted the hooks in Codex `/hooks`, so it
  reports them as configured, not active.
- **Doctor remembers setup** — removing hooks that `rampart setup` installed is
  now a failure even if verification never ran. On an install set up by an
  earlier release, `rampart upgrade` and `rampart doctor` record the agents
  whose Rampart hooks they find, so removing those later also fails. A failed
  `rampart verify` of an agent that was never set up is not a record.
  `rampart setup <agent> --remove` clears the record.
- **Release images are built from the tagged commit and published as tested** —
  the container workflow checks out the release commit, re-checks the tag
  before publishing, pins its base images by digest, and publishes only the
  digest that passed the smoke test.

### Added

- `rampart setup claude-code --hook-failure=auto|block|continue` controls what
  happens when the PreToolUse hook fails. Claude Code lets a hook that cannot
  start, times out, or exits unexpectedly proceed by default, which silently
  disables enforcement; Claude Code 2.1.295+ can block instead. A new
  installation on a detected supported version now fails closed on PreToolUse
  only. An existing installation is left unchanged and told how to opt in, and
  an older or undetected Claude Code never receives the field. To detect the
  version, setup runs `claude --version` with a minimal environment and a
  3-second timeout. `verify` reports the active mode. With it enabled, a
  Rampart crash or hang blocks tool calls until fixed or reverted with
  `--hook-failure=continue`.

### Changed

- Claude Code: a policy allow no longer answers `allow` on the user's behalf.
  The hook now returns no decision, so Claude Code's own permission mode,
  allow/ask/deny rules and prompts still apply. Monitor and audit modes never
  return a decision, including for a hook payload Rampart cannot parse. A call
  approved through Rampart's approval queue keeps an explicit allow, and an
  empty hook payload in enforce mode is refused. Existing installations need
  no action. If you relied on Rampart to suppress Claude Code prompts, add
  Claude Code permission rules or choose a permission mode instead.
- The experimental Hermes compatibility gate now tests the last reviewed release
  (Hermes 0.21.5, `v2026.9.24`) instead of the rolling latest, so upstream
  releases no longer turn scheduled CI red. Hermes releases after 0.21.5 are not
  claimed compatible until reviewed.
- `rampart setup claude-code` now fails closed by default for a new PreToolUse
  hook on a supported host even when an older Rampart PostToolUse hook was
  left behind, or when Rampart's PreToolUse hook was `async`, `asyncRewake` or
  conditional (`if`); previously setup treated either as an existing
  installation.
- `rampart doctor` fails when an agent that protect or verify recorded as
  protected has lost its Rampart hooks, instead of warning as if it had never
  been set up. `rampart setup <agent> --remove` clears that record for Claude
  Code, Codex and Cline.
- The scheduled Hermes compatibility gate installs the reviewed release by
  commit and fails if its tag is moved upstream.
- The threat model, docs site description and Homebrew formula description no
  longer call Rampart a firewall or say it catches misbehaving agents reliably.
  Self-protection is described as covering the listed command and file-tool
  forms, and the sandbox recommendation no longer links a third-party tool.
- Dependency updates: `prometheus/client_golang` 1.25.0, `golang.org/x/sys`
  0.49.0, `golang.org/x/text` 0.42.0, `google.golang.org/protobuf` 1.36.12, and
  `mkdocs-material` 9.8.0 for the documentation build.

### Removed

- The alpha Python SDK (`sdks/python`) is removed. It was never published to
  PyPI. Custom and Python agents should call the
  [HTTP API](https://docs.rampart.sh/reference/api-reference/) directly.
- `rampart quickstart` is removed. Use `rampart protect <agent>` (for example
  `rampart protect claude-code`). The command still exists as a hidden stub that
  prints this guidance and exits non-zero, so old scripts fail with an
  explanation instead of an unknown-command error.

### Fixed

- Audit readers (the HTTP audit API and dashboard, `status`, `inventory`,
  `init-from-audit`, and the compliance, HTML and export reports) no longer
  return a blank zero-timestamp event for the chain-continuation header that
  starts every rotated audit file. Each rotation previously added one phantom
  record to counts and time ranges. Chain verification is unchanged.
- `rampart test` now labels an `ask` decision `ASK`. It previously printed
  `✅ ALLOW` next to an "approval required" message, although `--json`
  reported `ask` and the integration would prompt. A `webhook` decision is
  labelled `WEBHOOK`, and any action without its own label no longer
  renders as an allow. Exit codes are unchanged.
- `rampart doctor` no longer fails just because another agent is installed.
  After `rampart protect claude-code` on a machine that also has Codex or
  Cline, doctor exited 1 and told the user to run `rampart setup`. Once at
  least one agent is protected, an installed agent without Rampart hooks is now
  a warning naming `rampart protect <agent>`, unless protect or verify recorded
  that agent as protected (see Changed). Without that record doctor cannot tell
  an agent that was never protected from one whose hooks were deleted, so it
  does not stay quiet. Stale Rampart hooks, and a machine where nothing is protected, still
  fail. Hook hints and the summary now point to `rampart protect`, and notes
  print with `ℹ` instead of a checkmark.
- `rampart setup claude-code`, `verify` and `doctor` no longer accept fields on
  Rampart's own hook entries that let Claude Code skip or stop waiting for
  Rampart's decision: `async`, `if`, `args`, `once`, a timeout under 10
  seconds, or any unrecognized field. Such a hook is reported as not
  configured, and re-running setup removes those fields and says which it
  removed. A `timeout` of 10 seconds or more and a `statusMessage` are kept.
- In monitor and audit modes, a Claude Code hook payload Rampart could not
  parse (for example a tool Rampart does not recognize yet) returned an
  explicit `allow`, which skipped Claude Code's own permission prompt. It now
  returns no decision.
- `rampart doctor` no longer offers a downgrade on `git describe` builds such
  as `v1.9.7-55-g4d91f21`.
- `rampart protect` now ends with next steps for hook hosts: restart the host,
  try a harmless blocked command, and review decisions with `rampart log`. For
  Claude Code it also explains that a denial appears as a "PreToolUse hook
  error" carrying Rampart's reason.
- `rampart serve` and `rampart setup claude-code` no longer suggest
  `rampart init` when Rampart runs on the embedded standard policy, which is
  the normal state after `protect`. `rampart doctor` reports that state as
  healthy instead of failing when `~/.rampart/policies` has no policy files.
- `rampart verify` now prints the Claude Code PreToolUse failure mode in its
  human report, not only in `--json`.
- When `rampart serve` cannot take a `headless_only` approval, the hook's
  warning now says approval could not be requested; the call is denied. It
  previously said Rampart was running without enforcement or falling back to
  the native prompt.
- The README installer snippet uses `sh`, matching the installer script and
  the installation guide.
- `rampart setup claude-code` keeps fail-closed mode when settings contain
  several Rampart PreToolUse hooks and any of them has `onFailure: "block"`.
  Previously only the first was checked, so re-running setup could merge the
  duplicates into a hook that fails open.

## [1.9.7] - 2026-10-30

### Security

- **Self-protection covers more of Rampart's own commands** — the standard,
  OpenClaw and CI profiles now also deny agent use of `token`, `approve`,
  `deny`, `uninstall`, `protect` and `quickstart`, and match global flags
  before the subcommand, including flag values that contain a path.
- **Durable allow rules must name what they allow** — rules in
  `user-overrides.yaml` and `auto-allowed.yaml` that use `default: true`, an
  empty `when`, or only exclusions are ignored at the durable tier. Rules
  written by `rampart allow`, Always Allow and the learn API are unaffected.
- **Fail-closed hook handling** — `ask.headless_only` denies when
  `rampart serve` is unreachable, and pre-tool payloads that also carry a tool
  response are refused.
- **Bounded command analysis** — commands that nest substitutions or `eval`
  more than eight levels deep are denied.
- **Broader redaction** — more credential shapes are redacted from audit, logs,
  the API and notifications; session state is stored redacted, and
  `rampart watch` renders approval text literally.

### Fixed

- **Codex and Cline `apply_patch` payloads above 8 KiB are no longer denied**
  ([#481](https://github.com/peg/rampart/issues/481)) — patch text is file
  content, so it is no longer matched as a shell command or held to the
  command matching bound. Every file the patch targets is still evaluated
  against path policy, and the most restrictive result wins. A Cline patch
  whose `input`, `command` and `patch` values disagree is refused before it
  runs.

  **Upgrade note:** `command_matches` and `command_contains` conditions no
  longer see Codex or Cline patch text. A custom write rule that inspected
  patch content that way should use `tool_param_matches` on the `patch`
  parameter, which stays bounded and fails closed. The shipped profiles do
  not depend on it.
- `rampart mcp -- <server>` no longer panics before starting the proxy.

## [1.9.6] - 2026-10-29

### Security

- **Rule exclusions only excuse the command they match** — a `command_not_matches`
  exclusion was satisfied by any command fragment, including a substitution or
  a nested command, so appending a harmless excluded fragment could clear a
  destructive, self-protection or credential-read rule for the real command.
  Exclusions are now paired with the fragment that matched the rule, and a
  multi-file reader such as `cat` is checked per file, so an excluded file such
  as a public key no longer covers a protected one beside it.
- **Here-documents no longer hide fetched execution** — download-and-execute
  analysis stopped at the first here-document. It now skips only the
  here-document body, treats a body as code when a shell or interpreter reads
  it, and checks each line of a command that does not tokenize, since the shell
  runs the lines before a syntax error.
- **Multi-operand forms of protected commands are matched** — `chmod -R 777`
  with `/` among several operands, and multi-file reads of protected credential
  files, matched only in their single-operand form.
- **A repository's own `rampart.yaml` can no longer replace the policy** — the
  `hook` command took its baseline policy from a relative path, and a hook runs
  in the directory the agent is working in, so a file in that directory could
  supply the whole policy, `default_action` included, in place of the profile
  the user installed. The baseline is now an explicit `--config` when one is
  given, otherwise the embedded standard profile, with any policies in
  `~/.rampart/policies/` added to it. A `rampart.yaml` discovered in the
  working directory is layered as a
  project policy, so it can still add restrictions but cannot relax the
  baseline. This matches the existing rule that a project policy cannot weaken
  a global default. Setups that pass `--config` explicitly are unaffected.
- **Empty hook input is refused instead of approved** — an empty or
  whitespace-only read from stdin returned an explicit approval, which tells a
  host to skip its own permission prompt. A hook is a one-shot process started
  for a single tool call, so an empty read means the payload never arrived.
  Enforce mode now refuses it and records the decision, the same as any other
  unparseable payload, consistently across every supported hook format. Monitor
  and audit modes still allow the call through so an observing agent is never
  blocked.
- **Release builds use Go 1.26.10** — the module baseline, container build, and
  source-build requirement now use the Go patch release that resolves the called
  standard-library vulnerability GO-2026-6809 in `crypto/x509`, reported against
  Go 1.26.9.

## [1.9.5] - 2026-10-16

### Security

- **Searches cannot reach protected credential files** — a Claude Code Grep or
  Glob call rooted in a protected directory such as `~/.ssh` or `~/.aws` was
  allowed even though reading the files directly was denied, so a content search
  could return private key material. Restrictive path rules now cover what a
  search can reach: its root, a file selected by its glob filter, and files
  beneath a root inside a protected directory. A search without a path is
  checked against the host working directory. The same check applies to other
  hosts' search tools that send a search pattern or query. Searches of ordinary
  project directories are unaffected; a search rooted at a directory named
  `etc` is now treated like a read of the system files the policy protects
  there.

### Fixed

- **Claude Code `SubagentHandback`, `ListAgents` and `SendFeedback` are
  recognized** — these documented tools were refused as unknown, so subagents in
  auto mode could not deliver their final reports while Rampart was installed.

## [1.9.4] - 2026-10-12

### Security

- **Grouped fetches and executed substitutions are denied** — v1.9.3 followed a
  fetcher through a pipeline but not into a group, so `(curl -s URL) | zsh` and
  `{ curl -s URL; } | zsh`, which v1.9.2 denied, were allowed by v1.9.3. The
  analysis now tracks subshells, brace groups and nesting, and also covers fetched
  content that reaches a shell or interpreter without a pipe: `bash -c "$(curl
  URL)"`, `eval "$(curl URL)"`, a here-string, a process substitution, or the
  substitution used as the command itself, including under `sudo`. Fetched
  output used as data (an assignment, `echo`, a filter, or an argument to a
  script) is still allowed, and an inline `-c`/`-e` program is only flagged when
  it is the fetched text.

## [1.9.3] - 2026-10-12

### Security

- **Fetched content piped into any non-filter stage is denied** — Download-and-pipe
  detection covered only a fixed list of shells and interpreters, so equivalent
  forms were not recognized (for example a download piped into `zsh`, a
  privileged or `env`-launched shell, `ruby`, `node`, `php` or `lua`, and several
  `wget` spellings). Rampart now analyzes the pipeline itself: a network fetcher
  (`curl`, `wget`, `fetch`, HTTPie, `xh`) feeding a later stage that is not a
  known read-only filter is denied. This includes subshells, command
  substitutions, `if` conditions, `|&`, brace-expanded URLs and `sh -c`
  payloads, and treats an unrecognized or non-literal executable as potentially
  executing its input. Here-documents and quoted text remain data.

### Changed

- Read-only filters (`head`, `tail`, `jq`, `wc`, `grep`, `sort`, `cut`, `tr`,
  `md5sum`, decompressors and similar) are no longer denied after `curl -s` or
  `wget -q`. A download piped into a program Rampart does not recognize is now
  denied whatever the fetcher's flags; add an explicit allow rule if you rely
  on such a pipeline. Checksum tools whose names begin with `sh` remain denied by
  a separate, pre-existing substring rule.

## [1.9.2] - 2026-10-12

### Security

- **Release builds use Go 1.26.9** — The module baseline, container build, and
  source-build requirement now use the Go patch release that resolves the called
  standard-library vulnerabilities reported against Go 1.26.8 in `net/http`,
  `crypto/tls`, `net/textproto`, and `html/template`.

### Changed

- Source-distributed alpha Python SDK 0.2.0 clients now fail closed by default on transport and server failures,
  including custom clients supplied to guards and non-consuming preview calls.
  Existing callers that deliberately need availability fallback must explicitly
  set `fail_open=True`; policy denials and invalid responses remain errors or
  denied decisions. Health checks still return `False` when unavailable.

### Fixed

- Preserve exact path and working-directory identity in policy evaluation and
  native mappings while retaining existing traversal and platform checks.
- Redact denial guidance, diagnostic output, and Rampart-generated Go SDK logs
  without changing caller results/errors or private authorization identity.
  Suppress suggestions whose redaction would change the proposed allowance.
- Link HTTP approval resolution to the originating persisted policy audit record.
- Preserve complete OpenClaw native approval review and explicit HTTP rejection
  when response-body handling fails. Explain separate Codex native approvals.
- Bound each OpenClaw configuration observation independently and distinguish
  confirmed drift from unavailable or timed-out observation.
- Recognize Hermes 0.21.5's reviewed approval collector while retaining rule
  identity, later-denial precedence, and refusal of unknown capability contracts.
  The experimental compatibility gate now uses the real native approval queue
  and reports bounded redacted child-failure categories.

### Compatibility and migration

- OpenClaw file read/write mapping is `tested`; loaded-plugin verification covers
  execution and messaging mapping, not tool execution or approval resume.
  Matching installed plugin files does not establish loaded-plugin build identity.
  Service-backed cached receipts no longer promote current runtime assurance
  without service instance/build/mode association.
- Custom background services require stop → install → restart with the original
  options and CWD. The v1.9.1 updater can restart with defaults before the new
  binary runs; automatic option preservation and recovery remain deferred.
  See the canonical upgrade guide for the manual migration.
- Clarify native-hook local audit behavior and command-launched stdio MCP/bridge
  scope. Existing legacy documentation redirects remain available.

## [1.9.1] - 2026-09-10

### Security

- Preserve filesystem traversal when evaluating path policies, including relative
  paths and missing descendants under symlinked directories. If an applicable
  path rule needs a destination that cannot be resolved safely, deny explicitly
  instead of granting from a cleaned spelling. Looping and dangling links can
  therefore require repair before the protected operation proceeds.
- Preserve exact JSON numeric arguments through HTTP, MCP and native-hook input
  decoding, approval identity, review and audit recovery. The dashboard renders
  redacted action text supplied by the service so browser conversion cannot change the
  review. Values already rounded by the upstream host cannot be recovered.
- Keep complete external action identity through approval transport and separate
  a held host invocation from HTTP replay authorization. Invalid or incomplete
  action formats fail closed; ordinary non-project sessions remain supported.
- Redact common credential patterns in foreground diagnostics and host-supplied
  audit metadata before output or new persistence. Existing audit history and
  private authorization identity are preserved.

### Fixed

- Recover from failed partial audit appends while retaining prior records and
  rejecting unexplained corruption. The failed request remains denied; later
  audited requests can resume when storage is available.
- Check the configured service endpoint and report its actual mode. Policy
  fallback is shown separately, and an unavailable service invalidates dependent
  cached assurance instead of borrowing another daemon's health.
- Invalidate OpenClaw verification receipts when owned configuration or plugin
  integrity changes. Keep posture reports within the evidence actually observed.
- Repair Docker policy generation, Python authentication setup, manual upgrade
  instructions and the public Go SDK constructor example.

### Changed

- Consolidate documentation navigation and duplicated guides, correct approval
  ownership and support claims, and retain compatibility redirects. Update the
  CLI and its owned integration setup together; native host limitations remain
  documented in the support matrix.

## [1.9.0] - 2026-09-07

### Added

- **Opt-in production guard** — Require approval for the documented infrastructure
  and migration CLI mutations and explicitly named production Kubernetes targets.
  Keep the base policy installed; implicit Kubernetes targets and native typed
  MCP tools are outside this profile's scope.
- **Bounded service diagnostics** — Managed background and launchd logging rotates
  at 10 MiB with three backups, preserving owner permissions and redacting managed
  records. `serve --log-file` exposes the same writer for custom setups. Existing
  launchd installations adopt it after reinstalling their owned service definition.
- **Experimental external audit witness** — Publish small checkpoints to separately
  administered file storage or an operator-provided authenticated HTTPS endpoint,
  and verify retained checkpoints against local history. This optional client
  does not provision a service or establish independent storage administration.

### Changed

- **A coordinated website and documentation refresh** — A short architectural
  scroll illustration connects actions, policy and audit records, followed by
  the install, protect and verify journey. Static mobile, reduced-motion and
  no-JavaScript fallbacks preserve useful content. MkDocs retains its existing
  architecture and URLs with improved navigation, typography and themes.
- **Clearer troubleshooting and feedback** — Current setup and verification
  commands replace stale service and repair instructions. A structured bug form
  gathers minimal redacted reports and keeps security disclosures private.
- **More meaningful regression checks** — Isolate setup fixtures, require actual
  MCP and audit output, restore engine fuzz inputs previously skipped by a stale
  fixture, and exercise the real HTTP handler. Consolidate duplicate preset
  checks, verify effective Windows handle permissions, and build docs strictly.

### Fixed

- **Hermes v0.21.1 native approvals** — Recognize the host's additional approval
  dispatcher while preserving approval identity checks and older supported
  resolver paths. Keep working-directory identity correct across supported
  Hermes paths. Unrecognized approval flows continue to block safely.

## [1.8.1] - 2026-09-04

### Fixed

- **OpenClaw external-plugin enrollment follows the installed host contract** —
  `rampart protect openclaw` now detects the host's supported noninteractive
  install flags and explicitly accepts the bundled plugin's declared
  capabilities when current OpenClaw releases require consent. Setup, forced
  reinstall, and `doctor --fix` also reactivate a disabled plugin through
  OpenClaw's consent-aware enable command. Protection and verification preserve
  canonical `tools.exec.mode` configurations,
  remove only semantically equivalent retired `tools.exec.ask`/`security`
  siblings, and fail closed on conflicting mixed representations.

### Security

- **Same-command download and execution checks retain literal destination identity** —
  Supported downloader and interpreter forms now correlate their represented
  operands. Unrelated files and quoted examples remain distinct. This does not
  track files across calls or inspect the effects of arbitrary programs.
- **Approval review and retry identity remain connected across redaction** —
  Pending approvals expose the complete redacted represented action through
  the API, expanded dashboard, and `rampart pending --details`. Durable state
  keeps an immutable keyed identity; preserve the journal's `.identity-key`
  alongside its pending and replay data when restoring a backup. Live pending
  requests migrate, while previously issued legacy one-time replay grants
  require fresh approval. Redacted requests cannot create permanent literal
  command/path rules, and redacted run identity cannot authorize future calls.

### Changed

- **Native OpenClaw approvals offer allow once or deny** — Persistent
  allowances require explicit operator policy. Approval cards contain the
  complete redacted action within the host's 512-character limit after
  escaping; oversized or unavailable review blocks before approval creation.
  Upgrade the policy service and plugin together. Other parameter-rewriting
  plugins and host-controlled resume remain part of the trusted host boundary.
- **Source and release builds now use Go 1.26.8** — Rampart's module baseline,
  container build, and public source-build requirements now use the supported
  Go 1.26 line after Go 1.27 ended upstream support for Go 1.25.

## [1.8.0] - 2026-08-17

### Security

- **Bulk approval no longer grants hidden future authority** — Dashboard and
  API pending-scope actions resolve only the exact approval IDs the operator
  reviewed. API callers must name that scope explicitly. Future calls require
  a separate, time-bounded run grant bound to one credential owner and the
  disclosed agent/session/run identity (default: 2 minutes). Run grants require
  every approval already pending for that owner at validation; calls arriving
  after that snapshot are reported separately as race-covered IDs. A raced
  denial, expiry, deletion, or external approval aborts future authority.
- **Run-approval audit fields now separate intent from publication** — Audit
  consumers should migrate from the deprecated `request.auto_approve` and
  `request.auto_approve_ttl_seconds` aliases to `approval_scope`,
  `future_calls_requested`, `run_approval_publication_authorized`, and
  millisecond TTL/expiry fields. The aliases remain in `rampart.audit.v1` for
  1.x compatibility. Only a successful API response reports
  `future_calls_authorized: true`.
- **Approval state has one live service owner** — A second `rampart serve`
  process using the same Rampart data directory now fails at startup, even on
  a different port. This prevents independent in-memory run grants from
  disagreeing with shared durable approval state.

### Added

- **Cursor has a native local Agent boundary** — `rampart protect cursor`
  installs a fail-closed user `preToolUse` hook for local Agent and Cmd+K tool
  calls, preserves Cursor's own permissions on allow, and keeps Cloud Agent,
  Tab, project, team, and enterprise deployment claims separate.

### Fixed

- **Hermes v0.20.2 native approvals remain action-bound** — Rampart recognizes
  Hermes' reviewed shared approval-resolver path while retaining fail-closed
  capability detection for unknown host implementations.

## [1.7.0] - 2026-08-14

### Security

- **Approval authority is bound to the requesting credential** — Evaluation
  routes require the `eval` scope, pending requests and replay grants retain
  token ownership across restarts, and older Rampart releases cannot consume
  the new scoped state after a rollback.
- **MCP correlation fails closed without changing monitor transparency** —
  Canonical JSON-RPC identities, case-shadowed security arguments, cross-kind
  collisions, unsolicited responses, replays, and response-before-forward
  races are handled explicitly while monitor mode preserves raw traffic.
- **Destructive command matching is operand-aware and bounded** — Restrictive
  `rm` and `find` rules retain quoting and redirection meaning, evaluate each
  target independently, recognize supported wrappers and traversal forms, and
  cap ambiguous expansion work.
- **Managed services preserve ownership and private state** — Install and
  removal refuse unowned service definitions while existing Rampart-managed
  definitions and tokens have private permissions repaired safely.
- **OpenClaw bridge modes keep their authority boundaries** — Monitor mode no
  longer consumes approval state or persists allow-always rules, and enforce
  mode leaves host approval pending when required audit delivery fails.

### Added

- **Hermes can use its native approval flow** — Compatible Hermes installations
  pause and resume the same tool call for `ask` decisions using an opaque,
  action-bound identity; older or incomplete runtimes fail closed. The
  integration remains experimental pending authenticated live-host proof.
- **Diagnostics use the same canonical action shapes as enforcement** —
  `rampart test --tool` and `policy explain` now populate command, path, URL,
  domain, and parameter fields consistently with live requests.

### Changed

- **Managed onboarding shares one protection lifecycle** — `protect` and the
  compatibility `quickstart` path now share policy, service, integration, and
  verification orchestration instead of maintaining duplicate flows.
- **The bare interactive setup wizard is deprecated** — It remains functional
  throughout Rampart 1.x for compatibility, including `--force`, but managed
  onboarding now leads with `rampart protect`. Integration-specific
  `rampart setup <agent>` commands remain supported for advanced operations;
  removal of the bare wizard is planned for 2.0.
- **Unsafe MCP policy generation is retired** — `rampart mcp scan` remains as a
  non-executing compatibility stub that directs users to the reviewable static
  MCP profile instead of trusting server-supplied discovery output.
- **Contributor and CI paths are leaner** — Draft pull requests receive a fast
  feedback lane, protected branches retain the full platform matrix, source
  builds use Go 1.25.13, and contributor guidance focuses on durable public
  work rather than private maintenance ceremony.
- **The public site presents Rampart's authority boundary directly** — The
  landing page and supporting copy now lead with visible policy, approval, and
  audit control without overstating sandbox or integration guarantees.

### Fixed

- **Integration state is inspected through one registry** — Status,
  verification targeting, assurance reporting, and detection no longer rely on
  separate hand-maintained integration lists.
- **Interactive setup failures return failure** — The compatibility wizard no
  longer reports success after an integration setup error.

## [1.6.2] - 2026-08-11

### Security

- **Audit credentials are redacted before persistence or external display** —
  Common credential shapes, sensitive parameter values, and encoded command
  copies are scrubbed before events reach JSONL, syslog, CEF, API, SSE, or
  dashboard boundaries while preserving useful policy and correlation data.
- **Restrictive command matching closes compound-command parser gaps** —
  Wrapped, grouped, chained, and multi-target command forms are evaluated
  conservatively, including destructive `rm` and `find` variants, and the most
  restrictive matching component wins.
- **MCP and HTTP request identities are canonical at the trust boundary** —
  Enforce mode rejects duplicate or case-shadowed JSON-RPC fields, malformed
  correlated responses, and ambiguous tool-call parameters; reserved Rampart
  policy classes require canonical lowercase spelling while custom identities
  retain their exact case.
- **Rampart-owned enforcement state no longer receives broad allow rules** —
  Shipped policies protect Rampart binaries, services, policies, integration
  hooks, plugins, and configuration without granting blanket self-management
  exceptions.

### Fixed

- **Bundled plugin freshness is component-aware** — Doctor compares installed
  OpenClaw and Hermes files with the exact plugin payload embedded in the
  running binary, so core-only patch releases do not create false version
  warnings and same-version file drift is still detected.
- **Hermes latest compatibility follows the supported release channel** — The
  isolated gate resolves Hermes' official stable GitHub release and uses its
  permitted editable checkout path instead of treating lagging PyPI metadata
  as the current Hermes release.

### Changed

- **Integration assurance has no indefinite unknown state** — Every declared
  surface is now proven, partial, or explicitly not covered; host-owned failure
  behavior is labeled as such, and schema validation rejects new `unknown`
  claims.
- **Hermes participates in the common status model** — Configured Hermes
  plugins appear with explicit static assurance and `rampart doctor` guidance,
  while remaining excluded from behavioral `rampart verify --all`.
- **Release metadata and bundled component versions are independent** — Public
  release versions can advance while unchanged embedded plugins keep their own
  internally synchronized component versions.
- **Public assurance is limited to reproducible evidence** — Credential-aware
  maintainer host harnesses, dated attestations, and duplicated lab procedures
  are no longer published; active safe verifiers, the adversarial corpus, and
  credential-free rolling compatibility checks remain the claim basis.

## [1.6.1] - 2026-08-10

### Security

- **MCP response handling now fails closed on ambiguous child output** — Enforce
  mode rejects malformed JSON and duplicate object keys at every nesting level,
  while monitor mode retains explicit pass-through behavior.
- **Notification delivery has bounded, credential-aware behavior** — Service,
  wrapper, and MCP notification paths cap concurrent work, redact common secret
  shapes from command fields, and avoid logging credential-bearing webhook
  URLs on transport failures.

### Fixed

- **MCP proxy failures cannot strand the child server** — Proxy failure or
  cancellation now terminates and reaps the child process; normal child exit
  cancels the proxy cleanly.
- **Experimental Gemini setup preserves host-owned settings safely** — Setup
  retains large JSON integers and refuses symlinked or non-regular settings
  files during install, detection, and removal.
- **Container releases share the binary release quality gate** — GHCR images
  publish only after the exact tag passes release policy, full CI, and binary
  publication, preventing an independent failed release from advancing
  container tags.

### Changed

- **Compatibility boundaries describe their real coverage** — `rampart wrap`
  now identifies itself as a cooperative shell boundary, and the deprecated
  hidden `rampart openclaw sync` command labels its output advisory rather than
  equivalent enforcement.
- **Cline latest-package drift is monitored continuously** — Isolated Linux and
  Windows checks validate current package startup, generated hook artifacts,
  and a destructive adapter cancellation without credentials or model calls.

## [1.6.0] - 2026-08-07

### Added

- **One safe verification command for configured boundaries** —
  `rampart verify --all` runs the policy canaries plus every configured
  integration with an active behavioral verifier, without invoking a model or
  executing the represented actions. Machine-readable output uses
  `rampart.verify-all.v1`, retains per-target reports, and distinguishes failed
  targets from incomplete or unreachable checks.
- **OpenClaw prerelease warning gate** — Scheduled compatibility CI keeps the
  latest stable OpenClaw path blocking while checking the beta package as a
  non-blocking advisory, so upstream contract changes are visible before they
  reach stable without overstating prerelease support.

### Changed

- **Explicit service endpoints are lifecycle-wide** —
  `rampart protect --serve-url` now selects the endpoint used for service health, host
  configuration, and behavioral verification. Non-default endpoints must
  already be reachable, and OpenClaw accepts only a local loopback service
  without credentials or URL suffixes.
- **OpenClaw approvals use the current ownership contract** — Approval cards
  identify Rampart as their owner, advertise `allow-once`, `allow-always`, and
  `deny`, explain timeout denial, and persist policy only for `allow-always`.
  OpenClaw's local `ask_user` interaction is classified separately from an
  outbound or cross-conversation message.
- **OpenClaw acceptance follows the stable package** — The disposable Linux
  gate resolves and records the exact `openclaw@latest` npm release before
  exercising zero-configuration protection, so a lagging container tag cannot
  silently test an older version than users install.
- **Hermes host assurance follows the current release** — An isolated Linux
  gateway run now proves deny, allow, and correlated pre-tool auditing through
  Hermes Agent 0.20.0 using only model, provider, toolset, and authentication
  state. Hermes remains experimental until it exposes a dependable native
  approval/resume contract and fail-closed plugin execution.

### Security

- **E2E evidence fails closed on credential material** — Linux lab runs now use
  private filesystem permissions, clear the controller environment before
  candidate execution, and reject retained artifacts containing credential
  files or secret-shaped values without reproducing matched values in reports.
- **Background service identity survives legitimate binary names safely** — A
  private, bounded `serve.state` records the executable that launched the
  service, allowing renamed Rampart binaries to be authenticated by exact path
  while malformed, permissive, stale, or symlinked state falls back to the
  stricter legacy process-name check.

### Fixed

- **Claude Code string tool responses remain visible** — `PostToolUse` and
  `PostToolUseFailure` now accept plain-string, object, and array response
  payloads while preserving response-policy scanning and fail-closed handling
  for genuinely malformed hook input.
- **Existing OpenClaw policy upgrades preserve operator intent** — Managed
  installs keep the primary configured policy authoritative, migrate only the
  narrowly recognized legacy stock duplicate, and retain correct release and
  content-hash metadata around the embedded policy payload.
- **Historical audit service restarts verify without weakening integrity** —
  Chronological legacy epochs can be validated and recovered without rewriting
  existing logs, while altered hashes, missing links, forks, overlaps, and
  disconnected epochs still fail closed.
- **Linux lab teardown stops the process it started** — The isolated preload
  check now tracks the actual Rampart server rather than a background shell
  wrapper, so successful and interrupted runs cannot leave a test service
  behind after their disposable state is removed.

## [1.5.0] - 2026-07-29

### Added

- **Zero-configuration protection across supported local agents** —
  `rampart protect` now detects installed integrations through a shared driver
  contract, installs the strongest supported boundary, and runs the matching
  active verifier without requiring users to choose an adapter manually.
- **Antigravity shared policy plugin** — `rampart setup antigravity` installs
  one `PreToolUse` integration for the CLI and IDE, including native
  `force_ask` approvals. Antigravity CLI 1.1.7 has completed host proof; the IDE
  shares the tested contract, but a separate physical editor run is pending.
- **GitHub Copilot CLI adapter and VS Code Preview hooks** — `rampart setup copilot`
  installs one cross-platform `PreToolUse`/`PostToolUse` user hook shared by
  Copilot CLI and VS Code agent sessions. Copilot CLI administrators can also
  install a machine-owned policy hook with `--policy`. Latest-package startup
  and the adapter are tested separately; authenticated hook ingestion is
  pending, and VS Code coverage remains an upstream Preview contract.
- **Exact one-shot approval resume** — Individually approved `/v1/tool/*`
  requests can resume once when the host supplies stable run and tool-call
  identifiers. The grant is short-lived, bound to the complete call payload,
  durable across restarts, and atomically consumed across processes.

### Experimental

- **Gemini CLI lifecycle-hook adapter** — `rampart setup gemini` installs
  managed `BeforeTool` and `AfterTool` hooks for the enterprise/API-key Gemini
  CLI path, preserves unrelated settings, and provides non-executing adapter
  verification plus a rolling latest-package startup gate. It is excluded from
  bare `rampart protect`; authenticated host hook ingestion remains unproven,
  and this integration does not cover Antigravity.

### Changed

- **Upgrade guidance refreshes managed integrations safely** — Existing hooks,
  policies, audit logs, and credentials remain in place when the binary is
  replaced. After upgrading, one idempotent `rampart protect` run adopts newer
  native hook schemas, migrates recognized legacy integrations, and verifies
  detected agent boundaries without requiring manual configuration.
- **Integration status and setup use one source of truth** — Aliases,
  installation detection, setup, verification, interactive setup, and protected
  status reporting now resolve through the same integration-driver registry.
- **Public support guidance includes editor boundaries** — The support matrix,
  quickstart, architecture, threat model, landing page, and integration guides
  distinguish CLI, editor, Preview, service-dependent, and administrator-owned
  enforcement paths.
- **Stateful policy limits now work across Rampart processes** — One-time grants
  and call-count rules use locked, durable state so parallel hooks, plugins, and
  proxy requests cannot each consume the same allowance independently.
- **Managed uninstall is integration-aware and idempotent** — `rampart uninstall`
  removes only Rampart-owned Claude Code, Cline, Codex, Copilot, Antigravity,
  Gemini CLI, Hermes, and OpenClaw configuration while preserving unrelated host
  settings, histories, memories, sessions, and credentials.
- **Release gates exercise the supported operating-system boundaries** — CI now
  checks formatting, module tidiness, static analysis, race behavior, Linux and
  Windows builds, installers, preload contracts, Python SDK compatibility,
  Docker packaging, and release snapshots before a release can proceed.
- **Native hook latency avoids redundant process and policy work** — Repository
  identity is resolved directly from the host-reported working directory with
  one Git invocation on normal repositories, and webhook delivery reuses the
  validated policy snapshot that produced the decision instead of reparsing
  policy files.

### Fixed

- **Policy benchmarks score the declared behavior again** — Version 2 corpora
  preserve `allow`, `watch`, `ask`, and `deny` expectations, benign controls no
  longer count as security gaps, and over-blocking can no longer improve the
  score. Non-strict runs still accept `ask` for a case that expects `deny`.
- **Command policy behavior is shell-aware across operating systems** — Bash,
  `cmd.exe`, and PowerShell wrappers are parsed by command dialect rather than
  by the OS running Rampart. Restrictive rules also evaluate ambiguous native
  Windows forms, including caret and PowerShell backtick escapes, while those
  alternate interpretations can never broaden an allow rule.
- **Windows hook upgrades recover legacy data-directory permissions first** —
  Native hooks repair the locked `~\.rampart` layout left by affected older
  installers before other command work and still return protocol-shaped,
  fail-closed responses if recovery is not possible.
- **Windows background service lifecycle is reliable** — Detached serving uses
  the Windows process model, records the child PID, and can be stopped or
  restarted without relying on Unix process-group behavior.
- **Concurrent session and token updates no longer overwrite each other** —
  Stores use cross-process locking, bounded reads, durable replacement, and
  stricter identifier validation, including Windows-safe file replacement.
- **Installer and container validation match published artifacts** — Installers
  fail closed on checksum mismatches, Homebrew resolves the exact stable
  version, and the Docker build context excludes development and test output.
- **Policy explanations match enforcement semantics** — `policy explain` now
  respects rule actions and ANDed fields, and environment-variable assignment
  names are folded only on Windows rather than on macOS shells.

### Security

- **Required audit records are durable enforcement state** — Policy decisions
  fail closed when their audit record cannot be persisted; response decisions
  are separately correlated, recovery links survive rotation, and verification
  detects truncated, reordered, or broken audit chains.
- **Native adapters fail closed on unclassified or malformed actions** —
  OpenClaw, Hermes, MCP, Copilot, Gemini CLI, and Antigravity adapters validate
  structured input, evaluate every path in batched changes, and deny ambiguous
  future tool surfaces in enforce mode.
- **The preload boundary has bounded, structural response parsing** — The native
  library rejects oversized or malformed policy responses, covers spawned
  processes consistently, and never treats HTTP 4xx policy errors as an
  availability failure eligible for fail-open behavior.
- **HTTP and webhook boundaries are more defensive** — The server rejects
  trailing JSON documents, limits headers, restricts query-string bearer tokens
  to SSE connections, keeps global metrics administrator-only, and sends
  signed webhooks with bounded requests and redacted error handling.
- **Windows system dependency is on the patched release** — Updated
  `golang.org/x/sys` to remove GO-2026-5024 from Rampart's module graph, even
  though the vulnerable symbol was not reachable from Rampart.
- **Gemini and Copilot adapters deny unknown future pre-call tools** — New tool
  names cannot silently bypass classification in enforce mode. Allowed calls
  still pass through each host's native permission and sandbox checks, and
  multi-file edits evaluate every reported path with deny-wins behavior.
- **Platform-aware zero-configuration detection** — `rampart protect` skips
  integrations that are not supported on the current operating system and no
  longer mistakes Antigravity's shared `~/.gemini` state for Gemini CLI.
- **Copilot disabled-hook detection** — Verification reports when Copilot CLI's
  `disableAllHooks` setting prevents the user-level Rampart boundary from
  loading in the current repository.
- **Rolling compatibility gates track upstream Gemini and Copilot releases** —
  Disposable homes confirm the latest published packages start, then separately
  validate generated hook configuration and destructive-call denial adapters
  without touching normal user state or claiming host hook ingestion or
  authenticated execution.
- **Hermes latest-version gate rejects silent dependency fallback** — The
  disposable Hermes harness now compares the installed distribution with
  PyPI's current release and fails when an unsupported Python version causes
  pip to select an older Hermes build.

### Removed

- **Unused legacy enforcement paths** — Removed the unreferenced daemon and
  intercept packages, the brittle OpenClaw source-patching scripts, and the old
  fail-open Node filesystem preload hook. Supported integrations now use the
  maintained native hook, plugin, proxy, wrapper, or preload boundaries.

## [1.4.1] - 2026-07-28

### Security

- **Execution grants require a whole-call command match** — An allow, watch, or
  webhook rule can no longer authorize a compound command merely because one
  sibling segment or nested substitution matches. Restrictive rules continue
  inspecting every executable segment and subcommand with deny-wins behavior.

## [1.4.0] - 2026-07-25

### Added

- **Native Codex lifecycle-hook integration** — `rampart setup codex` now
  installs user-level `PreToolUse` and `PostToolUse` hooks shared by Codex CLI,
  the IDE extension, and the desktop app. The adapter covers host-exposed
  shell, file, patch, MCP, web, and delegated-agent calls, evaluates every
  target in multi-file patches, and denies unknown pre-call tools in enforce
  mode until they are classified.
- **Isolated host compatibility harnesses** — Opt-in Codex, Claude Code, and
  Hermes harnesses exercise harmless allow/deny canaries through real agent
  processes without loading normal configuration, memories, rules, or
  persistent sessions. Sanitized completed-run evidence records the reviewed
  Codex, Claude Code, and Hermes host proofs.
- **Executable security-assurance gate** — A machine-readable integration
  manifest, shared adversarial policy corpus, and one-command Go, OpenClaw, and
  Hermes regression suite now run in Linux CI.

### Changed

- **Integration guarantees are evidence-based** — Public support guidance now
  distinguishes verified host boundaries from tested, limited, and
  experimental paths, and explicitly limits coverage to actions each host
  exposes through the named hook, plugin, proxy, or process boundary.
- **Claude Code hooks track the current native tool surface** — Wildcard
  `PreToolUse`, `PostToolUse`, and `PostToolUseFailure` handlers classify the
  documented Claude Code 2.1.220 hook-visible shell, file, web, MCP,
  delegation, message, scheduling, and task tools. Unknown future pre-call
  tools deny in enforce mode instead of silently falling through.
- **Codex setup migrates away from the managed preload wrapper** — Existing
  unrelated hooks remain intact while recognized legacy Rampart wrappers are
  removed, avoiding duplicate evaluation and making native lifecycle hooks the
  primary cross-platform Codex path.

### Fixed

- **Hermes batched tool updates use deny-wins evaluation** — Rampart evaluates
  every action represented by a Hermes patch batch and blocks the entire call
  when any path is denied, rather than depending on only one update.

### Security

- **Approvals are bound to the exact execution context** — Retry
  deduplication now requires an identical host-provided tool-call ID, agent,
  session, run, tool, and action payload. Calls without stable host identity
  receive independent approvals, preventing one approved session from
  releasing an identical action in another session.

## [1.3.0] - 2026-07-24

> **Windows upgrade guidance:** If you installed Rampart 1.2.x on Windows, rerun the official PowerShell installer:
> `irm https://rampart.sh/install.ps1 | iex`. The installer repairs the affected legacy `~\.rampart` ACL before replacing the binary. Do not rely on `rampart upgrade` if Windows cannot execute `rampart.exe` from the locked directory.

### Added

- **Zero-configuration OpenClaw protection** — `rampart protect openclaw` installs managed Guard and OpenClaw policies, enables the bundled native plugin, starts the local policy service, configures fail-closed degraded behavior, restarts the gateway, and verifies the boundary with safe behavioral canaries.
- **Active behavioral verification** — `rampart verify openclaw` checks routine work, destructive actions, credential access, external network commands, publishing, opaque execution, and cross-conversation messaging without executing the canary actions or writing verification events to the audit log.
- **Immutable Linux lab evidence** — The lab runner accepts an exact commit SHA, validates it in a detached worktree, and retains structured logs, environment metadata, summaries, and checksums outside the checkout.

### Changed

- **Release and source-build toolchains use Go 1.25.12** — The module baseline, CI, GoReleaser, Docker, and upstream compatibility workflows now use the patched Go release required for a clean reachable-vulnerability scan.
- **OpenClaw defaults are consequence-oriented and safer** — Read-only work stays available while package publishing, interpreter and package-runner execution, privileged or external changes, and cross-conversation messaging require approval; credential reads, destructive commands, and direct external curl/wget are denied.
- **Bundled integration metadata targets v1.3.0** — OpenClaw and experimental Hermes manifests and runtime exports are aligned for the next minor release.

### Fixed

- **Windows token hardening cannot lock domain or AzureAD users out of Rampart** — Token ACLs now use the current process SID through native Windows security APIs, protect only the token file, and fail setup safely if hardening cannot be applied.
- **OpenClaw 2026.7 migration notices no longer break protection detection or verification** — Rampart extracts the real config path and JSON gateway payload when OpenClaw prints state-migration notices first, so existing upgraded installations continue to detect their native plugin and pass live canaries.
- **Modern OpenClaw never falls into legacy bundle patching after a detection error** — Setup and `doctor --fix` refuse the legacy dist-patch fallback on native-plugin-capable OpenClaw releases.
- **The live OpenClaw release gate proves successful approval resume** — The isolated regression now requires a native plugin approval, `allow-once`, exact tool-call resume, successful execution, and correlated trajectory/audit evidence; its documented invocation matches the isolation guard.
- **OpenClaw policy responses fail closed** — Malformed, empty, array, or unknown policy responses block the tool call instead of silently becoming an allow decision.
- **Rampart tokens stay on the loopback trust boundary** — Managed OpenClaw configuration forces the local policy URL, and the plugin refuses to send its admin token to non-loopback endpoints.
- **Managed policies are loaded before enforcement and hot-reload correctly** — Fresh protection no longer starts with only one managed layer, and `rampart serve` now reloads YAML files created, replaced, renamed, or removed in the policy directory.
- **Headless installs and cleanup include the fallback daemon** — Zero-config protection falls back to `rampart serve --background` when system service installation is unavailable, and `rampart serve uninstall` stops that fallback as well as removing service files.
- **Plugin verification checks installed code integrity** — Verification rejects a plugin whose runtime file differs from the version bundled in the Rampart binary and validates every expected canary result rather than trusting an `ok` field alone.
- **Existing OpenClaw agent identities remain compatible** — Native agent IDs are preserved instead of being rewritten with an integration prefix that could bypass exact-match user policies.

## [1.2.0] - 2026-05-28

### Added

- **Hosted approval API foundation for host-owned approval flows** — Rampart can return hosted approval metadata without creating a hidden Rampart pending queue item, preserving the single approval-owner boundary for hosts such as Hermes.
- **Hermes audit/tool-call correlation** — The experimental Hermes policy gate passes Hermes tool-call metadata through Rampart so audit entries can be correlated with the originating Hermes tool call.

### Changed

- **Bundled plugin metadata is aligned for v1.2.0** — The OpenClaw and experimental Hermes plugin manifests, runtime exports, and public examples now report `1.2.0` with the Rampart release.
- **Release-facing docs and install examples now point at v1.2.0** — Current-version markers, troubleshooting examples, and container tag examples are refreshed for the release.

### Fixed

- **Audit chain recovery now resumes from the latest valid JSONL event** — Startup reconstruction recovers both the event count and chain head from existing audit logs instead of trusting absent, stale, or tampered anchors as the next `prev_hash` source.
- **Partial audit verification is safer** — `rampart audit verify --since` accepts intentionally truncated history while continuing to verify the included hash chain and anchor data that is present in the selected window.
- **Release builds use Go 1.25.11**: CI, release, Docker, and upstream compatibility gates now use the Go patch release that resolves the called standard-library vulnerabilities reported against Go 1.25.10.

## [1.1.1] - 2026-05-26

### Added

- **Experimental Hermes Agent policy gate** — `rampart setup hermes` installs a user plugin that evaluates Hermes `pre_tool_call` events through Rampart without patching Hermes itself.

### Changed

- **Bundled OpenClaw plugin metadata is aligned for v1.1.1** — The package manifest, OpenClaw manifest, runtime export, and user-facing examples now report `1.1.1`.

### Fixed

- **Serve tokens stay out of non-interactive logs** — `rampart serve` redacts full tokens when output may be captured by service logs while preserving local token persistence.
- **Policy polish for agent integration maintenance** — Standard policy now allows safe setup help and hook inspection forms while continuing to deny setup execution, hook mutation, compound inspection-plus-mutation commands, and high-risk environment assignments.
- **Filtered audit views include sidecar files** — `rampart log --deny` searches all audit JSONL files before filtering so deny events are not hidden by later-sorting sidecar logs.

## [1.1.0] - 2026-05-24

### Added

- **Machine-readable diagnostics for automation** — `rampart status --json`, `rampart doctor --json`, and `rampart inventory --json` expose structured runtime, policy, and integration state for scripts and CI systems.
- **Enterprise observability foundation** — Runtime status now includes schema-versioned health and integration details that downstream dashboards can consume without parsing human output.
- **OpenClaw/Codex native audit regression coverage** — The release gate now includes an opt-in live regression that verifies Codex native shell calls are correlated with Rampart audit events.

### Changed

- **OpenClaw gateway protocol v4 is the bundled baseline** — The embedded plugin now speaks the current gateway/status response contract while preserving Rampart's native approval and audit ownership.
- **Bundled OpenClaw plugin metadata is aligned for v1.1.0** — The plugin package manifest, OpenClaw manifest, runtime export, and user-facing examples now report `1.1.0`.
- **Release builds use Go 1.25.10** — CI, release, and Docker builds now use the patched Go toolchain that resolves the called standard-library vulnerabilities reported against Go 1.25.9.

### Fixed

- **Codex native shell calls stay visible in Rampart audit** — OpenClaw tool-alias handling now preserves canonical `exec` audit correlation for Codex app-server native shell sessions.

## [1.0.0] - 2026-05-06

### Fixed

- **Docker images now boot and report release metadata** — The Dockerfile uses the current `serve --addr/--port` flags, injects version/commit/date ldflags, aligns its Go toolchain with the release workflow, and sets a writable runtime home for the nonroot distroless container.
- **Installer surfaces are canonical again** — `install.sh`, `docs/install`, `docs/install.sh`, and `scripts/install.sh` are byte-for-byte synced, with CI checks to prevent future drift.

### Changed

- **1.0 launch metadata is aligned** — The embedded OpenClaw plugin manifest, runtime export, package metadata, landing structured data, docs homepage, support matrix, and roadmap now use final `1.0.0` launch language instead of stale RC labels.
- **Release docs point at the live package channels** — Homebrew examples use `peg/tap/rampart`, binary download docs describe the actual archive formats, and Docker docs describe stable/minor/prerelease tags accurately.

## [1.0.0-rc.2] - 2026-05-04

### Fixed

- **Doctor no longer suggests downgrading prerelease builds** — `rampart doctor` now uses SemVer-aware prerelease comparison for update hints, so `v1.0.0-rc.1`/`v1.0.0-rc.2` do not report stable `v0.9.22` as an available upgrade.

### Changed

- **OpenClaw plugin metadata now matches the RC.2 release** — The embedded plugin manifest, runtime export, and package metadata are versioned as `1.0.0-rc.2`.

## [1.0.0-rc.1] - 2026-05-03

### Added

- **OpenClaw 2026.5.2 release-candidate baseline** — Native OpenClaw plugin approvals are now the supported RC path: OpenClaw owns visible approval UI/state, while Rampart owns policy evaluation, audit, and durable allow-always persistence.
- **OpenClaw plugin contract regression coverage** — The embedded plugin now has tests for manifest activation metadata, package install metadata, gateway status response shape, approval behavior, degraded-mode behavior, and version coherence.
- **RC readiness documentation for public support boundaries** — The support matrix and OpenClaw integration docs now distinguish recommended, supported, and legacy OpenClaw versions without overclaiming approval delivery on older builds.

### Changed

- **Degraded-mode behavior is explicit and configurable** — Sensitive OpenClaw tools fail closed when `rampart serve` is unavailable or errors; only configured lower-risk `failOpenTools` fail open by default.
- **`rampart setup openclaw` is more resilient** — Setup can fall back to a background `rampart serve` start when service installation does not become reachable quickly, improving headless/fresh-install flows.
- **`rampart doctor` is stricter but less noisy** — Doctor now recognizes native plugin approval health, validates OpenClaw hardening state more accurately, and avoids false plugin-version mismatch warnings on development, staging, git-describe, and Go pseudo-version builds.

### Fixed

- **OpenClaw plugin metadata now matches the RC release** — The embedded plugin manifest, runtime export, and package metadata are versioned as `1.0.0-rc.1`, avoiding post-tag doctor mismatch warnings.
- **OpenClaw plugin gateway status uses the current response contract** — `rampart.status` now resolves through OpenClaw's current `respond(true, payload)` gateway method shape.
- **Policy matching hardening** — Shell-wrapper, path-normalization, and URL/domain matching regressions found during the RC pass now have explicit coverage.

## [0.9.22] - 2026-04-29

### Fixed

- **Config resolution is stricter and more trustworthy** — CLI flows that depend on Rampart control-plane endpoints now surface malformed `~/.rampart/config.yaml` instead of silently falling back to defaults, reducing the chance of acting against the wrong endpoint during approval, reload, watch, preload, and hook-driven operations.
- **Ask-flow failure handling preserves approval integrity** — `PostToolUseFailure` no longer infers a denial or resolves mirrored approvals as denied based only on an ambiguous hook failure event, preventing approved tool calls that later fail from being mislabeled as user denials.
- **Endpoint resolution is more consistent across commands** — `preload` and related CLI paths now honor the same `url` / `serve_url` / `api` precedence model as the rest of Rampart, including compatibility alias support and auto-discovered state fallback.

### Changed

- **Workflow and release hardening for current GitHub Actions runtimes** — CI/docs/release workflows now use Node 24-safe action versions, and Docker prerelease tagging avoids publishing prereleases as `latest`.

### Docs

- **Config semantics are clearer for users and contributors** — README and help text now spell out the intended roles of `url`, `serve_url`, and `api`, including the distinction between API base URLs used by client commands and API listen addresses used by daemon/server commands.

## [0.9.21] - 2026-04-29

### Changed

- **Phase 1 docs/UX coherence pass** — Rampart now presents a cleaner, more truthful integration story across README, quickstart, CLI help, status/doctor messaging, and docs-site reference pages. The goal is simple: users should not have to reverse-engineer which integration path they are actually on.
- **OpenClaw setup is framed around the real default path** — `rampart setup openclaw` is now the canonical command in user-facing docs and hints, while explicit `--plugin` and `--patch-tools` references are reserved for advanced or legacy cases.
- **Serve requirements are explained per integration** — Claude Code and Cline native hooks are now documented as capable of local policy evaluation without `rampart serve` for direct hook decisions, while OpenClaw plugin and other service-backed paths clearly call out their dependency on the local service.

### Fixed

- **`rampart status` no longer conflates hook-only and service-backed protection** — hook-only setups can report serve as optional, while OpenClaw plugin setups are no longer misclassified as hook-only when the service is down.
- **Quickstart OpenClaw detection matches the native plugin story** — quickstart and related tests now recognize the native OpenClaw plugin as an installed protected path instead of only checking legacy shim artifacts.
- **CLI/docs wording drift removed** — stale claims that `rampart quickstart --yes` auto-enables OpenClaw `--patch-tools` have been removed, and doctor/help hints now point users at the canonical OpenClaw command.
- **Doctor version output cleaned up** — service version reporting no longer renders malformed strings like `serve vv0.9.20`.
- **Self-modification policy false positives reduced** — built-in policies now block actual Rampart mutation/setup invocations without denying harmless PR bodies or docs text that merely mention commands like `rampart setup openclaw`.

### Docs

- **Added a canonical integration support matrix** — new docs spell out support tier, serve requirements, approval UX, and degraded behavior per surface so the product story has one source of truth.
- **Architecture/tutorial/homepage language now distinguishes hooks, plugins, wrapper/preload, and MCP paths** — especially for OpenClaw, where earlier docs mixed the native plugin story with older shim-era language.

## [0.9.20] - 2026-04-26

### Fixed

- **Built-in policy upgrades are safer** — `rampart doctor` now distinguishes stock built-in profiles from customized ones, warns clearly on stale or unstamped stock profiles, stamps policies written by setup for future drift detection, and preserves modified built-in profiles during upgrade instead of clobbering them.
- **OpenClaw approval fallback is fail-closed and more truthful** — approval timeout/fallback behavior is hardened, async completion wording no longer implies prior user approval, Rampart aligns the plugin approval timeout to `120000ms`, and `rampart doctor` / `rampart doctor --fix` can detect and repair approval-hardening drift on supported OpenClaw bundle shapes.
- **Approval-path tests are more reliable across hosts** — proxy tests isolate HOME state by default, and durable allow-always writeback is more robust on Windows.

### Docs

- **README and landing-page voice tightened** — public copy is cleaner, more consistent, and keeps the deployed landing page aligned with the current product story.

## [0.9.19] - 2026-04-24

### Fixed

- **Codex setup is safer and idempotent** — `rampart setup codex` now refuses to install a wrapper when the preload library is missing, preserves the real Codex binary when `~/.local/bin` is first in `PATH`, and avoids self-recursive wrappers on repeated setup. `rampart setup codex --remove` no longer depends on Codex or the preload library being present.
- **Claude Code hook failures are stderr-clean** — invalid or stale policy configurations now fail closed through Claude Code's hook protocol instead of surfacing scary shell-hook stderr noise.
- **OpenClaw degraded-mode behavior is regression-tested** — sensitive tools block when `rampart serve` is unavailable or errors, while explicitly configured lower-risk `failOpenTools` remain fail-open.
- **Integration docs now match platform behavior** — Codex, OpenClaw, Windows, source-build preload-library requirements, and current `action: ask` terminology are aligned across README and docs.

## [0.9.18] - 2026-04-24

### Added

- **`rampart policy explain` now shows why decisions won** — matching policies include source files, agent/session/tool scope, explicit `[WINNER]` marking, winning-rule rationale, and clearer messaging when a policy matched scope but no rule matched the command. New `--session` support makes session-scoped policy debugging faithful to engine behavior; docs now show the upgraded examples.
- **Durable overrides are visible in explain output** — learned `Allow Always` rules from `user-overrides.yaml` are labeled as durable user overrides in both matching-policy details and the final decision summary.
- **`rampart doctor` now includes OpenClaw readiness** — a concise readiness signal confirms the native plugin is active, `rampart serve` is reachable, and approval-learning prerequisites are present.

### Fixed

- **Release hygiene tightened** — OpenClaw plugin metadata is bumped with the release, and the changelog now has explicit `0.9.17` and `0.9.18` sections instead of leaving shipped changes under `Unreleased`.

## [0.9.17] - 2026-04-23

### Fixed

- **OpenClaw native approval path now has a proven end-to-end acceptance bar** — validated live with native Discord approval UI across the three critical states: learned allow (`sudo true`), fresh ask (`sudo id`), and hard deny (`rm -rf /tmp`).
- **`Allow Always` writeback path verified on true plugin-originated approvals** — Rampart's native OpenClaw plugin now proves `onResolution("allow-always")` triggers `/v1/rules/learn` and persists durable rules to `~/.rampart/policies/user-overrides.yaml`.
- **Sensitive-tool degraded mode hardened** — when Rampart serve is unavailable, sensitive OpenClaw tools now fail explicitly instead of silently failing open. Lower-risk tools can remain configured fail-open.
- **OpenClaw docs/checklists corrected** — verification guidance now points at `user-overrides.yaml`, includes `rampart-serve.service` health checks, and documents the recommended learned-allow / ask / deny validation set.

## [0.9.16] - 2026-04-15

### Fixed

- **Durable global exec overrides now work correctly** — `rampart allow --global --tool exec ...` writes to `~/.rampart/policies/user-overrides.yaml`, and the proxy now honors those durable user carve-outs before broad deny resolution.
- **Sensitive agent-state defaults polished** — `standard.yaml` now denies real credential stores by default and uses `ask` for sensitive agent session/history/runtime/config artifacts across Claude Code, Codex, and OpenClaw.
- **OpenClaw plugin approval path kept native** — Rampart `ask` decisions for `exec` continue through native OpenClaw approval cards by reissuing only matched commands with `ask: "always"`, while keeping global `tools.exec.ask` off.
- **Docs aligned with current behavior** — user-facing docs now reflect `action: ask`, durable `user-overrides.yaml` behavior, and the current standard-vs-product-profile split.

## [0.9.15] - 2026-04-06

### Added

- **`rampart doctor`: OpenClaw-only coverage warning** — new `doctorCoverage()` check (step 17a) warns when OpenClaw is in the protected agents list but native hooks are not installed. Prevents false confidence where only the OpenClaw plugin path is covered while native `claude` CLI calls go unprotected.
- **`rampart status` hint: coverage gap warning** — `printStatusHints()` now appends a warning when agents are protected via OpenClaw plugin but no native hooks are present, prompting users to run `rampart setup` for full coverage.
- **`rampart convert`: `allowedTools` / `disabledTools` support** — the settings migration command now reads both the legacy `permissions.*` format and the newer flat arrays (`allowedTools`, `disabledTools`, `disallowedTools`) introduced in Claude Code 1.x. Duplicate patterns across both formats are deduplicated automatically.
- **`internal/policy` test coverage: 60.3% → 83.1%** — added 8 new test cases covering previously untested functions: `DetectTool`, `FlattenRules`, `HasPattern`, `RemoveRuleAt` (including last-rule and invalid-index cases), and `AddRuleTemporal` (expiration and once-only variants).

### Fixed

- **`rampart doctor`: hooks check triggers without `~/.claude/`** — `doctorHooks()` now fires whenever the `claude` binary is found in PATH, regardless of whether `~/.claude/` exists (e.g. fresh installs or non-default config paths).

## [0.9.14] - 2026-04-02

### Fixed

- **OpenClaw 2026.4.1 plugin install breakage** — OpenClaw 2026.4.1 introduced `validateHookDir()` requiring a `HOOK.md` file when the hook-pack install path is used. Removed `openclaw.hooks` from `package.json`; plugin now correctly installs via the `openclaw.extensions` path which has no `HOOK.md` requirement.
- **`rampart status` shows `OpenClaw (plugin)`** — previously showed `OpenClaw (bridge)` even when the native plugin was active. Status now checks for `~/.openclaw/extensions/rampart` first.
- **Setup explains scanner false positive** — `rampart setup openclaw --plugin` now prints a note explaining that OpenClaw's security scanner warning is a false positive (localhost-only token auth).
