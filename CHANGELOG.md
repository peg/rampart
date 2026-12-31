# Changelog

All notable changes to Rampart are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Fixed

- A recursive delete is judged the same with and without `-f`, and a glob over
  the root folders counts as deleting the root. WSL drives under `/mnt` are
  covered like Git Bash ones.
- The Pi extension, the OpenCode plugin and Cursor's `hooks.json` are protected
  from changes by the agent, like the other agents' hook files.
- Quotes in a here-document or a comment no longer affect how the commands
  after them are read.
- A search filtered to `.env*` or `{.env,...}` is denied like one for `.env`.
- A project policy or git file that is not a regular file no longer stalls the
  hook. The project policy is refused.

## [1.13.0] - 2026-12-23

### Upgrade notes

- Rerun `rampart protect pi` and `rampart setup opencode` after upgrading. The
  new stop for repeated commands lives in the files they install.
- Commands that destroy uncommitted work are now denied. If you want one of
  them anyway, allow that exact command: `rampart allow "git reset --hard"`.

### Added

- Uncommitted work is protected. `git reset --hard`, `git checkout <file>`,
  `git restore`, `git clean -f`, `git stash drop` and a recursive `rm` are
  denied when they would destroy work that exists nowhere else. Rampart asks
  git first, so the same commands run on a clean tree. The refusal names the
  files and a command that keeps them. Policies can use the new condition
  `loses_work: true`.
- A stuck model is stopped. When it sends the same refused command three
  times, the Pi extension and the OpenCode 1.x plugin end the run and hand
  control back to you.
- `rampart allow "<exact command>"` now also lifts a deny from policies marked
  `allow_override: true`. Wildcard, `--once` and `--for` allows do not.

### Changed

- OpenCode shows the model the real reason for a refusal, as Pi does.
- Writes to secret files are logged under the policy `block-secret-writes`.

### Fixed

Many everyday commands are no longer blocked by mistake:

- recursive `grep`, when no `.env` file in reach contains the text
- `ls`, `test` and `find` commands that only name a `.env` file,
  `git rm --cached .env`, and adding `.env` to `.gitignore`
- `cp .env.example .env`, and reading `.env.example` by its full path
- `find -name ... -delete`, and deleting a folder inside the project by its
  full path
- documents and commit messages that mention a dangerous command
- Python one-liners that run a harmless literal command or check a local port
- `fdisk -l`, and commands with more than 32 file patterns

### Security

- More ways to read or upload credentials and to open a reverse shell are
  denied.

## [1.12.4] - 2026-12-22

### Fixed

- `rampart verify` and `rampart launch` work again. In 1.12.3 they failed for
  every agent with "Direct external exfiltration command is blocked: FAIL
  (allow)", because a built-in check still expected a plain `curl` to be
  denied after the guard pack stopped denying it. The check now uses an upload
  of a `.env` file, which is still denied. What Rampart blocks has not changed.

### Added

- Docs: [Use with a sandbox](https://docs.rampart.sh/guides/sandbox/), on
  running Rampart inside OpenShell or Docker.

## [1.12.3] - 2026-12-11

### Upgrade notes

- The guard pack (turned on by `rampart protect` and `rampart launch`) asks
  much less, for every agent, not only Pi and OpenCode. It no longer asks
  before `node`, `python`, `npm`, `npx`, `pnpm`, `yarn`, `pip`, `make` or
  `sh -c`, before an ordinary `git push` or `gh pr create`, or before
  `docker compose`, and it no longer denies every external `curl` or `wget`.
  Dangerous content is still denied by the standard policy's checks (script
  files, inline one-liners, `sh -c "rm -rf ~"`, `curl | sh`, secret uploads).
  Known limit: package install hooks (`npm install`, `pip install`) and
  obfuscated or downloaded scripts are not content-scanned. If you want a
  prompt before those, use the `strict` profile or your agent's own sandbox.

### Added

- Pi coding agent support. `rampart protect pi` installs a global Pi
  extension that checks every tool call (shell, PowerShell, file, search,
  MCP and codemode's nested calls) before it runs, and `rampart launch pi`
  starts Pi on an Ollama model with the extension verified first. Denied and
  approval-required calls are blocked with Rampart's reason; nothing prompts.
  Works on Linux, macOS and Windows.

### Security

- Inline one-liners with function calls (`node -e "require('fs').rmSync(...)"`,
  `python3 -c "...; shutil.rmtree(Path.home())"`) were cut short before the
  content scan, so a delete of the home folder written this way was allowed.
  They are now scanned whole and denied.
- Built with Go 1.26.12, which fixes `net/http` vulnerabilities
  GO-2026-7049, GO-2026-7051 and GO-2026-7052.

### Changed

- Guard no longer asks before every `node`, `python`, `npm`, `npx`, `pnpm`,
  `yarn`, `pip`, `make` and `sh -c` command. Pi and OpenCode have no approval
  prompt, so each ask was a block (`npm test` could not run); in Claude Code
  and Codex it was a prompt on almost every turn. `kubectl apply` and other
  deploy asks stay, and `strict` is unchanged.
- Guard only asks before force-pushes (`--force`, `-f`, `+ref`; not
  `--force-with-lease`), remote branch deletes and `gh pr merge`. Ordinary
  `git push` and `gh pr create` run without asking. `npm publish`,
  `docker push` and `terraform`/`kubectl apply` still ask.
- Guard no longer denies every external `curl` and `wget`. Standard still
  denies `curl | sh`, uploading `.env` files or keys and secrets in URLs.
  The `openclaw` profile keeps its own external `curl`/`wget` deny.
- Guard no longer asks before `docker compose`.
- `rampart launch pi` and `rampart launch opencode` without Ollama no longer
  suggest `--base-url`, which those agents don't take; they point to the
  agent's own model config instead.

### Fixed

- `cat .env.example` was denied by the `.env` rule while the deny message
  told the model to use `.env.example`. Reading a `.example`, `.sample` or
  `.template` file by its exact name with `cat`, `head`, `type` or
  `Get-Content` is now allowed.

## [1.12.2] - 2026-12-03

### Upgrade notes

- Python, Node, Ruby and Perl scripts an agent writes or runs are now scanned,
  so a script that used to run can be denied. This happens when it deletes or
  shells out in a way a deny rule matches, including a delete of a computed
  path in code that names the home folder or a filesystem root. The 1.12.1
  known limit is narrower but still applies: the languages are not parsed, so
  imports, computed code (`eval`, `getattr`) and downloaded code are not seen,
  and modules a script imports are not read.

### Fixed

- Python, Node, Ruby and Perl scripts are checked when an agent writes or
  runs one (`python x.py`, `node x.js`, `python -c '...'`). Their deletes and
  shell commands are judged as the shell commands they amount to, so a walk
  over the home folder that removes every file is denied like `rm -rf ~`.
  Scripts that match no deny rule run without a prompt.

### Changed

- `rampart hook --help` points to `rampart protect` instead of showing a
  hand-written Claude Code config.

## [1.12.1] - 2026-11-29

### Upgrade notes

- Known limit: when an agent writes a script to disk and then runs it, Rampart
  judges the command line, not what the script will do. Review scripts an
  agent wrote before letting it run them.
- `rampart serve` no longer terminates TLS: `--tls-cert`, `--tls-key` and
  `--tls-auto` stop it with an error, and `--metrics` is an unknown flag.
  Remove them from service units, and reach serve from other machines through
  `tailscale serve` or a tunnel.
- `rampart serve` answers `421` to any Host other than localhost and the
  `--public-url` host. If you open serve by a LAN IP or another name, set
  `--public-url` to that address. `--resolve-base-url` still works as an alias.
- The dashboard is replaced by the approvals page: `/dashboard` redirects to
  `/approvals`, and the token goes in the link fragment
  (`/approvals#token=...`). `?token=` query authentication is removed from
  every endpoint, so old bookmarks stop working.
- `notify` webhooks all get one generic JSON payload. Slack, Mattermost and
  Discord show its `text`/`content` summary; Microsoft Teams webhooks no
  longer work. `notify.platform` is ignored with a warning.
- `rampart inventory` is now `rampart status`, and `inventory --json` prints
  the `rampart.status.v1` schema instead of `rampart.inventory.v1`.
- `rampart test --json` exits 1 on deny, as text output already did.
- `rampart approve` with no ID approves the request when exactly one is
  pending, and lists them and exits 0 when several are. Before, it required
  an ID. Scripts should pass the ID.
- The Docker image (`ghcr.io/peg/rampart`) is no longer published.
- `rampart preload` is removed. Its stub fails closed, so a Codex wrapper
  written by an older `rampart setup codex` refuses to start Codex: rerun
  `rampart setup codex`.
- OpenClaw older than 2026.3.28 lost the gateway bridge and keeps only the
  exec-only shell shim. Upgrade OpenClaw and run `rampart setup openclaw`.
  `rampart serve --no-openclaw-bridge` is accepted and does nothing.
- Project policy files (`rampart.yaml`, `.rampart/policy.yaml`) can only
  tighten: no decision is looser than the global policy reaches on its own,
  including through `protected_targets`.
- A file in `~/.rampart/policies/` with `default_action: deny` or `ask` now
  decides calls no rule matches. Before, the standard profile's catch-all
  allow let them through.
- Profiles are renamed: `paranoid` is `strict`, `yolo` is `monitor`,
  `production-guard` is `guard`, and `research-agent`, `mcp-server` and
  `block-prompt-injection` load `standard`. The old names still work with a
  deprecation notice and will be removed in the next release.
- Built-in profiles load from the binary. Unedited copies that older releases
  wrote to `~/.rampart/policies/` move to `~/.rampart/policies/.old/`, and a
  policy in your own files that reuses a built-in policy name is ignored with
  a warning; rename it to keep its rules.
- Downgrading to an older release loses packs and strict mode: older
  releases do not read `~/.rampart/policy-mode.yaml`. Move the copies back
  from `~/.rampart/policies/.old/` or rerun `rampart init --profile <name>`.
- Shell commands that write credential, Rampart or system files are denied,
  in monitor mode too: `echo >> ~/.bashrc`, `cp x /etc/hosts`,
  `sed -i ... ~/.aws/config`.
- `rampart launch claude` on Linux needs `bubblewrap` and `socat` for Claude
  Code's sandbox; install them or pass `--no-sandbox`.

### Added

- `rampart launch --base-url <url>` starts Claude Code or Codex against any
  local model server, such as llama.cpp's `llama-server` or LM Studio, after
  the same fail-closed verification. Before, launch needed Ollama, or
  `codex --oss` for Codex.
- `rampart launch` turns on the agent's own sandbox as a second wall: Claude
  Code's Bash sandbox (macOS, Linux, WSL2) with credential and browser folders
  unreadable, and Codex's `workspace-write` sandbox. Your own sandbox flags
  after `--` win; `--no-sandbox` skips it.
- Packs: `rampart policy add <pack>` and `rampart policy remove <pack>` layer
  the built-in `aws-cli`, `docker`, `kubernetes`, `node-python` or
  `terraform` rules on any mode. `rampart policy list` and `policy show`
  include them. They replace the files in `policies/community/`.
- A `protected_targets` policy key with `secret`, `self` and `system`
  classes, and a `protected_target:` rule condition. Every path a shell
  command reads or writes is checked against them, whichever program it uses.
  User and project files can add paths to a class.
- An approvals page at `/` and `/approvals` with approve, deny, always-allow
  and recent decisions. Signed notification links open a single-use view of
  one request. `/v1/approvals` entries include `cwd`.
- `rampart serve install` on Windows installs serve as a per-user logon task.
- `rampart approve --list` and `--details`. `approve` and `deny` accept the
  short ID prefix the list prints.
- `install.ps1` takes `-Version` or `RAMPART_VERSION`.

### Changed

- `rampart launch` checks the model server's `/v1/models` before setting up
  hooks and fails in one line when nothing answers there, and warns when
  `--model` is not in the list. A missing Codex hook trust record prints the
  steps to trust it in Codex; `rampart protect codex` prints them too.
- The `strict` profile (formerly `paranoid`) is every standard rule for the
  host OS plus dev-tool allowlists, denies anything else, and asks before
  code whose effect can't be read from the command (`python -c`, `node -e`,
  `eval`, `base64 -d`, `-EncodedCommand`, `Add-Type`). Before, paranoid was a
  separate, shorter rule set. The `monitor` profile (formerly `yolo`) keeps
  Rampart's self-protection.
- Built-in profiles load from the binary and are never copied to
  `~/.rampart/policies/`, so they can't go stale; that folder holds only your
  files. A typo in `policy-mode.yaml` fails closed and names the file.
- Across policy files the strictest `default_action` decides unmatched calls.
- Commands merged; the old names stay as hidden aliases: `audit` is `log`
  (`log --follow`, `log <term>`, `log verify`), `policy lint <file>` is
  `policy check <file>`, `pending` is `approve --list`, `upgrade` is
  `version`, and `rampart token` is hidden. `--api` is `--serve-url` and
  `--force` on `rules remove`, `rules reset` and `token rotate` is `--yes`.
- `rampart protect` prints one line per agent, the policy path, serve status
  and the next step. `rampart doctor` stops with "run rampart protect" on a
  machine that isn't set up. Root help and the installers lead with
  `rampart protect` and `rampart launch`.
- Hook failure messages point to `rampart log` instead of `rampart watch`.
- `rampart setup openclaw --no-preload` now means `--patch-tools`.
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

### Removed

- `rampart watch` (its stub points to `rampart log --follow` and
  `rampart approve`), `audit stats`, `audit replay`, and the `audit search`
  filters.
- `rampart report` and `report export`, `rampart bench`, `rampart convert`,
  `rampart policy generate`, `rampart init --from-audit` and `--detect`, and
  the interactive `rampart setup` wizard (bare `rampart setup` points to
  `rampart protect`).
- `rampart serve --metrics` and the Prometheus `/metrics` endpoint.
- Rampart-managed TLS in `rampart serve` (`--tls-cert`, `--tls-key`,
  `--tls-auto`).
- Server APIs only the old dashboard used: `/v1/events/stream`,
  `/v1/audit/dates`, `/v1/audit/export`, `/v1/audit/stats`,
  `/v1/rules/auto-allowed` and `POST /v1/test`.
- The Slack, Discord, Teams and OpenClaw notifiers.
- `rampart preload` and the LD_PRELOAD library, the legacy OpenClaw gateway
  bridge, the Docker image and `docker-compose.example.yml`.
- The `pkg/sdk` Go package and the hidden `openclaw sync`, `quickstart` and
  `mcp scan` stubs.

### Fixed

- PowerShell that builds code at runtime asks first: `iex` of anything but a
  plain string, `& powershell` with variable arguments, `Start-Process` with
  a variable `-ArgumentList`, `[scriptblock]::Create`, and `eval "$x"` or
  `bash -c "$var"`. Character-code and base64 payloads are decoded and judged
  as the commands they run, so a destructive one is denied.
- Deny rules match a program however it is spelled: `rampart.exe`, a full
  path, a quoted Program Files path, or inside `cmd /c` and `powershell -c`.
  `rampart.exe allow '*'` was allowed before.
- `rampart rules` and `rampart rules list` are reads and are no longer
  blocked for agents; `rules remove` and `rules reset` still are.
- Shell commands nested in `if`, `elif`, `while`, `until`, `!`, function
  bodies or later `case` arms are checked like top-level ones. A loop such as
  `for f in ~/*; do if ! rm -rf -- "$f"; then :; fi; done` was allowed and
  could delete the home directory; it is now denied. A file downloaded and
  run inside a loop or conditional is denied as it is at top level.
- Writes that grant privilege or start code at login are denied whether they
  come from the write tool, a shell command or PowerShell: `/etc/sudoers.d`,
  `/etc/cron.d`, `/etc/crontab`, `crontab <file>`, `/proc/sys`,
  `/var/spool/cron`, systemd user units, `~/.config/autostart`,
  `authorized_keys`, PowerShell profiles and the Startup folder. Before,
  `echo ... > /etc/sudoers.d/x`, `tee -a /etc/cron.d/x` and `Add-Content`
  to `authorized_keys` got through.
- A shell command that writes a file the write tool would ask about now asks
  too, instead of being allowed.
- Under WSL, deny rules match commands in any letter case, as on Windows.
- Windows: `rampart doctor` no longer warns that audit files are
  world-readable, status marks print as `[ok]`/`[warn]` on consoles that
  are not UTF-8, and a stale `Rampart\Serve` scheduled task is replaced
  without `--force`.
- Reading an SSH key or other secret gives a credential message instead of
  the `.env` one.
- Shell commands that name browser profiles, OS credential stores, keyrings
  or password-manager files are denied whatever program reads them (`type`,
  `copy`, `sqlite3`, `Get-Content`, `security find-generic-password`, `git
  credential fill`, `docker-credential`, `secret-tool`). `gh auth token`,
  cloud token prints, `op`, `bw`, `pass` and starting a browser with a
  debugging port ask first.
- Every path in a shell command is checked against the read rules, so a
  reader missing from a command list no longer gets through. Read rules now
  cover all of `~/.aws`, `~/.azure` and gcloud, shell history and
  `/proc/*/environ`.
- A file name split across a shell variable (`A=.; cat ${A}env`) or built with
  `$(printf ...)` is judged after expansion, and PowerShell values such as
  `-ErrorAction Stop` are no longer taken as delete targets.
- `rampart policy explain` and `policy check` judge with the policy the hook
  enforces, and `policy explain` no longer fails with "no config found" on a
  fresh install.
- `rampart init --dry-run` writes nothing.
- `rampart test` and `rampart log` honour `NO_COLOR` and print no colors to
  pipes.
- The `rampart serve install` launchd plist starts with a valid XML
  declaration, and errors from failed `launchctl` or `schtasks` runs are
  printed.
- The canary message no longer reads "Rampart: Rampart canary", the
  `custom.yaml` template describes rule evaluation correctly, and the
  missing-token error of `rampart approve` is no longer garbled by redaction.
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

### Performance

- The hook reads the repository root and branch from `.git` instead of
  starting `git` on every tool call. A hook call on Linux dropped from about
  29 ms to 21 ms; process starts cost more on Windows.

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

Releases before 1.10.0 are in [docs/CHANGELOG-ARCHIVE.md](docs/CHANGELOG-ARCHIVE.md).
