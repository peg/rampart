---
title: Install
description: "Install, upgrade and remove Rampart on macOS, Linux and Windows."
---

# Install

=== "Homebrew"

    ```bash
    brew install peg/tap/rampart
    ```

=== "macOS / Linux script"

    ```bash
    curl -fsSL https://rampart.sh/install | sh
    ```

    The script checks the release checksum before installing to
    `/usr/local/bin` or `~/.local/bin`. Pin a version with
    `RAMPART_VERSION=v1.12.2`, or pick the folder with `RAMPART_INSTALL_DIR`.

=== "Windows"

    ```powershell
    irm https://rampart.sh/install.ps1 | iex
    ```

    This installs to `~\.rampart\bin` and adds it to your user PATH. See
    [Windows](../guides/windows.md) for what differs there.

=== "Go"

    ```bash
    go install github.com/peg/rampart/cmd/rampart@latest
    ```

    Needs Go 1.26.11 or newer. Make sure `$(go env GOPATH)/bin` is on your `PATH`.

Pre-built archives for Linux, macOS and Windows are on
[GitHub Releases](https://github.com/peg/rampart/releases).

Check it:

```bash
rampart --version
```

Then [protect and launch your agent](quickstart.md).

## Upgrade

```bash
rampart version
```

This prints the version and the right upgrade command for how you installed
Rampart (for example `brew upgrade peg/tap/rampart`). After upgrading, run:

```bash
rampart protect               # refresh hooks and re-run the checks
```

If `rampart doctor` then reports an old copy of a built-in policy, run the
command it prints.

Your own policies and the audit log are kept. Release notes:
[GitHub Releases](https://github.com/peg/rampart/releases) and the
[changelog](https://github.com/peg/rampart/blob/main/CHANGELOG.md).

## Uninstall

```bash
rampart uninstall
```

This removes Rampart's hooks from every configured agent and stops the
policy service. It then tells you how to remove `~/.rampart` (policies,
audit log, token) if you want those gone too. Remove the binary the way you
installed it, for example `brew uninstall rampart`.

To remove one agent's hooks only: `rampart setup claude-code --remove`
(or `codex`, `opencode`, and so on).
