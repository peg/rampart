# Policy packs

Optional rules for common toolchains. Packs are built into the binary. Add one
on top of your mode (standard, strict or monitor):

```bash
rampart policy add kubernetes
rampart policy remove kubernetes
```

`rampart policy add` records the pack in `~/.rampart/policy-mode.yaml`; it
copies no files. A pack only adds rules: it can deny or ask for more, never
allow what the mode blocks. `rampart policy list` shows every pack.

| Pack | Protects against |
|------|------------------|
| [kubernetes](kubernetes.yaml) | Namespace deletion, unchecked deploys, secret extraction |
| [aws-cli](aws-cli.yaml) | Instance termination, IAM escalation |
| [terraform](terraform.yaml) | Auto-approve destroy, state tampering, state exfiltration |
| [docker](docker.yaml) | Privileged containers, host mounts, unreviewed pushes |
| [node-python](node-python.yaml) | Global installs, eval injection, .env leaks, npm/pypi publish |

## Contributing

PRs welcome. Start each pack with these headers; `rampart policy list` shows
the description:

```yaml
# @name: my-pack
# @description: What this pack protects against
# @author: @your-github-username
# @tags: tag1, tag2
```

Give each pack a `tests:` block with restrictive, approval, observation and
benign cases. `go test ./policies/` runs every policy's inline tests on Linux,
macOS and Windows, on the file alone and layered on the standard profile.
Check one pack with `go run ./cmd/rampart test policies/packs/<name>.yaml`.

Good packs:

1. **Explain each rule** in a comment: what it does and why
2. **Add rules, not authority**: deny or ask for the dangerous parts; the
   `default_action: allow` only matters when the file is tested alone
3. **Use `ask`** for risky-but-legitimate operations
4. **Use `watch`** for audit visibility on read-only operations
5. **Do not assume a specific setup**: work across cloud providers, cluster configs, etc.
