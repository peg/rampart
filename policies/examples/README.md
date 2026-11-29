# Example Policies

Ready-to-use policy templates. Copy one, customize it, go.

| Template | Default | Use Case |
|----------|---------|----------|
| [`web-developer.yaml`](web-developer.yaml) | allow | Node.js, React, Python web apps — blocks danger, approves deploys |
| [`infrastructure.yaml`](infrastructure.yaml) | allow | Kubernetes, Terraform, Docker — approves all mutations |
| [`data-science.yaml`](data-science.yaml) | allow | Python, ML, data pipelines — blocks exfiltration, protects datasets |
| [`lockdown.yaml`](lockdown.yaml) | **deny** | High-security — only explicitly allowed commands run |
| [`headless.yaml`](headless.yaml) | none (overlay) | CI and other unattended runs — install next to a base profile; denies installs, privilege, persistence, uploads and unreviewed MCP |

## Quick Start

```bash
# Copy a template
cp policies/examples/web-developer.yaml ~/.rampart/policies/custom.yaml

# Customize it
$EDITOR ~/.rampart/policies/custom.yaml

# Validate your changes
rampart test ~/.rampart/policies/custom.yaml
rampart policy check ~/.rampart/policies/custom.yaml

# Apply it
rampart setup claude-code --config ~/.rampart/policies/custom.yaml
```

## Writing Your Own

Every template includes inline tests — run `rampart test <file>` to verify your customizations work as expected.

See the [policy documentation](https://docs.rampart.sh/features/policy-engine/) for the full reference.
