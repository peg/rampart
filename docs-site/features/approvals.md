---
title: Approvals
description: "Approve or deny Rampart ask decisions from the terminal, the approvals page, or your phone, and get one webhook notification per request."
---

# Approvals

A policy rule with `action: ask` pauses a tool call until a person decides.
Calls owned by Rampart's queue (Codex, Cursor and Gemini hooks, `rampart mcp`,
Claude Code `ask.headless_only`) wait in `rampart serve`; you can resolve them
in three ways. Claude Code's ordinary `ask` and OpenClaw's native approvals use
the host's own prompt instead; see
[approval paths and limits](../getting-started/support-matrix.md#approval-paths-and-limits).

## From the terminal

```bash
rampart approve             # list what is waiting
rampart approve --details   # list with the complete actions
rampart approve 01HGW1      # a unique ID prefix is enough
rampart deny 01HGW1
```

With exactly one pending request, `rampart approve` approves it and
`rampart deny` denies it without an ID. Use `rampart approve --list` to list
without approving.

## The approvals page

`rampart serve` prints the page address when it starts in a terminal:

```text
  🌐 Approvals  : http://localhost:9090/approvals#token=…
```

Open it in a browser on the same machine. The page lists pending requests with
**Approve** and **Deny** buttons, an **Always allow this** option that writes a
permanent allow rule, and recent decisions. It refreshes on its own.

Background or logged `serve` output leaves the token out. Run `rampart token show`
in your own terminal and open `http://localhost:9090/approvals#token=<token>`.

## From your phone

Rampart does not terminate TLS and listens on `127.0.0.1` by default. To reach
it from another device, put an HTTPS front end you already trust in front of it
and tell `serve` that address with `--public-url`.

=== "Tailscale"

    ```bash
    tailscale serve --bg 9090
    rampart serve --public-url https://box.your-tailnet.ts.net
    ```

    Only devices on your tailnet can open the page.

=== "Tunnel (cloudflared)"

    ```bash
    cloudflared tunnel run --url http://localhost:9090 rampart
    rampart serve --public-url https://rampart.example.com
    ```

    Use a named tunnel with a fixed hostname, and put an access policy (for
    example Cloudflare Access) in front of it: a tunnel is reachable from the
    whole internet.

`serve` then prints a second approvals URL on the public address. Open it once
on your phone; the page remembers the token. Notification links use the public
address too.

## Notifications

Add one webhook URL to the policy `serve` loads:

```yaml
notify:
  url: "https://hooks.slack.com/services/T00/B00/xxxx"
  on: ["deny", "ask"]   # any of: deny, watch, ask
```

Rampart POSTs the same JSON to every URL. `text` and `content` carry a one-line
summary, so Slack, Mattermost and Discord incoming webhooks show it as is; any
other endpoint can read the fields. The old `platform:` field is ignored.

```json
{
  "action": "ask",
  "tool": "exec",
  "command": "git push --force origin main",
  "policy": "review-pushes",
  "message": "Force push needs approval",
  "agent": "codex",
  "timestamp": "2026-11-29T10:03:38Z",
  "approval_id": "01HGW1…",
  "expires_at": "2026-11-29T10:05:38Z",
  "resolve_url": "https://box.your-tailnet.ts.net/v1/approvals/01HGW1…/resolve?sig=…&exp=…",
  "text": "Rampart: approval needed: exec `git push --force origin main` (policy review-pushes) - resolve: https://…",
  "content": "Rampart: approval needed: exec `git push --force origin main` (policy review-pushes) - resolve: https://…"
}
```

`approval_id`, `expires_at` and `resolve_url` appear only for `ask`. `command`
is redacted for common credential shapes before sending, but no redactor
catches every secret, so send events only to an endpoint you trust.

Delivery is best effort and never decides a request. Long-running services
send in the background and drop alerts under load; one-shot hooks wait at most
one second. `rampart mcp` leaves approval notifications to `serve`; if `serve`
is not running, the call is denied and the proxy sends a plain `ask` alert
without a link.

## Security

- **Token in the fragment.** The admin token travels after `#`, which browsers
  never send to a server, so it stays out of access logs and proxies. The page
  moves it to `localStorage`, clears it from the address bar and sends it in an
  `Authorization` header. Treat the token like a password.
- **Signed links.** A `resolve_url` decides only that one request, expires with
  it (`--approval-timeout`, default 2 minutes) and works once. Opening or
  previewing it never decides; only pressing a button does. It cannot create an
  always-allow rule. Anyone with the link can decide that request, so send
  approval notifications only to channels limited to reviewers.
- **Host allowlist.** `serve` answers only when the `Host` header is
  `localhost`, `127.0.0.1`, `::1` or the `--public-url` host, and returns
  `421 Misdirected Request` otherwise. This blocks DNS-rebinding pages; if you
  see 421 through a tunnel, `--public-url` does not match the address you used.
- The page is served with `Cache-Control: no-store`, `Referrer-Policy:
  no-referrer` and a strict Content-Security-Policy.

See the [API reference](../reference/api-reference.md) for the approval
endpoints.
