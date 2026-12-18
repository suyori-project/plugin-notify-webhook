# Suyori Signed Webhook Notification Plugin

> **Status:** Pre-alpha plugin — paused pending Milestone 1. Verified against loopback mocks only; bounded receiver response reading, retry/backoff, and IP-range SSRF filtering are tracked for post-Milestone 1. See [issue #1](https://github.com/suyori-project/plugin-notify-webhook/issues/1) and the [Suyori Roadmap](https://github.com/orgs/suyori-project/projects/1).

Official generic HTTP webhook notification plugin for [Suyori](https://github.com/suyori-project), licensed under `AGPL-3.0-or-later`.

`suyori-plugin-notify-webhook` translates `NotificationsPluginService` requests into structured JSON webhook deliveries authenticated with HMAC-SHA256 signatures across `Anime`, `Show`, and `Movie` events.

## Capabilities

- **Signed JSON Webhooks**: Sends structured JSON event payloads signed with `X-Suyori-Signature-256: sha256=<hex>` using an HMAC-SHA256 key loaded exclusively from a `file://` secret path.
- **Named Channel Routing**: Supports a default destination (`WEBHOOK_URL`) plus an optional named channel map (`WEBHOOK_CHANNEL_URLS`) so target channels resolve only to operator-configured endpoints.
- **Scheme & Host Allowlisting**: Enforces an explicit URL scheme allowlist (default `https` only) and optional host allowlist (exact hostnames or `*.domain` wildcards), with HTTP redirects disabled.
- **Delivery Correlation**: Propagates `X-Suyori-Event-Id` and `X-Suyori-Event-Type` headers and returns `delivered` and `provider_message_id`.

## Configuration

| Environment Variable | Required | Description |
| --- | --- | --- |
| `SUYORI_LISTEN_ADDR` | No | Listen address (default `0.0.0.0:8081`) |
| `WEBHOOK_URL` | Conditional | Default webhook target URL (required unless only channel mappings are used) |
| `WEBHOOK_CHANNEL_URLS` | No | Optional channel map as JSON (`{"alerts":"https://..."}`) or comma-separated `channel=url` pairs |
| `WEBHOOK_SIGNING_SECRET_FILE` | Yes (for sending) | `file://` path to the HMAC-SHA256 signing secret |
| `WEBHOOK_ALLOWED_SCHEMES` | No | Comma-separated permitted URL schemes (default `https`) |
| `WEBHOOK_ALLOWED_HOSTS` | No | Optional comma-separated allowed hosts (exact or `*.example.com`) |
| `WEBHOOK_TIMEOUT_MS` | No | Outbound HTTP request timeout in milliseconds (default `10000`) |

## Documentation & Contracts

- Operator setup and deployment guides: [`suyori-project/docs`](https://github.com/suyori-project/docs)
- Wire contracts (`PluginService`, `NotificationsPluginService`): [`suyori-project/contracts`](https://github.com/suyori-project/contracts)

## Building and Testing

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --locked
```
