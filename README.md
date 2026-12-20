# Suyori signed webhook notifications

This [Suyori](https://github.com/suyori-project) plugin turns `SendNotification` calls into HMAC-SHA256 signed JSON deliveries. The standalone server exposes [PluginService and NotificationsPluginService](https://github.com/suyori-project/contracts) on a trusted internal network.

The [container test](tests/container.py) exercises delivery to an isolated HTTPS receiver. Core event dispatch and the full deployment have [separate end-to-end coverage requirements](https://github.com/suyori-project/deploy/issues/10).

## Configure a receiver

Mount a nonempty signing key as a text file. Configure the destination and allowlist on the plugin process. Keep credentials out of URLs.

```text
WEBHOOK_URL=https://hooks.example.org/events
WEBHOOK_ALLOWED_HOSTS=hooks.example.org
WEBHOOK_SIGNING_SECRET_FILE=file:///run/secrets/webhook-signing
```

Callers select a logical channel. Only operators configure endpoints. An empty channel selects `WEBHOOK_URL`. To use only named channels, omit the default URL and set `WEBHOOK_CHANNEL_URLS`.

| Setting | Behavior |
| --- | --- |
| `SUYORI_LISTEN_ADDR` | Standalone listen address, default `0.0.0.0:8081` |
| `WEBHOOK_CHANNEL_URLS` | JSON map such as `{"alerts":"https://hooks.example.org/alerts"}` or comma-separated `channel=url` pairs |
| `WEBHOOK_ALLOWED_HOSTS` | Optional additional host restrictions, comma-separated exact names or `*.example.org` patterns |
| `WEBHOOK_ALLOWED_SCHEMES` | Defaults to `https`. Enabling `http` permits unencrypted public delivery |
| `WEBHOOK_TIMEOUT_MS` | Total delivery budget across DNS, retries and receipts, 1–60000 ms, default 10000. A shorter RPC deadline takes precedence |
| `WEBHOOK_PRIVATE_CA_FILE` | Optional `file:///` URI for one PEM trust root. Enables private-only delivery |

By default each connection requires a public destination. The HTTP connector checks all addresses returned by the system resolver and connects directly to the checked addresses. It refuses special-purpose ranges, mixed public and private answers, redirects, URL user information and fragments. Proxy settings are ignored.

For a private HTTPS receiver, supply `WEBHOOK_PRIVATE_CA_FILE`, set `WEBHOOK_ALLOWED_HOSTS` to one exact DNS name and keep the default HTTPS scheme. Every channel must use that name. All DNS answers must be IPv4 addresses in [RFC 1918](https://www.rfc-editor.org/rfc/rfc1918) space. Only the supplied trust root is used. Hostname verification stays enabled. Loopback, link-local and IP literals remain blocked in this mode.

## Verify deliveries

Read the raw POST body and compare the HMAC-SHA256 tag in `X-Suyori-Signature-256` (`sha256=<lowercase hex>`) using a constant-time comparison. The plugin trims surrounding whitespace from the key file. Verify the signature before parsing the JSON or acting on the event.

The [payload](src/webhook.rs) includes the schema `suyori.webhook.v1`, event ID, type, title, body, channel, timestamp, optional image URL and metadata. The serialized payload is limited to 64 KiB with at most 128 metadata entries. `X-Suyori-Event-Id` and `X-Suyori-Event-Type` mirror the signed fields. IDs and types must use visible ASCII without spaces, up to 256 bytes each.

Supply a stable `event_id` for durable retries and deduplicate deliveries by signed event ID. The plugin sends that ID in `Idempotency-Key`. An omitted ID gets a random value scoped to one RPC. Transport failures, HTTP 429 and 5xx responses allow up to three attempts with identical bytes and delays of 100 ms and 200 ms. A longer [Retry-After](https://www.rfc-editor.org/rfc/rfc9110.html#name-retry-after) takes precedence. When the delay exceeds the remaining budget, the caller receives the retry hint with the RPC error.

Return a 2xx response to acknowledge delivery. For an optional receipt, send `X-Message-Id` or a JSON `provider_message_id`. An unreadable, oversized or stalled receipt falls back to the event ID. The plugin buffers at most 16 KiB of receipt data for up to 500 ms. Other response bodies are discarded.

## Run checks

`GET /healthz` and the health RPC report local readiness without posting a probe. Missing configuration is unhealthy. A delivery failure degrades health until that channel succeeds.

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --locked
cargo deny check
python3 -B tests/container.py
```

The container test requires OpenSSL and Docker or `CONTAINER_RUNTIME=podman`. It creates an internal network and temporary credentials, then checks DNS rejection, certificate verification, retries, signatures and delivery after restart.

Licensed under [AGPL-3.0-or-later](LICENSE).
