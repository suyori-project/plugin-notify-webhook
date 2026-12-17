# Third-Party Notices

`suyori-project/plugin-notify-webhook` is licensed under `AGPL-3.0-or-later`.

Key direct dependencies (audited via `deny.toml` and `cargo-deny` in CI):
- `suyori-contracts`, `suyori-plugin-sdk` (`MIT OR Apache-2.0`) — Generated Suyori v1 ConnectRPC contracts and plugin runtime SDK
- `hmac`, `sha2` (`MIT OR Apache-2.0`) — Pure-Rust HMAC-SHA256 webhook payload signing and verification
- `reqwest`, `url` (`MIT OR Apache-2.0`) — Async HTTP/TLS client (using `rustls`) and URL parsing
- `tokio`, `tracing`, `tracing-subscriber` (`MIT`) — Async runtime and structured logging
- `serde`, `serde_json`, `time`, `thiserror` (`MIT OR Apache-2.0`) — Serialization, RFC 3339 timestamps, and error types
- `axum`, `http` (`MIT`, dev-dependencies) — Loopback mock webhook receiver used in integration tests
